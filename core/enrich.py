"""Extract IOCs from an alert, check CVEs against CISA KEV and suggest ATT&CK techniques.

Written with Claude (Anthropic). Review it and declare it in your AI log.
Usage from the repo root:  python -m core.enrich alert.txt
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

KEV_FILE = Path("data/kev.json")  # saved copy, so no network is needed when analysing

IOC_PATTERNS = {
    "ipv4": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)",
    "cve": r"\bCVE-\d{4}-\d{4,7}\b",
    "sha256": r"\b[a-f0-9]{64}\b",
    "sha1": r"\b[a-f0-9]{40}\b",
    "md5": r"\b[a-f0-9]{32}\b",
    "url": r"\bhttps?://[^\s\"'<>)\]]+",
    # A short list of endings avoids reading file names such as cmd.exe as domains.
    "domain": r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|uk|ru|cn|info|biz|xyz|top|example)\b",
}

# Keyword rules: a starting suggestion for the analyst, not a verdict.
# IDs follow ATT&CK v19 or later. Check each one on attack.mitre.org.
ATTACK_RULES = [
    ("T1566", "Phishing", r"phishing|suspicious (e-?mail|attachment)"),
    ("T1110", "Brute Force", r"(failed|invalid) (log ?ins?|logons?|passwords?)|brute.?force"),
    ("T1078", "Valid Accounts", r"impossible travel|unusual sign.?in|compromised account"),
    ("T1059.001", "PowerShell", r"powershell"),
    ("T1190", "Exploit Public-Facing Application", r"sql injection|web ?shell|exploit attempt"),
    ("T1048", "Exfiltration Over Alternative Protocol", r"exfiltrat|large outbound"),
    ("T1486", "Data Encrypted for Impact", r"ransomware|files? (were )?encrypted"),
    ("T1685.002", "Disable or Modify Cloud Log", r"stoplogging|deletetrail|cloudtrail.{0,30}(stop|disabl|delet)"),
]


def extract_iocs(text):
    """Return {type: sorted unique values}. Handles defanged forms such as hxxp and [.]."""
    clean = text.replace("[.]", ".").replace("hxxp", "http")
    found = {}
    for kind, pattern in IOC_PATTERNS.items():
        values = {m.group(0).rstrip(".,;") for m in re.finditer(pattern, clean, re.IGNORECASE)}
        if kind == "ipv4":
            values = {v for v in values if all(int(part) <= 255 for part in v.split("."))}
        if kind == "cve":
            values = {v.upper() for v in values}
        if values:
            found[kind] = sorted(values)
    return found


def ip_scope(address):
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    ip = ipaddress.ip_address(address)
    return "internal" if any(ip in ipaddress.ip_network(n) for n in networks) else "external"


def load_kev(path=KEV_FILE):
    """Return {CVE ID: entry}, or None if there is no saved copy."""
    if not Path(path).exists():
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {item["cveID"]: item for item in data["vulnerabilities"]}


def map_attack(text):
    return [(tid, name) for tid, name, rule in ATTACK_RULES
            if re.search(rule, text, re.IGNORECASE)]


def enrich(text, kev):
    iocs = extract_iocs(text)
    cves = []
    for cve in iocs.get("cve", []):
        if kev is None:
            cves.append({"id": cve, "known_exploited": None})  # unknown, not "no"
            continue
        entry = kev.get(cve)
        cves.append({"id": cve, "known_exploited": entry is not None,
                     "name": entry.get("vulnerabilityName") if entry else None,
                     "ransomware": entry.get("knownRansomwareCampaignUse") if entry else None})
    return {"iocs": iocs,
            "ips": {ip: ip_scope(ip) for ip in iocs.get("ipv4", [])},
            "cves": cves,
            "attack": map_attack(text)}


if __name__ == "__main__":
    report = enrich(Path(sys.argv[1]).read_text(encoding="utf-8"), load_kev())
    print(json.dumps(report, indent=2))
