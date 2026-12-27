"""Run a fixed Fortis test several times and record answers, times and repeats.

Written with Claude (Anthropic). Review it and declare it in your AI log.
Usage (server already running, model already selected, run from the repo root):
    python eval/run_eval.py --label after_repeat_penalty --model "Qwen3.5 2B"
"""
import argparse
import csv
import re
import time
from datetime import datetime
from pathlib import Path

import httpx

QUESTION = "What are the security issues across the documents I uploaded?"
DOCS = Path("training/sample-lab-docs")
FILES = ["firewall-config.txt", "iam-policy.json"]

# Regex per expected issue. A match means "mentioned", NOT "correctly explained".
EXPECTED = {
    "fw_open_acl": r"permit ip any any|permit_all|all (inbound )?traffic",
    "fw_weak_mgmt_password": r"admin123|cisco123|(weak|default) (\w+ )?password",
    "fw_plaintext_password": r"plain.?text password|unencrypted password|password123",
    "fw_snmp": r"snmp",
    "fw_vpn_weak_crypto": r"\b3?des\b|\bmd5\b",
    "fw_preshared_key": r"pre.?shared",
    "fw_telnet": r"telnet",
    "fw_http": r"\bhttp server|unencrypted http|\bhttp\b.{0,30}management",
    "fw_ssh_v1": r"ssh ?v(ersion )?1\b",
    "fw_logging": r"logging|syslog",
    "fw_ospf_auth": r"ospf",
    "iam_wildcard": r"wildcard|[\"'`]\*[\"'`]|unrestricted|full (admin|access)",
    "iam_mfa": r"\bmfa\b|multi.?factor",
    "iam_cloudtrail": r"cloudtrail",
}


def score(answer):
    text = answer.lower()
    return {name: bool(re.search(rx, text)) for name, rx in EXPECTED.items()}


def repeated_lines(answer):
    """Count long lines that already appeared earlier in the same answer."""
    lines = [l.strip().lower() for l in answer.splitlines() if len(l.strip()) > 40]
    return len(lines) - len(set(lines))


def run_once(api, number, label):
    created = api.post("/engagements", json={
        "client_name": "Eval", "engagement_name": f"{label} run {number}"})
    created.raise_for_status()
    body = created.json()
    engagement_id = body.get("engagement_id") or body["id"]

    for name in FILES:
        with open(DOCS / name, "rb") as handle:
            api.post("/upload", data={"engagement_id": engagement_id},
                     files={"file": (name, handle)}).raise_for_status()

    start = time.perf_counter()
    reply = api.post("/chat", json={"engagement_id": engagement_id, "message": QUESTION})
    reply.raise_for_status()
    return reply.json()["reply"], time.perf_counter() - start


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--model", required=True, help="recorded only, not selected")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--url", default="http://127.0.0.1:8757")
    parser.add_argument("--files", nargs="+", default=FILES)
    args = parser.parse_args()
    FILES[:] = args.files

    out = Path("eval/results") / f"{args.label}_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True)
    rows = []
    with httpx.Client(base_url=args.url, timeout=1800) as api:
        for number in range(1, args.runs + 1):
            print(f"Run {number}/{args.runs} ...", flush=True)
            answer, seconds = run_once(api, number, args.label)
            (out / f"run{number}.txt").write_text(answer, encoding="utf-8")
            found = score(answer)
            rows.append({"run": number, "model": args.model, "seconds": round(seconds, 1),
                         "mentioned": sum(found.values()), "of": len(found),
                         "repeated_lines": repeated_lines(answer), **found})
            # Rewrite after every run so a later failure loses nothing.
            with open(out / "summary.csv", "w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
            print(f"  {seconds:.0f}s, mentioned {rows[-1]['mentioned']}/{len(found)}")
    print(f"Saved to {out}")


if __name__ == "__main__":
    main()
