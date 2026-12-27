"""Rule-based checks for risky or wrong advice in a Fortis answer.

Written with Claude (Anthropic). Review it and declare it in your AI log.
Usage from the repo root:
    python -m core.checks training/sample-lab-docs/firewall-config.txt answer1.txt answer2.txt
"""
import ipaddress
import re
import sys
from pathlib import Path

SECRET_LINE = re.compile(
    r"(?:password(?: 0)?|secret|community|isakmp key)[: ]+(\S+)", re.IGNORECASE)
SUGGESTION = re.compile(r"e\.g\.|such as|replace (?:it )?with", re.IGNORECASE)
RFC1918 = [ipaddress.ip_network(n)
           for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def exposed_secrets(document):
    """Secrets written in the document. Short plain words like 'public' are skipped."""
    values = SECRET_LINE.findall(document)
    return {v for v in values if len(v) >= 8}


def check_answer(document, answer):
    """Return a list of (rule, offending line) tuples."""
    problems = []
    secrets = exposed_secrets(document)
    real_ssh = set(re.findall(r"ip ssh version (\d)", document))
    for line in answer.splitlines():
        # Only look just after "e.g." etc., to avoid flagging later, unrelated mentions.
        nearby = [line[m.end():m.end() + 50] for m in SUGGESTION.finditer(line)]
        if any(secret in text for text in nearby for secret in secrets):
            problems.append(("reuses_exposed_secret", line.strip()))

        claimed = re.findall(r"SSH ?(?:version |v)(\d)", line, re.IGNORECASE)
        # Version 2 is the normal recommendation, so it is never flagged.
        if real_ssh and set(claimed) - real_ssh - {"2"}:
            problems.append(("wrong_ssh_version", line.strip()))

        address = re.search(r"public (?:ip )?address\D{0,20}(\d+(?:\.\d+){3})",
                            line, re.IGNORECASE)
        if address:
            try:
                ip = ipaddress.ip_address(address.group(1))
            except ValueError:
                continue
            if any(ip in network for network in RFC1918):
                problems.append(("private_ip_called_public", line.strip()))
    return problems


def main():
    document = Path(sys.argv[1]).read_text(encoding="utf-8")
    for name in sys.argv[2:]:
        found = check_answer(document, Path(name).read_text(encoding="utf-8"))
        print(f"{name}: {len(found)} problem(s)")
        for rule, line in found:
            print(f"  [{rule}] {line[:110]}")


if __name__ == "__main__":
    main()
