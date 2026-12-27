"""Run every alert in eval/dataset/alerts.csv through triage and score the drafts.

Written with Claude (Anthropic). Server running and model selected, from the repo root:
    python eval/run_triage_eval.py --label first_run
CSV columns: id, alert, severity, escalate (yes/no), technique (ATT&CK ID or none)
"""
import argparse
import csv
from datetime import datetime
from pathlib import Path

import httpx

NO_ESCALATION = {"", "none", "no", "n/a", "null"}


def score(row, result):
    draft, checks = result["draft"], result["checks"]
    escalated = str(draft.get("escalate_to") or "").strip().lower() not in NO_ESCALATION
    evidence = " ".join(result["evidence"].values())
    technique = row["technique"].strip()
    suggested = "Possible ATT&CK technique" in evidence
    return {
        "severity": draft.get("severity"),
        "severity_correct": str(draft.get("severity", "")).lower() == row["severity"].strip().lower(),
        "escalation_correct": escalated == (row["escalate"].strip().lower() == "yes"),
        # Scores the keyword rules in enrich.py, not the model.
        "technique_correct": (not suggested) if technique.lower() == "none"
                             else f"technique {technique} " in evidence,
        "citations": checks["citations"],
        "unknown_citations": len(checks["unknown_citations"]),
        "uncited_actions": checks["uncited_actions"],
        "seconds": result["seconds"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--alerts", default="eval/dataset/alerts.csv")
    parser.add_argument("--url", default="http://127.0.0.1:8757")
    args = parser.parse_args()

    with open(args.alerts, encoding="utf-8-sig", newline="") as handle:
        alerts = list(csv.DictReader(handle))
    if not alerts:
        raise SystemExit("No alerts in the CSV yet.")

    out = Path("eval/results") / f"triage_{args.label}_{datetime.now():%Y%m%d_%H%M%S}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    with httpx.Client(base_url=args.url, timeout=1800) as api:
        for row in alerts:
            reply = api.post("/triage/run", json={"alert": row["alert"]})
            if reply.status_code == 200:
                rows.append({"id": row["id"], "failed": False, **score(row, reply.json())})
            else:
                rows.append({"id": row["id"], "failed": True})
            print(row["id"], "failed" if rows[-1]["failed"] else rows[-1]["severity"], flush=True)

    fields = max(rows, key=len).keys()
    with open(out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    done = [r for r in rows if not r["failed"]]
    print(f"\nDrafts produced: {len(done)}/{len(rows)}")
    if done:
        for name in ("severity_correct", "escalation_correct", "technique_correct"):
            print(f"{name}: {sum(r[name] for r in done)}/{len(done)}")
        cited = sum(r["citations"] for r in done)
        unknown = sum(r["unknown_citations"] for r in done)
        print(f"citations that exist: {cited - unknown}/{cited}")
        print(f"uncited actions: {sum(r['uncited_actions'] for r in done)}")
    print(f"Saved to {out}")


if __name__ == "__main__":
    main()
