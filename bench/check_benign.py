#!/usr/bin/env python3
"""Count alerts that belong to the benign containers."""

import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
alerts_path = root / "bench" / "results" / "benign" / "alerts.jsonl"
out_path = root / "bench" / "results" / "benign" / "summary.json"
names = {"sentry-benign-web", "sentry-benign-pip", "sentry-benign-build"}

owned = []
other = []
if alerts_path.exists():
    for line in alerts_path.read_text().splitlines():
        if not line.strip():
            continue
        alert = json.loads(line)
        if alert.get("container_name") in names:
            owned.append(alert)
        else:
            other.append(alert)

summary = {
    "benign_workloads": 3,
    "false_positives": len(owned),
    "other_alerts_during_window": len(other),
    "false_positive_rules": sorted({a.get("rule", "") for a in owned}),
}
out_path.write_text(json.dumps(summary, indent=2) + "\n")
print(
    f"false_positives={summary['false_positives']} other_alerts={summary['other_alerts_during_window']}"
)
if summary["false_positives"]:
    for alert in owned:
        print(alert.get("rule"), alert.get("container_name"), alert.get("path"), alert.get("comm"))
    raise SystemExit(1)
