#!/usr/bin/env python3
"""Check that each default rule fired and write the raw detection list."""

import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
alerts_path = root / "bench" / "results" / "scenarios" / "alerts.jsonl"
out_path = root / "bench" / "results" / "scenarios" / "detection.json"

expected = [
    "container_shell",
    "sensitive_write",
    "unexpected_connect",
    "setuid_root",
    "tmp_exec",
]

seen = {name: 0 for name in expected}
other = 0
if alerts_path.exists():
    for line in alerts_path.read_text().splitlines():
        if not line.strip():
            continue
        alert = json.loads(line)
        name = alert.get("rule", "")
        container = alert.get("container_name", "")
        if not str(container).startswith("sentry-"):
            other += 1
            continue
        if name in seen:
            seen[name] += 1
        else:
            other += 1

rows = [{"rule": name, "alerts": seen[name], "detected": seen[name] > 0} for name in expected]
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps({"rules": rows, "other_alerts": other}, indent=2) + "\n")

missing = [row["rule"] for row in rows if not row["detected"]]
for row in rows:
    print(f"{row['rule']} alerts={row['alerts']} detected={str(row['detected']).lower()}")
if missing:
    print("missing " + " ".join(missing), file=sys.stderr)
    sys.exit(1)
