#!/usr/bin/env python3
"""Write docs/results.md from the raw files under bench/results."""

import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
res = root / "bench" / "results"


def read(path):
    file = res / path
    if not file.exists():
        return ""
    return file.read_text().strip()


def kv(path):
    out = {}
    text = read(path)
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k] = v
    return out


def load_ops(path):
    data = kv(path)
    if "ops" not in data or "seconds" not in data:
        return None
    return float(data["ops"]) / float(data["seconds"])


det = json.loads((res / "scenarios" / "detection.json").read_text())
benign = json.loads((res / "benign" / "summary.json").read_text())
window = kv("window.txt")
without = load_ops("load-without.txt")
with_agent = load_ops("load-with.txt")
env = read("environment.txt")
ring = read("ringfill.txt")
caps = read("caps.txt")

lines = []
lines.append("# Results")
lines.append("")
lines.append("These numbers were measured in a Docker Desktop Linux VM (linuxkit, arm64). A native rerun is still to be done.")
lines.append("")
lines.append("## Environment")
lines.append("")
lines.append("```")
lines.append(env)
lines.append("```")
lines.append("")
lines.append("## Detection")
lines.append("")
lines.append("Command: `make scenarios` then `make benign`.")
lines.append("")
lines.append("| Rule | Alerts | Detected |")
lines.append("| --- | --- | --- |")
detected = 0
for row in det["rules"]:
    flag = "yes" if row["detected"] else "no"
    if row["detected"]:
        detected += 1
    lines.append(f"| {row['rule']} | {row['alerts']} | {flag} |")
lines.append("")
lines.append(f"Scenarios run: {len(det['rules'])}. Scenarios detected: {detected}.")
lines.append(
    f"Benign workloads run: {benign['benign_workloads']}. False positives from those containers: {benign['false_positives']}."
)
lines.append(
    f"Other alerts during the benign window, not from those containers: {benign['other_alerts_during_window']}."
)
lines.append("")
lines.append("## Benchmark")
lines.append("")
lines.append("Command: `make bench`.")
lines.append("")
lines.append("The load generator opens `/etc/hostname` in a loop for about 10 seconds. Throughput is opens per second. Agent CPU is utime plus stime for that process over the same loop, and it can pass 100 when the process has more than one thread running. The event rate is the difference between two snapshots taken at the start and end of that loop. Latency is a second run of the agent with 200 execs of `/tmp/sentry-bench-true`, after the open loop has stopped. p50 and p99 are the nearest rank of `latency_ns`.")
lines.append("")
lines.append("| Measurement | Value |")
lines.append("| --- | --- |")
if window:
    lines.append(f"| Agent CPU percent | {window.get('cpu_percent', '')} |")
    lines.append(f"| Events per second | {window.get('events_per_sec', '')} |")
    lines.append(f"| Dropped events in the window | {window.get('dropped', '')} |")
    lines.append(f"| Event to alert p50 ns | {window.get('latency_p50_ns', '')} |")
    lines.append(f"| Event to alert p99 ns | {window.get('latency_p99_ns', '')} |")
    lines.append(f"| Latency samples | {window.get('latency_samples', '')} |")
if without is not None:
    lines.append(f"| Opens per second without the agent | {without:.4f} |")
if with_agent is not None:
    lines.append(f"| Opens per second with the agent | {with_agent:.4f} |")
lines.append("")
if ring:
    lines.append("Ring fill, with the reader stopped, last snapshot:")
    lines.append("")
    lines.append("```")
    lines.append(ring)
    lines.append("```")
    lines.append("")
if caps:
    lines.append("## Capabilities")
    lines.append("")
    lines.append("```")
    lines.append(caps)
    lines.append("```")
    lines.append("")
lines.append("Raw output is in `bench/results/`.")
lines.append("")

out = root / "docs" / "results.md"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(lines))
print(f"wrote {out}")
