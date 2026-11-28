#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p bench/results/scenarios
out=bench/results/scenarios/alerts.jsonl
stats=bench/results/scenarios/stats.txt
rm -f "$out" "$stats"
./sentrybpf run --rules rules/default.yaml --output "$out" >"$stats" 2>&1 &
agent=$!
cleanup() {
    kill -INT "$agent" 2>/dev/null || true
    wait "$agent" 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.8
./scenarios/shell.sh
./scenarios/sensitive_write.sh
./scenarios/connect.sh
./scenarios/setuid.sh
./scenarios/tmp_exec.sh
sleep 1
cleanup
trap - EXIT
python3 bench/check_scenarios.py
