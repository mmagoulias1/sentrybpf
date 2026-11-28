#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p bench/results/benign
out=bench/results/benign/alerts.jsonl
rm -f "$out"
./sentrybpf run --rules rules/default.yaml --output "$out" >/tmp/sentry-benign-stats.txt 2>&1 &
agent=$!
cleanup() {
    kill -INT "$agent" 2>/dev/null || true
    wait "$agent" 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.8
./benign/web.sh
./benign/pip.sh
./benign/build.sh
sleep 1
cleanup
trap - EXIT
python3 bench/check_benign.py
