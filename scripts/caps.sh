#!/bin/sh
# Record whether the probe loads with CAP_BPF, CAP_PERFMON and CAP_SYS_RESOURCE.
set -eu
cd "$(dirname "$0")/.."
mkdir -p bench/results
src="${HOST_SRC:-$PWD}"
docker run --rm --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE \
    --entrypoint timeout \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/debug:/sys/kernel/debug \
    -v /sys/fs/bpf:/sys/fs/bpf \
    -v "$src":/src -w /src \
    sentrybpf-dev \
    2 ./sentrybpf run --rules rules/default.yaml --output /tmp/caps-alerts.jsonl \
    > bench/results/caps.txt 2>&1 || true
echo "---- exit recorded in bench/results/caps.txt ----"
cat bench/results/caps.txt
