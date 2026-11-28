#!/bin/sh
# Measures the agent on this machine. The numbers are written under bench/results.
set -eu
cd "$(dirname "$0")/.."
mkdir -p bench/results
{
    echo "measured in a Docker Desktop Linux VM (linuxkit, arm64)"
    uname -a
    uname -m
    cat /proc/version
} > bench/results/environment.txt

gcc -O2 -o bench/load bench/load.c
./bench/load > bench/results/load-without.txt

./sentrybpf run --rules rules/default.yaml --output bench/results/bench-alerts.jsonl \
    > bench/results/agent-stats.txt 2>&1 &
agent=$!
cleanup() {
    kill -INT "$agent" 2>/dev/null || true
    wait "$agent" 2>/dev/null || true
}
trap cleanup EXIT
sleep 0.8

python3 - "$agent" << 'PY'
import os, signal, sys, time
pid = int(sys.argv[1])
clk = os.sysconf("SC_CLK_TCK")
stats = "bench/results/agent-stats.txt"

def ticks(pid):
    text = open(f"/proc/{pid}/stat").read()
    fields = text[text.rfind(")") + 2 :].split()
    return int(fields[11]) + int(fields[12])

def snaps():
    lines = open(stats).read().splitlines()
    return [line for line in lines if line.startswith("snapshot ")]

def wait_snaps(n):
    for _ in range(100):
        got = snaps()
        if len(got) >= n:
            return got
        time.sleep(0.05)
    raise SystemExit("timed out waiting for snapshot %d" % n)

os.kill(pid, signal.SIGUSR1)
wait_snaps(1)
start_ticks = ticks(pid)
start = time.monotonic()
os.system("./bench/load > bench/results/load-with.txt")
end = time.monotonic()
end_ticks = ticks(pid)
os.kill(pid, signal.SIGUSR1)
wait_snaps(2)
cpu = (end_ticks - start_ticks) / clk / (end - start) * 100
open("bench/results/cpu.txt", "w").write(
    f"cpu_percent={cpu:.4f}\nseconds={end - start:.6f}\nclk_tck={clk}\n"
    f"ticks={end_ticks - start_ticks}\n"
)
PY

cleanup
trap - EXIT

# Latency is a fresh agent. The open loop fills the ring, so those alerts are not the quiet path.
mount -o remount,exec /tmp 2>/dev/null || true
mount -o remount,exec /dev/shm 2>/dev/null || true
./sentrybpf run --rules rules/default.yaml --output bench/results/latency-alerts.jsonl \
    > bench/results/latency-stats.txt 2>&1 &
agent=$!
sleep 0.5
python3 - << 'PY'
import os, shutil
src = "/bin/true"
dst = "/tmp/sentry-bench-true"
shutil.copy(src, dst)
os.chmod(dst, 0o755)
for _ in range(200):
    pid = os.fork()
    if pid == 0:
        os.execv(dst, ["sentry-bench-true"])
    os.waitpid(pid, 0)
PY
sleep 0.5
kill -INT "$agent"
wait "$agent" || true

python3 - << 'PY'
import json
from pathlib import Path
rows = []
for line in Path("bench/results/latency-alerts.jsonl").read_text().splitlines():
    if not line.strip():
        continue
    alert = json.loads(line)
    if alert.get("path") == "/tmp/sentry-bench-true" and "latency_ns" in alert:
        rows.append(alert["latency_ns"])
rows.sort()

def rank(p):
    if not rows:
        return None
    k = int(round((len(rows) - 1) * p))
    return rows[k]

text = Path("bench/results/agent-stats.txt").read_text().splitlines()
snaps = [line for line in text if line.startswith("snapshot ")]
def field(line, name):
    for part in line.split():
        if part.startswith(name + "="):
            return int(part.split("=", 1)[1])
    raise SystemExit("missing " + name + " in " + line)
if len(snaps) < 2:
    raise SystemExit("need two snapshots, got %d" % len(snaps))
ev0, ev1 = field(snaps[0], "events"), field(snaps[1], "events")
dr0, dr1 = field(snaps[0], "dropped"), field(snaps[1], "dropped")
cpu = {}
for line in Path("bench/results/cpu.txt").read_text().splitlines():
    k, v = line.split("=", 1)
    cpu[k] = v
seconds = float(cpu["seconds"])
out = [
    f"events={ev1 - ev0}",
    f"dropped={dr1 - dr0}",
    f"seconds={seconds}",
    f"events_per_sec={(ev1 - ev0) / seconds:.4f}",
    f"cpu_percent={cpu['cpu_percent']}",
    f"latency_samples={len(rows)}",
    f"latency_p50_ns={rank(0.50)}",
    f"latency_p99_ns={rank(0.99)}",
]
Path("bench/results/window.txt").write_text("\n".join(out) + "\n")
print("\n".join(out))
PY

# Fill the ring by pausing the reader. This is separate from the window above.
./sentrybpf run --rules rules/default.yaml --output /tmp/sentry-fill.jsonl \
    > bench/results/ringfill-stats.txt 2>&1 &
agent=$!
sleep 0.4
kill -STOP "$agent"
./bench/load >/tmp/sentry-fill-load.txt
kill -CONT "$agent"
sleep 0.4
kill -USR1 "$agent"
sleep 0.3
kill -INT "$agent"
wait "$agent" || true
grep snapshot bench/results/ringfill-stats.txt | tail -n 1 > bench/results/ringfill.txt || true
python3 bench/gen_results.py
