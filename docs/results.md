# Results

These numbers were measured in a Docker Desktop Linux VM (linuxkit, arm64). A native rerun is still to be done.

## Environment

```
measured in a Docker Desktop Linux VM (linuxkit, arm64)
Linux 88ad2001ec81 6.12.76-linuxkit #1 SMP Mon Jul 27 16:56:11 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
aarch64
Linux version 6.12.76-linuxkit (root@buildkitsandbox) (gcc (Alpine 15.2.0) 15.2.0, GNU ld (GNU Binutils) 2.45.1) #1 SMP Mon Jul 27 16:56:11 UTC 2026
```

## Detection

Command: `make scenarios` then `make benign`.

| Rule | Alerts | Detected |
| --- | --- | --- |
| container_shell | 1 | yes |
| sensitive_write | 3 | yes |
| unexpected_connect | 1 | yes |
| setuid_root | 1 | yes |
| tmp_exec | 2 | yes |

Scenarios run: 5. Scenarios detected: 5.
Benign workloads run: 3. False positives from those containers: 0.
Other alerts during the benign window, not from those containers: 5.

## Benchmark

Command: `make bench`.

The load generator opens `/etc/hostname` in a loop for about 10 seconds. Throughput is opens per second. Agent CPU is utime plus stime for that process over the same loop, and it can pass 100 when the process has more than one thread running. The event rate is the difference between two snapshots taken at the start and end of that loop. Latency is a second run of the agent with 200 execs of `/tmp/sentry-bench-true`, after the open loop has stopped. p50 and p99 are the nearest rank of `latency_ns`.

| Measurement | Value |
| --- | --- |
| Agent CPU percent | 107.4663 |
| Events per second | 177853.0609 |
| Dropped events in the window | 18266919 |
| Event to alert p50 ns | 4210042 |
| Event to alert p99 ns | 7655875 |
| Latency samples | 200 |
| Opens per second without the agent | 2247502.3087 |
| Opens per second with the agent | 1830609.6285 |

Ring fill, with the reader stopped, last snapshot:

```
snapshot events=104319 dropped=19184196 alerts=0
```

## Capabilities

```
command: docker run --rm --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE --entrypoint timeout -v /sys/kernel/btf:/sys/kernel/btf:ro -v /sys/kernel/debug:/sys/kernel/debug -v /sys/fs/bpf:/sys/fs/bpf -v "$PWD":/src -w /src sentrybpf-dev 3 ./sentrybpf run --rules rules/default.yaml --output /tmp/caps-alerts.jsonl
result: attached. The agent printed the line below and then the timeout stopped it. debugfs was already mounted at /sys/kernel/debug/tracing on the VM. This process did not mount it.
events=1049445 dropped=0 alerts=0
```

Raw output is in `bench/results/`.
