# sentrybpf

[![ci](https://github.com/mmagoulias1/sentrybpf/actions/workflows/ci.yml/badge.svg)](https://github.com/mmagoulias1/sentrybpf/actions/workflows/ci.yml)

sentrybpf is a Linux monitor that watches `execve`, `connect`, `openat` and `setuid` from eBPF tracepoints and prints a JSON alert when a YAML rule matches. It is meant to catch a few suspicious things inside containers, in the same spirit as Falco, at a much smaller size.

```mermaid
flowchart LR
  probes[tracepoints] --> ring[ring buffer]
  ring --> agent[Go agent]
  agent --> rules[YAML rules]
  rules --> out[JSON alerts]
```

## Build and run

Linux with BTF at `/sys/kernel/btf/vmlinux`. On Ubuntu 24.04 install clang, llvm, make, gcc, libbpf-dev, linux-tools-common and linux-tools-generic. Go 1.27.4 is what `go.mod` asks for. The apt Go package was too old.

```
make build
sudo ./sentrybpf run --rules rules/default.yaml
```

Alerts go to stdout. `--output file` writes them to a file. Counters go to stderr. `sentrybpf summary --input file` counts alerts by rule and by container.

I develop on a Mac. eBPF will not load there. The Dockerfile builds an Ubuntu 24.04 image with the compilers, and `scripts/linux.sh` runs a command in a privileged container that shares the Docker VM's pid namespace. `uname -r` in that VM is `6.12.76-linuxkit`.

```
docker build -t sentrybpf-dev .
./scripts/linux.sh make test
```

`make test`, `make scenarios`, `make benign` and `make bench` are the checks. The benchmark numbers below were measured in a Docker Desktop Linux VM (linuxkit, arm64). A native rerun is still to be done.

## Example alert

This line is from `make scenarios`. The process was `python` inside the container `sentry-shell`, and it executed `/bin/sh`.

```json
{"time":"2026-11-28T04:58:05.583397209Z","rule":"container_shell","severity":"high","description":"shell started in a container","event":"exec","pid":4459,"ppid":4445,"uid":0,"comm":"python","path":"/bin/sh","container_id":"41f2ef5708d0af6824ef355b9f3e9926d8fc1ef5dce2db160ffb479a8b9e285b","container_name":"sentry-shell","latency_ns":10836250}
```

## Detection

`make scenarios` runs five containers. `make benign` runs a Python web server, `pip install six==1.16.0` and a gcc hello world. The table is generated from `bench/results/` by `bench/gen_results.py`.

| Rule | Alerts | Detected |
| --- | --- | --- |
| container_shell | 1 | yes |
| sensitive_write | 3 | yes |
| unexpected_connect | 1 | yes |
| setuid_root | 1 | yes |
| tmp_exec | 2 | yes |

Scenarios run: 5. Scenarios detected: 5. Benign workloads run: 3. False positives from those containers: 0. Other alerts during the benign window, from containers that were already on the machine: 5.

## Benchmark

Same VM, kernel `6.12.76-linuxkit`, aarch64. Command: `make bench`. The load is a loop of `open("/etc/hostname")` for about 10 seconds. Latency is a later run of 200 execs of `/tmp/sentry-bench-true` on a fresh agent. p50 and p99 are the nearest rank.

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

With the reader stopped, the ring fill snapshot was `events=104319 dropped=19184196 alerts=0`.

With debugfs already mounted, `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE` were enough to attach. That run is `bench/results/caps.txt`.

## Limitations

The probes do not see `io_uring`. Paths are not resolved, so a symlink or a relative path can miss a rule. A shell that is not named `sh`, `bash` or `dash` is ignored, and so is a shell started by runc as the container entrypoint. If the ring fills, the event is counted and dropped. Root on the host can unload the probe. Details are in `docs/threat-model.md`.

## What I learned

To be written.
