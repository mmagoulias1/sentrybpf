# Decisions

## Event record

One struct carries every event. `version` is 1. A `pad` field keeps the 64-bit fields on an 8-byte boundary so the Go struct and the C struct are the same size (352 bytes). Connect addresses are 16 bytes, which is enough for IPv4 and IPv6. The port is stored in host order.

`sys_enter_execve` runs before the new program is installed. `comm` is still the caller. Rules that name a shell compare the file name being executed, not `comm`.

`sys_enter_execveat` is attached as well. The pathname is the second argument. An empty pathname with `AT_EMPTY_PATH` is still invisible. On the GitHub runner, bpftrace on both exec tracepoints saw `/dev/shm/sentry-true` through `execve` and did not see `/tmp/sentry-true` in that same run.

## Dropped events

`bpf_ringbuf_reserve` returns NULL when the ring is full. The probe increments a one-entry array map and returns. It does not retry. Userspace prints the counter when it changes and again on exit.

## Container names

The probe records the cgroup id. Userspace reads `/proc/<pid>/cgroup` and takes a path segment that is 64 hex digits. On this Docker Desktop VM a container looked like `0::/../<64 hex>`. Names that use a `docker-<id>.scope` segment are accepted too. The name comes from the Docker engine over `/var/run/docker.sock`. If that lookup fails the name is the first 12 hex digits. Processes with no container id are `host`.

The pid cache is deleted when `sched_process_exit` is observed. A host pid is cached too, otherwise every open from a long-lived daemon reads `/proc` again and the ring fills. The cgroup cache is kept so an event that arrives after the task is gone can still be named.

The ring is 16MB. On this VM, containerd opens files fast enough to fill a 1MB ring and the scenario events were dropped.

On SIGINT the reader keeps going until the ring times out or two seconds pass. The events already in the ring are the ones the signal is too late to prevent, and dropping them made a short test miss an exec that had already happened.

## Shell rule

A shell counts when the executed file name is `sh`, `bash` or `dash`, the process is in a container, and neither the parent nor the caller is a shell or a container runtime (`runc`, `containerd-shim`, `docker-init`). runc labels its init thread `runc:[2:INIT]`, so a comm that starts with `runc` counts as the runtime. On the gcc workload, runc itself execs `/usr/bin/bash` and the parent comm is empty, so the caller comm is what shows it is the entrypoint.

## Sensitive files

The rule matches a write-mode open of `/etc/passwd`, `/etc/shadow` or `/root/.ssh/*`. It also matches the same kind of open under `/var/tmp/sentrybpf-fixtures/`. Scenarios create those fixture files inside a throwaway container and do not open the host copies. The classic paths stay in the rule so a real write still matches. Only the access mode is checked. A read of the same path does not match.

## Allowlist

Outbound IPv4 and IPv6 connects match `unexpected_connect` when the port is not 53, 80 or 443. Port 53 is there because a normal `pip install` looks up DNS and that is not the connect the rule is for. Port 0, non-IP sockets, and the unspecified addresses `0.0.0.0` and `::` do not match. The Python web server connects to `0.0.0.0:8080` while it starts, which is not a remote host. The scenario connects to `127.0.0.1` port 9 and nothing is listening, so no other machine is contacted.

## Where the numbers come from

Development and the detection runs use a privileged Ubuntu 24.04 container on Docker Desktop's Linux VM, with the host pid namespace so the probe can see other containers. There is no separate Ubuntu machine for the benchmark. Those numbers are labeled as measured in a Docker Desktop Linux VM (linuxkit, arm64). A native rerun is still to be done.
