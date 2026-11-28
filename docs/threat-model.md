# Threat model

sentrybpf is a detector. It does not stop the process. An alert means a syscall was attempted, not that it succeeded.

## What it can see

The probes are tracepoints on `execve`, `connect`, `openat` and `setuid`, plus `sched_process_exit`. Each event has the pid, the parent pid, the uid, the cgroup id and the arguments visible at syscall entry. Userspace turns the cgroup id into a container id when `/proc` and the Docker socket are available.

The default rules look for a shell started in a container, a write-mode open of a password file or an ssh directory, an outbound IP connect to a port outside the allowlist, `setuid(0)` from a uid that is not 0, and an exec from `/tmp` or `/dev/shm`.

## What it cannot see

Syscalls made through `io_uring` do not pass these tracepoints. A process that submits open, connect or exec that way is invisible to this program.

The path is the pointer passed to the syscall. It is not resolved. A relative path, a path with `..`, or a symlink does not get turned into the final file. A write to a sensitive file under another name does not match.

`execveat` is probed for its pathname argument. A call that passes an empty path and `AT_EMPTY_PATH` names the file by a directory fd, and that path is not recovered. `open`, `openat2`, `connect` via a raw socket that is not the `connect` syscall, and file writes through `mmap` are not probed.

The shell rule looks at the file name `sh`, `bash` or `dash`. Another shell, or a rename of `bash`, does not match. The rule also ignores a shell whose caller or parent looks like runc or containerd, so a container that starts as a shell is quiet.

`setuid` is observed on the way in. A call that fails still alerts. A privilege change that does not use `setuid` (a file capability, `setresuid`, or starting as root) does not match this rule.

Container names depend on the cgroup path containing a 64-hex id and on the Docker socket. A runtime that does not do that is labeled `host`.

If the ring fills, the probe drops the event and increments a counter. A dropped event is not alerted.

## Someone who already has root on the host

Root on the host can unload the probe, write the rule file, or run outside every container. The monitor does not protect itself from that user. It is for watching workloads, not for containing an administrator.

## Capabilities

Loading the tracepoints needs permission to use BPF. With debugfs already mounted, this VM accepted `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE` and nothing else. The agent attached and printed `events=1049445 dropped=0 alerts=0` before the timeout stopped it. The command is in `bench/results/caps.txt`. Mounting tracefs was not part of that run. The VM already had it at `/sys/kernel/debug/tracing`. A process that has to mount tracefs itself still needs `CAP_SYS_ADMIN` for the mount.
