# sentrybpf

A small Linux runtime monitor. An eBPF tracepoint watches `execve` and a Go agent reads the events from a ring buffer and prints the pid, the parent pid, the command name and the filename.

Only `execve` works so far.

## setup

This only runs on Linux and the kernel needs BTF.

    ls /sys/kernel/btf/vmlinux

On Ubuntu 24.04 install clang, llvm, make, gcc, libbpf-dev, linux-tools-common and linux-tools-generic. The Go package from apt was too old for `github.com/cilium/ebpf` so I installed Go 1.27.4 from go.dev.

I tested from my Mac with a privileged Ubuntu 24.04 container on Docker Desktop's Linux VM. `uname -r` in that VM printed `6.12.76-linuxkit`. tracefs was not mounted and attach failed until I ran `mount -t tracefs tracefs /sys/kernel/tracing`.

That setup is fine for getting the probe to load. The later benchmark needs a real Ubuntu 24.04 VM. Numbers taken through Docker Desktop sit behind its VM and its container layers, so they would not describe the agent on a normal host.

With the agent running I ran `/bin/true`. The line it printed was

    pid=17746 ppid=17718 comm=bash filename=/bin/true

`comm` is still bash there. `sys_enter_execve` runs before the new program is installed so the command name is the caller and the filename is the program that is about to run.

## build and run

    make build
    sudo ./sentrybpf run

Ctrl-C stops it. Each new process prints one line.
