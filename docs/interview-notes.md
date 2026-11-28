# Interview notes

Why tracepoints instead of kprobes? A tracepoint is a stable name in the kernel. A kprobe is an address in a function, and that address moves when the function changes.

What does the verifier reject? It rejects a program it cannot prove will finish and stay inside the memory it is allowed to touch. An unchecked pointer from `bpf_ringbuf_reserve`, an unbounded loop, and a direct read of a user pointer are the cases in this code.

How does CO-RE work? The program is compiled against `vmlinux.h` from BTF. `BPF_CORE_READ` records the field name. libbpf patches the offset from the running kernel's BTF at load time.

Why a ring buffer instead of a perf buffer? One shared buffer keeps the event order. A perf buffer is per CPU, so userspace has to merge the CPUs and each sample has a perf header.

Why was `comm` still the caller on exec? `sys_enter_execve` runs before the new program is installed. The file name argument is the program that is about to run.

Why did `bpf_ringbuf_reserve` return NULL get a counter instead of a retry? The ring is full. Retrying in the probe would sit on the syscall path. Dropping the event lets the process continue, and the counter tells userspace it happened.

How are containers named? The probe stores `bpf_get_current_cgroup_id`. Userspace reads `/proc/<pid>/cgroup`, takes a 64-hex id from the path, and asks the Docker socket for the name. No id means `host`. The pid cache is removed on process exit.

How would you cut false positives? The shell rule already ignores runc and a parent that is itself a shell. The connect rule allows 53, 80 and 443 and ignores `0.0.0.0`. Further cuts would be a per-container allowlist, which this program does not have.

How does this compare to Falco? Falco has a much larger rule set, a library of macros, and more kernel drivers. This program is five rules and four tracepoints. The shape is the same. An event comes from the kernel and a rule decides whether to print it.

How would you run it on 1,000 hosts? One agent per host, the same rule file, and ship the JSON lines to a collector. The ring and the drops are per host. Nothing here aggregates across machines.
