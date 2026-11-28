// go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "event.h"

/* vmlinux.h does not export the address family numbers. */
#define AF_INET 2
#define AF_INET6 10

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

static __always_inline void count_drop(void)
{
	__u32 key = 0;
	__u64 *n;

	n = bpf_map_lookup_elem(&dropped, &key);
	if (n)
		__sync_fetch_and_add(n, 1);
}

/* NULL means the ring is full. The verifier rejects a write through it. */
static __always_inline struct event *reserve_event(void)
{
	struct event *e;
	struct task_struct *task;
	__u64 id;
	__u64 ug;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return NULL;
	}

	__builtin_memset(e, 0, sizeof(*e));
	e->version = EVENT_VERSION;

	id = bpf_get_current_pid_tgid();
	e->pid = id >> 32;
	ug = bpf_get_current_uid_gid();
	e->uid = ug;
	e->gid = ug >> 32;

	task = (struct task_struct *)bpf_get_current_task();
	/* Field offsets move between kernels. CO-RE fills them in at load. */
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ktime_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	return e;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_EXEC;
	/* sys_enter runs before the new image is installed, so comm is still the caller. */
	bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)ctx->args[0]);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int handle_execveat(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_EXEC;
	/* args[0] is the directory fd. The path is the second argument. */
	bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)ctx->args[1]);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e;
	struct sockaddr sa = {};
	void *addr;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_CONNECT;
	addr = (void *)ctx->args[1];
	if (bpf_probe_read_user(&sa, sizeof(sa), addr) < 0) {
		bpf_ringbuf_submit(e, 0);
		return 0;
	}

	e->family = sa.sa_family;
	if (sa.sa_family == AF_INET) {
		struct sockaddr_in in4 = {};

		if (bpf_probe_read_user(&in4, sizeof(in4), addr) == 0) {
			__builtin_memcpy(e->addr, &in4.sin_addr, sizeof(in4.sin_addr));
			e->port = bpf_ntohs(in4.sin_port);
		}
	} else if (sa.sa_family == AF_INET6) {
		struct sockaddr_in6 in6 = {};

		if (bpf_probe_read_user(&in6, sizeof(in6), addr) == 0) {
			__builtin_memcpy(e->addr, &in6.sin6_addr, sizeof(in6.sin6_addr));
			e->port = bpf_ntohs(in6.sin6_port);
		}
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_OPEN;
	e->flags = (__u32)ctx->args[2];
	bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)ctx->args[1]);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int handle_setuid(struct trace_event_raw_sys_enter *ctx)
{
	struct event *e;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_SETUID;
	e->new_uid = (__u32)ctx->args[0];
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	struct event *e;
	struct task_struct *task;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = EVENT_EXIT;
	task = (struct task_struct *)bpf_get_current_task();
	e->exit_code = BPF_CORE_READ(task, exit_code);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
