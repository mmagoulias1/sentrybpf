#ifndef SENTRY_EVENT_H
#define SENTRY_EVENT_H

#define EVENT_VERSION 1

#define EVENT_EXEC 1
#define EVENT_CONNECT 2
#define EVENT_OPEN 3
#define EVENT_SETUID 4
#define EVENT_EXIT 5

/* Fixed layout shared with internal/event.Raw. Pad keeps the u64 fields aligned. */
struct event {
	__u32 version;
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 flags;
	__u32 new_uid;
	__u32 exit_code;
	__u32 family;
	__u32 port;
	__u32 pad;
	__u64 cgroup_id;
	__u64 ktime_ns;
	__u8 addr[16];
	char comm[16];
	char path[256];
};

#endif
