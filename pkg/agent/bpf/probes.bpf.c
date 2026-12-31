// Production BuildLens BPF probes with in-kernel sensitive path filtering.
//
// Filters out >99.9% of harmless open/openat/openat2 calls directly in the kernel
// before reserving ring buffer space or waking userspace.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN  256
#define AF_INET       2
#define AF_INET6      10

#define DROP_RINGBUF       0
#define DROP_PENDING_OPENS 1
#define DROP_CONNECT_SOCKS 2
#define DROP_SEND_SOCKS    3
#define DROP_SEND_BYTES    4

enum event_kind {
	EVT_EXEC    = 1,
	EVT_OPEN    = 2,
	EVT_CONNECT = 3,
	EVT_EXIT    = 4,
};

// Layout contract: struct event is __attribute__((packed)) and Go decodes it
// sequentially with encoding/binary in pkg/agent/bpf_linux.go (rawEvent).
// Total size: 1 + 4 + 4 + 8 + 16 + 256 + 16 + 16 + 2 + 2 + 1 = 326 bytes.
struct event {
	__u8  kind;
	__u32 pid;
	__u32 ppid;
	__u64 start_ns;           // monotonic boot-time task start ns for (pid, start_ns) keying
	char  comm[TASK_COMM_LEN];
	char  path[MAX_PATH_LEN]; // EVT_OPEN only
	__u8  daddr[16];          // EVT_CONNECT only, raw network-order octets (IPv4 uses first 4)
	__u8  saddr[16];          // EVT_CONNECT only, local address (IPv4 uses first 4)
	__u8  dport[2];           // EVT_CONNECT only, raw network-order bytes
	__u8  sport[2];           // EVT_CONNECT only, source port in network byte order
	__u8  family;             // EVT_CONNECT only, AF_INET or AF_INET6
} __attribute__((packed));

// Per-(process, destination) bytes actually accepted by tcp_sendmsg.
// Userspace dumps this map once at shutdown — no ring buffer event per send.
struct flow_key {
	__u32 pid;
	__u8  daddr[16];
	__u8  dport[2];
	__u8  family;
	__u8  pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

// Slots: 0=ringbuf_drop, 1=pending_opens_full, 2=connect_socks_full,
// 3=send_socks_full, 4=send_bytes_full.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} drop_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);   // tid
	__type(value, __u64); // struct sock *
} connect_socks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);   // tid
	__type(value, __u64); // struct sock *
} send_socks SEC(".maps");

// Fixed-size map; flows past 65536 per run increment drop_stats[DROP_SEND_BYTES].
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, __u64); // bytes sent
} send_bytes SEC(".maps");

struct open_path {
	char path[MAX_PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32); // tid
	__type(value, struct open_path);
} pending_opens SEC(".maps");

// Per-CPU scratch space keeps the 256-byte open_path buffer off the 512-byte BPF stack.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct open_path);
} open_scratch SEC(".maps");

static __always_inline void record_drop(__u32 reason)
{
	__u64 *cnt = bpf_map_lookup_elem(&drop_stats, &reason);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

static __always_inline void fill_common(struct event *e, __u8 kind)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	__builtin_memset(e, 0, sizeof(*e));
	e->kind = kind;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	if (bpf_core_field_exists(task->start_boottime))
		e->start_ns = BPF_CORE_READ(task, start_boottime);
	else
		e->start_ns = BPF_CORE_READ(task, start_time);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

// BPF kernel-side filter: drop >99.9% of harmless open/openat/openat2 calls in CI
// (node_modules, shared libraries, stats) before reserving ring buffer space or
// waking userspace. Scans up to MAX_PATH_LEN (256 bytes) using a bounded loop
// plus an unrolled tail check so deep paths (e.g. .pnpm/...) are covered cleanly
// within BPF verifier limits.
//
// Because bpf_probe_read_user_str NUL-terminates within op->path[0..ulen-1],
// breaking on p[i] == 0 and short-circuiting non-zero char comparisons ensures
// stale scratch bytes beyond the NUL terminator can never match.
// Returns: 0 = ignore, 1 = sensitive path (skip pure O_WRONLY), 2 = bl_canary
// decoy (always record regardless of open access mode).
static __always_inline int is_sensitive_path(const char *p, int len)
{
	if (len <= 0)
		return 0;
	__u32 ulen = (__u32)len;
	if (ulen > MAX_PATH_LEN)
		ulen = MAX_PATH_LEN;

	// /proc/<pid>[/task/<tid>]/mem or /environ: runner memory scraping (tj-actions).
	if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c' && p[5] == '/') {
		for (__u32 i = 6; i < 64; i++) {
			if (i >= ulen)
				break;
			char c = p[i];
			if (c == 0)
				break;
			if (c != '/')
				continue;
			if (p[i+1] == 'm' && p[i+2] == 'e' && p[i+3] == 'm' && p[i+4] == 0)
				return 1;
			if (p[i+1] == 'e' && p[i+2] == 'n' && p[i+3] == 'v' && p[i+4] == 'i' && p[i+5] == 'r' && p[i+6] == 'o' && p[i+7] == 'n' && p[i+8] == 0)
				return 1;
		}
		return 0;
	}

	// Main bounded loop: i in [0, 247], so p[i+8] accesses at most index 255.
	for (__u32 i = 0; i < MAX_PATH_LEN - 8; i++) {
		if (i >= ulen)
			break;
		char c = p[i];
		if (c == 0)
			break;
		if (c == '.') {
			// .env
			if (p[i+1] == 'e' && p[i+2] == 'n' && p[i+3] == 'v')
				return 1;
			// .npmrc
			if (p[i+1] == 'n' && p[i+2] == 'p' && p[i+3] == 'm' && p[i+4] == 'r' && p[i+5] == 'c')
				return 1;
			// .yarnrc
			if (p[i+1] == 'y' && p[i+2] == 'a' && p[i+3] == 'r' && p[i+4] == 'n' && p[i+5] == 'r' && p[i+6] == 'c')
				return 1;
			// .netrc
			if (p[i+1] == 'n' && p[i+2] == 'e' && p[i+3] == 't' && p[i+4] == 'r' && p[i+5] == 'c')
				return 1;
			// .ssh/id_
			if (p[i+1] == 's' && p[i+2] == 's' && p[i+3] == 'h' && p[i+4] == '/' && p[i+5] == 'i' && p[i+6] == 'd' && p[i+7] == '_')
				return 1;
			// .aws/credentials
			if (p[i+1] == 'a' && p[i+2] == 'w' && p[i+3] == 's' && p[i+4] == '/' && p[i+5] == 'c' && p[i+6] == 'r' && p[i+7] == 'e' && p[i+8] == 'd')
				return 1;
			// .git-credentials
			if (p[i+1] == 'g' && p[i+2] == 'i' && p[i+3] == 't' && p[i+4] == '-' && p[i+5] == 'c' && p[i+6] == 'r' && p[i+7] == 'e' && p[i+8] == 'd')
				return 1;
			// .git/config (actions/checkout persists GITHUB_TOKEN here) and .gitconfig
			if (p[i+1] == 'g' && p[i+2] == 'i' && p[i+3] == 't' &&
			    ((p[i+4] == '/' && p[i+5] == 'c' && p[i+6] == 'o' && p[i+7] == 'n' && p[i+8] == 'f') ||
			     (p[i+4] == 'c' && p[i+5] == 'o' && p[i+6] == 'n' && p[i+7] == 'f')))
				return 1;
		} else if (c == '/') {
			// /etc/shadow
			if (p[i+1] == 'e' && p[i+2] == 't' && p[i+3] == 'c' && p[i+4] == '/' && p[i+5] == 's' && p[i+6] == 'h' && p[i+7] == 'a' && p[i+8] == 'd')
				return 1;
		} else if (c == 'b') {
			// bl_canary (bare "canary" removed to avoid noise on files like canary.js)
			if (p[i+1] == 'l' && p[i+2] == '_' && p[i+3] == 'c' && p[i+4] == 'a' && p[i+5] == 'n' && p[i+6] == 'a' && p[i+7] == 'r' && p[i+8] == 'y')
				return 2;
		}
	}

	// Tail check: cover short basenames starting at indices 248..251 when a deep
	// path approaches MAX_PATH_LEN (NUL sits at most at index 255).
	#pragma unroll
	for (__u32 i = MAX_PATH_LEN - 8; i <= MAX_PATH_LEN - 5; i++) {
		if (i >= ulen)
			break;
		char c = p[i];
		if (c == 0)
			break;
		if (c == '.') {
			if (p[i+1] == 'e' && p[i+2] == 'n' && p[i+3] == 'v')
				return 1;
			if (i <= MAX_PATH_LEN - 7) {
				if (p[i+1] == 'n' && p[i+2] == 'p' && p[i+3] == 'm' && p[i+4] == 'r' && p[i+5] == 'c')
					return 1;
				if (p[i+1] == 'n' && p[i+2] == 'e' && p[i+3] == 't' && p[i+4] == 'r' && p[i+5] == 'c')
					return 1;
			}
			if (i <= MAX_PATH_LEN - 8) {
				if (p[i+1] == 'y' && p[i+2] == 'a' && p[i+3] == 'r' && p[i+4] == 'n' && p[i+5] == 'r' && p[i+6] == 'c')
					return 1;
			}
		}
	}

	return 0;
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		record_drop(DROP_RINGBUF);
		return 0;
	}

	fill_common(e, EVT_EXEC);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 pid = id >> 32;
	__u32 tid = (__u32)id;

	// Reap any in-flight per-TID entries so exiting threads do not leak slots.
	bpf_map_delete_elem(&pending_opens, &tid);
	bpf_map_delete_elem(&connect_socks, &tid);
	bpf_map_delete_elem(&send_socks, &tid);

	// Only emit EVT_EXIT when the thread-group leader (process) exits, not on
	// worker thread teardown.
	if (pid != tid)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		record_drop(DROP_RINGBUF);
		return 0;
	}

	fill_common(e, EVT_EXIT);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int open_entry(const char *filename, __u64 flags)
{
	__u32 zero = 0;
	struct open_path *op = bpf_map_lookup_elem(&open_scratch, &zero);
	if (!op)
		return 0;

	int len = bpf_probe_read_user_str(op->path, sizeof(op->path), filename);
	if (len <= 0)
		return 0;

	// Kernel-side filter: if not a sensitive pattern, exit immediately.
	int match = is_sensitive_path(op->path, len);
	if (!match)
		return 0;

	// Skip pure O_WRONLY opens (e.g. build/setup creating .env or checkout
	// writing .git/config) since they are not secret reads. Always retain
	// bl_canary decoy touches (match == 2) regardless of access mode.
	if (match == 1 && (flags & 3) == 1)
		return 0;

	// Emitted from sys_exit_open* only if the open succeeded.
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	if (bpf_map_update_elem(&pending_opens, &tid, op, BPF_ANY) != 0)
		record_drop(DROP_PENDING_OPENS);
	return 0;
}

static __always_inline int open_exit(long ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct open_path *op = bpf_map_lookup_elem(&pending_opens, &tid);

	if (!op)
		return 0;
	if (ret < 0) {
		bpf_map_delete_elem(&pending_opens, &tid);
		return 0;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		record_drop(DROP_RINGBUF);
		bpf_map_delete_elem(&pending_opens, &tid);
		return 0;
	}

	fill_common(e, EVT_OPEN);
	// Copy only up to NUL so stale scratch tail bytes never enter the ring buffer.
	bpf_probe_read_kernel_str(e->path, sizeof(e->path), op->path);
	bpf_map_delete_elem(&pending_opens, &tid);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_open")
int handle_open(struct trace_event_raw_sys_enter *ctx)
{
	return open_entry((const char *)ctx->args[0], (__u64)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_exit_open")
int handle_open_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
	return open_entry((const char *)ctx->args[1], (__u64)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_openat2(struct trace_event_raw_sys_enter *ctx)
{
	__u64 flags = 0;
	const void *how = (const void *)ctx->args[2];
	if (how) {
		// struct open_how starts with __u64 flags; on read error keep flags=0 (fail-safe).
		bpf_probe_read_user(&flags, sizeof(flags), how);
	}
	return open_entry((const char *)ctx->args[1], flags);
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int handle_openat2_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

// Reads family, destination address and port from a connected/connecting sock.
// BPF_CORE_READ_INTO sizes the read by sizeof(*dst), so casts pick the width.
static __always_inline __u8 read_dest(struct sock *sk, __u8 *daddr, __u8 *dport)
{
	__u8 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	if (family == AF_INET6)
		BPF_CORE_READ_INTO((struct in6_addr *)daddr, sk, __sk_common.skc_v6_daddr);
	else
		BPF_CORE_READ_INTO((__u32 *)daddr, sk, __sk_common.skc_daddr);
	BPF_CORE_READ_INTO((__u16 *)dport, sk, __sk_common.skc_dport);
	return family;
}

static __always_inline int connect_entry(struct sock *sk)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 skp = (__u64)sk;

	if (bpf_map_update_elem(&connect_socks, &tid, &skp, BPF_ANY) != 0)
		record_drop(DROP_CONNECT_SOCKS);
	return 0;
}

static __always_inline int connect_return(int ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&connect_socks, &tid);

	if (!skp)
		return 0;
	struct sock *sk = (struct sock *)(*skp);
	bpf_map_delete_elem(&connect_socks, &tid);
	if (ret != 0)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		record_drop(DROP_RINGBUF);
		return 0;
	}

	fill_common(e, EVT_CONNECT);
	e->family = read_dest(sk, e->daddr, e->dport);
	if (e->family == AF_INET6)
		BPF_CORE_READ_INTO((struct in6_addr *)e->saddr, sk, __sk_common.skc_v6_rcv_saddr);
	else
		BPF_CORE_READ_INTO((__u32 *)e->saddr, sk, __sk_common.skc_rcv_saddr);
	__u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->sport[0] = sport >> 8;
	e->sport[1] = sport & 0xff;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(handle_tcp_connect_entry, struct sock *sk)
{
	return connect_entry(sk);
}

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(handle_tcp_connect_return, int ret)
{
	return connect_return(ret);
}

// tcp_v6_connect calls tcp_v4_connect for v4-mapped addresses; the inner
// probe pair consumes the map entry, so each connect is emitted once.
SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(handle_tcp6_connect_entry, struct sock *sk)
{
	return connect_entry(sk);
}

SEC("kretprobe/tcp_v6_connect")
int BPF_KRETPROBE(handle_tcp6_connect_return, int ret)
{
	return connect_return(ret);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg_entry, struct sock *sk)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 skp = (__u64)sk;

	if (bpf_map_update_elem(&send_socks, &tid, &skp, BPF_ANY) != 0)
		record_drop(DROP_SEND_SOCKS);
	return 0;
}

SEC("kretprobe/tcp_sendmsg")
int BPF_KRETPROBE(handle_tcp_sendmsg_return, int ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&send_socks, &tid);

	if (!skp)
		return 0;
	struct sock *sk = (struct sock *)(*skp);
	bpf_map_delete_elem(&send_socks, &tid);
	if (ret <= 0)
		return 0;

	struct flow_key key = {};
	key.pid = bpf_get_current_pid_tgid() >> 32;
	key.family = read_dest(sk, key.daddr, key.dport);

	__u64 *total = bpf_map_lookup_elem(&send_bytes, &key);
	if (total) {
		__sync_fetch_and_add(total, (__u64)ret);
	} else {
		__u64 init = (__u64)ret;
		// Lost the insert race to another thread: add to its entry instead.
		// If the map is full and lookup still misses, record the overflow.
		if (bpf_map_update_elem(&send_bytes, &key, &init, BPF_NOEXIST) != 0) {
			total = bpf_map_lookup_elem(&send_bytes, &key);
			if (total)
				__sync_fetch_and_add(total, (__u64)ret);
			else
				record_drop(DROP_SEND_BYTES);
		}
	}
	return 0;
}
