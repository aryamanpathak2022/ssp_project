// SPDX-License-Identifier: GPL-2.0
//
// perfmon_v2 -- the unified Data Center Tax probe.
//
// Extends Milestone 1's perfmon with:
//   * syscall-entry/exit tracepoints for sendto / recvfrom / sendmsg / recvmsg
//     -> counts user<->kernel context switches per RPC
//   * kprobe on skb_copy_datagram_iter -> measures bytes copied across the
//     user/kernel boundary (memory-bandwidth tax)
//   * a "mode" map that user space stamps before each benchmark run; every
//     emitted event carries that tag so the analyzer can attribute kernel
//     activity to a specific server stack (rest, grpc-baseline, ...).
//
// The original Milestone 1 hooks (tcp_sendmsg / tcp_recvmsg / ip_queue_xmit /
// tcp_v4_rcv) are preserved so the existing analysis tooling continues to
// work without modification.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define EVENT_TCP_SENDMSG       1
#define EVENT_TCP_RECVMSG       2
#define EVENT_TCP_CONNECT       3
#define EVENT_IP_QUEUE_XMIT     4
#define EVENT_TCP_V4_RCV        5
#define EVENT_SYS_SENDTO        6
#define EVENT_SYS_RECVFROM      7
#define EVENT_SYS_SENDMSG       8
#define EVENT_SYS_RECVMSG       9
#define EVENT_SKB_COPY_ITER     10

#define MAX_ENTRIES 10240
#define MODE_LEN 32

struct event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u32 event_type;
    __u32 size;        // payload size (bytes sent/received/copied)
    __u64 latency_ns;  // function execution latency where applicable
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    char comm[16];
    char mode[MODE_LEN]; // copy of the current run mode tag
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024); // 1 MiB ring (bigger than M1's 256 KiB)
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, __u64);
} start_times SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, __u32);
} send_sizes SEC(".maps");

// stats: per-event-type counters (0..15). Read from user space for sanity.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// mode_map: a single-entry array map holding the current benchmark tag
// (e.g. "grpc-baseline-1MB"). User space writes index 0 before starting
// each load run; the eBPF programs read it at fill-time and stamp every
// emitted event with the current tag.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[MODE_LEN]);
} mode_map SEC(".maps");

static __always_inline void stamp_mode(struct event *e)
{
    __u32 zero = 0;
    char *m = bpf_map_lookup_elem(&mode_map, &zero);
    if (m) {
        // memcpy 32 bytes -- bounded so the verifier accepts it
        #pragma unroll
        for (int i = 0; i < MODE_LEN; i++)
            e->mode[i] = m[i];
    } else {
        e->mode[0] = 0;
    }
}

static __always_inline void inc_stat(__u32 key)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &key);
    if (v) __sync_fetch_and_add(v, 1);
}

// =====================================================================
// Original M1 hooks (kept verbatim so legacy tooling still works)
// =====================================================================

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kp_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&start_times, &pid_tgid, &ts, BPF_ANY);
    __u32 sz = (__u32)size;
    bpf_map_update_elem(&send_sizes, &pid_tgid, &sz, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_sendmsg")
int BPF_KRETPROBE(krp_tcp_sendmsg, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_ts = bpf_map_lookup_elem(&start_times, &pid_tgid);
    if (!start_ts) return 0;
    __u64 latency = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&start_times, &pid_tgid);
    __u32 *sz = bpf_map_lookup_elem(&send_sizes, &pid_tgid);
    __u32 size = sz ? *sz : 0;
    if (sz) bpf_map_delete_elem(&send_sizes, &pid_tgid);

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_SENDMSG;
    e->size = size;
    e->latency_ns = latency;
    e->saddr = e->daddr = 0;
    e->sport = e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(EVENT_TCP_SENDMSG);
    return 0;
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kp_tcp_recvmsg, struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&start_times, &pid_tgid, &ts, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int BPF_KRETPROBE(krp_tcp_recvmsg, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_ts = bpf_map_lookup_elem(&start_times, &pid_tgid);
    if (!start_ts) return 0;
    __u64 latency = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&start_times, &pid_tgid);
    if (ret <= 0) return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_RECVMSG;
    e->size = (__u32)ret;
    e->latency_ns = latency;
    e->saddr = e->daddr = 0;
    e->sport = e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(EVENT_TCP_RECVMSG);
    return 0;
}

static __always_inline int trace_ip_xmit(struct sock *sk)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_IP_QUEUE_XMIT;
    e->size = 0;
    e->latency_ns = 0;
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(dport);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(EVENT_IP_QUEUE_XMIT);
    return 0;
}

SEC("kprobe/ip_queue_xmit")
int BPF_KPROBE(kp_ip_queue_xmit, struct sock *sk) { return trace_ip_xmit(sk); }

SEC("kprobe/__ip_queue_xmit")
int BPF_KPROBE(kp___ip_queue_xmit, struct sock *sk) { return trace_ip_xmit(sk); }

SEC("kprobe/tcp_v4_rcv")
int BPF_KPROBE(kp_tcp_v4_rcv, struct sk_buff *skb)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_V4_RCV;
    e->size = 0;
    e->latency_ns = 0;
    e->saddr = e->daddr = 0;
    e->sport = e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(EVENT_TCP_V4_RCV);
    return 0;
}

// =====================================================================
// New M2 hooks: syscall context switches + memory-copy bytes
// =====================================================================

// Syscall tracepoint format for sys_enter_* / sys_exit_* is taken from
// vmlinux.h (provided by the BTF dump at compile time). We don't redeclare
// it here to avoid struct-redefinition errors against vmlinux.h.

static __always_inline void emit_syscall(__u32 ev_type, __u32 size)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;
    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = ev_type;
    e->size = size;
    e->latency_ns = 0;
    e->saddr = e->daddr = 0;
    e->sport = e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(ev_type);
}

// Tracepoint contexts use anonymous-struct readback rather than
// dereferencing fields directly, because the field layout in vmlinux.h
// can differ between kernel builds. We only need to count the calls and,
// for sendto/recvfrom, peek at the third argument (the buffer length).

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_sys_enter_sendto(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long len = 0;
    bpf_probe_read_kernel(&len, sizeof(len), &ctx->args[2]);
    emit_syscall(EVENT_SYS_SENDTO, (__u32)len);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int tp_sys_enter_recvfrom(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long len = 0;
    bpf_probe_read_kernel(&len, sizeof(len), &ctx->args[2]);
    emit_syscall(EVENT_SYS_RECVFROM, (__u32)len);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int tp_sys_enter_sendmsg(struct trace_event_raw_sys_enter *ctx)
{
    emit_syscall(EVENT_SYS_SENDMSG, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int tp_sys_enter_recvmsg(struct trace_event_raw_sys_enter *ctx)
{
    emit_syscall(EVENT_SYS_RECVMSG, 0);
    return 0;
}

// skb_copy_datagram_iter copies payload bytes from an skb (kernel) into the
// user iovec. The third argument is the byte count -- exactly the
// memory-bandwidth tax we want to attribute to a particular RPC.
SEC("kprobe/skb_copy_datagram_iter")
int BPF_KPROBE(kp_skb_copy_datagram_iter, struct sk_buff *skb, int offset,
               struct iov_iter *to, int len)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_SKB_COPY_ITER;
    e->size = (__u32)len;
    e->latency_ns = 0;
    e->saddr = e->daddr = 0;
    e->sport = e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    stamp_mode(e);
    bpf_ringbuf_submit(e, 0);
    inc_stat(EVENT_SKB_COPY_ITER);
    return 0;
}

char _license[] SEC("license") = "GPL";
