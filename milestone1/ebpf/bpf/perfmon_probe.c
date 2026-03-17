// SPDX-License-Identifier: GPL-2.0
// PerfMon eBPF Probe - Traces RPC-related kernel functions
// Hooks into TCP send/receive paths and measures latency

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

// Event types
#define EVENT_TCP_SENDMSG    1
#define EVENT_TCP_RECVMSG    2
#define EVENT_TCP_CONNECT    3
#define EVENT_IP_QUEUE_XMIT  4
#define EVENT_TCP_V4_RCV     5

// Maximum entries in our maps
#define MAX_ENTRIES 10240

// Structure to hold event data sent to userspace
struct event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u32 event_type;
    __u32 size;        // bytes sent/received
    __u64 latency_ns;  // function execution latency
    __u32 saddr;       // source IP
    __u32 daddr;       // destination IP
    __u16 sport;       // source port
    __u16 dport;       // destination port
    char comm[16];     // process name
};

// Ring buffer for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Hash map to store function entry timestamps for latency calculation
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);    // pid_tgid
    __type(value, __u64);  // entry timestamp
} start_times SEC(".maps");

// Hash map for tracking tcp_sendmsg sizes
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);    // pid_tgid
    __type(value, __u32);  // size
} send_sizes SEC(".maps");

// Statistics counters
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 6);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void increment_stat(__u32 key) {
    __u64 *val = bpf_map_lookup_elem(&stats, &key);
    if (val)
        __sync_fetch_and_add(val, 1);
}

// ====== tcp_sendmsg hooks ======
// Traces outgoing TCP data (covers gRPC response serialization + send)

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kprobe_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 ts = bpf_ktime_get_ns();

    bpf_map_update_elem(&start_times, &pid_tgid, &ts, BPF_ANY);

    __u32 sz = (__u32)size;
    bpf_map_update_elem(&send_sizes, &pid_tgid, &sz, BPF_ANY);

    return 0;
}

SEC("kretprobe/tcp_sendmsg")
int BPF_KRETPROBE(kretprobe_tcp_sendmsg, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_ts = bpf_map_lookup_elem(&start_times, &pid_tgid);
    if (!start_ts)
        return 0;

    __u64 latency = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&start_times, &pid_tgid);

    __u32 *size = bpf_map_lookup_elem(&send_sizes, &pid_tgid);
    __u32 sz = size ? *size : 0;
    if (size)
        bpf_map_delete_elem(&send_sizes, &pid_tgid);

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_SENDMSG;
    e->size = sz;
    e->latency_ns = latency;
    e->saddr = 0;
    e->daddr = 0;
    e->sport = 0;
    e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    increment_stat(EVENT_TCP_SENDMSG);

    return 0;
}

// ====== tcp_recvmsg hooks ======
// Traces incoming TCP data (covers gRPC request deserialization)

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kprobe_tcp_recvmsg, struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&start_times, &pid_tgid, &ts, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int BPF_KRETPROBE(kretprobe_tcp_recvmsg, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_ts = bpf_map_lookup_elem(&start_times, &pid_tgid);
    if (!start_ts)
        return 0;

    __u64 latency = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&start_times, &pid_tgid);

    if (ret <= 0)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_RECVMSG;
    e->size = (__u32)ret;
    e->latency_ns = latency;
    e->saddr = 0;
    e->daddr = 0;
    e->sport = 0;
    e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    increment_stat(EVENT_TCP_RECVMSG);

    return 0;
}

// ====== ip_queue_xmit hook ======
// Traces packets at the IP layer (captures source/dest addressing)
// On kernel 6.x+, ip_queue_xmit may be renamed to __ip_queue_xmit.
// We provide both hooks; the loader will attach whichever is available.

static __always_inline int trace_ip_queue_xmit(struct sock *sk)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_IP_QUEUE_XMIT;
    e->size = 0;
    e->latency_ns = 0;

    // Read socket addresses
    BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport, sk, __sk_common.skc_num);
    __u16 dport = 0;
    BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(dport);

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    increment_stat(EVENT_IP_QUEUE_XMIT);

    return 0;
}

SEC("kprobe/ip_queue_xmit")
int BPF_KPROBE(kprobe_ip_queue_xmit, struct sock *sk, struct sk_buff *skb, struct flowi *fl)
{
    return trace_ip_queue_xmit(sk);
}

SEC("kprobe/__ip_queue_xmit")
int BPF_KPROBE(kprobe___ip_queue_xmit, struct sock *sk, struct sk_buff *skb, struct flowi *fl)
{
    return trace_ip_queue_xmit(sk);
}

// ====== tcp_v4_rcv hook ======
// Traces incoming TCP packets at the transport layer

SEC("kprobe/tcp_v4_rcv")
int BPF_KPROBE(kprobe_tcp_v4_rcv, struct sk_buff *skb)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (__u32)pid_tgid;
    e->event_type = EVENT_TCP_V4_RCV;
    e->size = 0;
    e->latency_ns = 0;
    e->saddr = 0;
    e->daddr = 0;
    e->sport = 0;
    e->dport = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    increment_stat(EVENT_TCP_V4_RCV);

    return 0;
}

char _license[] SEC("license") = "GPL";
