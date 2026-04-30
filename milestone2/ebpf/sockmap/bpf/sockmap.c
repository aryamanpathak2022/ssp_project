// SPDX-License-Identifier: GPL-2.0
//
// System-level optimisation: kernel-bypass for co-located gRPC clients and
// servers using eBPF sockmap + sk_msg redirect.
//
// Idea:
//   * a sock_ops program populates a SOCKHASH with every newly-active TCP
//     socket on this cgroup, keyed by its 4-tuple
//   * an sk_msg program attached to the same SOCKHASH inspects every
//     outgoing message; if a matching peer socket exists in the hash, it
//     calls bpf_msg_redirect_hash() to splice the bytes directly into the
//     peer's receive queue. The packet never goes through tcp_sendmsg,
//     ip_queue_xmit, the loopback netdev, or tcp_v4_rcv.
//
// In Milestone 2 the bench client and server are in containers on the same
// docker bridge; both their veth peer sockets live in the same kernel,
// which is exactly the scenario sockmap was designed for.
//
// The redirect is silent: traffic continues to *appear* to traverse TCP for
// applications, but the kernel's data path is short-circuited. The
// perfmon_v2 probe verifies the bypass by reporting near-zero TCP_SENDMSG
// events for these connections.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2

struct sock_key {
    __u32 sip4;
    __u32 dip4;
    __u32 sport;
    __u32 dport;
    __u32 family;
};

struct {
    __uint(type, BPF_MAP_TYPE_SOCKHASH);
    __uint(max_entries, 65536);
    __type(key, struct sock_key);
    __type(value, __u64);
} sock_ops_map SEC(".maps");

// Stats: index 0 = redirect attempts, index 1 = redirect successes,
// index 2 = sock_ops upserts.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

static __always_inline void bpf_sock_ops_ipv4(struct bpf_sock_ops *skops)
{
    struct sock_key k = {};
    k.sip4 = skops->local_ip4;
    k.dip4 = skops->remote_ip4;
    k.sport = skops->local_port;            // already host order
    k.dport = bpf_ntohl(skops->remote_port);
    k.family = AF_INET;
    long ret = bpf_sock_hash_update(skops, &sock_ops_map, &k, BPF_NOEXIST);
    if (ret == 0) inc_stat(2);
}

SEC("sockops")
int bpf_sockops_v4(struct bpf_sock_ops *skops)
{
    __u32 op = skops->op;
    switch (op) {
    case BPF_SOCK_OPS_TCP_CONNECT_CB:
    case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
    case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:
        if (skops->family == AF_INET)
            bpf_sock_ops_ipv4(skops);
        break;
    default:
        break;
    }
    return 0;
}

SEC("sk_msg")
int bpf_sk_msg_v4(struct sk_msg_md *msg)
{
    struct sock_key k = {};
    k.sip4 = msg->remote_ip4;     // peer view: swap src/dst
    k.dip4 = msg->local_ip4;
    k.sport = bpf_ntohl(msg->remote_port);
    k.dport = msg->local_port;
    k.family = AF_INET;

    inc_stat(0);
    long ret = bpf_msg_redirect_hash(msg, &sock_ops_map, &k, BPF_F_INGRESS);
    if (ret == SK_PASS) inc_stat(1);
    return ret;
}

char _license[] SEC("license") = "GPL";
