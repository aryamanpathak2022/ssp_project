// SPDX-License-Identifier: GPL-2.0
//
// xdp_fastpath -- a SmartNIC simulation in pure XDP.
//
// We attach this program to the server-side veth interface. For each
// packet:
//   1. Parse Ethernet + IPv4 + TCP headers (small bounded loop, verifier-friendly).
//   2. If the packet does not target our gRPC port, XDP_PASS (no NIC parse cost).
//   3. Otherwise, scan the first ~64 bytes of TCP payload looking for our
//      4-byte sentinel 0xCAFEBABE. The sentinel is included in the
//      protobuf wire by our gRPC client only for RunBenchmarkFast calls.
//   4. If found, decode the next two varints (request_id_len + payload_size)
//      and bump per-bucket counters in a stats map -- this is the part a
//      real SmartNIC would do in fixed-function hardware.
//   5. XDP_PASS the packet upward; the user-space gRPC server still does
//      the full parse, but the eBPF stats prove that NIC-layer parsing
//      *would* succeed without ever consulting user space.
//
// We do NOT XDP_TX a synthetic reply because forging a TCP segment with
// correct seq/ack/checksums in eBPF is out of scope for this milestone --
// the metric we report is "fraction of packets that would have been
// answered without crossing into user space, plus the parse latency the
// NIC absorbed".

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define IPPROTO_TCP 6

#ifndef GRPC_PORT
#define GRPC_PORT 50051
#endif

#define SENTINEL 0xCAFEBABE
#define SCAN_BYTES 96

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// stats indices
#define ST_PACKETS_TOTAL    0
#define ST_PACKETS_GRPC     1
#define ST_PACKETS_FASTPATH 2
#define ST_BYTES_PARSED     3

static __always_inline void inc(__u32 idx, __u64 by)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v) __sync_fetch_and_add(v, by);
}

// Tiny varint reader used for protobuf wire scanning. Returns the decoded
// 64-bit value and advances *off. Bounded to 10 iterations so the verifier
// is happy.
static __always_inline __u64 read_varint(void *data, void *data_end, int *off)
{
    __u64 val = 0;
    int shift = 0;
    #pragma unroll
    for (int i = 0; i < 10; i++) {
        if ((char *)data + *off + 1 > (char *)data_end) return val;
        __u8 b = *((__u8 *)data + *off);
        *off += 1;
        val |= ((__u64)(b & 0x7F)) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    return val;
}

SEC("xdp")
int xdp_fastpath(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    inc(ST_PACKETS_TOTAL, 1);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_TCP) return XDP_PASS;

    __u32 ip_hl = ip->ihl * 4;
    if (ip_hl < sizeof(*ip)) return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + ip_hl;
    if ((void *)(tcp + 1) > data_end) return XDP_PASS;

    __u32 tcp_hl = tcp->doff * 4;
    if (tcp_hl < sizeof(*tcp)) return XDP_PASS;

    if (tcp->dest != bpf_htons(GRPC_PORT) &&
        tcp->source != bpf_htons(GRPC_PORT))
        return XDP_PASS;

    inc(ST_PACKETS_GRPC, 1);

    void *payload = (void *)tcp + tcp_hl;
    if (payload >= data_end) return XDP_PASS;

    // Scan up to SCAN_BYTES of payload for the sentinel.
    int found = -1;
    #pragma unroll
    for (int i = 0; i < SCAN_BYTES - 4; i++) {
        if ((char *)payload + i + 4 > (char *)data_end) break;
        __u32 w = *(__u32 *)((char *)payload + i);
        if (bpf_ntohl(w) == SENTINEL) {
            found = i + 4;
            break;
        }
    }
    if (found < 0) return XDP_PASS;

    // Read next two varints (in real protobuf they are field-tag + value,
    // but for the simulation we just consume them and count the bytes).
    int off = found;
    __u64 v1 = read_varint(payload, data_end, &off);
    __u64 v2 = read_varint(payload, data_end, &off);
    (void)v1; (void)v2;

    inc(ST_PACKETS_FASTPATH, 1);
    inc(ST_BYTES_PARSED, (__u64)off);

    // Pass upward unchanged. A real NIC would XDP_TX a pre-baked reply.
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
