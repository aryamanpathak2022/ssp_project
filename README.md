# RPC Datacenter Tax — Quantify, Measure, Reduce

> **Authors:** Varnit Mittal (IMT2022025) . Aryaman Pathak (IMT2022513)
> **Institute:** IIIT Bangalore · Systems & Security Programming

A full-stack study of the hidden CPU overhead in microservice RPC — serialization, kernel TCP framing, context switches, and memory copies — across six instrumented server stacks, measured by a custom eBPF probe and reduced through software, system, and hardware-level optimisations.

---

## Table of Contents

1. [What Is the Datacenter Tax?](#what-is-the-datacenter-tax)
2. [Project Structure](#project-structure)
3. [Six Benchmarked Stacks](#six-benchmarked-stacks)
4. [Four-Axis Measurement Framework](#four-axis-measurement-framework)
5. [Optimisation Layers](#optimisation-layers)
6. [Key Results](#key-results)
7. [Prerequisites](#prerequisites)
8. [Quick Start](#quick-start)
9. [Running Individual Stacks](#running-individual-stacks)
10. [Output Files](#output-files)
11. [Report](#report)
12. [What Is Novel](#what-is-novel)

---

## What Is the Datacenter Tax?

Large-scale services spend **22–30% of CPU cycles** on infrastructure bookkeeping — not application logic. This overhead, coined the *Datacenter Tax* by Kanev et al. (ISCA 2015), breaks down into four orthogonal axes:

| # | Axis | Proxy metric |
|---|------|-------------|
| 1 | **Serialization** | `proto.Marshal` / `json.Marshal` wall time (server-side timer) |
| 2 | **Context switches** | eBPF tracepoints on `sys_enter_send{to,msg}` and `sys_enter_recv*` |
| 3 | **Protocol framing** | eBPF kprobe/kretprobe on `tcp_sendmsg` (latency + bytes) |
| 4 | **Memory copies** | eBPF kprobe on `skb_copy_datagram_iter` (bytes copied kernel→user) |

All four axes are captured by a **single eBPF probe** (`perfmon_v2`) that tags every kernel event with the currently active benchmark stack name, so the analyser can attribute costs unambiguously across REST and gRPC.

---

## Project Structure

```
ssp_project/
├── README.md                          ← you are here
├── milestone1/                        ← feasibility baseline (frozen)
│
├── milestone2/                        ← measurement + software/system opts
│   ├── docker-compose.yml             ← profiles: rest | grpc | grpc-zc | grpc-sockmap
│   ├── docker/                        ← Dockerfile.server, Dockerfile.client
│   ├── servers/
│   │   ├── grpc-baseline/             ← stock gRPC + protobuf codec
│   │   ├── grpc-zerocopy/             ← custom pooled MarshalAppend codec
│   │   └── rest-json/                 ← HTTP/1.1 + encoding/json
│   ├── ebpf/
│   │   ├── perfmon_v2/                ← unified four-axis eBPF probe
│   │   └── sockmap/                   ← sk_msg kernel-bypass loader
│   ├── proto/                         ← hyperprotobench.proto + generated Go
│   └── scripts/
│       ├── run-bench.sh               ← client-side load driver (ghz + ab)
│       └── lib.sh                     ← shared helpers
│
├── milestone3/                        ← hardware offload simulation + report
│   ├── docker-compose.yml             ← profiles: grpc-offload | grpc-xdp
│   ├── docker/                        ← Dockerfiles for M3 servers
│   ├── offload/
│   │   ├── rpcacc-sim/                ← AF_UNIX accelerator (host-side sim)
│   │   └── xdp-fastpath/             ← XDP NIC-side Protobuf parser
│   ├── servers/
│   │   └── grpc-offload/              ← gRPC server using offload codec
│   ├── harness/
│   │   ├── run-all.sh                 ← one-command full benchmark driver
│   │   └── analyze.py                 ← CSV aggregation + chart generation
│   ├── reports/
│   │   ├── final_report.tex           ← IEEE-format LaTeX report
│   │   └── overleaf_upload.zip        ← ready-to-upload Overleaf package
│   └── results/                       ← generated; gitignored
│       ├── summary.csv
│       ├── tax_breakdown_<size>.png
│       ├── latency_p50_p99.png
│       ├── throughput_rps.png
│       ├── cpu_split.png
│       └── unary_vs_stream_<size>.png
```

---

## Six Benchmarked Stacks

| Stack | Compose profile | Transport | Codec / path |
|-------|----------------|-----------|-------------|
| `rest-json` | `milestone2 --profile rest` | HTTP/1.1 | `encoding/json` |
| `grpc-baseline` | `milestone2 --profile grpc` | HTTP/2 | default protobuf |
| `grpc-zerocopy` | `milestone2 --profile grpc-zc` | HTTP/2 | pooled `MarshalAppend` codec |
| `grpc-sockmap` | `milestone2 --profile grpc-sockmap` | HTTP/2 + eBPF bypass | default protobuf |
| `grpc-offload` | `milestone3 --profile grpc-offload` | HTTP/2 | AF\_UNIX RPCAcc sim |
| `grpc-xdp` | `milestone3 --profile grpc-xdp` | HTTP/2 + XDP | default protobuf |

Each stack runs in its **own Docker container** (server) with a matching **client container** (`ghz` for gRPC, Apache `ab` for REST) on the same bridge network (`rpc-net`).

Benchmarks are run at **five payload sizes**: 512 B, 1 KB, 10 KB, 100 KB, 1 MB.

For every gRPC stack, two call patterns are measured:
- **Unary** (`RunBenchmark`) — one connection per request; measures full per-RPC overhead.
- **Streaming** (`StreamBenchmark`) — 20 messages on a single long-lived stream; amortises framing overhead, isolating serialization cost.

---

## Four-Axis Measurement Framework

### perfmon\_v2 eBPF probe

Located in `milestone2/ebpf/perfmon_v2/`. Attaches seven hooks:

```
kprobe/kretprobe  tcp_sendmsg           → framing latency + bytes sent
kprobe            tcp_recvmsg           → receive path latency
kprobe            ip_queue_xmit         → IP hand-off per packet
kprobe            tcp_v4_rcv            → TCP receive entry
kprobe            skb_copy_datagram_iter→ memory-copy bytes (kernel→user)
tracepoint        sys_enter_send{to,msg}→ context-switch count
tracepoint        sys_enter_recv{from,msg}→ context-switch count
```

### Runtime mode tagging

A 32-byte `BPF_MAP_TYPE_ARRAY` (`mode_map`) holds the current run label. The bench harness writes `POST /mode` on port 9090 before each (stack, payload-size, call-type) combination. Every ring-buffer event carries this tag — no off-line join needed. Streaming runs use tag `<stack>-<size>-stream` to separate events from unary calls on the same server process.

All eBPF metrics are **normalised per message** (200 unary calls or 10 × 20 = 200 stream messages), so unary and streaming are directly comparable.

---

## Optimisation Layers

### Layer A — Software: Zero-Copy Serialization

**Location:** `milestone2/servers/grpc-zerocopy/codec.go`

Replaces the default gRPC codec with one that:
1. Pulls a pre-sized buffer from a bucketed `sync.Pool`.
2. Calls `proto.MarshalOptions{}.MarshalAppend(buf, msg)` — writes directly into the pooled buffer, skipping the allocate-then-copy pattern.
3. Installs via `grpc.ForceServerCodec()` preserving wire compatibility.

Buffer copies drop from 3 → 1 (confirmed by `server_copies` field in every response).

### Layer B — System: eBPF Sockmap Kernel Bypass

**Location:** `milestone2/ebpf/sockmap/loader.go`

Attaches two eBPF programs:
- `sock_ops` at the host cgroup root — inserts every TCP ESTABLISHED socket into a `BPF_MAP_TYPE_SOCKHASH` keyed by 4-tuple.
- `sk_msg` on the sockhash — calls `bpf_msg_redirect_hash()` on every `send()`, splicing bytes directly to the peer socket, bypassing the loopback TCP/IP stack entirely.

Context switches drop by **89%**; kernel CPU share drops by **89%** (confirmed by `TCP_SENDMSG` event count: 144 vs 5,270 for baseline over 200 requests).

### Layer C1 — Hardware Simulation: AF\_UNIX RPC Accelerator

**Location:** `milestone3/offload/rpcacc-sim/` + `milestone3/servers/grpc-offload/`

A separate Go process pinned to CPU core 1 (via Docker `cpuset`) exposes an AF\_UNIX socket. The gRPC offload server forwards raw Protobuf bytes to it for parsing, freeing the main core — modelling an RPCAcc-style PCIe-attached FPGA accelerator.

### Layer C2 — Hardware Simulation: XDP NIC Fast-Path

**Location:** `milestone3/offload/xdp-fastpath/`

An XDP program loaded on the server's veth interface:
- Detects gRPC HTTP/2 DATA frames carrying a 4-byte sentinel (`0xCAFEBABE`).
- Runs a varint scan to parse Protobuf field tags in-kernel.
- Increments per-CPU counters in a `BPF_MAP_TYPE_PERCPU_ARRAY`.
- Returns `XDP_PASS` (counting only; reply forging is future work).

Models a Catapult/ProtoZero-style NIC-side Protobuf offload.

---

## Key Results

At **1 MB payload** (serialization-dominated regime):

| Stack | p99 latency | Throughput | Buffer copies | Ctx-switches/req |
|-------|------------|-----------|--------------|-----------------|
| REST/JSON (baseline) | 24.0 ms | 558 req/s | 3 | — |
| gRPC baseline | 21.8 ms | 741 req/s | 3 | 7.9 |
| gRPC zero-copy | 37.0 ms (+69%) | 507 req/s | **1** | 12.0 |
| gRPC sockmap | 46.0 ms (+111%) | 596 req/s | 3 | **5.9** |
| gRPC offload | 98.4 ms (+352%) | 172 req/s | 2 | 40.8 |
| gRPC XDP | 24.4 ms (+12%) | 577 req/s | 3 | 11.2 |

**Streaming vs. unary at 1 KB** (framing-dominated regime):

| Stack | Unary p99 | Stream p99 | Improvement | Stream msgs/s |
|-------|-----------|-----------|-------------|--------------|
| gRPC baseline | 2.3 ms | 0.16 ms | **−93%** | 36,948 |
| gRPC sockmap | 1.6 ms | 0.12 ms | **−92%** | 32,806 |
| gRPC XDP | 2.1 ms | 0.10 ms | **−95%** | 37,808 |

Streaming is the single highest-leverage optimisation: **−90 to −97% p99 latency**, up to **8× throughput** at 512 B.

---

## Prerequisites

| Requirement | Check |
|------------|-------|
| Linux kernel ≥ 5.15 with BTF | `ls /sys/kernel/btf/vmlinux` |
| Docker with privileged + cgroup v2 | `docker info \| grep -i cgroup` |
| Docker Compose v2 | `docker compose version` |
| Python 3 with matplotlib + numpy | `python3 -c "import matplotlib"` |
| Go 1.21+ (for local builds outside Docker) | `go version` |

> **Note:** All server and client binaries compile inside Docker — Go is only needed if you want to build outside containers.

---

## Quick Start

```bash
# 1. Clone
git clone https://github.com/aryamanpathak2022/ssp_project
cd ssp_project

# 2. Verify eBPF is available
ls /sys/kernel/btf/vmlinux

# 3. Run everything — builds all images, runs all 6 stacks at 5 payload sizes,
#    generates summary.csv + all charts. Takes ~25 min on first run.
cd milestone3/harness
./run-all.sh

# 4. View results
ls ../results/
# summary.csv  tax_breakdown_*.png  latency_p50_p99.png
# throughput_rps.png  cpu_split.png  unary_vs_stream_*.png
```

---

## Running Individual Stacks

```bash
# REST/JSON baseline
cd milestone2
docker compose --profile rest up --build --abort-on-container-exit

# gRPC baseline
docker compose --profile grpc up --build --abort-on-container-exit

# Zero-copy codec (software layer)
docker compose --profile grpc-zc up --build --abort-on-container-exit

# eBPF sockmap kernel bypass (system layer)
docker compose --profile grpc-sockmap up --build --abort-on-container-exit

# AF_UNIX RPC accelerator (hardware simulation)
cd ../milestone3
docker compose --profile grpc-offload up --build --abort-on-container-exit

# XDP NIC fast-path (hardware simulation)
docker compose --profile grpc-xdp up --build --abort-on-container-exit
```

To re-run only the analysis (charts + CSV) without re-running benchmarks:

```bash
cd milestone3/harness
python3 analyze.py
```

---

## Output Files

All outputs land in `milestone3/results/` (gitignored; regenerated by `run-all.sh`):

| File | Description |
|------|-------------|
| `summary.csv` | One row per (stack, payload-size); all raw + normalised eBPF metrics |
| `tax_breakdown_<size>.png` | Stacked bar: serialization + deserialization + kernel TCP + memory copies |
| `latency_p50_p99.png` | p99 unary latency across all stacks and payload sizes |
| `throughput_rps.png` | Requests/s per stack per payload size |
| `cpu_split.png` | User-space vs kernel-TCP CPU share at 1 MB |
| `unary_vs_stream_<size>.png` | Unary vs streaming p99 + throughput per stack |
| `<stack>-<size>.ghz.json` | Raw `ghz` JSON output (gRPC unary) |
| `<stack>-<size>.stream.ghz.json` | Raw `ghz` JSON output (gRPC streaming) |
| `<stack>-<size>.ab.txt` | Raw Apache Bench output (REST) |
| `<stack>-<size>.single.json` | Single round-trip timing (server-reported) |
| `<stack>.perfmon_v2.jsonl` | Raw eBPF event stream (one JSON line per event) |

---


## What Is Novel

1. **Single-probe four-axis decomposition.**
   One eBPF binary + a 32-byte `mode_map` gives identical, per-RPC tax breakdowns across REST and gRPC without any instrumentation changes between runs.

2. **Container-friendly sockmap kernel bypass.**
   Normally consumed through a full service mesh (Cilium); this project ships a stand-alone loader that attaches `sock_ops` at the cgroup root and verifies the bypass via the absence of `TCP_SENDMSG` events for the affected mode tag.

3. **Dual SmartNIC simulation with architectural comparison.**
   AF\_UNIX accelerator (host-side, RPCAcc-style) vs XDP probe (NIC-side, Catapult-style) in the same benchmark framework — directly comparing which hardware layer attacks which tax axis.

4. **Unary vs. streaming call-pattern quantification.**
   Streaming benchmarks run alongside unary with the same eBPF probe, proving that call-pattern choice (−90 to −97% p99) outweighs all three hardware/software optimisations combined at small payload sizes.

5. **One-command reproducibility.**
   `milestone3/harness/run-all.sh` builds, runs, aggregates, and renders. Optional layers that fail gracefully produce "N/A" rows in the summary; the rest of the report still generates cleanly.

