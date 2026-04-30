# RPC Data Center Tax — Full Project

Quantify and reduce the hidden infrastructure tax in microservice RPC.
Three milestones, one repository:

```
ssp_project/
  milestone1/    Frozen feasibility baseline (gRPC + Protobuf + 7 eBPF kprobes).
  milestone2/    Measurement expansion + software & system optimisations.
  milestone3/    Hardware-level offload simulation + comparative analysis + final report.
```

## What we measure (the four-axis tax)

| # | Axis                          | Measured by                                          |
|---|-------------------------------|------------------------------------------------------|
| 1 | Serialization overhead        | user-space `proto.Marshal` / `json.Marshal` timers   |
| 2 | Kernel/user context switches  | eBPF tracepoints `sys_enter_send{to,msg}/recv*`      |
| 3 | Protocol framing & parsing    | eBPF kprobes on `tcp_sendmsg` / `tcp_recvmsg`        |
| 4 | Memory bandwidth (copies)     | eBPF kprobe on `skb_copy_datagram_iter`              |

A single eBPF probe (`milestone2/ebpf/perfmon_v2`) implements all four
axes and tags every event with the currently-active stack name, so the
analyser can attribute kernel activity unambiguously.

## How we optimise it (three layers)

| Layer    | Optimisation                                       | Where to find it                              |
|----------|----------------------------------------------------|-----------------------------------------------|
| Software | Zero-copy serialization (custom gRPC codec, MarshalAppend, pooled buffers) | `milestone2/servers/grpc-zerocopy/` |
| System   | eBPF `sockmap` + `sk_msg` kernel-bypass for co-located gRPC                | `milestone2/ebpf/sockmap/`          |
| Hardware | (a) AF_UNIX RPCAcc-style accelerator, (b) NIC-side XDP fast-path           | `milestone3/offload/`               |

## Six benchmarked stacks

| Stack            | Compose profile           | Transport / codec               |
|------------------|---------------------------|----------------------------------|
| `rest-json`      | `milestone2 --profile rest`           | HTTP/1.1 + `encoding/json`       |
| `grpc-baseline`  | `milestone2 --profile grpc`           | HTTP/2 + default protobuf codec  |
| `grpc-zerocopy`  | `milestone2 --profile grpc-zc`        | HTTP/2 + zero-copy custom codec  |
| `grpc-sockmap`   | `milestone2 --profile grpc-sockmap`   | HTTP/2 + eBPF sockmap bypass     |
| `grpc-offload`   | `milestone3 --profile grpc-offload`   | HTTP/2 + AF_UNIX RPCAcc sim      |
| `grpc-xdp`       | `milestone3 --profile grpc-xdp`       | HTTP/2 + XDP fast-path on NIC    |

## Running everything

```bash
# Prerequisites: Linux kernel >= 5.15, BTF available, Docker with privileged mode.
ls /sys/kernel/btf/vmlinux        # must exist
docker info                       # cgroup v2 + privileged

# End-to-end driver: builds every image, runs every profile at four payload
# sizes (1 KB / 10 KB / 100 KB / 1 MB), aggregates results, regenerates charts.
cd milestone3/harness
./run-all.sh

# Then build the report.
cd ../reports
pdflatex final_report.tex
```

Raw results land in `milestone3/results/`:

- `summary.csv` — one row per (stack, payload-size)
- `tax_breakdown_<size>.png` — stacked bar chart of the four-axis tax
- `latency_p50_p99.png` — comparative p99 latency
- `cpu_split.png` — user vs kernel CPU spend at 1 MB
- `<stack>-<size>.{ghz.json,ab.txt,single.json}` — raw load-tool outputs
- `<stack>.perfmon_v2.jsonl` — raw eBPF event stream

## Running a single profile

```bash
# Bring up just the zero-copy gRPC stack and run the bench against it.
cd milestone2
docker compose --profile grpc-zc up --build --abort-on-container-exit
```

The server container compiles and attaches `perfmon_v2` at startup, then
runs the gRPC server. The client container drives `ghz` at every payload
size in `PAYLOAD_SIZES`, then exits. Results are written to the shared
`results` Docker volume.

## What's novel

1. **Single-probe four-axis decomposition.** One eBPF probe + a 32-byte
   tag map gives identical, per-RPC tax breakdowns across REST and gRPC.
2. **Container-friendly sockmap kernel-bypass.** Cilium's sockmap is
   normally consumed via the service mesh; we ship a stand-alone loader
   that attaches sock_ops at the cgroup root and verifies the bypass via
   the absence of `tcp_sendmsg` events for the affected mode tag.
3. **Dual SmartNIC simulation.** AF_UNIX accelerator (host-side parse
   off-core, RPCAcc-style) plus XDP NIC-side parsing (Catapult-style),
   with a head-to-head numerical comparison.
4. **One-command reproducibility.** `milestone3/harness/run-all.sh`
   builds, runs, aggregates, and renders. Failures in optional layers
   degrade to "N/A" rows in the summary; the rest of the report still
   builds.

See `milestone3/reports/final_report.tex` for the full discussion.
