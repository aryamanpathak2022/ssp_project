# Milestone 3 — Hardware-Level Offload + Comparative Analysis + Final Report

Two simulators of an RPC accelerator (the brief allows simulation):

1. **`offload/rpcacc-sim/`** — a Go process pinned to a dedicated core,
   listening on AF_UNIX (`/var/run/rpcacc.sock`). The accompanying
   `servers/grpc-offload/` server delegates Protobuf parsing to it via a
   custom gRPC codec. Models *host-side* SmartNIC offload (RPCAcc-style).

2. **`offload/xdp-fastpath/`** — an XDP eBPF program attached to the
   server's NIC. It detects a 4-byte sentinel in the gRPC HTTP/2 DATA
   frame, decodes a couple of varints in-kernel, and bumps per-CPU
   counters that prove a SmartNIC *could* parse the request without
   crossing into user space. Models *NIC-side* SmartNIC offload
   (Catapult/ProtoZero-style).

`harness/run-all.sh` orchestrates every Milestone 2 profile *and* both
Milestone 3 profiles end-to-end, copies raw results into
`results/`, and runs `analyze.py` to render charts that are embedded by
`reports/final_report.tex`.

## Layout

```
offload/
  rpcacc-sim/                   AF_UNIX accelerator (host-side simulation).
  xdp-fastpath/                 XDP probe (NIC-side simulation).
servers/grpc-offload/           gRPC server using offload codec.
docker/                         Dockerfiles for the M3 profiles.
scripts/xdp-server-entrypoint.sh  Loads XDP probe at server startup.
harness/
  run-all.sh                    Drive every M2+M3 profile, aggregate.
  analyze.py                    Compute summary.csv + tax_breakdown_*.png.
reports/final_report.tex        Final report with novelty discussion.
docker-compose.yml              Profiles: grpc-offload | grpc-xdp.
```

## Running

```bash
cd harness
./run-all.sh                    # ~25 minutes first time, ~5 minutes after
ls ../results/                  # summary.csv, *.png, raw JSON/JSONL
cd ../reports && pdflatex final_report.tex
```
