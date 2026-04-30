# Milestone 2 — Measurement Expansion + Software & System Optimisations

Adds three things to the Milestone 1 baseline:

1. A **REST/JSON server** (HTTP/1.1, `encoding/json`) so we can compare
   gRPC/Protobuf against the simplest possible RPC stack on every axis.
2. A **zero-copy gRPC server** (custom codec, `MarshalAppend`, pooled
   buffers) -- the *software-level* optimisation.
3. An **eBPF sockmap kernel-bypass** loader (`sock_ops` + `sk_msg`
   redirect via SOCKHASH) -- the *system-level* optimisation.

A unified eBPF probe (`perfmon_v2`) extends Milestone 1's hooks with
syscall tracepoints (context-switch counter) and
`skb_copy_datagram_iter` (memory-copy bytes counter), and stamps every
event with the current run's mode tag.

## Layout

```
proto/hyperprotobench.proto     Shared schema (extended with sentinel field for M3 XDP).
servers/
  rest-json/                    HTTP/1.1 + encoding/json server.
  grpc-baseline/                Default protobuf codec (Milestone 1 server, refined).
  grpc-zerocopy/                Custom codec: MarshalAppend + sync.Pool.
ebpf/
  perfmon_v2/                   Unified four-axis kernel probe.
  sockmap/                      sock_ops + sk_msg + SOCKHASH redirect.
scripts/
  server-entrypoint.sh          Compiles eBPF objects and brings up server + probe.
  run-bench.sh                  Drives load tests at four payload sizes.
docker/
  Dockerfile.{rest,grpc,client}
docker-compose.yml              Profiles: rest | grpc | grpc-zc | grpc-sockmap
```

## Running one profile

```bash
docker compose --profile grpc-zc up --build --abort-on-container-exit
# results land in the project's "results" docker volume; copy them out with
docker run --rm -v milestone2_results:/data -v "$PWD/_out:/out" alpine \
        cp -r /data/. /out/
```

For the full six-stack comparison, use `milestone3/harness/run-all.sh`.
