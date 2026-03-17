# Milestone 1 - Architecture Diagram

**Project:** RPC Data Center Tax  
**Date:** 2026-03-17  
**Phase:** Feasibility (Milestone 1)

---

## System Architecture

```mermaid
graph TB
    subgraph HOST["Host Machine (Ubuntu 22.04, Kernel 6.8.0-101-generic)"]
        subgraph DOCKER["Docker Engine 29.0.2"]
            subgraph SERVER["Server Container (rpc-tax-server) -- PRIVILEGED"]
                GRPC["gRPC Server<br/>(Go 1.21)<br/>Port 50051<br/>HyperProtoBench Service"]
                LOADER["PerfMon Loader<br/>(Go + cilium/ebpf v0.13.2)"]
                PROBE["perfmon_probe.o<br/>(eBPF bytecode)"]
                JSONL["perfmon_output.jsonl<br/>(Event Stream)"]

                GRPC --> |"serves requests"| GRPC
                LOADER --> |"loads"| PROBE
                LOADER --> |"writes events"| JSONL
            end

            subgraph CLIENT["Client Container (rpc-tax-client)"]
                GHZ["ghz v0.120.0<br/>(Load Generator)"]
                GRPCURL["grpcurl v1.9.1<br/>(Introspection)"]
                RESULTS["ghz_results.json<br/>single_request_result.json"]

                GHZ --> |"100 reqs, 10 conc"| RESULTS
            end

            CLIENT -->|"gRPC over TCP<br/>172.28.0.0/16"| SERVER
        end

        subgraph KERNEL["Linux Kernel (6.8.0-101-generic)"]
            subgraph TCPIP["TCP/IP Stack"]
                TCP_SEND["tcp_sendmsg()"]
                TCP_RECV["tcp_recvmsg()"]
                IP_XMIT["ip_queue_xmit()<br/>__ip_queue_xmit()"]
                TCP_V4["tcp_v4_rcv()"]
            end

            BTF["BTF<br/>/sys/kernel/btf/vmlinux"]
            RINGBUF["BPF Ring Buffer<br/>(256 KB)"]
        end

        PROBE --> |"kprobe + kretprobe"| TCP_SEND
        PROBE --> |"kprobe + kretprobe"| TCP_RECV
        PROBE --> |"kprobe"| IP_XMIT
        PROBE --> |"kprobe"| TCP_V4
        TCP_SEND --> |"events"| RINGBUF
        TCP_RECV --> |"events"| RINGBUF
        IP_XMIT --> |"events"| RINGBUF
        TCP_V4 --> |"events"| RINGBUF
        RINGBUF --> |"poll"| LOADER
        BTF --> |"vmlinux.h generation"| PROBE
    end

    style SERVER fill:#1a3a1a,stroke:#4caf50,color:#fff
    style CLIENT fill:#1a1a3a,stroke:#2196f3,color:#fff
    style KERNEL fill:#3a1a1a,stroke:#f44336,color:#fff
    style HOST fill:#0a0a0a,stroke:#666,color:#fff
```

## Data Flow

```mermaid
sequenceDiagram
    participant C as Client (ghz)
    participant S as gRPC Server
    participant K as Kernel TCP/IP
    participant E as eBPF Probes
    participant R as Ring Buffer
    participant L as PerfMon Loader

    Note over C,L: Load Test Phase (100 requests, 10 concurrent)

    C->>K: TCP connect (SYN)
    E-->>R: tcp_v4_rcv event
    K->>S: Connection established

    loop 100 requests
        C->>K: gRPC RunBenchmark request
        E-->>R: tcp_recvmsg (size, latency)
        K->>S: Deliver request payload
        S->>S: Deserialize (proto.Unmarshal)
        S->>S: Generate 1MB response payload
        S->>S: Serialize (proto.Marshal) ~1ms
        S->>K: Send response
        E-->>R: tcp_sendmsg (size, latency)
        E-->>R: ip_queue_xmit (src/dst addr)
        K->>C: Deliver response
    end

    R->>L: Poll events
    L->>L: Write JSON to perfmon_output.jsonl
```

## Hook Points Detail

```
                    ┌─────────────────────────────┐
                    │       User Space             │
                    │  ┌──────────┐ ┌───────────┐  │
                    │  │gRPC Srvr │ │PerfMon    │  │
                    │  │  :50051  │ │ Loader    │  │
                    │  └────┬─────┘ └─────▲─────┘  │
                    │       │             │         │
                    │  send()/recv()  ringbuf poll  │
                    ├───────┼─────────────┼─────────┤
                    │       │  Kernel     │         │
                    │       ▼             │         │
                    │  ┌─────────────┐    │         │
                    │  │ tcp_sendmsg │◄─ kprobe ──┐ │
                    │  │             │◄─ kretprobe │ │
                    │  └──────┬──────┘    │     │  │
                    │         ▼           │  ┌──┴──┐│
                    │  ┌─────────────┐    │  │Ring ││
                    │  │tcp_recvmsg  │◄─ kprobe │Buf││
                    │  │             │◄─ kretprobe ││
                    │  └──────┬──────┘    │  └──▲──┘│
                    │         ▼           │     │  │
                    │  ┌─────────────────┐│     │  │
                    │  │ ip_queue_xmit   │◄─ kprobe│
                    │  │__ip_queue_xmit  │◄─ kprobe│
                    │  └──────┬──────────┘│     │  │
                    │         ▼           │     │  │
                    │  ┌─────────────┐    │     │  │
                    │  │ tcp_v4_rcv  │◄──kprobe─┘  │
                    │  └──────┬──────┘              │
                    │         ▼                     │
                    │     NIC Driver                │
                    └─────────────────────────────┘
```

---

**Summary:** The architecture uses a Docker-based two-container setup (server + client) connected via a bridge network. The server runs both the gRPC application and the eBPF tracing infrastructure in privileged mode. Seven kprobes/kretprobes hook into the kernel TCP/IP stack to capture packet flow events (send, receive, transmit, ingress), writing structured JSON events to a ring buffer that is polled by the userspace Go loader.
