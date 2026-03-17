# Milestone 1 - Environment Specifications Report

**Project:** RPC Data Center Tax  
**Date:** 2026-03-17  
**Phase:** Feasibility (Milestone 1)

---

## 1. Host Machine

| Parameter       | Value                                       |
|----------------|---------------------------------------------|
| **OS**          | Ubuntu 22.04 LTS                            |
| **Kernel**      | 6.8.0-101-generic                           |
| **Architecture**| x86_64                                      |
| **CPU**         | Intel Core i7-1255U (12 cores / 16 threads) |
| **RAM**         | 15 Gi                                       |
| **BTF Support** | Yes (`/sys/kernel/btf/vmlinux` present)     |
| **BPF Status**  | Unprivileged disabled (value=2); root required |
| **Docker**      | Docker Engine 29.0.2                        |

## 2. Server Container (rpc-tax-server)

| Parameter       | Value                                          |
|----------------|-------------------------------------------------|
| **Base Image**  | `golang:1.21-bookworm` (Debian 12)             |
| **Toolchain**   | Go 1.21, Clang 14, LLVM 14, libbpf-dev, bpftool |
| **Privileges**  | `--privileged` (required for eBPF kprobes)      |
| **Mounts**      | `/sys/kernel/btf` (ro), `/sys/kernel/debug` (ro), `/proc` (ro) |
| **Network**     | `172.28.0.0/16` bridge, port 50051 exposed      |
| **gRPC Server** | Custom Go server, max message size 16 MB        |
| **eBPF Loader** | Custom Go loader using `cilium/ebpf v0.13.2`   |

## 3. Client Container (rpc-tax-client)

| Parameter       | Value                                          |
|----------------|-------------------------------------------------|
| **Base Image**  | `golang:1.21-bookworm` (Debian 12)             |
| **Load Generator** | `ghz v0.120.0`                              |
| **Introspection**  | `grpcurl v1.9.1`                             |
| **Analysis**    | `jq`, `protobuf-compiler`                      |
| **Network**     | Same Docker bridge as server                    |

## 4. eBPF Probe (PerfMon)

| Parameter       | Value                                          |
|----------------|-------------------------------------------------|
| **Compiler**    | Clang 14 targeting `bpf` with `-D__TARGET_ARCH_x86` |
| **vmlinux.h**   | Generated from host BTF via `bpftool btf dump`  |
| **Libraries**   | `bpf_helpers.h`, `bpf_tracing.h`, `bpf_core_read.h`, `bpf_endian.h` |
| **Map Type**    | Ring buffer (BPF_MAP_TYPE_RINGBUF, 256 KB)      |
| **License**     | GPL                                             |

### Attached Probes (7 total)

| # | Probe Type  | Kernel Function      | Status    |
|---|-------------|----------------------|-----------|
| 1 | kprobe      | `tcp_sendmsg`        | Attached  |
| 2 | kretprobe   | `tcp_sendmsg`        | Attached  |
| 3 | kprobe      | `tcp_recvmsg`        | Attached  |
| 4 | kretprobe   | `tcp_recvmsg`        | Attached  |
| 5 | kprobe      | `ip_queue_xmit`      | Attached  |
| 6 | kprobe      | `__ip_queue_xmit`    | Attached  |
| 7 | kprobe      | `tcp_v4_rcv`         | Attached  |

## 5. Kernel Compatibility Verification

- **Minimum required kernel:** 5.8 (for ring buffer support)
- **Actual kernel:** 6.8.0-101-generic -- **PASS**
- **BTF available:** Yes -- **PASS**
- **BPF_KPROBE macros:** Working with `__TARGET_ARCH_x86` -- **PASS**
- **All 7 probes attached:** Yes -- **PASS**

## 6. Network Configuration

```
Docker Network: milestone1_rpc-net (bridge)
Subnet: 172.28.0.0/16

Server: 172.28.0.2:50051 (gRPC)
Client: 172.28.0.3 (ghz load generator)
```

---

**Conclusion:** The environment meets all requirements for eBPF-based kernel tracing of gRPC traffic. Kernel 6.8.0 with BTF support enables CO-RE (Compile Once, Run Everywhere) eBPF programs. All 7 kprobes/kretprobes attach successfully to TCP/IP stack functions, and the ring buffer delivers events to userspace at high throughput.
