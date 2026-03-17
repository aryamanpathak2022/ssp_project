# RPC Data Center Tax -- Complete Beginner's Guide

## Milestone 1: Feasibility Phase

**What this guide covers:** A full, end-to-end explanation of everything that was built, how it works, every term and concept used, and how to reproduce it yourself. Written for someone with no prior experience in eBPF, gRPC, or kernel tracing.

---

## Table of Contents

1. [What Is This Project?](#1-what-is-this-project)
2. [The Big Picture -- What Are We Measuring?](#2-the-big-picture----what-are-we-measuring)
3. [Glossary -- Every Term Explained](#3-glossary----every-term-explained)
4. [Project Structure -- File by File](#4-project-structure----file-by-file)
5. [How Docker Is Used](#5-how-docker-is-used)
6. [The gRPC Server -- Explained Line by Line](#6-the-grpc-server----explained-line-by-line)
7. [Protocol Buffers (Protobuf) -- The Schema](#7-protocol-buffers-protobuf----the-schema)
8. [The eBPF Probe -- Kernel Tracing Explained](#8-the-ebpf-probe----kernel-tracing-explained)
9. [The Go eBPF Loader -- User Space Side](#9-the-go-ebpf-loader----user-space-side)
10. [The Load Test Client -- ghz and grpcurl](#10-the-load-test-client----ghz-and-grpcurl)
11. [How Everything Connects -- Data Flow](#11-how-everything-connects----data-flow)
12. [The Startup Sequence -- What Happens When You Run It](#12-the-startup-sequence----what-happens-when-you-run-it)
13. [Results and What They Mean](#13-results-and-what-they-mean)
14. [How to Reproduce -- Step by Step](#14-how-to-reproduce----step-by-step)
15. [Troubleshooting](#15-troubleshooting)
16. [What Comes Next (Milestone 2)](#16-what-comes-next-milestone-2)

---

## 1. What Is This Project?

Every time two services talk to each other in a data center (for example, a web frontend calling a backend API), there is a hidden cost. The data must be:

1. **Serialized** -- converted from in-memory objects into bytes that can be sent over a wire
2. **Transmitted** -- pushed through the operating system's networking stack (TCP/IP) and sent across the network
3. **Deserialized** -- converted back from bytes into in-memory objects on the receiving end

This project measures these hidden costs -- the "RPC Data Center Tax" -- by:

- Running a **gRPC server** that processes requests with known payload sizes
- Sending **load** to it using a benchmarking tool
- **Tracing the Linux kernel** using eBPF to see exactly what happens at the operating system level when data moves through the network stack

**Milestone 1** proves that all these pieces work together. It is a feasibility study.

---

## 2. The Big Picture -- What Are We Measuring?

```
┌──────────────────────────────────────────────────────────┐
│                    CLIENT CONTAINER                       │
│                                                          │
│  ghz (load generator) sends 100 gRPC requests            │
│  each requesting a 1 MB response                         │
│                                                          │
└──────────────────────┬───────────────────────────────────┘
                       │  gRPC over TCP (port 50051)
                       ▼
┌──────────────────────────────────────────────────────────┐
│                    SERVER CONTAINER                       │
│                                                          │
│  ┌─────────────────────────────────────────┐             │
│  │  gRPC Server (Go)                       │             │
│  │  - Receives request                     │             │
│  │  - Measures deserialization time ◄─────── METRIC 1    │
│  │  - Generates 1 MB random payload        │             │
│  │  - Measures serialization time ◄──────── METRIC 2     │
│  │  - Sends response back                  │             │
│  └─────────────┬───────────────────────────┘             │
│                │                                          │
│   ─ ─ ─ ─ ─ ─ ┼ ─ ─ ─ ─ USER SPACE / KERNEL BOUNDARY   │
│                ▼                                          │
│  ┌─────────────────────────────────────────┐             │
│  │  Linux Kernel TCP/IP Stack              │             │
│  │  - tcp_sendmsg()    ◄─── eBPF HOOK 1   │             │
│  │  - tcp_recvmsg()    ◄─── eBPF HOOK 2   │             │
│  │  - ip_queue_xmit()  ◄─── eBPF HOOK 3   │             │
│  │  - tcp_v4_rcv()     ◄─── eBPF HOOK 4   │             │
│  └─────────────────────────────────────────┘             │
│                                                          │
│  PerfMon eBPF Loader (Go) reads kernel events            │
│  and writes them to perfmon_output.jsonl ◄────── METRIC 3│
│                                                          │
└──────────────────────────────────────────────────────────┘
```

**Three categories of metrics:**

| # | What | How | Why |
|---|------|-----|-----|
| 1 | Serialization time | gRPC server calls `proto.Marshal()` and times it | How long does it take to convert a 1 MB Go struct into bytes? |
| 2 | Deserialization time | gRPC server calls `proto.Unmarshal()` and times it | How long does it take to convert bytes back into a Go struct? |
| 3 | Kernel network events | eBPF probes hook into kernel functions | How long does the OS spend pushing bytes through the network stack? |

---

## 3. Glossary -- Every Term Explained

### Networking and RPC

| Term | What It Means |
|------|---------------|
| **RPC** | Remote Procedure Call. A way for one program to call a function in another program running on a different machine, as if it were a local function call. |
| **gRPC** | Google's open-source RPC framework. It uses HTTP/2 for transport and Protocol Buffers for serialization. It is very fast and used heavily in data centers. |
| **HTTP/2** | A newer version of HTTP (the protocol your browser uses). It supports multiplexing (many requests over one connection), binary framing, and header compression. gRPC runs on top of HTTP/2. |
| **TCP** | Transmission Control Protocol. The reliable, ordered delivery protocol that most internet communication uses. When gRPC sends data, it goes through TCP. |
| **TCP/IP Stack** | The set of kernel functions that handle sending and receiving network data. When your program calls `send()`, the data passes through many kernel functions before reaching the network card. |
| **Port** | A number (0-65535) that identifies a specific service on a machine. Our gRPC server listens on port **50051**. |
| **Socket** | A programming interface for network communication. Think of it as one end of a two-way communication channel. |

### Serialization

| Term | What It Means |
|------|---------------|
| **Serialization** | Converting an in-memory data structure (like a Go struct) into a sequence of bytes that can be stored or sent over a network. Also called "marshaling". |
| **Deserialization** | The reverse: converting bytes back into an in-memory data structure. Also called "unmarshaling". |
| **Protocol Buffers (Protobuf)** | Google's binary serialization format. You define your data structure in a `.proto` file, and a code generator creates Go (or Python, Java, etc.) code to serialize/deserialize it. It is much faster and smaller than JSON. |
| **Proto file (.proto)** | A text file that defines the structure of your messages and services. Think of it as a schema or contract. |
| **Payload** | The actual data being sent in a request or response. In our case, this is a chunk of random bytes (1 MB) used to benchmark serialization speed. |
| **Base64** | An encoding that represents binary data as ASCII text. Used when you need to put binary data (like random bytes) into a JSON string. Every 3 bytes of input become 4 characters of output, so 1 KB of binary becomes ~1.37 KB of base64. |

### eBPF and Kernel Tracing

| Term | What It Means |
|------|---------------|
| **eBPF** | Extended Berkeley Packet Filter. A technology that lets you run small, sandboxed programs inside the Linux kernel without modifying the kernel itself. Originally designed for packet filtering, it is now used for observability, security, and performance monitoring. |
| **Kernel** | The core of the operating system. It manages hardware, memory, processes, and networking. It runs in a privileged mode ("kernel space") separate from normal programs ("user space"). |
| **User Space** | Where normal programs run (your gRPC server, your web browser, etc.). Programs in user space cannot directly access hardware or kernel data structures. |
| **Kernel Space** | Where the kernel runs. Code here has full access to hardware and all memory. eBPF lets you run code in kernel space safely. |
| **kprobe** | A mechanism to attach a callback function to any kernel function. When that kernel function is called, your callback runs first. "k" stands for "kernel". |
| **kretprobe** | Like kprobe, but the callback runs when the kernel function *returns* (finishes). By using both kprobe and kretprobe on the same function, you can measure how long the function took (entry time minus exit time = latency). |
| **Ring Buffer** | A fixed-size circular buffer used to pass data from eBPF programs (in kernel space) to user-space programs. When it is full, new data overwrites the oldest data. We use a 256 KB ring buffer. |
| **BTF** | BPF Type Format. Metadata embedded in the kernel that describes its data structures (struct layouts, types, etc.). This enables CO-RE. |
| **CO-RE** | Compile Once, Run Everywhere. An eBPF feature that allows a compiled eBPF program to run on different kernel versions without recompilation. BTF provides the structural information needed for this. |
| **vmlinux.h** | A massive auto-generated C header file (~5 MB) that contains type definitions for every struct and type in the running kernel. Generated from BTF using `bpftool`. This replaces the need for hundreds of individual kernel header files. |
| **BPF Map** | A key-value data structure shared between eBPF programs running in the kernel and user-space programs. Used to pass data back and forth. Our "events" ring buffer is a type of BPF map. |
| **cilium/ebpf** | A Go library for loading and interacting with eBPF programs. It provides `LoadCollectionSpec()` to load compiled eBPF object files and `ringbuf.NewReader()` to read from ring buffers. |
| **Privileged Container** | A Docker container that runs with full root capabilities, including the ability to load eBPF programs into the kernel. Normal containers cannot do this. Enabled with `--privileged` flag. |

### Kernel Functions We Hook Into

| Function | What It Does |
|----------|--------------|
| **`tcp_sendmsg()`** | Called when a program sends data through a TCP socket. Every time the gRPC server sends a response, this function is called. We measure how long it takes (latency) and how many bytes are sent (size). |
| **`tcp_recvmsg()`** | Called when a program receives data from a TCP socket. Every time the gRPC server receives a request, this function is called. |
| **`ip_queue_xmit()`** | Called when a TCP segment is ready to be sent at the IP layer. This captures the source and destination IP addresses and ports. On newer kernels (6.x+), this function may be named `__ip_queue_xmit`. |
| **`tcp_v4_rcv()`** | Called when an incoming IPv4 TCP packet arrives at the transport layer. This is the entry point for all incoming TCP traffic. |

### Docker and Infrastructure

| Term | What It Means |
|------|---------------|
| **Docker** | A platform for running applications in isolated "containers". Each container has its own filesystem, network, and processes, but shares the host's kernel. |
| **Container** | A lightweight, isolated environment for running an application. Unlike a virtual machine, it does not have its own kernel -- it shares the host's kernel. |
| **Docker Compose** | A tool for defining and running multi-container Docker applications. You write a `docker-compose.yml` file that describes your containers, networks, and volumes. |
| **Dockerfile** | A text file with instructions for building a Docker image (the template for a container). Each instruction adds a layer to the image. |
| **Image** | A read-only template for creating containers. Built from a Dockerfile. |
| **Volume** | Persistent storage that survives container restarts. We use volumes to store test results and eBPF logs. |
| **Bridge Network** | A virtual network that Docker creates to connect containers. Our containers are on subnet `172.28.0.0/16`. |
| **Healthcheck** | A command Docker runs periodically to check if a container is working correctly. Our server's healthcheck tries to connect to port 50051. |

### Tools

| Tool | What It Does |
|------|--------------|
| **ghz** | A gRPC benchmarking and load testing tool. Similar to `ab` or `wrk` for HTTP, but for gRPC. It sends many concurrent requests and measures latency, throughput, and error rates. |
| **grpcurl** | Like `curl` but for gRPC. It lets you call gRPC services from the command line. Supports server reflection to discover available services without needing the `.proto` file. |
| **bpftool** | A command-line tool for inspecting and manipulating eBPF programs and maps. We use it to generate `vmlinux.h` from the kernel's BTF data. |
| **clang** | A C/C++ compiler from the LLVM project. We use it to compile eBPF C code into BPF bytecode (with `-target bpf`). |
| **protoc** | The Protocol Buffer compiler. It reads `.proto` files and generates code in your target language (Go, Python, Java, etc.). |
| **jq** | A command-line JSON processor. Used to extract and format JSON data from test results. |

---

## 4. Project Structure -- File by File

```
milestone1/
├── docker-compose.yml          # Orchestrates both containers
├── Dockerfile.server           # Builds the server image
├── Dockerfile.client           # Builds the client image
│
├── proto/
│   └── hyperprotobench.proto   # The gRPC service definition
│
├── server/
│   ├── main.go                 # The gRPC server code
│   └── go.mod                  # Go module dependencies for server
│
├── ebpf/
│   ├── bpf/
│   │   └── perfmon_probe.c     # The eBPF probe (C code that runs IN the kernel)
│   ├── loader.go               # The Go program that loads the eBPF probe
│   └── go.mod                  # Go module dependencies for eBPF loader
│
├── scripts/
│   ├── server-entrypoint.sh    # What runs when the server container starts
│   ├── run-load-test.sh        # What runs when the client container starts
│   └── generate-report.sh      # Report generation helper
│
└── reports/
    ├── 01_environment_specs.md           # Hardware/software specs
    ├── 02_architecture_diagram.md        # Mermaid architecture diagrams
    ├── 03_poc_log.md                     # Proof of concept results
    ├── ghz_results.json                  # Raw load test results
    ├── grpc_ebpf_events_sample.jsonl     # 14,294 eBPF events from gRPC server
    └── single_request_result.json        # Serialization metric for 1 request
```

### What Each File Does

#### `docker-compose.yml`
Defines two services:
- **server**: Runs in privileged mode (for eBPF), mounts the host's BTF data, exposes port 50051
- **client**: Depends on server being healthy, runs the load test, then exits

The server has a **healthcheck** that verifies port 50051 is listening. The client will not start until the healthcheck passes.

#### `Dockerfile.server`
1. Starts from `golang:1.21-bookworm` (Debian 12 with Go pre-installed)
2. Installs: clang, llvm, libbpf-dev, bpftool, protobuf-compiler
3. Copies source code into the image
4. Compiles the gRPC server at image build time (`go build`)
5. The eBPF probe is compiled at container *start time* (not build time) because it needs access to the host's BTF data

#### `Dockerfile.client`
1. Starts from `golang:1.21-bookworm`
2. Installs: ghz (load generator), grpcurl (gRPC CLI), jq (JSON processor)
3. Copies the load test scripts
4. Runs `run-load-test.sh` on startup

#### `hyperprotobench.proto`
Defines:
- `BenchmarkRequest`: Contains `request_id`, `payload_size`, `payload` (bytes), `timestamp_ns`
- `BenchmarkResponse`: Contains `request_id`, timing metrics (`serialization_ns`, `deserialization_ns`, `server_processing_ns`), `payload` (bytes)
- `BenchmarkService`: Two RPCs -- `RunBenchmark` (single request) and `StreamBenchmark` (bidirectional streaming)

#### `server/main.go`
The gRPC server that:
1. Receives a request
2. Measures deserialization time by re-marshaling and unmarshaling the request
3. Generates a random response payload of the requested size (e.g., 1 MB)
4. Measures serialization time by marshaling the response
5. Returns the response with all timing metrics included

#### `ebpf/bpf/perfmon_probe.c`
The eBPF program (written in C, compiled to BPF bytecode) that:
1. Hooks into 5 kernel functions using kprobes/kretprobes
2. On function entry: records the start timestamp in a hash map
3. On function return: calculates latency (now - start), captures the event data
4. Sends events to a ring buffer for user-space consumption
5. For `ip_queue_xmit`: also captures source/destination IP addresses and ports

#### `ebpf/loader.go`
The user-space Go program that:
1. Loads the compiled eBPF object file (`perfmon_probe.o`) into the kernel
2. Attaches all kprobes/kretprobes to the target kernel functions
3. Reads events from the ring buffer
4. Converts each event to JSON and writes it to stdout and `/data/perfmon_output.jsonl`

#### `scripts/server-entrypoint.sh`
The server container's startup script that:
1. Reports the environment (kernel version, CPU, RAM)
2. Generates `vmlinux.h` from the host's BTF data
3. Compiles the eBPF probe with clang
4. Builds the Go eBPF loader
5. Starts the gRPC server in the background
6. Starts the PerfMon eBPF loader in the background
7. Waits for either to exit

#### `scripts/run-load-test.sh`
The client container's startup script that:
1. Waits for the server to be ready (polls with grpcurl)
2. Discovers available gRPC services using reflection
3. Generates a random test payload
4. Runs ghz with 100 requests at 10 concurrency
5. Captures a single request with detailed serialization metrics
6. Generates a summary report

---

## 5. How Docker Is Used

### Why Docker?

eBPF requires root privileges to load programs into the kernel. Instead of running everything with `sudo` on the host, we use Docker containers with `--privileged` mode. This gives us:

1. **Reproducibility**: The exact same environment every time
2. **Isolation**: Our tools and dependencies don't pollute the host system
3. **Privileged access**: The server container can load eBPF programs into the kernel

### Important: Containers Share the Host Kernel

Unlike virtual machines, Docker containers **share the host's Linux kernel**. This is critical for our project because:

- The eBPF probe runs inside the kernel, which is shared between the host and all containers
- When the gRPC server (running inside a container) sends data, it goes through the *same* `tcp_sendmsg()` kernel function as any program on the host
- The eBPF probe sees ALL TCP traffic on the system, not just container traffic (we filter by process name in our analysis)

### Docker Compose Network

```
Docker Bridge Network: 172.28.0.0/16
  ├── rpc-tax-server: 172.28.0.2 (port 50051)
  └── rpc-tax-client: 172.28.0.3
```

The containers communicate over this virtual network. Traffic between them goes through the kernel's TCP/IP stack, which is exactly what we are tracing with eBPF.

### Volume Mounts

The server container has special volume mounts:

| Mount | Purpose |
|-------|---------|
| `/sys/kernel/btf:/sys/kernel/btf:ro` | Access to the host's BTF data for generating vmlinux.h |
| `/sys/kernel/debug:/sys/kernel/debug:ro` | Access to debugfs, required for kprobes |
| `/proc:/host/proc:ro` | Access to process information |
| `server-data:/data` | Persistent storage for eBPF event logs |

---

## 6. The gRPC Server -- Explained Line by Line

The gRPC server lives in `server/main.go`. Here is what it does, step by step:

### Server Initialization

```go
grpcServer := grpc.NewServer(
    grpc.MaxRecvMsgSize(16*1024*1024), // 16 MB max incoming message
    grpc.MaxSendMsgSize(16*1024*1024), // 16 MB max outgoing message
)
```

By default, gRPC limits messages to 4 MB. Since we send 1 MB payloads (and could go larger), we increase the limit to 16 MB.

### Reflection

```go
reflection.Register(grpcServer)
```

This enables **server reflection** -- a feature that lets tools like grpcurl and ghz discover what services and methods are available without needing the `.proto` file. It is like a self-describing API.

### The RunBenchmark Handler

When a request comes in:

1. **Measure deserialization**: The gRPC framework has already deserialized the request for us. To get an explicit measurement, we re-serialize the request (`proto.Marshal`) and then deserialize it again (`proto.Unmarshal`), timing the second operation.

2. **Generate response payload**: Create a byte slice of the requested size (1 MB), filled with random data.

3. **Measure serialization**: Marshal the response to bytes, timing how long it takes. This is the key metric -- "How long does it take to convert a 1 MB Go struct into protobuf bytes?"

4. **Return response**: Send back the response including all timing metrics.

### Why Re-Serialize to Measure Deserialization?

gRPC automatically deserializes incoming messages before calling your handler. By the time your code runs, the request is already a Go struct. To measure deserialization explicitly, we create a copy by marshaling and unmarshaling again. This gives us a representative measurement of the deserialization cost.

---

## 7. Protocol Buffers (Protobuf) -- The Schema

### The `.proto` File

```protobuf
syntax = "proto3";
package hyperprotobench;
option go_package = "./pb";

message BenchmarkRequest {
  string request_id = 1;
  int64 payload_size = 2;
  bytes payload = 3;
  int64 timestamp_ns = 4;
}
```

**What each line means:**

- `syntax = "proto3"`: Use Protocol Buffers version 3 syntax
- `package hyperprotobench`: The namespace for these definitions
- `option go_package = "./pb"`: Where the generated Go code should go (relative to the output directory)
- `message BenchmarkRequest`: Define a data structure called BenchmarkRequest
- `string request_id = 1`: A text field. The `= 1` is the **field number** (used in the binary encoding, not a default value)
- `int64 payload_size = 2`: A 64-bit integer field
- `bytes payload = 3`: A raw binary field (the actual data we are benchmarking)
- `int64 timestamp_ns = 4`: Timestamp in nanoseconds

### Field Numbers

The numbers after `=` are NOT default values -- they are **field numbers**. In the binary protobuf format, each field is identified by its number (not its name). This is how protobuf achieves backward compatibility: you can add new fields with new numbers without breaking old code.

### Code Generation

The `protoc` compiler generates Go code from this file:

```bash
protoc --go_out=./pb --go-grpc_out=./pb \
       --proto_path=./proto \
       hyperprotobench.proto
```

This produces two files:
- `hyperprotobench.pb.go`: Data structures (BenchmarkRequest, BenchmarkResponse) with Marshal/Unmarshal methods
- `hyperprotobench_grpc.pb.go`: Client/server interfaces and gRPC plumbing

### The `bytes` Type

The `payload` field is of type `bytes` -- raw binary data. In Go, this becomes `[]byte`. When sent over JSON (like with grpcurl), bytes fields are base64-encoded. When sent over the wire in protobuf binary format, they are sent as-is with a length prefix.

---

## 8. The eBPF Probe -- Kernel Tracing Explained

### What Is eBPF?

Imagine you could insert small "surveillance cameras" into the Linux kernel at specific points. Every time the kernel executes a particular function, your camera takes a snapshot of what is happening (who called it, how much data, how long it took) and sends that information to you. That is what eBPF does.

### How eBPF Works (Simplified)

```
   User writes C code ──► Compiled to BPF bytecode ──► Loaded into kernel
                                                              │
   User-space loader ◄─── Ring buffer ◄─── eBPF program runs
   reads events            (shared memory)   when hook triggers
```

1. You write an eBPF program in C
2. Clang compiles it to **BPF bytecode** (a special instruction set that the kernel's eBPF virtual machine understands)
3. A user-space loader program loads the bytecode into the kernel
4. The kernel **verifies** the program (makes sure it cannot crash the system, access unauthorized memory, or loop forever)
5. The program is attached to a hook point (in our case, kernel functions via kprobes)
6. Every time the hooked function is called, the eBPF program runs and can send data to user space via a ring buffer

### Our eBPF Program: `perfmon_probe.c`

The probe has these key components:

#### 1. Data Structures

```c
struct event {
    __u64 timestamp_ns;   // When this event happened
    __u32 pid;            // Process ID
    __u32 tid;            // Thread ID
    __u32 event_type;     // TCP_SENDMSG, TCP_RECVMSG, etc.
    __u32 size;           // Bytes sent/received
    __u64 latency_ns;     // How long the function took
    __u32 saddr;          // Source IP address (as integer)
    __u32 daddr;          // Destination IP address
    __u16 sport;          // Source port
    __u16 dport;          // Destination port
    char comm[16];        // Process name (e.g., "grpc-server")
};
```

This struct defines what data we capture for each event. It must match exactly between the C code (kernel side) and the Go code (user side).

#### 2. BPF Maps

```c
// Ring buffer -- how events get from kernel to user space
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);  // 256 KB
} events SEC(".maps");

// Hash map -- stores entry timestamps to calculate latency
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, __u64);
} start_times SEC(".maps");
```

**Ring buffer (`events`)**: Think of this as a circular conveyor belt. The eBPF program puts events on the belt (in kernel space), and the Go loader takes events off the belt (in user space). It is 256 KB in size -- large enough to buffer many events, but small enough to not waste kernel memory.

**Hash map (`start_times`)**: A temporary key-value store used to calculate function latency. When a function starts, we store `{thread_id: start_time}`. When the function returns, we look up the start time, calculate the difference, and delete the entry.

#### 3. The SEC() Macro

```c
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kprobe_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
```

`SEC("kprobe/tcp_sendmsg")` tells the compiler to put this function in a special ELF section. When the loader reads the compiled `.o` file, it looks at the section names to know what type of probe to create and which kernel function to attach to.

`BPF_KPROBE(...)` is a macro from `bpf_tracing.h` that handles the architecture-specific details of extracting function arguments from CPU registers.

#### 4. How Latency Is Measured

For functions where we need latency (tcp_sendmsg, tcp_recvmsg), we use the kprobe + kretprobe pattern:

```
tcp_sendmsg() called
    ├── kprobe fires → save current time in start_times hash map
    │
    │   ... function executes (sending data through TCP stack) ...
    │
    └── kretprobe fires → look up start time, calculate (now - start) = latency
                          → reserve space in ring buffer
                          → fill in event struct
                          → submit event to ring buffer
```

#### 5. BPF_CORE_READ_INTO

```c
BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_rcv_saddr);
```

This macro safely reads data from kernel structures using CO-RE (Compile Once, Run Everywhere). The kernel's `struct sock` may have different layouts across kernel versions. `BPF_CORE_READ_INTO` uses BTF to find the correct field offset at runtime, making our probe portable across kernel versions.

#### 6. Why Both `ip_queue_xmit` and `__ip_queue_xmit`?

In newer Linux kernels (6.x+), the function `ip_queue_xmit` was renamed to `__ip_queue_xmit`. We provide hooks for both names. The loader tries to attach both -- one will succeed and one will fail with a warning (which we ignore). This makes our probe work on both old and new kernels.

#### 7. The License

```c
char _license[] SEC("license") = "GPL";
```

eBPF programs that use certain kernel helper functions (like `bpf_get_current_comm`) must declare a GPL-compatible license. Without this, the kernel will refuse to load the program.

---

## 9. The Go eBPF Loader -- User Space Side

The loader (`ebpf/loader.go`) is the bridge between the kernel-space eBPF program and the user-space analysis. Here is what it does:

### Loading the eBPF Object File

```go
spec, err := ebpf.LoadCollectionSpec("/app/ebpf/perfmon_probe.o")
coll, err := ebpf.NewCollection(spec)
```

1. `LoadCollectionSpec` reads the compiled ELF `.o` file and parses out all programs and maps
2. `NewCollection` loads everything into the kernel (this is when the BPF verifier checks the programs)

### Attaching Probes

```go
l, err := link.Kprobe("tcp_sendmsg", prog, nil)    // Attach to function entry
l, err := link.Kretprobe("tcp_sendmsg", prog, nil)  // Attach to function return
```

For each kernel function we want to trace, we attach:
- A **kprobe** for the function entry (captures arguments like size)
- A **kretprobe** for the function return (calculates latency)

### Reading the Ring Buffer

```go
rd, err := ringbuf.NewReader(eventsMap)
for {
    record, err := rd.Read()  // Blocks until an event is available
    // Parse the binary event data
    var event Event
    binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event)
    // Convert to JSON and output
}
```

The ring buffer reader blocks until an event is available, then returns the raw bytes. We decode them into the `Event` struct (which matches the C struct exactly) and convert to JSON.

### Why Not bpf2go?

The `cilium/ebpf` library provides a tool called `bpf2go` that auto-generates Go bindings from eBPF C code. We initially tried this but encountered compilation issues with multi-target BPF architecture macros. The simpler approach -- compile the `.c` file directly with clang and load the `.o` file with `LoadCollectionSpec` -- works perfectly and is easier to debug.

---

## 10. The Load Test Client -- ghz and grpcurl

### ghz (Load Generator)

ghz is like Apache Bench (`ab`) or `wrk`, but for gRPC. It sends many concurrent requests and measures performance:

```bash
ghz --insecure \
    --proto /app/proto/hyperprotobench.proto \
    --call hyperprotobench.BenchmarkService/RunBenchmark \
    --total 100 \
    --concurrency 10 \
    --timeout 30s \
    --data-file /tmp/ghz_data.json \
    --format json \
    --output /data/ghz_results.json \
    server:50051
```

| Flag | Meaning |
|------|---------|
| `--insecure` | Do not use TLS (plaintext gRPC) |
| `--proto` | Path to the .proto file (for encoding/decoding) |
| `--call` | The fully qualified RPC method to call |
| `--total 100` | Send exactly 100 requests |
| `--concurrency 10` | Run 10 requests in parallel at a time |
| `--timeout 30s` | Give each request up to 30 seconds |
| `--data-file` | JSON file containing the request body |
| `--format json` | Output results as JSON |

### grpcurl (Single Request)

grpcurl is used for the single-request metric capture:

```bash
grpcurl -plaintext \
    -d @ \
    -max-msg-sz 20971520 \
    server:50051 hyperprotobench.BenchmarkService/RunBenchmark < /tmp/single_req.json
```

| Flag | Meaning |
|------|---------|
| `-plaintext` | No TLS |
| `-d @` | Read request body from stdin |
| `-max-msg-sz 20971520` | Allow receiving messages up to 20 MB (the response contains 1 MB of payload base64-encoded) |

### Server Reflection

Both ghz and grpcurl can use **server reflection** to discover available services without needing the `.proto` file. The server's `reflection.Register(grpcServer)` call enables this. When grpcurl runs `grpcurl -plaintext server:50051 list`, it asks the server "what services do you have?" and the server responds with a list.

---

## 11. How Everything Connects -- Data Flow

### Complete Request Lifecycle

Here is exactly what happens for a single gRPC request, from start to finish:

```
1. CLIENT: ghz creates a BenchmarkRequest with request_id and 1KB payload
2. CLIENT: ghz serializes the request to protobuf binary format
3. CLIENT: ghz calls gRPC Send(), which writes to the TCP socket
4. KERNEL: tcp_sendmsg() is called on the CLIENT side
           └── eBPF kprobe fires (if probes were on client, which they are not)
5. KERNEL: IP stack routes the packet to the server's container
6. KERNEL: tcp_v4_rcv() is called on the SERVER side
           └── eBPF kprobe fires → event written to ring buffer
7. KERNEL: The data is queued for the gRPC server process
8. KERNEL: tcp_recvmsg() is called when the server reads the data
           └── eBPF kprobe fires (entry), kretprobe fires (return)
           └── Event with size + latency written to ring buffer
9. SERVER: gRPC framework deserializes the protobuf bytes into a Go struct
10. SERVER: RunBenchmark handler runs:
    a. Re-marshal + unmarshal to measure deserialization (result: ~6 us)
    b. Generate 1 MB random payload
    c. Marshal response to measure serialization (result: ~1.01 ms)
    d. Return response
11. SERVER: gRPC framework serializes the response and calls Send()
12. KERNEL: tcp_sendmsg() is called (multiple times, 32 KB chunks)
            └── eBPF kprobe/kretprobe fires for EACH chunk
            └── Events with size (32768 B each) and latency written
13. KERNEL: ip_queue_xmit() is called for each TCP segment
            └── eBPF kprobe fires → captures src/dst IP and ports
14. KERNEL: Packet travels through the virtual bridge network
15. KERNEL: tcp_v4_rcv() on the CLIENT side receives the response
16. CLIENT: ghz deserializes the response
17. CLIENT: ghz records the latency for this request
```

### Why Does a 1 MB Response Generate ~33 TCP Segments?

TCP has a **Maximum Segment Size (MSS)**, typically around 1460 bytes for Ethernet, but the kernel can send larger chunks thanks to **TCP Segmentation Offload (TSO)** and internal buffering. In practice, the kernel's `tcp_sendmsg()` handles data in chunks of up to 32 KB (32768 bytes). So:

- 1,048,576 bytes (1 MB) / 32,768 bytes per chunk = ~32 chunks
- Each chunk triggers one `tcp_sendmsg()` event in our eBPF trace
- That is why we see many 32768-byte `TCP_SENDMSG` events in rapid succession

---

## 12. The Startup Sequence -- What Happens When You Run It

When you run `docker compose up`:

```
STEP 1: Docker builds images (if not cached)
   ├── Server image: Install clang/llvm/libbpf, compile gRPC server
   └── Client image: Install ghz/grpcurl/jq

STEP 2: Docker creates the bridge network (172.28.0.0/16)

STEP 3: Server container starts (privileged mode)
   ├── server-entrypoint.sh runs:
   │   ├── Print environment specs
   │   ├── Generate vmlinux.h from /sys/kernel/btf/vmlinux
   │   │   └── This 5 MB header file contains every kernel type definition
   │   ├── Compile perfmon_probe.c → perfmon_probe.o (BPF bytecode)
   │   │   └── clang -target bpf -D__TARGET_ARCH_x86 ...
   │   ├── Build Go eBPF loader → perfmon-loader binary
   │   │   └── go build (downloads cilium/ebpf dependency)
   │   ├── Start gRPC server (background, PID saved)
   │   │   └── Listens on :50051
   │   ├── Start PerfMon eBPF loader (background, PID saved)
   │   │   ├── Load perfmon_probe.o into kernel
   │   │   ├── Attach 7 kprobes/kretprobes
   │   │   └── Begin reading ring buffer, writing JSON to stdout + file
   │   └── Wait for either process to exit
   │
   └── Docker healthcheck runs every 5s:
       └── bash -c ">/dev/tcp/localhost/50051"
       └── After it passes → server is marked "healthy"

STEP 4: Client container starts (only after server is healthy)
   ├── run-load-test.sh runs:
   │   ├── Wait for server with grpcurl polling
   │   ├── Discover services via reflection
   │   ├── Generate test payload (1 KB random + base64)
   │   ├── Run ghz: 100 requests, 10 concurrency
   │   ├── Print load test summary (RPS, latency percentiles)
   │   ├── Single request with grpcurl for detailed metrics
   │   │   └── Extract serializationNs, deserializationNs, serverProcessingNs
   │   ├── Generate client report
   │   └── Exit with code 0
   │
   └── Container exits (it is a one-shot job, not a long-running service)

STEP 5: Server continues running (eBPF probe keeps capturing events)
   └── perfmon_output.jsonl grows as kernel events are captured
```

---

## 13. Results and What They Mean

### Load Test Results (ghz)

| Metric | Value | What It Means |
|--------|-------|---------------|
| Total requests | 100 | We sent 100 gRPC RunBenchmark requests |
| Success rate | 100% | All requests completed without error |
| Total duration | 377.9 ms | The entire test took ~0.38 seconds |
| Requests/sec | 264.6 | The server handled ~265 requests per second |
| Average latency | 34.8 ms | On average, each request took 34.8 ms round-trip |
| p50 latency | 33.7 ms | 50% of requests completed in under 33.7 ms |
| p99 latency | 59.2 ms | 99% of requests completed in under 59.2 ms |

**What these numbers tell us:** Each request asks the server to generate and serialize a 1 MB response. The ~35 ms average latency includes:
- Network round-trip (~<1 ms within Docker bridge)
- Server processing (~6.8 ms for deserialization + serialization + payload generation)
- gRPC/HTTP2 framing overhead
- TCP transmission of 1 MB of data through the kernel

### Serialization Metrics (Single Request)

| Metric | Value | What It Means |
|--------|-------|---------------|
| Serialization (1 MB) | 1,010,727 ns (~1.01 ms) | Converting a 1 MB Go struct to protobuf bytes takes about 1 ms |
| Deserialization | 5,964 ns (~6 us) | Converting the small incoming request bytes to a Go struct takes about 6 microseconds |
| Server processing total | 6,775,519 ns (~6.78 ms) | Total time the server spent handling this request |

**Key insight:** Serialization of a 1 MB payload takes ~1 ms. That is the "data center tax" on the server side for every 1 MB of data it needs to send. This does NOT include the time the kernel spends actually pushing those bytes through the TCP/IP stack -- that is captured separately by eBPF.

### eBPF Metrics (Kernel-Level)

| Event Type | Count | Meaning |
|-----------|-------|---------|
| TCP_SENDMSG | 3,363 | The gRPC server called tcp_sendmsg 3,363 times (sending response data in chunks) |
| TCP_V4_RCV | 3,578 | 3,578 TCP packets were received by the server (client requests + ACKs) |
| IP_QUEUE_XMIT | 7,156 | 7,156 IP packets were queued for transmission (roughly 2x TCP_V4_RCV because each direction generates traffic) |
| TCP_RECVMSG | 197 | The server called tcp_recvmsg 197 times (reading client requests) |

**Key insight:** Sending 100 responses of ~1 MB each generated 3,363 TCP send operations totaling ~101 MB. The average TCP send took ~27 microseconds and handled ~31.5 KB. This is the kernel-level "tax" -- the time the OS spends moving data through the networking stack.

### Total "Tax" for One 1 MB Response

```
Serialization (proto.Marshal):     ~1,010 us  (1.01 ms)
Kernel TCP sends (~33 chunks):     ~  900 us  (33 x 27 us average)
Deserialization (incoming request): ~    6 us
                                   ─────────
Estimated data center tax:         ~1,916 us  (~1.9 ms)
Out of ~35 ms total latency:      ~5.5% is "serialization + kernel" tax
```

---

## 14. How to Reproduce -- Step by Step

### Prerequisites

- A Linux machine (Ubuntu 20.04+ recommended) with kernel 5.8 or newer
- Docker Engine installed
- Your user must be in the `docker` group (`sudo usermod -aG docker $USER`)
- At least 4 GB of free disk space (for Docker images)
- Internet connection (to download Go packages and Docker base images)

### Verify Your Environment

```bash
# Check kernel version (must be >= 5.8)
uname -r

# Check BTF support (must exist)
ls /sys/kernel/btf/vmlinux

# Check Docker is working
docker info

# Check you can run privileged containers
docker run --rm --privileged alpine cat /proc/sys/kernel/kptr_restrict
```

### Run the Project

```bash
# Clone the repository
git clone <repository-url>
cd ssp_project/milestone1

# Build and run everything (first time takes 5-10 minutes to download and build)
docker compose up

# The output will show:
# 1. Server compiling eBPF probe
# 2. Server attaching kprobes
# 3. Client running load test
# 4. Results printed to the terminal

# To run in the background:
docker compose up -d

# Check container status:
docker compose ps

# View server logs (eBPF events):
docker compose logs server --tail=50

# View client logs (load test results):
docker compose logs client

# Stop everything:
docker compose down
```

### Re-Run Just the Client

If you want to run the load test again without restarting the server:

```bash
# Stop and remove the client container
docker compose stop client && docker compose rm -f client

# Run the client again
docker compose up client
```

### Extract Data

```bash
# Copy eBPF events from the server
docker cp rpc-tax-server:/data/perfmon_output.jsonl ./perfmon_output.jsonl

# Copy load test results from the client
docker cp rpc-tax-client:/data/ghz_results.json ./ghz_results.json
docker cp rpc-tax-client:/data/single_request_result.json ./single_request_result.json

# Analyze eBPF events (filter to gRPC server only)
cat perfmon_output.jsonl | jq 'select(.comm == "grpc-server")' | head
```

---

## 15. Troubleshooting

### "Server healthcheck failing / client never starts"

The server healthcheck uses `bash -c ">/dev/tcp/localhost/50051"`. If this fails, the gRPC server may not have started yet. Check:

```bash
docker compose logs server | head -50
```

Look for `[OK] gRPC server started` and `[OK] PerfMon is running`.

### "eBPF probe failed to attach"

This means the kernel function name does not exist or you lack privileges. Check:
- Is the container running with `--privileged`?
- Does the kernel support the function? (`cat /proc/kallsyms | grep tcp_sendmsg`)

### "vmlinux.h generation failed"

This means BTF is not available. Check:
- `ls /sys/kernel/btf/vmlinux` -- must exist on the host
- The Docker compose file must mount it: `-v /sys/kernel/btf:/sys/kernel/btf:ro`

### "ghz data parsing error"

If ghz fails with JSON parsing errors, the request data file may be malformed. Check `/tmp/ghz_data.json` inside the client container:

```bash
docker exec rpc-tax-client cat /tmp/ghz_data.json | jq .
```

### "grpcurl max message size exceeded"

The response contains a 1 MB payload which becomes ~1.4 MB in base64. If grpcurl complains, increase the max message size with `-max-msg-sz 20971520` (20 MB).

---

## 16. What Comes Next (Milestone 2)

Milestone 1 proved feasibility -- everything works. Milestone 2 will:

1. **Add more eBPF hooks**: Track additional kernel functions like `skb_copy_datagram_iter`, `tcp_transmit_skb`, and `dev_queue_xmit`
2. **Correlate eBPF events with specific gRPC requests**: Use socket addresses and timestamps to match kernel events to individual RPC calls
3. **Measure different payload sizes**: 1 KB, 10 KB, 100 KB, 1 MB, 10 MB to build a cost curve
4. **Add TLS overhead measurement**: Compare plaintext vs. TLS-encrypted gRPC
5. **Build a visualization dashboard**: Process the JSONL data into charts showing where time is spent
6. **Quantify the total "tax"**: Break down the full cost of an RPC into: serialization, kernel networking, wire time, deserialization

---

## Appendix A: Useful Commands

```bash
# See all running eBPF programs on the system
docker exec rpc-tax-server bpftool prog list

# See all BPF maps
docker exec rpc-tax-server bpftool map list

# See attached kprobes
docker exec rpc-tax-server cat /sys/kernel/debug/tracing/kprobe_events

# Count events by type (requires jq on host)
cat perfmon_output.jsonl | jq -r .event_type | sort | uniq -c | sort -rn

# Filter events to specific process
cat perfmon_output.jsonl | jq 'select(.comm == "grpc-server")'

# Get TCP_SENDMSG latency statistics
cat perfmon_output.jsonl | jq -r 'select(.event_type == "TCP_SENDMSG" and .comm == "grpc-server") | .latency_us' | \
  awk '{sum+=$1; count++; if(min==""||$1<min)min=$1; if($1>max)max=$1} END{print "count="count, "min="min"us", "max="max"us", "avg="sum/count"us"}'
```

## Appendix B: Key Numbers Summary

| Metric | Value |
|--------|-------|
| Host kernel | 6.8.0-101-generic |
| CPU | Intel i7-1255U (12 cores) |
| RAM | 15 Gi |
| eBPF probes attached | 7 |
| gRPC requests sent | 100 |
| Request concurrency | 10 |
| Response payload size | 1 MB |
| Average request latency | 34.8 ms |
| Serialization time (1 MB) | 1.01 ms |
| Deserialization time | 6.0 us |
| Server processing time | 6.78 ms |
| Kernel TCP_SENDMSG average latency | 27.4 us |
| Total eBPF events captured (gRPC) | 14,294 |
| Total bytes tracked through kernel | ~101 MB |
