#!/bin/bash
# Server entrypoint: Compiles eBPF probe at runtime (needs access to host BTF),
# starts the gRPC server, then launches PerfMon.

set -e

echo "========================================"
echo "  RPC Data Center Tax - Server Node"
echo "========================================"
echo ""

# --- Environment Report ---
echo "=== Environment Specs ==="
echo "Kernel:    $(uname -r)"
echo "CPU:       $(nproc) cores"
echo "RAM:       $(free -h | awk '/Mem:/{print $2}')"
echo "OS:        $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)"
echo "Hostname:  $(hostname)"
echo "IP:        $(hostname -I | awk '{print $1}')"
echo "BTF:       $(ls /sys/kernel/btf/vmlinux 2>/dev/null && echo 'Available' || echo 'NOT Available')"
echo ""

# --- Generate vmlinux.h from live kernel BTF ---
echo "=== Generating vmlinux.h from kernel BTF ==="
if [ -f /sys/kernel/btf/vmlinux ]; then
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > /app/ebpf/bpf/vmlinux.h
    echo "[OK] vmlinux.h generated ($(wc -c < /app/ebpf/bpf/vmlinux.h) bytes)"
else
    echo "[ERROR] /sys/kernel/btf/vmlinux not found. eBPF CO-RE requires BTF."
    echo "  Ensure the container is run with: -v /sys/kernel/btf:/sys/kernel/btf:ro"
    exit 1
fi

# --- Compile eBPF probe ---
echo ""
echo "=== Compiling eBPF Probe ==="
cd /app/ebpf/bpf

clang -O2 -g -Wall \
    -target bpf \
    -D__TARGET_ARCH_x86 \
    -I/app/ebpf/bpf \
    -I/usr/include \
    -I/usr/include/bpf \
    -c perfmon_probe.c \
    -o /app/ebpf/perfmon_probe.o

echo "[OK] perfmon_probe.o compiled ($(wc -c < /app/ebpf/perfmon_probe.o) bytes)"

# --- Build the Go loader (loads .o directly, no bpf2go needed) ---
echo ""
echo "=== Building PerfMon Loader ==="
cd /app/ebpf
go mod download
go mod tidy
go build -o /app/perfmon-loader .
echo "[OK] PerfMon loader built"

# --- Start gRPC server in background ---
echo ""
echo "=== Starting gRPC Server ==="
/app/grpc-server &
GRPC_PID=$!
echo "[OK] gRPC server started (PID: $GRPC_PID) on port 50051"

# Wait for server to be ready
sleep 2
if kill -0 $GRPC_PID 2>/dev/null; then
    echo "[OK] gRPC server is running"
else
    echo "[ERROR] gRPC server failed to start"
    exit 1
fi

# --- Start PerfMon eBPF probe ---
echo ""
echo "=== Starting PerfMon eBPF Probe ==="
echo "Attaching to kernel functions..."
/app/perfmon-loader &
PERFMON_PID=$!
sleep 3

if kill -0 $PERFMON_PID 2>/dev/null; then
    echo "[OK] PerfMon is running (PID: $PERFMON_PID)"
else
    echo "[ERROR] PerfMon failed to start. Check eBPF permissions."
    echo "  Container must run with: --privileged"
    # Continue anyway - the gRPC server is still useful
fi

echo ""
echo "========================================"
echo "  Server ready. Waiting for load test..."
echo "========================================"

# Wait for either process to exit
wait -n $GRPC_PID $PERFMON_PID 2>/dev/null || true
wait
