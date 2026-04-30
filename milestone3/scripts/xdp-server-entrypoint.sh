#!/bin/bash
# Entrypoint for the grpc-xdp profile. Compiles and attaches the XDP
# fast-path probe to the configured interface, then starts the baseline
# gRPC server alongside perfmon_v2 (so we still observe kernel events).

set -e

STACK="${STACK:-grpc-xdp}"
IFACE="${XDP_FASTPATH_IFACE:-lo}"

echo "========================================"
echo "  RPC Tax M3  --  XDP fast-path"
echo "  Iface=${IFACE}  Stack=${STACK}"
echo "========================================"
echo "kernel : $(uname -r)"

# 1. vmlinux.h
if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "[fatal] /sys/kernel/btf/vmlinux missing"
    exit 1
fi
bpftool btf dump file /sys/kernel/btf/vmlinux format c \
    > /app/ebpf/perfmon_v2/bpf/vmlinux.h
cp /app/ebpf/perfmon_v2/bpf/vmlinux.h /app/offload/xdp-fastpath/bpf/vmlinux.h
echo "[ok] vmlinux.h"

# 2. compile perfmon_v2
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
    -I/app/ebpf/perfmon_v2/bpf -I/usr/include -I/usr/include/bpf \
    -c /app/ebpf/perfmon_v2/bpf/perfmon_v2.c \
    -o /app/ebpf/perfmon_v2/perfmon_v2.o
echo "[ok] perfmon_v2.o"

# 3. compile xdp_fastpath
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
    -I/app/offload/xdp-fastpath/bpf -I/usr/include -I/usr/include/bpf \
    -c /app/offload/xdp-fastpath/bpf/xdp_fastpath.c \
    -o /app/offload/xdp-fastpath/xdp_fastpath.o
echo "[ok] xdp_fastpath.o"

# 4. build loaders
( cd /app/ebpf/perfmon_v2 && go mod download && go mod tidy && \
  go build -o /app/perfmon-v2-loader . )
( cd /app/offload/xdp-fastpath && go mod download && go mod tidy && \
  go build -o /app/xdp-loader . )

# 5. start gRPC server
/app/grpc-server &
APP_PID=$!
sleep 2
kill -0 $APP_PID || { echo "[fatal] gRPC server died"; exit 1; }
echo "[ok] gRPC PID=${APP_PID}"

# 6. start perfmon_v2
mount bpffs -t bpf /sys/fs/bpf 2>/dev/null || true
STACK="${STACK}" /app/perfmon-v2-loader > /data/perfmon_v2.stdout.log 2>&1 &
PERF_PID=$!

# 7. start XDP loader
XDP_FASTPATH_IFACE="${IFACE}" /app/xdp-loader > /data/xdp_fastpath.log 2>&1 &
XDP_PID=$!
sleep 2
if kill -0 $XDP_PID 2>/dev/null; then
    echo "[ok] XDP fast-path attached (PID=${XDP_PID}, iface=${IFACE})"
else
    echo "[warn] XDP failed to attach -- see /data/xdp_fastpath.log"
fi

echo "========================================"
echo "  Server ready."
echo "========================================"
wait -n $APP_PID 2>/dev/null || true
wait
