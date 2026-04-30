#!/bin/bash
# Server entrypoint for milestone2. Dispatches on the first argument
# (rest|grpc) and on the STACK env var (rest-json|grpc-baseline|
# grpc-zerocopy|grpc-sockmap). Compiles eBPF artefacts at startup so they
# pick up the live kernel's BTF.

set -e

KIND="${1:-grpc}"
STACK="${STACK:-${KIND}-baseline}"

echo "========================================"
echo "  RPC Data Center Tax  --  Milestone 2"
echo "  Kind=${KIND}  Stack=${STACK}"
echo "========================================"
echo "kernel : $(uname -r)"
echo "cpu    : $(nproc) cores"
echo "ram    : $(free -h | awk '/Mem:/{print $2}')"
echo "ip     : $(hostname -I | awk '{print $1}')"

# ----- 1. vmlinux.h from BTF -----
echo
echo "=== generating vmlinux.h ==="
if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "[fatal] /sys/kernel/btf/vmlinux missing -- mount it from host"
    exit 1
fi
bpftool btf dump file /sys/kernel/btf/vmlinux format c \
    > /app/ebpf/perfmon_v2/bpf/vmlinux.h
cp /app/ebpf/perfmon_v2/bpf/vmlinux.h /app/ebpf/sockmap/bpf/vmlinux.h
echo "[ok] vmlinux.h ($(wc -c < /app/ebpf/perfmon_v2/bpf/vmlinux.h) bytes)"

# ----- 2. compile perfmon_v2 -----
echo
echo "=== compiling perfmon_v2 probe ==="
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
    -I/app/ebpf/perfmon_v2/bpf -I/usr/include -I/usr/include/bpf \
    -c /app/ebpf/perfmon_v2/bpf/perfmon_v2.c \
    -o /app/ebpf/perfmon_v2/perfmon_v2.o
echo "[ok] perfmon_v2.o $(wc -c < /app/ebpf/perfmon_v2/perfmon_v2.o) bytes"

# ----- 3. compile sockmap (when needed) -----
if [ "${ENABLE_SOCKMAP}" = "1" ]; then
    echo
    echo "=== compiling sockmap ==="
    clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 \
        -I/app/ebpf/sockmap/bpf -I/usr/include -I/usr/include/bpf \
        -c /app/ebpf/sockmap/bpf/sockmap.c \
        -o /app/ebpf/sockmap/sockmap.o
    echo "[ok] sockmap.o $(wc -c < /app/ebpf/sockmap/sockmap.o) bytes"
fi

# ----- 4. build Go loaders -----
echo
echo "=== building Go loaders ==="
( cd /app/ebpf/perfmon_v2 && go mod download && go mod tidy && \
  go build -o /app/perfmon-v2-loader . )
echo "[ok] perfmon-v2-loader"

if [ "${ENABLE_SOCKMAP}" = "1" ]; then
    ( cd /app/ebpf/sockmap && go mod download && go mod tidy && \
      go build -o /app/sockmap-loader . )
    echo "[ok] sockmap-loader"
fi

# ----- 5. start the right server in the background -----
echo
echo "=== starting application server ==="
case "${KIND}" in
    rest)
        /app/rest-server &
        APP_PID=$!
        ;;
    grpc)
        /app/grpc-server &
        APP_PID=$!
        ;;
    *)
        echo "[fatal] unknown KIND=${KIND}"
        exit 1
        ;;
esac
sleep 2
if ! kill -0 $APP_PID 2>/dev/null; then
    echo "[fatal] application server died at startup"
    exit 1
fi
echo "[ok] application server PID=${APP_PID}"

# ----- 6. start perfmon_v2 -----
echo
echo "=== starting perfmon_v2 probe ==="
mount bpffs -t bpf /sys/fs/bpf 2>/dev/null || true
STACK="${STACK}" /app/perfmon-v2-loader > /data/perfmon_v2.stdout.log 2>&1 &
PERF_PID=$!
sleep 2
if kill -0 $PERF_PID 2>/dev/null; then
    echo "[ok] perfmon_v2 PID=${PERF_PID}"
else
    echo "[warn] perfmon_v2 failed; continuing without kernel trace"
fi

# ----- 7. optional sockmap kernel bypass -----
if [ "${ENABLE_SOCKMAP}" = "1" ]; then
    echo
    echo "=== starting sockmap kernel-bypass loader ==="
    SOCKMAP_CGROUP="${SOCKMAP_CGROUP:-/sys/fs/cgroup}" \
        /app/sockmap-loader > /data/sockmap.stdout.log 2>&1 &
    SOCK_PID=$!
    sleep 2
    if kill -0 $SOCK_PID 2>/dev/null; then
        echo "[ok] sockmap-loader PID=${SOCK_PID}"
    else
        echo "[warn] sockmap-loader failed; bypass disabled"
    fi
fi

echo
echo "========================================"
echo "  Server ready.  Awaiting load tests..."
echo "========================================"

wait -n $APP_PID 2>/dev/null || true
wait
