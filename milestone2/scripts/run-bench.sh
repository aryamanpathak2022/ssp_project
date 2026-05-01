#!/bin/bash
# Drives a benchmark run against the currently-active server profile.
#
# For each payload size in $PAYLOAD_SIZES it:
#   1. Tags the perfmon_v2 mode_map so the eBPF events for this size are
#      attributable in the JSONL output.
#   2. Runs the appropriate load tool (ghz for gRPC, wrk2 for REST).
#   3. Saves the raw result under /data/${STACK}_${SIZE}.{json,txt}.
#
# A single trailing single-shot grpcurl/curl call captures one response with
# all the per-request timing fields (deser_ns, ser_ns, server_processing_ns,
# server_copies, offload_served).

set -e
# shellcheck source=lib.sh
source /app/lib.sh

STACK="${STACK:-grpc-baseline}"
SERVER_HOST="${SERVER_HOST:-server}"
SERVER_PORT="${SERVER_PORT:-50051}"
SERVER_ADDR="${SERVER_HOST}:${SERVER_PORT}"
TOTAL_REQUESTS="${TOTAL_REQUESTS:-200}"
CONCURRENCY="${CONCURRENCY:-10}"
# Default payload sizes: 512 B, 1 KB, 10 KB, 100 KB, 1 MB
PAYLOAD_SIZES="${PAYLOAD_SIZES:-512,1024,10240,102400,1048576}"
# Messages per streaming call (StreamBenchmark sends this many req→resp pairs
# over a single long-lived gRPC connection before the stream is closed).
STREAM_MSGS="${STREAM_MSGS:-20}"
# Number of concurrent streams for the streaming benchmark.
STREAM_CONCURRENCY="${STREAM_CONCURRENCY:-5}"

mkdir -p /data
echo "========================================"
echo "  RPC Tax bench  --  Stack=${STACK}"
echo "  Target: ${SERVER_ADDR}"
echo "  Requests: ${TOTAL_REQUESTS} @ concurrency ${CONCURRENCY}"
echo "  Payload sizes: ${PAYLOAD_SIZES}"
echo "========================================"

# Wait for the server to come up.
case "${STACK}" in
    rest-json)
        until curl -fs "http://${SERVER_ADDR}/health" >/dev/null; do
            echo "  waiting for REST server..."; sleep 2
        done ;;
    *)
        until grpcurl -plaintext "${SERVER_ADDR}" list >/dev/null 2>&1; do
            echo "  waiting for gRPC server..."; sleep 2
        done ;;
esac
echo "[ok] server is reachable"

IFS=',' read -r -a SIZES <<<"${PAYLOAD_SIZES}"

for SZ in "${SIZES[@]}"; do
    TAG="${STACK}-${SZ}"
    echo
    echo "--- ${TAG} (unary) ---"
    stamp_mode "${TAG}"

    case "${STACK}" in
        rest-json)
            build_rest_data "${SZ}" > /tmp/req.json
            # ab (Apache Bench) is the REST load generator.
            ab -n ${TOTAL_REQUESTS} -c ${CONCURRENCY} \
                -p /tmp/req.json -T "application/json" -k \
                "http://${SERVER_ADDR}/run" \
                > "/data/${TAG}.ab.txt" 2>&1 || true

            # Single-shot for per-request server metrics.
            curl -s -X POST -H "Content-Type: application/json" \
                --data @/tmp/req.json "http://${SERVER_ADDR}/run" \
                | jq '{request_id, server_processing_ns, serialization_ns,
                       deserialization_ns, server_copies}' \
                > "/data/${TAG}.single.json" || true
            ;;

        *)
            # ---- Unary benchmark (RunBenchmark): N independent req→resp calls ----
            build_grpc_data "${SZ}" > /tmp/req.json
            ghz --insecure \
                --proto /app/proto/hyperprotobench.proto \
                --call hyperprotobench.BenchmarkService/RunBenchmark \
                --total ${TOTAL_REQUESTS} \
                --concurrency ${CONCURRENCY} \
                --timeout 30s \
                --data-file /tmp/req.json \
                --format json \
                --output "/data/${TAG}.ghz.json" \
                "${SERVER_ADDR}" 2>&1 \
                | tee "/data/${TAG}.ghz.txt" >/dev/null || true

            # Single-shot grpcurl to capture per-request server timing fields.
            grpcurl -plaintext -d @ -max-msg-sz 20971520 \
                "${SERVER_ADDR}" \
                hyperprotobench.BenchmarkService/RunBenchmark \
                < /tmp/req.json \
                | jq '{requestId, serverProcessingNs, serializationNs,
                       deserializationNs, serverCopies, offloadServed}' \
                > "/data/${TAG}.single.json" 2>/dev/null || true

            # ---- Streaming benchmark (StreamBenchmark) ----
            # Sends STREAM_MSGS messages over a single persistent gRPC connection
            # before the stream closes. Measures per-message overhead without
            # per-call connection/framing setup cost.
            # Total messages = TOTAL_REQUESTS; streams = TOTAL_REQUESTS/STREAM_MSGS.
            stamp_mode "${TAG}-stream"
            STREAM_TOTAL=$(( TOTAL_REQUESTS / STREAM_MSGS ))
            [ "${STREAM_TOTAL}" -lt 1 ] && STREAM_TOTAL=1
            echo "--- ${TAG} (stream: ${STREAM_MSGS} msgs × ${STREAM_TOTAL} streams) ---"
            ghz --insecure \
                --proto /app/proto/hyperprotobench.proto \
                --call hyperprotobench.BenchmarkService/StreamBenchmark \
                --total ${STREAM_TOTAL} \
                --concurrency ${STREAM_CONCURRENCY} \
                --stream-call-count ${STREAM_MSGS} \
                --timeout 60s \
                --data-file /tmp/req.json \
                --format json \
                --output "/data/${TAG}.stream.ghz.json" \
                "${SERVER_ADDR}" 2>&1 \
                | tee "/data/${TAG}.stream.ghz.txt" >/dev/null || true

            stamp_mode "${TAG}"  # restore unary tag for trailing events
            ;;
    esac

    echo "  saved /data/${TAG}.*"
done

# Final mode reset so trailing kernel events are tagged "idle".
stamp_mode "idle"

echo
echo "========================================"
echo "  Bench complete for stack=${STACK}"
echo "========================================"
ls -la /data/
