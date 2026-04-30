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
PAYLOAD_SIZES="${PAYLOAD_SIZES:-1024,10240,102400,1048576}"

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
    echo "--- ${TAG} ---"
    stamp_mode "${TAG}"

    case "${STACK}" in
        rest-json)
            build_rest_data "${SZ}" > /tmp/req.json
            # ab (Apache Bench) is the REST load generator: rock solid in
            # apt, supports POST + JSON body via -p file -T mime.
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

            grpcurl -plaintext -d @ -max-msg-sz 20971520 \
                "${SERVER_ADDR}" \
                hyperprotobench.BenchmarkService/RunBenchmark \
                < /tmp/req.json \
                | jq '{requestId, serverProcessingNs, serializationNs,
                       deserializationNs, serverCopies, offloadServed}' \
                > "/data/${TAG}.single.json" 2>/dev/null || true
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
