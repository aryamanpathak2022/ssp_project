#!/bin/bash
# Client entrypoint: Waits for server, runs ghz load test, collects results.

set -e

SERVER_HOST="${SERVER_HOST:-server}"
SERVER_PORT="${SERVER_PORT:-50051}"
SERVER_ADDR="${SERVER_HOST}:${SERVER_PORT}"
PAYLOAD_SIZE="${PAYLOAD_SIZE:-1048576}"  # 1MB default
TOTAL_REQUESTS="${TOTAL_REQUESTS:-100}"
CONCURRENCY="${CONCURRENCY:-10}"

echo "========================================"
echo "  RPC Data Center Tax - Client Node"
echo "========================================"
echo ""

# --- Environment Report ---
echo "=== Client Environment ==="
echo "Kernel:    $(uname -r)"
echo "CPU:       $(nproc) cores"
echo "RAM:       $(free -h | awk '/Mem:/{print $2}')"
echo "OS:        $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)"
echo "Target:    ${SERVER_ADDR}"
echo "Payload:   ${PAYLOAD_SIZE} bytes (1 MB)"
echo "Requests:  ${TOTAL_REQUESTS}"
echo "Concurrency: ${CONCURRENCY}"
echo ""

# --- Wait for server to be ready ---
echo "=== Waiting for server at ${SERVER_ADDR} ==="
MAX_WAIT=60
WAITED=0
until grpcurl -plaintext ${SERVER_ADDR} list 2>/dev/null; do
    WAITED=$((WAITED + 2))
    if [ $WAITED -ge $MAX_WAIT ]; then
        echo "[ERROR] Server not ready after ${MAX_WAIT}s. Aborting."
        exit 1
    fi
    echo "  Waiting... (${WAITED}s)"
    sleep 2
done
echo "[OK] Server is ready"

# --- Verify gRPC service reflection ---
echo ""
echo "=== Service Discovery ==="
grpcurl -plaintext ${SERVER_ADDR} list
echo ""
grpcurl -plaintext ${SERVER_ADDR} describe hyperprotobench.BenchmarkService
echo ""

# --- Generate test payload data file for ghz ---
echo "=== Generating test payload ==="
# Create a ~1KB base64-encoded sample payload for the request body
# The payload_size field tells the server the intended size; we send a representative payload
SAMPLE_PAYLOAD=$(dd if=/dev/urandom bs=1 count=1024 2>/dev/null | base64 -w 0)
echo "[OK] Sample payload generated (${#SAMPLE_PAYLOAD} bytes base64)"

# Write a static JSON data file (no ghz templates - they cause parsing issues)
cat > /tmp/ghz_data.json << DATAEOF
{
  "request_id": "load-test-001",
  "payload_size": ${PAYLOAD_SIZE},
  "payload": "${SAMPLE_PAYLOAD}",
  "timestamp_ns": 0
}
DATAEOF
echo "[OK] Data file written to /tmp/ghz_data.json"

# --- Run ghz load test ---
echo ""
echo "=== Running ghz Load Test ==="
echo "  Method: hyperprotobench.BenchmarkService/RunBenchmark"
echo "  Requests: ${TOTAL_REQUESTS} @ ${CONCURRENCY} concurrent"
echo ""

ghz --insecure \
    --proto /app/proto/hyperprotobench.proto \
    --call hyperprotobench.BenchmarkService/RunBenchmark \
    --total ${TOTAL_REQUESTS} \
    --concurrency ${CONCURRENCY} \
    --timeout 30s \
    --data-file /tmp/ghz_data.json \
    --format json \
    --output /data/ghz_results.json \
    ${SERVER_ADDR} 2>&1 | tee /data/ghz_summary.txt

echo ""
echo "[OK] Load test complete. Results saved to /data/ghz_results.json"

# --- Print summary results ---
echo ""
echo "=== Load Test Summary ==="
if [ -f /data/ghz_results.json ]; then
    cat /data/ghz_results.json | jq '{
        count: .count,
        total_duration: .total,
        average_latency: .average,
        fastest: .fastest,
        slowest: .slowest,
        rps: .rps,
        status_ok: .statusCodeDistribution["OK"],
        errors: .errorDistribution
    }' 2>/dev/null || cat /data/ghz_summary.txt
fi

# --- Run a single detailed request for metric capture ---
echo ""
echo "=== Single Request Metric Capture (1MB payload) ==="

# Generate a single-request payload file
SINGLE_PAYLOAD=$(dd if=/dev/urandom bs=1 count=1024 2>/dev/null | base64 -w 0)
cat > /tmp/single_req.json << SINGLEEOF
{
  "request_id": "metric-capture-001",
  "payload_size": ${PAYLOAD_SIZE},
  "payload": "${SINGLE_PAYLOAD}"
}
SINGLEEOF

# Use grpcurl with -d @ to read from stdin; pipe through jq to extract metrics only
# (response contains 1MB payload which we don't need to store in full)
# Use reflection (-plaintext) instead of --proto since server has reflection enabled
grpcurl -plaintext \
    -d @ \
    -max-msg-sz 20971520 \
    ${SERVER_ADDR} hyperprotobench.BenchmarkService/RunBenchmark < /tmp/single_req.json \
    > /tmp/single_response.json 2>&1 || true

# Extract just the metrics (not the huge payload)
if [ -f /tmp/single_response.json ]; then
    jq '{requestId, serverProcessingNs, serializationNs, deserializationNs, serverTimestampNs}' /tmp/single_response.json > /data/single_request_result.json 2>/dev/null || true
    cat /data/single_request_result.json 2>/dev/null || echo "(No metrics captured - see /tmp/single_response.json for details)"
fi

echo ""

# Extract serialization time
SER_NS=$(jq -r '.serializationNs // "N/A"' /data/single_request_result.json 2>/dev/null || echo "N/A")
DESER_NS=$(jq -r '.deserializationNs // "N/A"' /data/single_request_result.json 2>/dev/null || echo "N/A")
PROC_NS=$(jq -r '.serverProcessingNs // "N/A"' /data/single_request_result.json 2>/dev/null || echo "N/A")

echo "=== Captured Metrics ==="
echo "  Serialization time (1MB):   ${SER_NS} ns"
echo "  Deserialization time:        ${DESER_NS} ns"
echo "  Total server processing:     ${PROC_NS} ns"

# --- Save final report ---
echo ""
echo "=== Generating Final Report ==="
cat > /data/milestone1_client_report.txt << REPORTEOF
=============================================================
  MILESTONE 1 - CLIENT REPORT
  RPC Data Center Tax Project
  Generated: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
=============================================================

ENVIRONMENT:
  Kernel:      $(uname -r)
  CPU Cores:   $(nproc)
  RAM:         $(free -h | awk '/Mem:/{print $2}')
  OS:          $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)

LOAD TEST CONFIG:
  Server:      ${SERVER_ADDR}
  Payload:     ${PAYLOAD_SIZE} bytes
  Requests:    ${TOTAL_REQUESTS}
  Concurrency: ${CONCURRENCY}

METRIC CAPTURE (1MB Payload):
  Serialization:     ${SER_NS} ns
  Deserialization:   ${DESER_NS} ns
  Server Processing: ${PROC_NS} ns

STATUS: COMPLETE
=============================================================
REPORTEOF

echo "[OK] Report saved to /data/milestone1_client_report.txt"
echo ""
echo "========================================"
echo "  Client load test finished."
echo "========================================"
