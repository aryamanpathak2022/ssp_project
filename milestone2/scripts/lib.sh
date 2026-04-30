# Shared bash helpers used by run-bench.sh and the milestone3 harness.
# Sourced; not standalone.

# Stamp a new mode tag into perfmon_v2's mode_map by hitting its /mode endpoint.
# The probe binds 9090 inside the server container; both server and client
# containers share the rpc-net bridge, so the tag is visible by hostname.
stamp_mode() {
    local tag="$1"
    local host="${SERVER_HOST:-server}"
    curl -s -X POST --data "$tag" "http://${host}:9090/mode" >/dev/null \
        || echo "[lib] warn: could not stamp mode tag ${tag}"
}

# Make a JSON request body for a benchmark request of the given size.
# We hand the server `payload_size` and a base64'd 1 KiB seed payload --
# the request size on the wire stays small while the response is large.
build_grpc_data() {
    local size="$1"
    local seed
    seed=$(dd if=/dev/urandom bs=1 count=1024 2>/dev/null | base64 -w 0)
    cat <<EOF
{
  "request_id": "bench-${size}",
  "payload_size": ${size},
  "payload": "${seed}",
  "fast_path_sentinel": 0
}
EOF
}

build_rest_data() {
    local size="$1"
    local seed
    seed=$(dd if=/dev/urandom bs=1 count=1024 2>/dev/null | base64 -w 0)
    cat <<EOF
{"request_id":"bench-${size}","payload_size":${size},"payload":"${seed}"}
EOF
}
