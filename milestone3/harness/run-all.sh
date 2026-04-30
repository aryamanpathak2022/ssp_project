#!/usr/bin/env bash
# run-all.sh -- drive every Data Center Tax stack end-to-end, collect raw
# results, and copy them into milestone3/results/.
#
# Stacks:
#   rest          -- REST/JSON baseline (HTTP/1.1, encoding/json)
#   grpc          -- gRPC + Protobuf baseline (HTTP/2)
#   grpc-zc       -- gRPC + zero-copy codec (software-level)
#   grpc-sockmap  -- gRPC + eBPF sockmap kernel-bypass (system-level)
#   grpc-offload  -- gRPC + AF_UNIX RPCAcc-style accelerator (hardware-level)
#   grpc-xdp      -- gRPC + XDP fast-path probe on the NIC (hardware-level)
#
# Each stack is brought up via the matching docker-compose profile, the
# client container runs the bench, results are copied out, and the stack is
# torn down before moving to the next. Failures are logged but do not stop
# the loop -- the analyzer marks any missing data as "N/A" so the report
# still builds.

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS="${ROOT%/milestone3}"
M2="${WS}/milestone2"
M3="${WS}/milestone3"
RESULTS="${M3}/results"
mkdir -p "${RESULTS}"

run_profile() {
    local compose_dir="$1"
    local profile="$2"
    local stack_tag="$3"

    echo
    echo "===================================================="
    echo "  Stack: ${stack_tag}    profile=${profile}"
    echo "===================================================="

    pushd "${compose_dir}" >/dev/null

    # docker-compose names volumes as "<project>_<volume>". The project name
    # defaults to the lower-cased basename of compose_dir, so we look up the
    # results volume by that exact name.
    local project volname
    project="$(basename "${compose_dir}" | tr 'A-Z' 'a-z')"
    volname="${project}_results"

    docker compose --profile "${profile}" up --build --abort-on-container-exit \
        --exit-code-from "${stack_tag}-client" 2>&1 \
        | tee "${RESULTS}/${stack_tag}.compose.log" \
        || true

    # Copy raw results out of the docker-managed volume.
    # Map short stack_tag names to the canonical stack names used by analyze.py.
    local canonical_tag
    case "${stack_tag}" in
        rest)      canonical_tag="rest-json"      ;;
        grpc)      canonical_tag="grpc-baseline"  ;;
        grpc-zc)   canonical_tag="grpc-zerocopy"  ;;
        *)         canonical_tag="${stack_tag}"   ;;
    esac

    docker run --rm \
        -v "${volname}:/data" \
        -v "${RESULTS}:/out" \
        alpine sh -c "cp -r /data/. /out/ 2>/dev/null || true; \
                      mv -f /out/perfmon_v2.jsonl /out/${canonical_tag}.perfmon_v2.jsonl 2>/dev/null || true" \
        || echo "  [warn] could not copy ${volname}"

    docker compose --profile "${profile}" down -v 2>/dev/null || true

    popd >/dev/null
}

# milestone2 profiles
run_profile "${M2}" rest         rest
run_profile "${M2}" grpc         grpc
run_profile "${M2}" grpc-zc      grpc-zc
run_profile "${M2}" grpc-sockmap grpc-sockmap

# milestone3 profiles
run_profile "${M3}" grpc-offload grpc-offload
run_profile "${M3}" grpc-xdp     grpc-xdp

echo
echo "===================================================="
echo "  All profiles attempted.  Aggregating results..."
echo "===================================================="
# Find a Python that has matplotlib; prefer the one where it's installed.
PYBIN=""
for _py in python3 python3.10 python3.11 python3.12 python3.13; do
    if command -v "$_py" >/dev/null 2>&1 && "$_py" -c "import matplotlib" >/dev/null 2>&1; then
        PYBIN="$_py"
        break
    fi
done
if [ -z "$PYBIN" ]; then
    # Fall back to any python3 even without matplotlib (analyze.py degrades gracefully)
    if command -v python3 >/dev/null 2>&1; then
        PYBIN=python3
        echo "[note] matplotlib not found in any Python; charts will be skipped."
        echo "       pip install -r ${M3}/harness/requirements.txt"
    else
        echo "[warn] python3 missing -- skipping analysis (run analyze.py later)."
    fi
fi
if [ -n "$PYBIN" ]; then
    "$PYBIN" "${M3}/harness/analyze.py" "${RESULTS}" || true
fi

echo
echo "Done. See ${RESULTS}/summary.csv and ${RESULTS}/*.png"
