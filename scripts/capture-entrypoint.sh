#!/bin/bash
set -euo pipefail

# =============================================================================
# capture-entrypoint.sh
# Capture pod entrypoint: discovers target container PID via /proc cgroup
# scanning, then runs nsenter+tcpdump to capture network traffic.
# =============================================================================

# --- Environment variables (inputs) ---
TARGET_CONTAINER_ID="${TARGET_CONTAINER_ID:-}"
CAPTURE_DURATION="${CAPTURE_DURATION:-60}"
CAPTURE_FILE_SIZE="${CAPTURE_FILE_SIZE:-100}"
CAPTURE_ROTATION="${CAPTURE_ROTATION:-5}"
CAPTURE_INTERFACE="${CAPTURE_INTERFACE:-any}"
CAPTURE_SNAPLEN="${CAPTURE_SNAPLEN:-0}"
CAPTURE_FILTER="${CAPTURE_FILTER:-}"
CAPTURE_OUTPUT_DIR="${CAPTURE_OUTPUT_DIR:-/capture}"

# --- Logging helper ---
log() {
    echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*" >&2
}

# --- Validation ---
if [[ -z "${TARGET_CONTAINER_ID}" ]]; then
    log "ERROR: TARGET_CONTAINER_ID is not set or empty"
    log "Set TARGET_CONTAINER_ID to the full 64-char hex container ID"
    log "Example: oc get pod <name> -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|cri-o://||'"
    exit 1
fi

if ! [[ "${TARGET_CONTAINER_ID}" =~ ^[a-f0-9]{64}$ ]]; then
    log "ERROR: TARGET_CONTAINER_ID is not a valid 64-character hex string"
    log "Got: '${TARGET_CONTAINER_ID}' (length: ${#TARGET_CONTAINER_ID})"
    log "Strip the 'cri-o://' prefix if present"
    exit 1
fi

if ! command -v nsenter &>/dev/null; then
    log "ERROR: nsenter not found — install util-linux"
    exit 1
fi

if ! command -v tcpdump &>/dev/null; then
    log "ERROR: tcpdump not found — install tcpdump"
    exit 1
fi

log "Starting capture for container ID: ${TARGET_CONTAINER_ID:0:12}..."
log "Duration: ${CAPTURE_DURATION}s | Interface: ${CAPTURE_INTERFACE} | Snaplen: ${CAPTURE_SNAPLEN}"
log "File size: ${CAPTURE_FILE_SIZE}MB | Rotation: ${CAPTURE_ROTATION} files"
if [[ -n "${CAPTURE_FILTER}" ]]; then
    log "BPF filter: ${CAPTURE_FILTER}"
fi

# --- PID discovery via /proc cgroup scanning ---
log "Scanning /proc for container PID..."
HOST_PID=""

for cgroup_file in /proc/[0-9]*/cgroup; do
    if [[ ! -f "${cgroup_file}" ]]; then
        continue
    fi

    # Match both cgroupv1 (cri-o-<id>.scope) and cgroupv2 (crio-<id>.scope) formats.
    if grep -q -E "(cri-o-|crio-)${TARGET_CONTAINER_ID}\.scope" "${cgroup_file}" 2>/dev/null; then
        # Extract PID from path: /proc/<pid>/cgroup
        HOST_PID="${cgroup_file#/proc/}"
        HOST_PID="${HOST_PID%/cgroup}"
        log "Found container PID: ${HOST_PID}"
        break
    fi
done

if [[ -z "${HOST_PID}" ]]; then
    log "ERROR: No process found for container ID ${TARGET_CONTAINER_ID:0:12}..."
    log "Verify:"
    log "  1. hostPID: true is set on this pod"
    log "  2. The container ID is correct and the container is running"
    log "  3. The container runtime is CRI-O (OpenShift default)"
    exit 2
fi

# --- Capture execution ---
mkdir -p "${CAPTURE_OUTPUT_DIR}"
log "Output directory: ${CAPTURE_OUTPUT_DIR}"

# Build tcpdump command arguments
TCPDUMP_CMD=(
    nsenter -t "${HOST_PID}" -n --
    tcpdump
    -i "${CAPTURE_INTERFACE}"
    -s "${CAPTURE_SNAPLEN}"
    -C "${CAPTURE_FILE_SIZE}"
    -W "${CAPTURE_ROTATION}"
    -w "${CAPTURE_OUTPUT_DIR}/capture.pcap"
)

# Append BPF filter if provided
if [[ -n "${CAPTURE_FILTER}" ]]; then
    TCPDUMP_CMD+=("${CAPTURE_FILTER}")
fi

log "Running: timeout ${CAPTURE_DURATION} ${TCPDUMP_CMD[*]}"

# Run with timeout — exit code 124 means timeout expired (expected/success)
set +e
timeout "${CAPTURE_DURATION}" "${TCPDUMP_CMD[@]}"
CAPTURE_EXIT=$?
set -e

# --- Final logging ---
if [[ ${CAPTURE_EXIT} -eq 0 ]]; then
    log "Capture completed successfully (tcpdump exited normally)"
elif [[ ${CAPTURE_EXIT} -eq 124 ]]; then
    log "Capture completed — duration limit reached (${CAPTURE_DURATION}s)"
else
    log "ERROR: tcpdump failed with exit code ${CAPTURE_EXIT}"
fi

log "Capture files:"
ls -la "${CAPTURE_OUTPUT_DIR}/" >&2 || true

# --- Write exit code marker for status inspection ---
echo "${CAPTURE_EXIT}" > /tmp/capture-done

# --- Signal extraction readiness and keep pod alive ---
# Write EXTRACTION_READY to stdout so the K8s logs API (/log) can see it.
# The log() helper writes to stderr, which the logs API returns by default in
# container runtimes that merge streams, but NOT in all configurations.
# Writing explicitly to stdout guarantees detectability.
if [[ ${CAPTURE_EXIT} -eq 0 ]] || [[ ${CAPTURE_EXIT} -eq 124 ]]; then
    echo "EXTRACTION_READY"
    log "EXTRACTION_READY"
    log "Capture complete, waiting for file extraction..."
else
    echo "EXTRACTION_READY"
    log "EXTRACTION_READY"
    log "Capture failed (exit=${CAPTURE_EXIT}), partial files may be available"
fi

# Replace bash with sleep so SIGTERM from pod deletion goes directly to sleep (PID 1).
# The pod stays Running until the backend extracts files and deletes the pod.
# If the backend never extracts, activeDeadlineSeconds eventually terminates the pod.
exec sleep 2147483647


