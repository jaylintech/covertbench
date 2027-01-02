#!/usr/bin/env bash
set -euo pipefail

RUN="${RUN:-benign-corpus-v1}"
BROWSERS="${BROWSERS:-firefox,chromium}"
ROUNDS="${ROUNDS:-2}"
DWELL_SEC="${DWELL_SEC:-2.0}"
MAX_SITES="${MAX_SITES:-0}"
PLAYWRIGHT_IMAGE="${PLAYWRIGHT_IMAGE:-covertbench-playwright}"
ZEEK_IMAGE="${ZEEK_IMAGE:-covertbench-zeek}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CORPORA_DIR="${REPO_ROOT}/corpora/benign"
CAP_DIR="${REPO_ROOT}/captures/${RUN}"
LOGS_DIR="${CAP_DIR}/logs"
mkdir -p "${LOGS_DIR}"

BROWSER_CTR="covertbench-benign-${RUN}"
CAP_CTR="covertbench-benign-cap-${RUN}"

cleanup() {
    docker rm -f "${CAP_CTR}" "${BROWSER_CTR}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup

if ! docker image inspect "${PLAYWRIGHT_IMAGE}" >/dev/null 2>&1; then
    echo "Building ${PLAYWRIGHT_IMAGE}..."
    docker build -f "${CORPORA_DIR}/Dockerfile.playwright" -t "${PLAYWRIGHT_IMAGE}" "${CORPORA_DIR}"
fi

echo "Starting ephemeral Playwright container (${PLAYWRIGHT_IMAGE})..."
docker run -d \
    --name "${BROWSER_CTR}" \
    --ipc=host \
    -v "${CORPORA_DIR}:/corpora:ro" \
    -v "${CAP_DIR}:/cap" \
    "${PLAYWRIGHT_IMAGE}" \
    sleep infinity >/dev/null

echo "Starting ephemeral tcpdump sidecar on container network (tcp/udp port 443)..."
docker run -d \
    --name "${CAP_CTR}" \
    --network "container:${BROWSER_CTR}" \
    --cap-add NET_RAW \
    --cap-add NET_ADMIN \
    -v "${CAP_DIR}:/cap" \
    "${ZEEK_IMAGE}" \
    tcpdump -i eth0 -s 0 --immediate-mode -U -w /cap/traffic.pcap 'tcp port 443 or udp port 443' >/dev/null

sleep 2

echo "Running browse.py (browsers=${BROWSERS}, rounds=${ROUNDS}, dwell=${DWELL_SEC}s, max_sites=${MAX_SITES})..."
docker exec "${BROWSER_CTR}" \
    python3 /corpora/browse.py \
    --sites /corpora/sites.txt \
    --browsers "${BROWSERS}" \
    --rounds "${ROUNDS}" \
    --dwell-sec "${DWELL_SEC}" \
    --max-sites "${MAX_SITES}" \
    --manifest /cap/corpus-manifest.json

sleep 2
docker stop -s INT "${CAP_CTR}" >/dev/null 2>&1 || true
cleanup

echo "Running offline Zeek + JA4..."
docker run --rm -v "${REPO_ROOT}:/work" -w /work "${ZEEK_IMAGE}" \
    zeek -C -r "/work/captures/${RUN}/traffic.pcap" \
    LogAscii::use_json=T \
    "Log::default_logdir=/work/captures/${RUN}/logs" \
    packages

if [ ! -x "${REPO_ROOT}/bin/probe" ]; then
    (cd "${REPO_ROOT}" && make build)
fi

echo "Extracting FlowFeatures JSON..."
"${REPO_ROOT}/bin/probe" \
    -logs "${LOGS_DIR}" \
    -pcap "${CAP_DIR}/traffic.pcap" \
    -out "${CAP_DIR}/features.json"

echo "Done: captures/${RUN}/traffic.pcap and captures/${RUN}/features.json"
