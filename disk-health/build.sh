#!/usr/bin/env bash
# build.sh — 编译 disk_health 插件并落产物/清单（与 sysinfo_collector 同款布局）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_ROOT="${BIN_ROOT:-${BASE_DIR}/bin}"
BIN_NAME="disk_health"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

log "start build ${BIN_NAME}"
cd "${SCRIPT_DIR}"

mkdir -p "${BIN_ROOT}/plugin-conf"
rm -rf "${BIN_ROOT}/plugins/${BIN_NAME}"
mkdir -p "${BIN_ROOT}/plugins/${BIN_NAME}"

go mod tidy
if ! go build -ldflags="-s -w" -o "${BIN_ROOT}/plugins/${BIN_NAME}/${BIN_NAME}" .; then
    log "build failed"
    exit 1
fi

cp disk_health.yml "${BIN_ROOT}/plugin-conf/"

log "build success"
