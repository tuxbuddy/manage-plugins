#! /bin/bash

SCRIPT_DIR=$(dirname $(readlink -f "$0"))
BASE_DIR=$(dirname $(dirname $(readlink -f "$0")))
BIN_ROOT="${BIN_ROOT:-${BASE_DIR}/bin}"

function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="vuln_scanner"

doLog "start build vuln-scanner"
cd ${SCRIPT_DIR}

if [ ! -d ${BIN_ROOT}/plugin-conf/ ]; then
    mkdir -p ${BIN_ROOT}/plugin-conf/
fi

# 注意：不清空插件目录——trivy 二进制（scripts/fetch-trivy.sh 落位）与
# 漏洞库缓存在同目录，重建只覆盖 vuln_scanner 本体。
mkdir -p ${BIN_ROOT}/plugins/${BIN_NAME}

GOWORK=off go mod tidy
GOWORK=off go build -ldflags="-s -w" -o ${BIN_ROOT}/plugins/${BIN_NAME}/${BIN_NAME} .
if [ $? -ne 0 ]; then
    doLog "build failed"
    exit 1
fi
cp vuln_scanner.conf.yml ${BIN_ROOT}/plugins/${BIN_NAME}/
cp vuln_scanner.yml ${BIN_ROOT}/plugin-conf/

doLog "build success"
