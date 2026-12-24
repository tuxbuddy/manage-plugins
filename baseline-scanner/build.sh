#! /bin/bash

SCRIPT_DIR=$(dirname $(readlink -f "$0"))
BASE_DIR=$(dirname $(dirname $(readlink -f "$0")))
BIN_ROOT="${BIN_ROOT:-${BASE_DIR}/bin}"

function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="baseline_scanner"

doLog "start build baseline-scanner"
cd ${SCRIPT_DIR}

if [ ! -d ${BIN_ROOT}/plugin-conf/ ]; then
    mkdir -p ${BIN_ROOT}/plugin-conf/
fi

# 注意：不清空插件目录——Lynis 捆绑（scripts/fetch-lynis.sh 落位到
# lynis/ 子目录）与扫描产物缓存在同目录，重建只覆盖 baseline_scanner 本体。
mkdir -p ${BIN_ROOT}/plugins/${BIN_NAME}

GOWORK=off go mod tidy
GOWORK=off go build -ldflags="-s -w" -o ${BIN_ROOT}/plugins/${BIN_NAME}/${BIN_NAME} .
if [ $? -ne 0 ]; then
    doLog "build failed"
    exit 1
fi
cp baseline_scanner.conf.yml ${BIN_ROOT}/plugins/${BIN_NAME}/
cp baseline_scanner.yml ${BIN_ROOT}/plugin-conf/

doLog "build success"
