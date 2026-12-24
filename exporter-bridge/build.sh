#! /bin/bash

SCRIPT_DIR=$(dirname $(readlink -f "$0"))
BASE_DIR=$(dirname $(dirname $(readlink -f "$0")))
BIN_ROOT="${BIN_ROOT:-${BASE_DIR}/bin}"

function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="exporter_bridge"

doLog "start build exporter-bridge"
cd ${SCRIPT_DIR}

if [ ! -d ${BIN_ROOT}/plugin-conf/ ]; then
    mkdir -p ${BIN_ROOT}/plugin-conf/
fi

if [ -d ${BIN_ROOT}/plugins/${BIN_NAME} ]; then
    rm -rf ${BIN_ROOT}/plugins/${BIN_NAME}
fi

mkdir -p ${BIN_ROOT}/plugins/${BIN_NAME}/conf

go mod tidy
go build -ldflags="-s -w" -o ${BIN_ROOT}/plugins/${BIN_NAME}/${BIN_NAME} .
if [ $? -ne 0 ]; then
    doLog "build failed"
    exit 1
fi
cp app.conf.yml ${BIN_ROOT}/plugins/${BIN_NAME}/
cp conf/*.yml ${BIN_ROOT}/plugins/${BIN_NAME}/conf/
cp exporter_bridge.yml ${BIN_ROOT}/plugin-conf/

doLog "build success"
