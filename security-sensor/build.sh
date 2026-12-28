#! /bin/bash

SCRIPT_DIR=$(dirname $(readlink -f "$0"))
BASE_DIR=$(dirname $(dirname $(readlink -f "$0")))
BIN_ROOT="${BIN_ROOT:-${BASE_DIR}/bin}"

function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="security_sensor"

doLog "start build security-sensor"
cd ${SCRIPT_DIR}

if [ ! -d ${BIN_ROOT}/plugin-conf/ ]; then
    mkdir -p ${BIN_ROOT}/plugin-conf/
fi

mkdir -p ${BIN_ROOT}/plugins/${BIN_NAME}

GOWORK=off go mod tidy
GOWORK=off go build -ldflags="-s -w" -o ${BIN_ROOT}/plugins/${BIN_NAME}/${BIN_NAME} ./cmd/sensor
if [ $? -ne 0 ]; then
    doLog "build failed"
    exit 1
fi
cp security_sensor.conf.yml ${BIN_ROOT}/plugins/${BIN_NAME}/
cp security_sensor.yml ${BIN_ROOT}/plugin-conf/

doLog "build success"
