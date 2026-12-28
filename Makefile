SHELL := /bin/bash

PLUGINS := os-monitor sysinfo-collector kernel-monitor kmsg-monitor exporter-bridge relay vuln-scanner baseline-scanner disk-health ebpf-sensor security-sensor
SHARED  := protocol sdk bpfevent policy
MODULES := $(SHARED) sample $(PLUGINS)

GOOS ?= linux
GOARCH ?= $(shell go env GOARCH)
CGO_ENABLED ?= 0
BIN_ROOT ?= $(abspath bin)
export GOOS GOARCH CGO_ENABLED

.PHONY: build test vet tidy clean

build:
	@mkdir -p $(BIN_ROOT)/plugins $(BIN_ROOT)/plugin-conf
	@for p in $(PLUGINS); do \
		echo "==> build $$p"; \
		BIN_ROOT="$(BIN_ROOT)" GOOS="$(GOOS)" GOARCH="$(GOARCH)" bash ./$$p/build.sh || exit 1; \
	done

test:
	@for m in $(MODULES); do \
		echo "==> test $$m"; \
		( cd $$m && go test ./... -count=1 ) || exit 1; \
	done

vet:
	@for m in $(MODULES); do \
		echo "==> vet $$m"; \
		( cd $$m && go vet ./... ) || exit 1; \
	done

tidy:
	@for m in $(MODULES); do \
		echo "==> tidy $$m"; \
		( cd $$m && go mod tidy ) || exit 1; \
	done

clean:
	rm -rf $(BIN_ROOT)
