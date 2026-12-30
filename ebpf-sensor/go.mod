module github.com/tuxbuddy/manage-plugins/ebpf-sensor

go 1.27.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/tuxbuddy/manage-plugins/bpfevent v0.1.0
	github.com/tuxbuddy/manage-plugins/policy v0.1.0
	github.com/tuxbuddy/manage-plugins/sdk v0.1.0
	golang.org/x/sys v0.51.0
	google.golang.org/grpc v1.86.0
	gopkg.in/yaml.v3 v3.0.1
	k8s.io/cri-api v0.38.0
)

require (
	github.com/oekit/core v0.25.0 // indirect
	github.com/oekit/logx v0.19.0 // indirect
	github.com/oekit/pkg v0.88.0 // indirect
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261214173527-5f09e1c32006 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/tuxbuddy/manage-plugins/bpfevent => ../bpfevent
	github.com/tuxbuddy/manage-plugins/policy => ../policy
	github.com/tuxbuddy/manage-plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-plugins/sdk => ../sdk
)
