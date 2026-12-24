module github.com/tuxbuddy/manage-plugins/kernel-monitor

go 1.27.0

require (
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	github.com/tuxbuddy/manage-plugins/sdk v0.1.0
	golang.org/x/sys v0.51.0
	gopkg.in/yaml.v3 v3.0.1
)

require google.golang.org/protobuf v1.36.12 // indirect

replace (
	github.com/tuxbuddy/manage-plugins/bpfevent => ../bpfevent
	github.com/tuxbuddy/manage-plugins/policy => ../policy
	github.com/tuxbuddy/manage-plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-plugins/sdk => ../sdk
)
