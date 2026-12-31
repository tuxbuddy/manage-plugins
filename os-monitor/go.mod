module github.com/tuxbuddy/manage-plugins/os-monitor

go 1.27.0

require (
	github.com/robfig/cron/v3 v3.0.1
	github.com/tuxbuddy/manage-plugins/bpfevent v0.1.0
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	github.com/tuxbuddy/manage-plugins/sdk v0.1.0
	golang.org/x/sys v0.51.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/oekit/core v0.25.6 // indirect
	github.com/oekit/logx v0.20.2 // indirect
	github.com/oekit/pkg v0.94.4 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace (
	github.com/tuxbuddy/manage-plugins/bpfevent => ../bpfevent
	github.com/tuxbuddy/manage-plugins/policy => ../policy
	github.com/tuxbuddy/manage-plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-plugins/sdk => ../sdk
)
