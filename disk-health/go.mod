module github.com/tuxbuddy/manage-plugins/disk-health

go 1.27.0

require (
	github.com/tuxbuddy/manage-plugins/bpfevent v0.1.0
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	github.com/tuxbuddy/manage-plugins/sdk v0.1.0
	google.golang.org/protobuf v1.36.12
)

replace (
	github.com/tuxbuddy/manage-plugins/bpfevent => ../bpfevent
	github.com/tuxbuddy/manage-plugins/policy => ../policy
	github.com/tuxbuddy/manage-plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-plugins/sdk => ../sdk
)
