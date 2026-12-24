module github.com/tuxbuddy/manage-plugins/sdk

go 1.27.0

require (
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	google.golang.org/protobuf v1.36.12
)

replace github.com/tuxbuddy/manage-plugins/protocol => ../protocol
