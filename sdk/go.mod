module github.com/tuxbuddy/manage-plugins/sdk

go 1.27.0

require (
	github.com/oekit/core v0.25.6
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/oekit/logx v0.20.2 // indirect
	github.com/oekit/pkg v0.94.4 // indirect
)

replace github.com/tuxbuddy/manage-plugins/protocol => ../protocol
