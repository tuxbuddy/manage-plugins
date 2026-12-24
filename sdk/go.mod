module github.com/tuxbuddy/manage-plugins/sdk

go 1.27.0

require (
	github.com/oekit/core v0.25.0
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/oekit/logx v0.19.0 // indirect
	github.com/oekit/pkg v0.88.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/tuxbuddy/manage-plugins/protocol => ../protocol
