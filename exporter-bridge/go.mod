module github.com/tuxbuddy/manage-plugins/exporter-bridge

go 1.27.0

require (
	github.com/prometheus/client_model v0.6.3
	github.com/prometheus/common v0.74.0
	github.com/tuxbuddy/manage-plugins/protocol v0.1.0
	github.com/tuxbuddy/manage-plugins/sdk v0.1.0
)

require (
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/oekit/core v0.25.0 // indirect
	github.com/oekit/logx v0.19.0 // indirect
	github.com/oekit/pkg v0.88.0 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace (
	github.com/tuxbuddy/manage-plugins/bpfevent => ../bpfevent
	github.com/tuxbuddy/manage-plugins/policy => ../policy
	github.com/tuxbuddy/manage-plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-plugins/sdk => ../sdk
)
