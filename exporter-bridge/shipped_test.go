package main

import (
	"testing"

	"github.com/tuxbuddy/manage-plugins/exporter-bridge/bridge"
)

// 随仓分发的主配置与实例目录必须能通过统一加载器的严格键面判定
// （manage-plugins#6）：配置与结构体漂移时该用例先红。
func TestShippedConfigs_StrictLoad(t *testing.T) {
	cfg, err := bridge.Load("app.conf.yml", "conf")
	if err != nil {
		t.Fatalf("shipped app.conf.yml + conf/ must load under strict mode: %v", err)
	}
	if len(cfg.Exporters) == 0 {
		t.Error("shipped conf/ should yield at least one exporter instance")
	}
}
