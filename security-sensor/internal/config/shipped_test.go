package config

import (
	"os"
	"testing"
)

// 随仓分发的独立调试配置必须能被统一加载器严格解码通过
// （manage-plugins#6 口径）：配置与结构体漂移时该用例先红。
func TestShippedConf_StrictLoad(t *testing.T) {
	raw, err := os.ReadFile("../../security_sensor.conf.yml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := UnmarshalShipped(raw, &cfg); err != nil {
		t.Fatalf("shipped config must load under strict mode: %v", err)
	}
	if cfg.Enabled {
		t.Error("shipped 配置必须默认关（双层门控内层 enabled=false）")
	}
}
