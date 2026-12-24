package config

import (
	"os"
	"testing"
)

// 随仓分发文件必须能被统一加载器解析（manage-plugins#6）：
//   - relay/app.conf.yml：独立节点配置形态（平铺，宽松解码的存量兼容路径）；
//   - relay/relay.yaml：agent 插件清单形态，relay: 子文档走严格键面判定。
//
// 配置与结构体漂移时该用例先红。
func TestShippedConfigs_Parse(t *testing.T) {
	rawFlat, err := os.ReadFile("../app.conf.yml")
	if err != nil {
		t.Fatal(err)
	}
	flat, err := Parse(rawFlat)
	if err != nil {
		t.Fatalf("shipped app.conf.yml (flat) must parse: %v", err)
	}
	if flat.NodeID != "/dc1/zone-b/relay-b" {
		t.Errorf("flat node_id = %q", flat.NodeID)
	}

	rawManifest, err := os.ReadFile("../relay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Parse(rawManifest)
	if err != nil {
		t.Fatalf("shipped relay.yaml (manifest relay: section) must parse under strict mode: %v", err)
	}
	if manifest.Enabled {
		t.Error("shipped relay.yaml must default to enabled=false (双层默认关)")
	}
}
