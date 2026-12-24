package config

import (
	"os"
	"testing"
)

// 随仓分发的 vuln_scanner.conf.yml 必须能被统一加载器解析且严格键面判定
// 通过（manage-plugins#6）：配置与结构体漂移时该用例先红。
func TestShippedConf_StrictLoad(t *testing.T) {
	t.Setenv("MANAGE_PLUGIN_CONFIG", "")
	if err := os.Chdir(".."); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("shipped vuln_scanner.conf.yml must load: %v", err)
	}
	if cfg.Name != "vuln-scanner" {
		t.Errorf("name = %q, want vuln-scanner", cfg.Name)
	}
}
