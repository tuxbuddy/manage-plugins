package config

import (
	"os"
	"strings"
	"testing"
)

// 清单形态：security_sensor: 段严格解码（未知键拒绝）；清单键不越界。
func TestLoadFromManifest_StrictSection(t *testing.T) {
	manifest := []byte(`name: security-sensor
version: v1.0.0
mode: daemon
exec_path: /opt/manage-agent/plugins/security_sensor/security_sensor
enable: false
security_sensor:
  enabled: false
  engine: auto
  auditd_key: MANAGE_SENSOR
`)
	cfg, err := LoadFromManifest(manifest)
	if err != nil {
		t.Fatalf("合法清单解析失败: %v", err)
	}
	if cfg.Enabled || cfg.Engine != "auto" || cfg.AuditdKey != "MANAGE_SENSOR" {
		t.Errorf("cfg=%+v", cfg)
	}

	// 段内未知键 → 严格拒绝（fail-fast 口径）。
	bad := append([]byte(nil), manifest...)
	bad = append(bad, []byte("  bogus_key: 1\n")...)
	if _, err := LoadFromManifest(bad); err == nil {
		t.Fatal("段内未知键应严格拒绝")
	}
}

// 独立调试形态：全文严格解码 + 缺省值（经临时文件）。
func TestLoadIndependent_Strict(t *testing.T) {
	dir := t.TempDir()
	okPath := dir + "/ok.yml"
	if err := os.WriteFile(okPath, []byte("enabled: false\nengine: falco\npoll_interval_sec: 30\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadIndependent(okPath)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Engine != "falco" || cfg.PollIntervalSec != 30 {
		t.Errorf("cfg=%+v", cfg)
	}

	badPath := dir + "/bad.yml"
	if err := os.WriteFile(badPath, []byte("bogus: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = LoadIndependent(badPath)
	if err == nil {
		t.Fatal("未知键应严格拒绝")
	}
	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("错误应点名未知键: %v", err)
	}
}

// 缺省值：interval 下限与 severity_floor。
func TestApplyDefaults(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/d.yml"
	if err := os.WriteFile(p, []byte("enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadIndependent(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Engine != "auto" || cfg.AuditdKey != "MANAGE_SENSOR" || cfg.PollIntervalSec != 15 || cfg.SeverityFloor != "info" {
		t.Errorf("缺省值不符: %+v", cfg)
	}
}
