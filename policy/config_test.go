package policy

import (
	"strings"
	"testing"
)

// 兼容例外锚定（manage-plugins#12）：未知键忽略（lenient）+ ${VAR} 展开。
// 本入口是 fail-closed 安全面——转严格会让带站点自定义键的存量策略文件
// 解析失败，按调用方语义直接锁死节点全部命令执行，故 lenient 在此显式保留。
func TestParseYAML_LenientUnknownKeysAndEnvExpansion(t *testing.T) {
	t.Setenv("POLICY_DENY", "mkfs")
	data := []byte(`policy:
  enable: true
  deny_commands:
    - ${POLICY_DENY}
  site_custom_annotation: legacy-key-stays-ignored
  max_timeout_sec: 300
version: v7
`)
	cfg, err := ParseYAML(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cfg.Enable || cfg.MaxTimeoutSec != 300 {
		t.Errorf("cfg=%+v", cfg)
	}
	if len(cfg.DenyCommands) != 1 || cfg.DenyCommands[0] != "mkfs" {
		t.Errorf("deny_commands=%v（${VAR} 未展开）", cfg.DenyCommands)
	}
}

// 语法损坏仍返回 "parse config: " 前缀（fail-closed 调用方契约不变）。
func TestParseYAML_SyntaxErrorPrefix(t *testing.T) {
	_, err := ParseYAML([]byte("policy: [broken"))
	if err == nil {
		t.Fatal("语法损坏应报错")
	}
	if !strings.Contains(err.Error(), "parse config: ") {
		t.Errorf("错误前缀缺失: %v", err)
	}
}
