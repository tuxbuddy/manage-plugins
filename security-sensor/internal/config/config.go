// security-sensor 配置模型（双层门控内层 + 引擎参数）。
//
// 加载统一走 sdk/config（oekit core，manage-plugins#6）：${VAR} 展开 +
// 严格键面判定（拼错/已下线的键启动即报错）。清单形态（agent 插件清单
// <name>.yml 里 security_sensor: 段）由入口用 sdk/config.ExtractSection
// 摘取本段后严格解码；独立调试形态（conf.yml 全文即本段）直接严格解码。
package config

import (
	sdkconfig "github.com/tuxbuddy/manage-plugins/sdk/config"
)

// Config security-sensor 运行配置（清单 security_sensor: 段 / 独立 conf 全文）。
type Config struct {
	// Name 推送通道插件名（独立 conf 形态的推送标识；清单形态由清单
	// name 字段承载、此处缺省不写）。
	Name string `yaml:"name"`
	// Enabled 内层功能开关（**默认 false**）：关闭时不执行检测、不上报，
	// 零开销（双层门控内层；外层是清单 enable 字段，归 agent 消费）。
	Enabled bool `yaml:"enabled"`
	// Engine 显式指定引擎（缺省按 doctor 决策取最高可用档）：
	// falco | auditd | auto。指定引擎但 doctor 判不可用 → 结构化降级 + reason。
	Engine string `yaml:"engine"`
	// FalcoPath 显式 falco 二进制路径（缺省按 doctor：捆绑目录 → PATH）。
	FalcoPath string `yaml:"falco_path"`
	// FalcoRules falco 规则集文件（空 = falco 默认规则）。
	FalcoRules string `yaml:"falco_rules"`
	// AuditdKey auditctl -k 规则关键字（缺省 MANAGE_SENSOR）。
	AuditdKey string `yaml:"auditd_key"`
	// PollIntervalSec auditd 轮询间隔（秒；缺省 15，下限 5）。
	PollIntervalSec int `yaml:"poll_interval_sec"`
	// SeverityFloor 输出事件 severity 下限（低于该级的事件不落线；缺省 info 全量）。
	SeverityFloor string `yaml:"severity_floor"`
}

// Defaults 补齐缺省值（清单形态零值字段的安全默认）。
func (c *Config) ApplyDefaults() {
	if c.Engine == "" {
		c.Engine = "auto"
	}
	if c.AuditdKey == "" {
		c.AuditdKey = "MANAGE_SENSOR"
	}
	if c.PollIntervalSec <= 0 {
		c.PollIntervalSec = 15
	}
	if c.SeverityFloor == "" {
		c.SeverityFloor = "info"
	}
}

// LoadIndependent 独立调试形态：整文件即 security_sensor 段。
func LoadIndependent(path string) (*Config, error) {
	var cfg Config
	if err := sdkconfig.LoadFile(path, &cfg); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "security-sensor"
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

// LoadFromManifest 插件清单形态：只对摘出的 security_sensor: 子文档做
// 严格解码（清单其余键归 agent 消费，照 vuln-scanner 先例）。
func LoadFromManifest(raw []byte) (*Config, error) {
	var cfg Config
	section, found, err := sdkconfig.ExtractSection(raw, "security_sensor")
	if err != nil {
		return nil, err
	}
	if found {
		if err := sdkconfig.Unmarshal(section, &cfg); err != nil {
			return nil, err
		}
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

// UnmarshalShipped 测试辅助：独立形态严格解码（不改 cfg 的加载入口语义）。
func UnmarshalShipped(data []byte, cfg *Config) error {
	if err := sdkconfig.Unmarshal(data, cfg); err != nil {
		return err
	}
	cfg.ApplyDefaults()
	return nil
}
