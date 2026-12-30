// Package policy 实现节点本地策略引擎（manage-agent#29）及对它的共享契约。
//
// 本包同时被两类调用方使用：
//   - manage-agent（宿主）：在控制面下发的「会动本机」动作执行前裁决；
//   - 插件进程（如 ebpf-sensor 的 -policy-file 本地闸门）：在插件自身启动
//     探针/执行动作前，用同一套语义读取节点策略文件并裁决。
//
// 策略的单一事实源放在本包：Config 结构体（一份 YAML 配置模型）+ Engine
// （裁决语义）都在这里，宿主与插件不各自复制实现。
package policy

import (
	"fmt"

	ekitconfig "github.com/oekit/core/config"
)

// Config 是节点本地策略（manage-agent#29）。
//
// 控制面下发的命令 / 运维动作在执行前先经本地策略裁决：不满足即拒绝并回执
// DENIED_BY_LOCAL_POLICY，控制面据此区分「节点拒了」与「执行失败」。
// 本地策略优先级高于控制面意志——控制面可以收紧，但不能放宽这里的限制。
//
// enable=false 时策略完全不参与裁决（历史行为）；enable=true 但配置本身
// 非法（通配符语法错误、相对路径、负数超时等）时 fail closed：一律拒绝，
// 并把原因写进日志与回执。
type Config struct {
	// Enable 策略总开关。默认 false = 历史行为（不裁决）。
	Enable bool `yaml:"enable" json:"enable"`
	// Version 策略版本号，仅用于观测（心跳/日志可带出），不参与裁决。
	Version string `yaml:"version" json:"version,omitempty"`
	// DenyCommands 命令黑名单。命中任意一条即拒绝。匹配规则：
	//   - 含 glob 元字符（* ? [）时按整条命令行做 glob 匹配（path.Match）；
	//   - 纯文本时按前缀匹配（如 "mkfs" 拒绝 "mkfs.ext4 /dev/sda"）。
	DenyCommands []string `yaml:"deny_commands" json:"deny_commands,omitempty"`
	// AllowCommands 命令白名单。非空时，未命中白名单的命令一律拒绝
	// （黑名单仍然优先于白名单）。空 = 不启用白名单语义。
	AllowCommands []string `yaml:"allow_commands" json:"allow_commands,omitempty"`
	// DenyActions 运维动作黑名单（按动作名精确匹配，如 upgrade / restart /
	// package_install / config_push / config_fetch / file_pull / run_artifact /
	// plugin_action，以及 HTTP 命令通道的 command）。
	DenyActions []string `yaml:"deny_actions" json:"deny_actions,omitempty"`
	// MaxTimeoutSec 单次执行的超时上限（秒）。控制面请求的 timeout 超过该值
	// 即拒绝；0 = 不限制。
	MaxTimeoutSec int `yaml:"max_timeout_sec" json:"max_timeout_sec,omitempty"`
	// RestrictPaths 文件写入允许的绝对路径前缀白名单。非空时，落盘类动作
	// （config_push 的 files）必须落在其中某个前缀之下。空 = 不限制写入范围。
	RestrictPaths []string `yaml:"restrict_paths" json:"restrict_paths,omitempty"`
	// DenyPaths 禁止读写的绝对路径前缀黑名单（对写与读同时生效，且优先于
	// RestrictPaths）。用于保护 /etc/shadow、私钥等敏感路径。
	DenyPaths []string `yaml:"deny_paths" json:"deny_paths,omitempty"`
}

// ParseYAML 从一份「manage-agent 配置形态」的 YAML 文档中解析 policy 块。
//
// 与宿主 config.Parse 对 policy 块的解码口径一致（顶层 policy: 映射）；
// 插件（如 ebpf-sensor -policy-file）用它读取节点策略文件，不需要引入
// 宿主整份配置模型。
//
// 统一走 oekit core config（manage-plugins#12）：${VAR}/${VAR:default} 展开
// 与统一错误面，和 sdk/config 的其余配置入口同源。**刻意不启用严格键面**：
// 未知字段忽略是本入口的历史兼容语义（存量节点策略文件可能带站点自定义
// 键；本包是 fail-closed 安全面——转严格会让带旧键的策略文件解析失败，
// 按 fail-closed 语义直接锁死该节点全部命令执行）。兼容例外在此显式声明，
// 由 ParseYAML 兼容测试锚定。语法损坏返回带 "parse config: " 前缀的错误，
// 调用方按 fail-closed 语义处理。
func ParseYAML(data []byte) (Config, error) {
	var doc struct {
		Policy Config `yaml:"policy"`
	}
	if err := ekitconfig.Unmarshal(data, &doc); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	return doc.Policy, nil
}
