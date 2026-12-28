// Package capability 实现 security-sensor 的内核/引擎能力实测（doctor 核心）。
//
// 原则（照 ebpf-sensor：**实测不猜**）：tier 决策只依据本机实测事实——
// uname 内核版本、BTF 是否存在、falco 二进制可寻、auditd 组件是否在位。
// 绝不用发行版名/包管理器历史推断。
//
// 三档口径（TuxBuddy#35 二期，D2/D3 已拍板）：
//
//	tier A（falco）：kernel ≥ 5.8 且有 BTF，且 falco 二进制可寻；
//	tier B（auditd）：kernel ≥ 4.18，auditd 组件在位（auditctl+ausearch）；
//	tier C（不支持）：kernel < 4.18，显式降级 + reason（D3：不承诺运行时检测）。
//
// 全部探测点通过 Probe 环境注入（文件系统/命令查找均可测），决策函数是纯函数，
// 决策矩阵单测全量覆盖。
package capability

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Tier 引擎档位（上报与配置共用的口径串）。
const (
	TierFalco  = "falco"  // tier A：Falco modern eBPF
	TierAuditd = "auditd" // tier B：auditd 规则面
	TierNone   = "none"   // tier C：不支持运行时检测
)

// Probe 是能力探测的环境抽象：默认实现打真机，测试注入合成事实。
type Probe struct {
	// Uname 返回内核 release（如 "5.14.0-70.el9.aarch64"）。
	Uname func() (string, error)
	// Stat 检查路径存在（BTF 文件 / 二进制路径）。
	Stat func(path string) error
	// LookPath 在 PATH 中查找可执行文件。
	LookPath func(name string) (string, error)
	// HostPIDRunning 报告宿主是否有名为 name 的进程在跑（auditd 常驻检查）。
	HostPIDRunning func(name string) bool
	// FalcoDirs 是 falco 二进制的额外搜索目录（捆绑落位目录优先于 PATH）。
	FalcoDirs []string
}

// NewProbe 返回打真机的默认探测实现。
func NewProbe() *Probe {
	return &Probe{
		Uname:    unameRelease,
		Stat:     func(path string) error { _, err := os.Stat(path); return err },
		LookPath: lookPath,
		HostPIDRunning: func(name string) bool {
			entries, err := os.ReadDir("/proc")
			if err != nil {
				return false
			}
			for _, e := range entries {
				if !e.IsDir() || !isPID(e.Name()) {
					continue
				}
				b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
				if err == nil && strings.TrimSpace(string(b)) == name {
					return true
				}
			}
			return false
		},
		FalcoDirs: []string{"/opt/manage-agent/plugins/security_sensor"},
	}
}

func unameRelease() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func lookPath(name string) (string, error) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func isPID(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Caps 实测能力事实（doctor 的中间产物，决策输入）。
type Caps struct {
	KernelRelease string `json:"kernel_release"` // uname release 原文
	Kernel        [3]int `json:"kernel"`         // 解析后的 major.minor.patch（解析失败全 0）
	KernelParsed  bool   `json:"kernel_parsed"`
	BTFPresent    bool   `json:"btf_present"`    // /sys/kernel/btf/v1 存在
	FalcoPath     string `json:"falco_path"`     // 可寻的 falco 二进制（空 = 未寻到）
	AuditctlFound string `json:"auditctl_found"` // auditctl 路径（空 = 未寻到）
	AusearchFound string `json:"ausearch_found"` // ausearch 路径（空 = 未寻到）
	AuditdRunning bool   `json:"auditd_running"` // 宿主存在 auditd 常驻进程
}

// Decision 是 tier 决策结果（doctor 报告的决策字段）。
type Decision struct {
	Tier   string `json:"tier"`   // TierFalco / TierAuditd / TierNone
	Engine string `json:"engine"` // 实际执行引擎（与 Tier 同名；预留后续一档多引擎）
	Reason string `json:"reason"` // 人可读判定依据（上报台账；缺失项写明缺什么）
}

// Detect 实测本机能力事实。
func (p *Probe) Detect() Caps {
	var c Caps
	if rel, err := p.Uname(); err == nil {
		c.KernelRelease = rel
		c.Kernel, c.KernelParsed = parseKernel(rel)
	}
	const btfPath = "/sys/kernel/btf/v1"
	c.BTFPresent = p.Stat(btfPath) == nil
	if pth, err := p.findFalco(); err == nil {
		c.FalcoPath = pth
	}
	if pth, err := p.LookPath("auditctl"); err == nil {
		c.AuditctlFound = pth
	}
	if pth, err := p.LookPath("ausearch"); err == nil {
		c.AusearchFound = pth
	}
	if p.HostPIDRunning != nil {
		c.AuditdRunning = p.HostPIDRunning("auditd")
	}
	return c
}

// findFalco 按顺序找 falco：捆绑目录 → PATH。
func (p *Probe) findFalco() (string, error) {
	for _, dir := range p.FalcoDirs {
		cand := filepath.Join(dir, "falco")
		if p.Stat(cand) == nil {
			return cand, nil
		}
	}
	return p.LookPath("falco")
}

// parseKernel 解析 "5.14.0-70.el9" → ([5,14,0], true)。失败返回 (零值, false)。
func parseKernel(release string) ([3]int, bool) {
	var out [3]int
	// 去掉发行版后缀（-xxx / +xxx）。
	main := release
	if i := strings.IndexAny(main, "-+"); i >= 0 {
		main = main[:i]
	}
	parts := strings.Split(main, ".")
	ok := len(parts) >= 2
	for i := 0; i < len(parts) && i < 3; i++ {
		v, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, false
		}
		out[i] = v
	}
	return out, ok
}

// Decide 由实测事实做三档决策（纯函数；全矩阵单测锚定）。
// 覆盖语义：优先给"能用的最高档"，缺失项写进 Reason。
func Decide(c Caps) Decision {
	if !c.KernelParsed {
		return Decision{Tier: TierNone, Engine: TierNone,
			Reason: "内核版本无法解析（uname release=" + c.KernelRelease + "）"}
	}
	maj, min := c.Kernel[0], c.Kernel[1]

	switch {
	case maj > 5 || (maj == 5 && min >= 8):
		// tier A 候选：需要 BTF + falco 二进制。
		missing := []string{}
		if !c.BTFPresent {
			missing = append(missing, "BTF（/sys/kernel/btf/v1 不存在）")
		}
		if c.FalcoPath == "" {
			missing = append(missing, "falco 二进制（捆绑目录与 PATH 均未寻到，可安装后重测）")
		}
		if len(missing) == 0 {
			return Decision{Tier: TierFalco, Engine: TierFalco,
				Reason: "kernel " + c.KernelRelease + " ≥ 5.8 且有 BTF，falco=" + c.FalcoPath}
		}
		return Decision{Tier: TierNone, Engine: TierNone,
			Reason: "kernel ≥5.8 但 tier A 前提缺失：" + strings.Join(missing, "；")}

	case maj == 4 && min >= 18, maj == 5 && min < 8:
		// tier B：RHEL8 系 auditd 规则面（D2：不提供 classic driver）。
		missing := []string{}
		if c.AuditctlFound == "" {
			missing = append(missing, "auditctl 不在 PATH")
		}
		if c.AusearchFound == "" {
			missing = append(missing, "ausearch 不在 PATH")
		}
		if !c.AuditdRunning {
			missing = append(missing, "auditd 守护进程未运行")
		}
		if len(missing) == 0 {
			return Decision{Tier: TierAuditd, Engine: TierAuditd,
				Reason: "kernel " + c.KernelRelease + " ∈ [4.18,5.8)，auditd 组件在位"}
		}
		return Decision{Tier: TierNone, Engine: TierNone,
			Reason: "kernel ∈ [4.18,5.8) 但 auditd 前提缺失：" + strings.Join(missing, "；")}

	default:
		return Decision{Tier: TierNone, Engine: TierNone,
			Reason: fmt.Sprintf("kernel %s < 4.18：不承诺运行时检测（D3 显式降级），建议仅用基线扫描", c.KernelRelease)}
	}
}

// Report 是 doctor 输出的完整结构化报告。
type Report struct {
	Plugin            string   `json:"plugin"`
	Version           string   `json:"version"`
	Supported         bool     `json:"supported"`
	Decision          Decision `json:"decision"`
	Caps              Caps     `json:"caps"`
	FalcoDirsSearched []string `json:"falco_dirs_searched"`
}
