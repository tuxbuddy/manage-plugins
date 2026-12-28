// Command sensor 是 security-sensor 插件的入口：
//
//	-doctor（默认）：内核/引擎能力实测，输出结构化 JSON 报告
//	（tier A falco / tier B auditd / tier C 显式降级 + reason——实测不猜）；
//	-daemon：常驻检测循环（doctor → 引擎启停 → security-event/v1 JSON Lines）。
//
// stdout 是唯一事件通道（agent 插件数据管道按行消费上送 data_type=46）；
// stderr 是本地诊断通道（与事件契约互不干扰，照 ebpf-sensor 分离口径）。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/capability"
	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/config"
	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/engine"
)

const pluginVersion = "v1.0.0"

func main() {
	doctor := flag.Bool("doctor", false, "探测内核/引擎能力并输出结构化 JSON 报告（tier 决策 + reason）")
	daemon := flag.Bool("daemon", false, "常驻检测循环（doctor → 引擎启停 → security-event/v1 事件流）")
	configPath := flag.String("config", "", "配置路径（缺省按 RELAY_CONFIG 同源口径：MANAGE_PLUGIN_CONFIG → security_sensor.conf.yml；清单形态自动识别）")
	flag.Parse()

	// 独立调试形态缺省文件；agent 清单形态由 MANAGE_PLUGIN_CONFIG 指向清单，
	// config.LoadFromManifest 对 security_sensor: 段严格解码。
	path := *configPath
	if path == "" {
		if p := os.Getenv("MANAGE_PLUGIN_CONFIG"); p != "" {
			path = p
		} else {
			path = "security_sensor.conf.yml"
		}
	}

	// doctor 模式不依赖配置（纯能力探测，可在任意目录执行）。
	if *doctor || (!*daemon && *configPath == "" && os.Getenv("MANAGE_PLUGIN_CONFIG") == "") {
		runDoctor()
		return
	}

	cfg, err := loadConfigAny(path)
	if err != nil {
		fatal("load config", err)
	}
	runDaemon(cfg)
}

// loadConfigAny 按文件内容形态自动识别：含顶层 security_sensor: 键走清单
// 形态（对段严格解码），否则按独立调试形态严格解码全文。
func loadConfigAny(path string) (*config.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if looksLikeManifest(raw) {
		return config.LoadFromManifest(raw)
	}
	return config.LoadIndependent(path)
}

func looksLikeManifest(raw []byte) bool {
	return len(raw) > 0 && containsTopLevelKey(raw, "security_sensor")
}

// containsTopLevelKey 粗判文档顶层是否有某键（缩进为 0 的 "key:"）。
func containsTopLevelKey(raw []byte, key string) bool {
	prefix := key + ":"
	for _, line := range splitLines(raw) {
		if !hasIndent(line) && hasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func splitLines(raw []byte) []string {
	var out []string
	start := 0
	for i, b := range raw {
		if b == '\n' {
			out = append(out, string(raw[start:i]))
			start = i + 1
		}
	}
	out = append(out, string(raw[start:]))
	return out
}

func hasIndent(s string) bool {
	return len(s) > 0 && (s[0] == ' ' || s[0] == '\t')
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// runDoctor 输出能力探测报告（tier 决策 + 实测事实）。
func runDoctor() {
	probe := capability.NewProbe()
	caps := probe.Detect()
	decision := capability.Decide(caps)
	rep := capability.Report{
		Plugin:            "security-sensor",
		Version:           pluginVersion,
		Supported:         decision.Tier != capability.TierNone,
		Decision:          decision,
		Caps:              caps,
		FalcoDirsSearched: probe.FalcoDirs,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(os.Stderr, "encode doctor report: %v\n", err)
		os.Exit(1)
	}
	// 内核/引擎不支持属预期环境状态（supported=false），不以非零码退出
	//（照 ebpf-sensor doctor 口径：结构化报告就是结果，退出码表执行成败）。
}

// runDaemon 常驻检测循环：doctor → 引擎选择 → 采集 → severity_floor 过滤
// → security-event/v1 JSON Lines 输出。SIGTERM/SIGINT 优雅停止。
func runDaemon(cfg *config.Config) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	probe := capability.NewProbe()
	probe.FalcoBinary = cfg.FalcoPath
	run(ctx, cfg, probe.Detect, collectorFor, os.Stdout, os.Stderr, 10*time.Minute)
}

type factory func(*config.Config, capability.Caps, string) engine.Collector

func collectorFor(cfg *config.Config, caps capability.Caps, tier string) engine.Collector {
	switch tier {
	case capability.TierFalco:
		return engine.NewFalco(engine.FalcoConfig{
			Binary: caps.FalcoPath, Rules: cfg.FalcoRules, Stderr: os.Stderr,
		})
	case capability.TierAuditd:
		return engine.NewAuditd(engine.AuditdConfig{
			AusearchPath: caps.AusearchFound, Key: cfg.AuditdKey,
			Interval: secondsToDuration(cfg.PollIntervalSec), Stderr: os.Stderr,
		})
	default:
		return nil
	}
}

// The explicit choice can narrow the detected capability but must never override it.
func run(ctx context.Context, cfg *config.Config, detect func() capability.Caps, makeCollector factory,
	out, diag io.Writer, retry time.Duration) {
	if !cfg.Enabled {
		fmt.Fprintln(diag, "security_sensor.enabled=false：内层开关关闭，空转驻留（零检测零上报）")
		<-ctx.Done()
		return
	}
	for ctx.Err() == nil {
		caps := detect()
		decision := capability.Decide(caps)
		fmt.Fprintf(diag, "doctor: tier=%s reason=%s\n", decision.Tier, decision.Reason)
		switch {
		case ctx.Err() != nil:
			return
		case decision.Tier == capability.TierNone:
			fmt.Fprintln(diag, "无可用引擎，等待复测")
		case cfg.Engine != "auto" && cfg.Engine != decision.Tier:
			fmt.Fprintf(diag, "指定引擎 %q 与可用能力不符，停止采集并等待复测\n", cfg.Engine)
		default:
			c := makeCollector(cfg, caps, decision.Tier)
			if err := c.Start(ctx); err != nil {
				fmt.Fprintf(diag, "engine start failed: %v\n", err)
			} else {
				fmt.Fprintf(diag, "engine %s started\n", decision.Tier)
				forward(ctx, c, severityFloor(cfg.SeverityFloor), out, diag)
			}
			c.Stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}

// EOF is not an event. Drain buffered events even when the error stream closes first.
func forward(ctx context.Context, c engine.Collector, floor severityFloor, out, diag io.Writer) {
	events, errs := c.Events(), c.Errors()
	enc := json.NewEncoder(out)
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			fmt.Fprintf(diag, "engine error: %v\n", err)
		case ev, ok := <-events:
			if !ok || ctx.Err() != nil {
				return
			}
			if err := ev.Validate(); err != nil {
				fmt.Fprintln(diag, "invalid event dropped")
				continue
			}
			if !floor.includes(ev.Severity) {
				continue
			}
			if err := enc.Encode(ev); err != nil {
				fmt.Fprintf(diag, "encode event: %v\n", err)
				return
			}
		}
	}
}

// ---- 辅助 ----

func secondsToDuration(sec int) time.Duration {
	return time.Duration(sec) * time.Second
}

// severityFloor 是输出事件的 severity 下限过滤（info=全量）。
type severityFloor string

func (f severityFloor) includes(sev string) bool {
	order := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	fv, ok := order[string(f)]
	if !ok {
		return true // 未配置/拼错：不裁剪（fail-open，照过滤惯例打日志）
	}
	sv, ok := order[sev]
	if !ok {
		return true // 未知 severity 不过滤
	}
	return sv >= fv
}

// fatal 统一错误出口（stderr + 非零退出）。
func fatal(what string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", what, err)
	os.Exit(1)
}
