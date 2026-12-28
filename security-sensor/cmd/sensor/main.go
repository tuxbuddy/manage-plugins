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
	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
	if !cfg.Enabled {
		// 双层门控内层关闭：空转驻留（清单 run_on_boot=true 拉起后等待信号），
		// 零采集零外呼——照 relay 关闭态「不监听不拨号」的空转口径。
		logf("security_sensor.enabled=false：内层开关关闭，空转驻留（零检测零上报）")
		waitSignal()
		return
	}

	probe := capability.NewProbe()
	caps := probe.Detect()
	decision := capability.Decide(caps)
	logf("doctor: tier=%s reason=%s", decision.Tier, decision.Reason)

	engineName := cfg.Engine
	if engineName == "auto" {
		engineName = decision.Tier
	}
	if engineName != decision.Tier && decision.Tier == capability.TierNone {
		// 显式指定引擎但 doctor 判不可用：结构化降级，不静默。
		logf("指定引擎 %s 但 doctor 降级：%s", cfg.Engine, decision.Reason)
	}
	switch engineName {
	case capability.TierFalco, capability.TierAuditd:
		// 可用档位，继续。
	case capability.TierNone:
		// tier C / 前提缺失：空转驻留 + 周期性 doctor 重测（引擎后装场景
		// 下安装 falco 后无需重启插件即可恢复）。
		logf("无可用引擎：空转驻留，等待引擎就绪后自动重测（周期 10min）")
		runIdleLoop(probe, cfg, logf)
		return
	}

	var collector engine.Collector
	switch engineName {
	case capability.TierFalco:
		bin := cfg.FalcoPath
		if bin == "" {
			bin = caps.FalcoPath
		}
		collector = engine.NewFalco(engine.FalcoConfig{
			Binary: bin, Rules: cfg.FalcoRules, Stderr: os.Stderr,
		})
	case capability.TierAuditd:
		collector = engine.NewAuditd(engine.AuditdConfig{
			AusearchPath: caps.AusearchFound, Key: cfg.AuditdKey,
			Interval: secondsToDuration(cfg.PollIntervalSec), Stderr: os.Stderr,
		})
	}

	ctx, stop := signalContext()
	defer stop()
	if err := collector.Start(ctx); err != nil {
		logf("engine start failed: %v（降级为空转驻留）", err)
		runIdleLoop(probe, cfg, logf)
		return
	}
	logf("engine %s started", engineName)

	enc := json.NewEncoder(os.Stdout)
	floor := severityFloor(cfg.SeverityFloor)
	for {
		select {
		case <-ctx.Done():
			collector.Stop()
			return
		case err := <-collector.Errors():
			logf("engine error: %v", err)
		case ev := <-collector.Events():
			if !floor.includes(ev.Severity) {
				continue
			}
			if err := enc.Encode(ev); err != nil {
				logf("encode event: %v", err)
			}
		}
	}
}

// runIdleLoop 无可用引擎时空转：周期重测 doctor，引擎就绪即退出循环
// （由调用方重新进入引擎选择——进程不重启即可恢复，对照 #109 的
// run_on_boot 时序教训：恢复路径必须不依赖 agent 重启插件）。
func runIdleLoop(probe *capability.Probe, cfg *config.Config, logf func(string, ...any)) {
	tick := 0
	for {
		waitSignalTimeout(10 * time.Minute)
		tick++
		probe := capability.NewProbe()
		d := capability.Decide(probe.Detect())
		if d.Tier != capability.TierNone {
			logf("引擎就绪（第 %d 次重测）：%s", tick, d.Reason)
			runDaemon(cfg) // 递归一次：重新走引擎选择（深度有限——就绪后不再进入 idle）
			return
		}
		logf("引擎仍未就绪（第 %d 次重测）：%s", tick, d.Reason)
	}
}

func waitSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	<-ch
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

// signalContext 返回 SIGTERM/SIGINT 触发的 ctx。
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// waitSignalTimeout 带超时的信号等待（超时返回继续循环）。
func waitSignalTimeout(d time.Duration) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	timer := time.NewTimer(d)
	defer func() {
		timer.Stop()
		signal.Stop(ch)
	}()
	select {
	case <-ch:
	case <-timer.C:
	}
}

// fatal 统一错误出口（stderr + 非零退出）。
func fatal(what string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", what, err)
	os.Exit(1)
}
