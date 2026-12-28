// Package engine 实现 security-sensor 的引擎编排：
//
//   - falco：spawn 子进程（JSON 输出），逐行解析为 security-event/v1；
//   - auditd：轮询 ausearch（--format json，audit ≥3.0；不支持该格式的
//     旧版 audit 显式降级为错误 + reason，不静默丢事件）。
//
// 两个引擎都实现 Collector 接口：Start(ctx) 后事件从 Events 通道流出，
// Stop 优雅停止（杀子进程 / 停轮询）。通道满时丢最旧（保新事件优先，
// 丢弃计数上报 telemetry——与 emit 丢弃口径一致）。
package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/event"
)

// Collector 是一个可启停的事件采集引擎。
type Collector interface {
	// Start 启动采集；返回即视为已启动（失败同步返回 error）。
	Start(ctx context.Context) error
	// Events 事件流（通道容量由实现方定；ctx 结束或 Stop 后关闭）。
	Events() <-chan event.Event
	// Errors 非致命错误流（解析失败/进程退出原因；不中断采集）。
	Errors() <-chan error
	// Stop 优雅停止（子进程 SIGTERM；轮询退出）。
	Stop()
}

// FalcoConfig falco 子进程参数。
type FalcoConfig struct {
	Binary    string    // falco 二进制路径（doctor 决策产出）
	Rules     string    // 规则集文件；空 = 使用 falco 默认规则
	ExtraArgs []string  // 追加参数（-o priority=debug 等）
	Stderr    io.Writer // 子进程 stderr 落点（daemon 主循环注入本地日志；nil = 丢弃）
}

// falcoLine 是 falco JSON 输出的宽容解码目标：只取契约需要的字段，
// 其余字段（exposed、tags 等）原样进 fields 保留可读性。
type falcoLine struct {
	Time     string          `json:"time"`
	Rule     string          `json:"rule"`
	Priority string          `json:"priority"`
	Output   string          `json:"output"`
	Fields   json.RawMessage `json:"output_fields"`
}

// FalcoCollector spawn falco 子进程并解析 JSON 事件流。
type FalcoCollector struct {
	cfg      FalcoConfig
	cmd      *exec.Cmd
	ctx      context.Context
	cancel   context.CancelFunc
	events   chan event.Event
	errs     chan error
	wg       sync.WaitGroup
	stopOnce sync.Once
}

func NewFalco(cfg FalcoConfig) *FalcoCollector {
	// ctx 预置 Background：pump 可在未 Start 的实例上直接单测（Start 覆盖之）。
	// wg 记账在 Start 内做——pump 可被测试直接调用而不影响计数。
	return &FalcoCollector{cfg: cfg, ctx: context.Background(),
		events: make(chan event.Event, 64), errs: make(chan error, 16)}
}

func (f *FalcoCollector) Events() <-chan event.Event { return f.events }
func (f *FalcoCollector) Errors() <-chan error       { return f.errs }

func (f *FalcoCollector) Start(ctx context.Context) error {
	if strings.TrimSpace(f.cfg.Binary) == "" {
		return fmt.Errorf("falco 二进制路径为空（doctor 未寻到）")
	}
	f.ctx, f.cancel = context.WithCancel(ctx)
	args := []string{"-o", "json_output=true", "-o", "json_include_output_property=true"}
	if f.cfg.Rules != "" {
		args = append(args, "-r", f.cfg.Rules)
	}
	args = append(args, f.cfg.ExtraArgs...)
	f.cmd = exec.CommandContext(f.ctx, f.cfg.Binary, args...)
	stdout, err := f.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	if f.cfg.Stderr != nil {
		f.cmd.Stderr = f.cfg.Stderr
	} else {
		f.cmd.Stderr = io.Discard
	}
	if err := f.cmd.Start(); err != nil {
		return fmt.Errorf("spawn falco: %w", err)
	}
	f.wg.Add(1)
	go func() {
		f.pump(stdout)
		f.wg.Done()
		close(f.events)
		close(f.errs)
	}()
	return nil
}

// pump 逐行解析 falco JSON 输出为契约事件。
// 行解析失败不中断采集（记 error 继续）——上游规则/插件升级可能出现新行形态。
// 注意：本函数可被测试在未 Start 的实例上直接调用（不经 wg 记账）。
func (f *FalcoCollector) pump(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var fl falcoLine
		if err := json.Unmarshal([]byte(line), &fl); err != nil {
			f.emitErr(fmt.Errorf("parse falco line: %w", err))
			continue
		}
		if strings.TrimSpace(fl.Rule) == "" {
			continue // 非 JSON 事件行（启动横幅等），忽略
		}
		at := fl.Time
		if at == "" {
			at = time.Now().UTC().Format(time.RFC3339)
		}
		fields := map[string]string{}
		if len(fl.Fields) > 0 {
			var m map[string]any
			if json.Unmarshal(fl.Fields, &m) == nil {
				for k, v := range m {
					fields[k] = fmt.Sprintf("%v", v)
				}
			}
		}
		ev := event.Event{
			Schema: event.SchemaID, Kind: fl.Rule,
			Severity:   event.ParseFalcoSeverity(fl.Priority),
			ObservedAt: at, Engine: "falco", Output: fl.Output, Fields: fields,
		}
		if err := ev.Validate(); err != nil {
			f.emitErr(fmt.Errorf("validate falco event: %w", err))
			continue
		}
		select {
		case f.events <- ev:
		case <-f.ctx.Done():
			return
		}
	}
	if err := sc.Err(); err != nil {
		f.emitErr(fmt.Errorf("falco stdout: %w", err))
	}
	if f.cmd == nil || f.cmd.Process == nil {
		return // 测试直调路径：无子进程可等
	}
	if err := f.cmd.Wait(); err != nil {
		// ctx 取消导致的退出是预期停止，不报错。
		select {
		case <-f.ctx.Done():
		default:
			f.emitErr(fmt.Errorf("falco exited: %w", err))
		}
	}
}

func (f *FalcoCollector) emitErr(err error) {
	select {
	case f.errs <- err:
	default: // 错误通道满：丢最旧保新（与事件丢弃口径一致）
		select {
		case <-f.errs:
		default:
		}
		f.errs <- err
	}
}

func (f *FalcoCollector) Stop() {
	f.stopOnce.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		if f.cmd != nil && f.cmd.Process != nil {
			_ = f.cmd.Process.Kill() // exec.CommandContext 已随 ctx 退出；兜底
		}
	})
}
