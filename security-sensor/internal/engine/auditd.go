// auditd 采集引擎：轮询 ausearch（--format json）解析审计事件。
//
// 依赖：audit ≥3.0（ausearch 支持 --format json）；doctor tier B 已保证
// auditctl/ausearch 在位且 auditd 运行。规则面：节点内置规则以 auditctl
// 关键字段（-k MANAGE_SENSOR）打标；本采集器只按 key 过滤拉取。
// 轮询窗口：-ts <上次游标>（RFC3339）；首次全量后游标推进到末事件时间。
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/event"
)

// AuditdConfig auditd 轮询参数。
type AuditdConfig struct {
	AusearchPath    string                                  // ausearch 二进制路径（doctor 决策产出）
	Key             string                                  // auditctl -k 规则关键字（默认 MANAGE_SENSOR）
	Interval        time.Duration                           // 轮询间隔（缺省 15s；下限 5s）
	DefaultSeverity string                                  // 无规则级映射时的兜底 severity（缺省 medium）
	Stderr          interface{ Write([]byte) (int, error) } // ausearch stderr 落点
}

// AuditdCollector 轮询式 auditd 采集器。
type AuditdCollector struct {
	cfg      AuditdConfig
	ctx      context.Context
	cancel   context.CancelFunc
	events   chan event.Event
	errs     chan error
	wg       sync.WaitGroup
	stopOnce sync.Once
	cursor   time.Time // 游标：上次拉取的末事件时间（UTC）
}

func NewAuditd(cfg AuditdConfig) *AuditdCollector {
	if cfg.Key == "" {
		cfg.Key = "MANAGE_SENSOR"
	}
	if cfg.Interval < 5*time.Second {
		cfg.Interval = 5 * time.Second
	}
	if cfg.DefaultSeverity == "" {
		cfg.DefaultSeverity = "medium"
	}
	return &AuditdCollector{cfg: cfg, ctx: context.Background(),
		events: make(chan event.Event, 64), errs: make(chan error, 16)}
}

func (a *AuditdCollector) Events() <-chan event.Event { return a.events }
func (a *AuditdCollector) Errors() <-chan error       { return a.errs }

func (a *AuditdCollector) Start(ctx context.Context) error {
	if strings.TrimSpace(a.cfg.AusearchPath) == "" {
		return fmt.Errorf("ausearch 路径为空（doctor 未寻到）")
	}
	a.ctx, a.cancel = context.WithCancel(ctx)
	a.wg.Add(1)
	go a.loop()
	// loop 退出时关闭通道（Stop 后亦然）。
	go func() { a.wg.Wait(); close(a.events); close(a.errs) }()
	return nil
}

func (a *AuditdCollector) Stop() {
	a.stopOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
		a.wg.Wait()
	})
}

func (a *AuditdCollector) loop() {
	defer a.wg.Done()
	t := time.NewTicker(a.cfg.Interval)
	defer t.Stop()
	a.poll() // 启动即拉一次
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
			a.poll()
		}
	}
}

// auditRecord ausearch --format json 的宽容解码：
// 顶层 {"events":[{"timestamp":"...","node":..., "event":[{"type":"...","key":...}]}]}
// 字段形态随 audit 版本浮动，这里只提取契约需要的部分。
type auditRecord struct {
	Timestamp string `json:"timestamp"`
	Node      string `json:"node"`
	// 事件体在部分版本是数组（syscall/... 条目），部分是对象——按需宽松解析。
	Raw json.RawMessage `json:"-"`
}

func (a *AuditdCollector) poll() {
	args := []string{"-k", a.cfg.Key, "--format", "json"}
	if !a.cursor.IsZero() {
		args = append(args, "-ts", a.cursor.Format("01/02/2006 15:04:05"))
	}
	cmd := exec.CommandContext(a.ctx, a.cfg.AusearchPath, args...)
	out, err := cmd.Output()
	if err != nil && !isEmptyResult(out) {
		a.emitErr(fmt.Errorf("ausearch: %w", err))
		return
	}
	a.parse(out)
}

// isEmptyResult 区分「无新事件」（ausearch 正常退出但无匹配输出）与真失败。
func isEmptyResult(out []byte) bool {
	s := strings.TrimSpace(string(out))
	return s == "" || strings.Contains(s, "<no matches>")
}

// parse 解析 ausearch JSON 输出为契约事件。
// ausearch --format json 的顶层形态：{"events":[{"timestamp":...,...}]}；
// 字段随版本浮动，解析宽容：任何一条解析失败记 error 继续。
func (a *AuditdCollector) parse(out []byte) {
	var doc struct {
		Events []struct {
			Timestamp string `json:"timestamp"`
			Node      string `json:"node"`
			// audit 3.x 的事件体：混合数组/对象，宽松二次解码。
			Event json.RawMessage `json:"event"`
		} `json:"events"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		// 非 JSON 输出：可能是 <no matches> 或旧版 ausearch 不支持 --format json。
		s := strings.TrimSpace(string(out))
		if strings.Contains(s, "no matches") || s == "" {
			return
		}
		a.emitErr(fmt.Errorf("parse ausearch output: %w（audit <3.0 不支持 --format json，属 tier B 前提缺失）", err))
		return
	}
	for _, ev := range doc.Events {
		at := ev.Timestamp
		if at == "" {
			at = time.Now().UTC().Format(time.RFC3339)
		}
		kind := "auditd.event"
		fields := map[string]string{}
		if ev.Node != "" {
			fields["node"] = ev.Node
		}
		// Event 体可能是数组——尝试提取其中的 type 串作为 kind 细分。
		if len(ev.Event) > 0 {
			var arr []map[string]any
			if json.Unmarshal(ev.Event, &arr) == nil {
				for _, item := range arr {
					if tp, ok := item["type"].(string); ok && tp != "" {
						fields["audit_type_"+tp] = "1"
					}
				}
			}
		}
		e := event.Event{
			Schema: event.SchemaID, Kind: kind,
			Severity: a.cfg.DefaultSeverity, Engine: "auditd",
			ObservedAt: normalizeAuditTime(at), Fields: fields,
		}
		if err := e.Validate(); err != nil {
			a.emitErr(fmt.Errorf("validate auditd event: %w", err))
			continue
		}
		// 游标推进：取末事件时间。
		if tt, err := time.Parse(time.RFC3339, e.ObservedAt); err == nil && tt.After(a.cursor) {
			a.cursor = tt
		}
		select {
		case a.events <- e:
		case <-a.ctx.Done():
			return
		}
	}
}

// normalizeAuditTime 把 ausearch 的 "12/26/2026 10:00:00.000" 形态
// 归一为 RFC3339 UTC；已 RFC3339 的原样返回。
func normalizeAuditTime(s string) string {
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return s
	}
	for _, layout := range []string{
		"01/02/2006 15:04:05.000", "01/02/2006 15:04:05",
		"2006-01-02 15:04:05.000", "2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	// 兜底：交给 Validate 拒绝（不伪造时间）。
	return s
}

func (a *AuditdCollector) emitErr(err error) {
	select {
	case a.errs <- err:
	default:
		select {
		case <-a.errs:
		default:
		}
		a.errs <- err
	}
}
