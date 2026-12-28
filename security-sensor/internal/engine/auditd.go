// auditd 采集引擎：轮询 ausearch（--format json）解析审计事件。
//
// 依赖：audit ≥3.0（ausearch 支持 --format json）；doctor tier B 已保证
// auditctl/ausearch 在位且 auditd 运行。规则面：节点内置规则以 auditctl
// 关键字段（-k MANAGE_SENSOR）打标；本采集器只按 key 过滤拉取。
// 轮询窗口：-ts <游标回看 1 秒>，并用事件指纹过滤重叠窗口中的重复项。
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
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
	cursor   time.Time            // 游标：上次拉取的末事件时间（UTC）
	seen     map[string]time.Time // 已上报事件指纹 → 事件时间，用于重叠窗口去重
}

const (
	// ausearch -ts 只精确到秒，回看一秒可避免跨秒边界或延迟到达的同秒事件丢失。
	auditPollOverlap = time.Second
	// 只保留游标附近足够覆盖重叠窗口的指纹，避免长稳运行内存增长。
	auditFingerprintRetention = 10 * time.Second
)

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
		events: make(chan event.Event, 64), errs: make(chan error, 16),
		seen: make(map[string]time.Time)}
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

func (a *AuditdCollector) poll() {
	cmd := exec.CommandContext(a.ctx, a.cfg.AusearchPath, a.pollArgs()...)
	out, err := cmd.Output()
	if err != nil && !isEmptyResult(out) {
		a.emitErr(fmt.Errorf("ausearch: %w", err))
		return
	}
	a.parse(out)
}

func (a *AuditdCollector) pollArgs() []string {
	args := []string{"-k", a.cfg.Key, "--format", "json"}
	if !a.cursor.IsZero() {
		since := a.cursor.Add(-auditPollOverlap)
		args = append(args, "-ts", since.Format("01/02/2006 15:04:05"))
	}
	return args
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
		Events []json.RawMessage `json:"events"`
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
	type parsedAuditEvent struct {
		event       event.Event
		at          time.Time
		fingerprint string
	}
	events := make([]parsedAuditEvent, 0, len(doc.Events))
	for _, raw := range doc.Events {
		var ev struct {
			Timestamp string          `json:"timestamp"`
			Node      string          `json:"node"`
			Event     json.RawMessage `json:"event"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			a.emitErr(fmt.Errorf("parse auditd event: %w", err))
			continue
		}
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
		fingerprint := auditEventFingerprint(raw)
		fields["audit_fingerprint"] = fingerprint
		e := event.Event{
			Schema: event.SchemaID, Kind: kind,
			Severity: a.cfg.DefaultSeverity, Engine: "auditd",
			ObservedAt: normalizeAuditTime(at), Fields: fields,
		}
		if err := e.Validate(); err != nil {
			a.emitErr(fmt.Errorf("validate auditd event: %w", err))
			continue
		}
		tt, _ := time.Parse(time.RFC3339, e.ObservedAt)
		events = append(events, parsedAuditEvent{event: e, at: tt, fingerprint: fingerprint})
	}

	// ausearch normally returns chronological data, but do not let an
	// out-of-order page move the cursor past an older event before it is sent.
	sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	for _, item := range events {
		if a.isDuplicateFingerprint(item.fingerprint, item.at) {
			continue
		}
		if item.at.After(a.cursor) {
			a.cursor = item.at
		}
		select {
		case a.events <- item.event:
		case <-a.ctx.Done():
			return
		}
	}
	a.pruneFingerprints()
}

func (a *AuditdCollector) isDuplicateFingerprint(fingerprint string, at time.Time) bool {
	if a.seen == nil {
		a.seen = make(map[string]time.Time)
	}
	if _, ok := a.seen[fingerprint]; ok {
		return true
	}
	a.seen[fingerprint] = at
	return false
}

func (a *AuditdCollector) pruneFingerprints() {
	if a.cursor.IsZero() {
		return
	}
	cutoff := a.cursor.Add(-auditFingerprintRetention)
	for fingerprint, at := range a.seen {
		if at.Before(cutoff) {
			delete(a.seen, fingerprint)
		}
	}
}

func auditEventFingerprint(raw json.RawMessage) string {
	canonical := raw
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		if encoded, err := json.Marshal(value); err == nil {
			canonical = encoded
		}
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:16])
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
