// Package event 定义 security-sensor 的线格式事件契约（security-event/v1）。
//
// 线格式（JSON Lines，stdout 契约通道，agent 插件数据管道消费后以
// data_type=46 上送控制面台账——TuxBuddy#35 D4）：
//
//	{"schema":"security-event/v1","kind":<规则名>,"severity":<info|low|medium|high|critical>,
//	 "observed_at":<RFC3339>,"engine":"falco"|"auditd","output":<规则原文输出>,
//	 "fields":{...},"resource_id":<节点标识，缺省由 agent 补>}
//
// 与 bpf-event/v1 同源风格：schema 字段判定 + 关键字段强校验，任何不合规
// 事件不得落线（emit 前调用 Validate）。
package event

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// SchemaID 线格式标识。
const SchemaID = "security-event/v1"

// Severity 事件严重级（有序，控制面台账与 ≥high 告警内呼判定按此序）。
var severityOrder = map[string]int{
	"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// Engine 引擎名（与 capability.Tier 决策联动）。
var engines = map[string]bool{"falco": true, "auditd": true}

// Event 一条运行时安全事件。
type Event struct {
	Schema     string            `json:"schema"`
	Kind       string            `json:"kind"`
	Severity   string            `json:"severity"`
	ObservedAt string            `json:"observed_at"`
	Engine     string            `json:"engine"`
	Output     string            `json:"output,omitempty"`
	Fields     map[string]string `json:"fields,omitempty"`
	ResourceID string            `json:"resource_id,omitempty"`
}

// New 构造并完成必填校验；observed_at 为空时取当前 UTC 时刻。
func New(kind, severity, engine, output string, fields map[string]string) (Event, error) {
	at := time.Now().UTC().Format(time.RFC3339)
	e := Event{Schema: SchemaID, Kind: kind, Severity: severity, ObservedAt: at,
		Engine: engine, Output: output, Fields: fields}
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	return e, nil
}

// Validate 契约校验：schema/kind/severity/engine/observed_at 必填且取值合法。
func (e Event) Validate() error {
	if e.Schema != SchemaID {
		return fmt.Errorf("schema 必须为 %s: %q", SchemaID, e.Schema)
	}
	if strings.TrimSpace(e.Kind) == "" {
		return errors.New("kind（规则名）不能为空")
	}
	if _, ok := severityOrder[strings.ToLower(e.Severity)]; !ok {
		return fmt.Errorf("severity 需为 info|low|medium|high|critical: %q", e.Severity)
	}
	if !engines[strings.ToLower(e.Engine)] {
		return fmt.Errorf("engine 需为 falco|auditd: %q", e.Engine)
	}
	if _, err := time.Parse(time.RFC3339, e.ObservedAt); err != nil {
		return fmt.Errorf("observed_at 需为 RFC3339: %w", err)
	}
	return nil
}

// AtLeastHigh 事件是否达到告警内呼阈值（D4：severity ≥ high 内呼告警）。
func AtLeastHigh(severity string) bool {
	return severityOrder[strings.ToLower(severity)] >= severityOrder["high"]
}

// ParseFalcoSeverity 把 falco 的 priority 词映射到契约 severity。
// 未知词降级为 medium（保守上报，不丢事件）。
func ParseFalcoSeverity(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "emergency", "alert", "critical":
		return "critical"
	case "error":
		return "high"
	case "warning", "warn":
		return "medium"
	case "notice":
		return "low"
	case "informational", "info", "debug":
		return "info"
	default:
		return "medium"
	}
}
