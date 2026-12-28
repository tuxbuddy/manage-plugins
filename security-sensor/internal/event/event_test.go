package event

import (
	"encoding/json"
	"strings"
	"testing"
)

// 契约校验全矩阵：合法样例 + 各必填字段缺失/非法值。
func TestValidate(t *testing.T) {
	ok := Event{Schema: SchemaID, Kind: "Terminal shell in container",
		Severity: "high", ObservedAt: "2026-12-27T00:00:00Z", Engine: "falco"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("合法样例不应报错: %v", err)
	}

	bad := []struct {
		name string
		mut  func(*Event)
	}{
		{"schema错", func(e *Event) { e.Schema = "bpf-event/v1" }},
		{"kind空", func(e *Event) { e.Kind = " " }},
		{"severity非法", func(e *Event) { e.Severity = "urgent" }},
		{"engine非法", func(e *Event) { e.Engine = "wazuh" }},
		{"observed_at非RFC3339", func(e *Event) { e.ObservedAt = "2026-12-27 00:00:00" }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			e := ok
			tc.mut(&e)
			if err := e.Validate(); err == nil {
				t.Fatalf("应报错: %+v", e)
			}
		})
	}
}

// 线格式 JSON 快照（agent 管道与控制面 #153 按此对拍）。
func TestWireFormat(t *testing.T) {
	e, err := New("Terminal shell in container", "high", "falco",
		"shell spawned (user=root)", map[string]string{"container": "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	s := string(b)
	for _, want := range []string{`"schema":"security-event/v1"`, `"severity":"high"`, `"engine":"falco"`, `"observed_at":`} {
		if !strings.Contains(s, want) {
			t.Errorf("线格式缺 %s: %s", want, s)
		}
	}
}

// AtLeastHigh：D4 告警内呼阈值语义。
func TestAtLeastHigh(t *testing.T) {
	cases := map[string]bool{
		"info": false, "low": false, "medium": false,
		"high": true, "critical": true, "HIGH": true,
	}
	for sev, want := range cases {
		if got := AtLeastHigh(sev); got != want {
			t.Errorf("AtLeastHigh(%q)=%v want %v", sev, got, want)
		}
	}
}

// falco severity 词映射。
func TestParseFalcoSeverity(t *testing.T) {
	cases := map[string]string{
		"Emergency": "critical", "Critical": "critical", "Error": "high",
		"Warning": "medium", "Notice": "low", "Informational": "info",
		"unknown-level": "medium",
	}
	for in, want := range cases {
		if got := ParseFalcoSeverity(in); got != want {
			t.Errorf("ParseFalcoSeverity(%q)=%q want %q", in, got, want)
		}
	}
}
