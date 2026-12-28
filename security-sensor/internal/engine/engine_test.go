package engine

import (
	"strings"
	"testing"
)

// falco 行 → 契约事件（pump 的行解析路径单测，不 spawn 真进程）。
func TestParseFalcoLine(t *testing.T) {
	line := `{"time":"2026-12-27T00:00:00.000000000Z","rule":"Terminal shell in container",` +
		`"priority":"Warning","output":"shell spawned (user=root container=web-1)",` +
		`"output_fields":{"container.name":"web-1","user.name":"root"}}`
	f := NewFalco(FalcoConfig{Binary: "/usr/bin/falco"})
	f.pump(strings.NewReader(line + "\n"))

	select {
	case ev := <-f.Events():
		if ev.Kind != "Terminal shell in container" {
			t.Errorf("kind=%q", ev.Kind)
		}
		if ev.Severity != "medium" {
			t.Errorf("severity=%q want medium(Warning)", ev.Severity)
		}
		if ev.Engine != "falco" || ev.Schema != "security-event/v1" {
			t.Errorf("engine/schema=%q/%q", ev.Engine, ev.Schema)
		}
		if ev.Output != "shell spawned (user=root container=web-1)" {
			t.Errorf("output=%q", ev.Output)
		}
		if ev.Fields["container.name"] != "web-1" {
			t.Errorf("fields=%v", ev.Fields)
		}
	case err := <-f.Errors():
		t.Fatalf("意外错误: %v", err)
	default:
		t.Fatal("事件未产出")
	}
}

// 非 JSON 行（falco 启动横幅）跳过不报错。
func TestPumpSkipsNonJSON(t *testing.T) {
	f := NewFalco(FalcoConfig{Binary: "falco"})
	f.pump(strings.NewReader("Falco initialized...\n{\"time\":\"\",\"rule\":\"X\",\"priority\":\"Error\",\"output\":\"o\"}\n"))
	select {
	case ev := <-f.Events():
		if ev.Kind != "X" || ev.Severity != "high" {
			t.Errorf("got %+v", ev)
		}
	case err := <-f.Errors():
		t.Fatalf("意外错误: %v", err)
	default:
		t.Fatal("事件未产出")
	}
	if len(f.Errors()) > 0 {
		t.Errorf("横幅不应产生错误: %v", <-f.Errors())
	}
}

// 坏 JSON 行记 error 但继续处理后续行。
func TestPumpBadLineContinues(t *testing.T) {
	f := NewFalco(FalcoConfig{Binary: "falco"})
	f.pump(strings.NewReader("{broken\n{\"time\":\"\",\"rule\":\"Y\",\"priority\":\"Critical\",\"output\":\"o\"}\n"))
	gotEv := false
	for {
		select {
		case ev := <-f.Events():
			if ev.Kind == "Y" && ev.Severity == "critical" {
				gotEv = true
			}
		case err := <-f.Errors():
			if !strings.Contains(err.Error(), "parse falco line") {
				t.Errorf("错误口径不符: %v", err)
			}
		default:
			if !gotEv {
				t.Fatal("坏行后应继续产出 Y 事件")
			}
			return
		}
	}
}

// ausearch JSON → 契约事件（含时间归一与游标推进）。
func TestAuditdParse(t *testing.T) {
	a := NewAuditd(AuditdConfig{AusearchPath: "/sbin/ausearch", Key: "MANAGE_SENSOR"})
	a.parse([]byte(`{"events":[{"timestamp":"12/26/2026 10:00:00.123","node":"node-1","event":[{"type":"SYSCALL","key":"MANAGE_SENSOR"}]}]}`))
	select {
	case ev := <-a.Events():
		if ev.Engine != "auditd" || ev.Kind != "auditd.event" {
			t.Errorf("engine/kind=%q/%q", ev.Engine, ev.Kind)
		}
		if !strings.HasPrefix(ev.ObservedAt, "2026-12-26T") {
			t.Errorf("时间归一失败: %q", ev.ObservedAt)
		}
		if _, ok := ev.Fields["audit_type_SYSCALL"]; !ok {
			t.Errorf("fields 缺 audit_type: %v", ev.Fields)
		}
		if a.cursor.IsZero() {
			t.Errorf("游标未推进: %v", a.cursor)
		}
	case err := <-a.Errors():
		t.Fatalf("意外错误: %v", err)
	default:
		t.Fatal("事件未产出")
	}
}

// <no matches> 与空输出静默；旧版 ausearch 非 JSON 输出报可读错误。
func TestAuditdParseNoMatches(t *testing.T) {
	a := NewAuditd(AuditdConfig{AusearchPath: "ausearch"})
	a.parse([]byte("<no matches>\n"))
	a.parse(nil)
	if len(a.Errors()) > 0 {
		t.Fatalf("无匹配不应报错")
	}
	a.parse([]byte("plain text legacy output"))
	select {
	case err := <-a.Errors():
		if !strings.Contains(err.Error(), "--format json") {
			t.Errorf("错误应提示 --format json 前提: %v", err)
		}
	default:
		t.Fatal("旧版输出应报可读错误")
	}
}
