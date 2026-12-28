package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/event"
)

func TestAuditdPollArgsUsesOneSecondOverlap(t *testing.T) {
	a := NewAuditd(AuditdConfig{AusearchPath: "ausearch"})
	args := a.pollArgs()
	if containsArg(args, "-ts") {
		t.Fatalf("first poll should be full history, got args %v", args)
	}

	a.cursor = time.Date(2026, 12, 26, 10, 0, 5, 0, time.UTC)
	args = a.pollArgs()
	if got := argValue(args, "-ts"); got != "12/26/2026 10:00:04" {
		t.Fatalf("-ts = %q, want one-second overlap 12/26/2026 10:00:04 (args %v)", got, args)
	}
}

func TestAuditdDeduplicatesOverlappingPollsWithoutLosingNewEvents(t *testing.T) {
	a := NewAuditd(AuditdConfig{AusearchPath: "ausearch"})
	first := auditItem("12/26/2026 10:00:00.100", "node-1", "1")
	second := auditItem("12/26/2026 10:00:00.200", "node-1", "2")

	a.parse(auditDocument(first, second))
	got := drainAuditEvents(a)
	if len(got) != 2 {
		t.Fatalf("first poll emitted %d events, want 2", len(got))
	}
	if !a.cursor.Equal(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("cursor = %v, want 10:00:00", a.cursor)
	}

	lateSameSecond := auditItem("12/26/2026 10:00:00.500", "node-1", "3")
	nextSecond := auditItem("12/26/2026 10:00:01.100", "node-1", "4")
	a.parse(auditDocument(first, second, lateSameSecond, nextSecond))
	got = drainAuditEvents(a)
	assertAuditFingerprints(t, got, lateSameSecond, nextSecond)
	if !a.cursor.Equal(time.Date(2026, 12, 26, 10, 0, 1, 0, time.UTC)) {
		t.Fatalf("cursor = %v, want 10:00:01", a.cursor)
	}

	// A late event in the overlap window may be emitted even though its
	// timestamp is older than the cursor. It must not be lost as a duplicate.
	lateOlder := auditItem("12/26/2026 10:00:00.900", "node-1", "5")
	newInCurrentSecond := auditItem("12/26/2026 10:00:01.500", "node-1", "6")
	a.parse(auditDocument(lateOlder, nextSecond, newInCurrentSecond))
	got = drainAuditEvents(a)
	assertAuditFingerprints(t, got, lateOlder, newInCurrentSecond)
	if !a.cursor.Equal(time.Date(2026, 12, 26, 10, 0, 1, 0, time.UTC)) {
		t.Fatalf("late older event moved cursor backwards: %v", a.cursor)
	}

	a.parse(auditDocument(lateOlder, nextSecond, newInCurrentSecond))
	if got = drainAuditEvents(a); len(got) != 0 {
		t.Fatalf("replayed poll emitted %d duplicate events", len(got))
	}
	if len(a.Errors()) != 0 {
		t.Fatalf("unexpected errors: %v", <-a.Errors())
	}
}

func TestAuditdParseSortsOutOfOrderBatch(t *testing.T) {
	a := NewAuditd(AuditdConfig{AusearchPath: "ausearch"})
	newer := auditItem("12/26/2026 10:00:02.000", "node-1", "8")
	older := auditItem("12/26/2026 10:00:01.000", "node-1", "7")

	a.parse(auditDocument(newer, older))
	got := drainAuditEvents(a)
	if len(got) != 2 {
		t.Fatalf("emitted %d events, want 2", len(got))
	}
	if got[0].ObservedAt != "2026-12-26T10:00:01Z" || got[1].ObservedAt != "2026-12-26T10:00:02Z" {
		t.Fatalf("events not sorted: %q, %q", got[0].ObservedAt, got[1].ObservedAt)
	}
	if !a.cursor.Equal(time.Date(2026, 12, 26, 10, 0, 2, 0, time.UTC)) {
		t.Fatalf("cursor = %v, want latest event 10:00:02", a.cursor)
	}
}

func auditDocument(items ...string) []byte {
	return []byte(`{"events":[` + strings.Join(items, ",") + `]}`)
}

func auditItem(timestamp, node, serial string) string {
	return fmt.Sprintf(`{"timestamp":%q,"node":%q,"event":[{"type":"SYSCALL","serial":%q,"key":"MANAGE_SENSOR"}]}`,
		timestamp, node, serial)
}

func drainAuditEvents(a *AuditdCollector) []event.Event {
	var events []event.Event
	for {
		select {
		case ev := <-a.Events():
			events = append(events, ev)
		default:
			return events
		}
	}
}

func assertAuditFingerprints(t *testing.T, got []event.Event, items ...string) {
	t.Helper()
	want := make(map[string]bool, len(items))
	for _, item := range items {
		want[auditEventFingerprint([]byte(item))] = true
	}
	if len(got) != len(items) {
		t.Fatalf("emitted %d events, want %d", len(got), len(items))
	}
	for _, ev := range got {
		fingerprint := ev.Fields["audit_fingerprint"]
		if !want[fingerprint] {
			t.Fatalf("unexpected event fingerprint %q (fields=%v)", fingerprint, ev.Fields)
		}
		delete(want, fingerprint)
	}
	if len(want) != 0 {
		t.Fatalf("missing event fingerprints: %v", want)
	}
}

func containsArg(args []string, flag string) bool {
	for _, arg := range args {
		if arg == flag {
			return true
		}
	}
	return false
}

func argValue(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}
