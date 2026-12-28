//go:build linux || darwin

package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A synthetic process fills the queue; no engine or host events are needed.
func TestStopReapsChildWithFullQueue(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "sample")
	const program = `#!/bin/sh
i=0
while [ "$i" -lt 300 ]; do
    echo '{"time":"2026-12-20T10:00:30Z","rule":"fixture.alpha","priority":"error"}'
    i=$((i+1))
done
`
	if err := os.WriteFile(binary, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	c := NewFalco(FalcoConfig{Binary: binary})
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	until := time.Now().Add(5 * time.Second)
	for len(c.events) < cap(c.events) {
		if time.Now().After(until) {
			t.Fatal("queue was not filled")
		}
		time.Sleep(time.Millisecond)
	}
	c.Stop()
	if c.cmd.ProcessState == nil {
		t.Fatal("child not reaped")
	}
	for ev := range c.Events() {
		if ev.Kind != "fixture.alpha" || ev.Severity != "high" {
			t.Fatal("unexpected sample")
		}
	}
	if _, ok := <-c.Errors(); ok {
		t.Fatal("unexpected error")
	}
}
