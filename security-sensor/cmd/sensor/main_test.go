package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/capability"
	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/config"
	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/engine"
	"github.com/tuxbuddy/manage-plugins/security-sensor/internal/event"
)

type sampleCollector struct {
	events   chan event.Event
	errs     chan error
	startErr error
	stopped  int
}

func (c *sampleCollector) Start(context.Context) error { return c.startErr }
func (c *sampleCollector) Events() <-chan event.Event  { return c.events }
func (c *sampleCollector) Errors() <-chan error        { return c.errs }
func (c *sampleCollector) Stop()                       { c.stopped++ }

var falcoReady = capability.Caps{
	KernelParsed: true, Kernel: [3]int{6, 8}, BTFPresent: true, FalcoPath: "/fixture/falco",
}

func TestDefaultAndUnavailableDoNotStart(t *testing.T) {
	shipped, err := loadConfigAny("../../security_sensor.yml")
	if err != nil || shipped.Enabled {
		t.Fatalf("shipped manifest: %v", err)
	}
	for _, tc := range []struct {
		name     string
		cfg      *config.Config
		caps     capability.Caps
		expected int
	}{
		{"inner-disabled", shipped, falcoReady, 0},
		{"absent-auto", &config.Config{Enabled: true, Engine: "auto"}, capability.Caps{}, 1},
		{"absent-forced", &config.Config{Enabled: true, Engine: "falco"}, capability.Caps{}, 1},
		{"wrong-tier", &config.Config{Enabled: true, Engine: "auditd"}, falcoReady, 1},
		{"unknown", &config.Config{Enabled: true, Engine: "unknown"}, falcoReady, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				var out, diag bytes.Buffer
				probes, starts := 0, 0
				go run(ctx, tc.cfg, func() capability.Caps { probes++; return tc.caps },
					func(*config.Config, capability.Caps, string) engine.Collector {
						starts++
						return &sampleCollector{}
					}, &out, &diag, 10*time.Minute)
				synctest.Wait()
				cancel()
				synctest.Wait()
				if probes != tc.expected || starts != 0 || out.Len() != 0 || diag.Len() == 0 {
					t.Fatalf("probes=%d starts=%d out=%q diag=%q", probes, starts, out.String(), diag.String())
				}
			})
		})
	}
}

func TestRetryAfterStartupFailureAndClosedStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var out bytes.Buffer
		probes := 0
		var started []*sampleCollector
		begin := time.Now()
		var starts []time.Duration
		makeOne := func(_ *config.Config, _ capability.Caps, name string) engine.Collector {
			c := &sampleCollector{}
			if len(started) == 0 {
				c.startErr = errors.New("fixture failure")
			} else if len(started) == 1 {
				c.events = make(chan event.Event)
				c.errs = make(chan error)
				close(c.events)
				close(c.errs)
			}
			started = append(started, c)
			starts = append(starts, time.Since(begin))
			return c
		}
		detect := func() capability.Caps {
			probes++
			if probes == 1 {
				return capability.Caps{}
			}
			return falcoReady
		}
		go run(ctx, &config.Config{Enabled: true, Engine: "auto"}, detect, makeOne, &out, io.Discard, 10*time.Minute)
		synctest.Wait()
		time.Sleep(31 * time.Minute)
		cancel()
		synctest.Wait()
		if len(starts) != 3 || starts[0] != 10*time.Minute || starts[1] != 20*time.Minute || starts[2] != 30*time.Minute {
			t.Fatalf("unexpected schedule: %v", starts)
		}
		if out.Len() != 0 || probes != 4 {
			t.Fatalf("output=%q probes=%d", out.String(), probes)
		}
		for _, c := range started {
			if c.stopped != 1 {
				t.Fatalf("stopped %d times", c.stopped)
			}
		}
	})
}

func TestC06EventLines(t *testing.T) {
	data, err := os.ReadFile("../../testdata/c06/samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Source     string
		Version    string
		DataType   int `json:"data_type"`
		Deliveries []struct {
			ID    string `json:"event_id"`
			Event event.Event
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Source != "security-sensor" || fixture.Version != pluginVersion ||
		fixture.DataType != 46 || len(fixture.Deliveries) != 12 {
		t.Fatal("wrong sample version")
	}
	for _, tc := range []struct {
		floor severityFloor
		want  int
	}{{"info", 9}, {"high", 6}} {
		c := &sampleCollector{events: make(chan event.Event, 12), errs: make(chan error)}
		var out, diag bytes.Buffer
		var expected []event.Event
		for _, d := range fixture.Deliveries {
			c.events <- d.Event
			bad := d.ID == "S106" || d.ID == "S107" || d.ID == "S108"
			if (d.Event.Validate() != nil) != bad {
				t.Fatal(d.ID)
			}
			if !bad && (tc.floor == "info" || event.AtLeastHigh(d.Event.Severity)) {
				expected = append(expected, d.Event)
			}
		}
		close(c.errs)
		close(c.events)
		forward(t.Context(), c, tc.floor, &out, &diag)
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != tc.want || len(expected) != tc.want || strings.Count(diag.String(), "invalid event") != 3 {
			t.Fatalf("floor=%s lines=%d errors=%s", tc.floor, len(lines), diag.String())
		}
		for i, line := range lines {
			raw, err := json.Marshal(expected[i])
			if err != nil || string(raw) != line || strings.Contains(line, "event_id") {
				t.Fatalf("wire drift at %d: %v", i, err)
			}
		}
	}
}
