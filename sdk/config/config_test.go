package config

import (
	"os"
	"strings"
	"testing"
)

type sampleNested struct {
	Interval int    `yaml:"interval"`
	Name     string `yaml:"name"`
}

type sampleRoot struct {
	App sampleNested `yaml:"app"`
}

func TestUnmarshal_ExpandsEnvPlaceholders(t *testing.T) {
	t.Setenv("PLUGINTICK", "42")
	t.Setenv("PLUGNAME", "from-env")

	var cfg sampleRoot
	data := []byte("app:\n  interval: ${PLUGINTICK}\n  name: ${PLUGNAME:fallback}\n")
	if err := Unmarshal(data, &cfg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if cfg.App.Interval != 42 {
		t.Errorf("interval = %d, want 42 (env expansion)", cfg.App.Interval)
	}
	if cfg.App.Name != "from-env" {
		t.Errorf("name = %q, want from-env", cfg.App.Name)
	}
}

func TestUnmarshal_EnvPlaceholderDefault(t *testing.T) {
	t.Setenv("PLUGINTICK", "")
	os.Unsetenv("PLUGINTICK")

	var cfg sampleRoot
	data := []byte("app:\n  interval: ${PLUGIN_MISSING_TICK:30}\n")
	if err := Unmarshal(data, &cfg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if cfg.App.Interval != 30 {
		t.Errorf("interval = %d, want 30 (default fallback)", cfg.App.Interval)
	}
}

func TestUnmarshal_StrictRejectsUnknownKey(t *testing.T) {
	var cfg sampleRoot
	// near miss: app.ticks → 建议 app.tick 类合法键（interval/name 所在层）
	data := []byte("app:\n  intrval: 5\n")
	err := Unmarshal(data, &cfg)
	if err == nil {
		t.Fatal("unknown key app.intrval must error under strict mode")
	}
	if !strings.Contains(err.Error(), "intrval") {
		t.Errorf("error should name the unknown key, got: %v", err)
	}
}

func TestLoadFile_StrictRoundTrip(t *testing.T) {
	path := t.TempDir() + "/cfg.yaml"
	content := "app:\n  interval: 7\n  name: x\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var cfg sampleRoot
	if err := LoadFile(path, &cfg); err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.App.Interval != 7 || cfg.App.Name != "x" {
		t.Errorf("got %+v, want interval=7 name=x", cfg.App)
	}

	if err := os.WriteFile(path, []byte("app:\n  bogus: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadFile(path, &cfg); err == nil {
		t.Fatal("unknown key via LoadFile must error under strict mode")
	}
}

func TestUnmarshalLenient_AcceptsUnknownKeys(t *testing.T) {
	var cfg sampleRoot
	data := []byte("app:\n  interval: 1\n  legacy_removed_key: true\n")
	if err := UnmarshalLenient(data, &cfg); err != nil {
		t.Fatalf("UnmarshalLenient: %v", err)
	}
	if cfg.App.Interval != 1 {
		t.Errorf("interval = %d, want 1", cfg.App.Interval)
	}
}

func TestExtractSection(t *testing.T) {
	data := []byte("name: vuln-scanner\nversion: v1.0.0\nvuln_scanner:\n  enabled: true\n  scan_roots:\n    - /srv\n")
	sub, found, err := ExtractSection(data, "vuln_scanner")
	if err != nil {
		t.Fatalf("ExtractSection: %v", err)
	}
	if !found {
		t.Fatal("section vuln_scanner not found")
	}

	var vs struct {
		Enabled   bool     `yaml:"enabled"`
		ScanRoots []string `yaml:"scan_roots"`
	}
	if err := Unmarshal(sub, &vs); err != nil { // strict, on the isolated subtree
		t.Fatalf("strict unmarshal of section: %v", err)
	}
	if !vs.Enabled || len(vs.ScanRoots) != 1 || vs.ScanRoots[0] != "/srv" {
		t.Errorf("section decode = %+v", vs)
	}
}

func TestExtractSection_MissingAndStrict(t *testing.T) {
	data := []byte("name: x\nvuln_scanner:\n  enabled: true\n  bogus_key: 1\n")
	sub, found, err := ExtractSection(data, "vuln_scanner")
	if err != nil || !found {
		t.Fatalf("ExtractSection: found=%v err=%v", found, err)
	}
	var vs struct {
		Enabled bool `yaml:"enabled"`
	}
	if err := Unmarshal(sub, &vs); err == nil {
		t.Fatal("unknown key inside section must error under strict mode")
	}
	if _, found, err := ExtractSection(data, "no_such"); found || err != nil {
		t.Errorf("missing section: found=%v err=%v, want false/nil", found, err)
	}
}
