package capability

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKernelBTFTargetAndExecutableOverride(t *testing.T) {
	// No host probes or engine execution. Only our temporary executable is looked up.
	temp := t.TempDir()
	t.Setenv("PATH", temp)
	candidate := filepath.Join(temp, "falco")
	if err := os.WriteFile(candidate, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	p := NewProbe()
	p.Uname = func() (string, error) { return "6.8.0", nil }
	p.HostPIDRunning = nil
	p.FalcoDirs = []string{temp}
	target := "/sys/kernel/btf/vmlinux"
	p.Stat = func(name string) error {
		if name == target {
			return nil
		}
		return os.ErrNotExist
	}
	if Decide(p.Detect()).Tier != TierNone {
		t.Fatal("non-executable accepted")
	}
	if err := os.Chmod(candidate, 0700); err != nil {
		t.Fatal(err)
	}
	if Decide(p.Detect()).Tier != TierFalco {
		t.Fatal("kernel BTF and executable not recognized")
	}
	p.FalcoBinary = filepath.Join(temp, "missing")
	if Decide(p.Detect()).Tier != TierNone {
		t.Fatal("ignored explicit path")
	}
	p.FalcoBinary = candidate
	target = "/sys/kernel/btf/v1"
	if Decide(p.Detect()).Tier != TierNone {
		t.Fatal("wrong BTF file accepted")
	}
}
