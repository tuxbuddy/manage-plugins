package capability

import (
	"errors"
	"testing"
)

func fakeProbe(release string, btf bool, falco, auditctl, ausearch string, auditdRunning bool) *Probe {
	exists := map[string]bool{
		"/sys/kernel/btf/vmlinux": btf,
	}
	if falco != "" {
		exists[falco] = true
		exists["/opt/manage-agent/plugins/security_sensor/falco"] = falco == "/opt/manage-agent/plugins/security_sensor/falco"
	}
	return &Probe{
		Uname: func() (string, error) { return release, nil },
		Stat: func(path string) error {
			if exists[path] {
				return nil
			}
			return errors.New("missing")
		},
		LookPath: func(name string) (string, error) {
			if name == falco && falco != "" {
				return name, nil
			}
			switch name {
			case "falco":
				if falco != "" {
					return falco, nil
				}
			case "auditctl":
				if auditctl != "" {
					return auditctl, nil
				}
			case "ausearch":
				if ausearch != "" {
					return ausearch, nil
				}
			}
			return "", errors.New("not found")
		},
		HostPIDRunning: func(name string) bool { return auditdRunning },
		FalcoDirs:      []string{"/opt/manage-agent/plugins/security_sensor"},
	}
}

// 决策矩阵全量锚定（TuxBuddy#35 二期三档口径 + 缺席降级）。
func TestDecideMatrix(t *testing.T) {
	cases := []struct {
		name               string
		release            string
		btf                bool
		falco              string
		auditctl, ausearch string
		auditd             bool
		wantTier           string
	}{
		{"tierA-Ubuntu24", "6.8.0-40-generic", true, "/usr/bin/falco", "", "", false, TierFalco},
		{"tierA-OC9", "5.14.0-70.el9.aarch64", true, "/opt/manage-agent/plugins/security_sensor/falco", "", "", false, TierFalco},
		{"tierA边缘5.8", "5.8.0", true, "falco", "", "", false, TierFalco},
		{"tierA缺falco", "6.8.0-40-generic", true, "", "", "", false, TierNone},
		{"tierA缺BTF", "6.8.0-40-generic", false, "/usr/bin/falco", "", "", false, TierNone},
		{"tierB-RHEL8", "4.18.0-553.el8.x86_64", false, "", "/sbin/auditctl", "/sbin/ausearch", true, TierAuditd},
		{"tierB缺auditctl", "4.18.0-553.el8.x86_64", false, "", "", "/sbin/ausearch", true, TierNone},
		{"tierB缺ausearch", "4.18.0-553.el8.x86_64", false, "", "/sbin/auditctl", "", true, TierNone},
		{"tierB缺auditd运行", "4.18.0-553.el8.x86_64", false, "", "/sbin/auditctl", "/sbin/ausearch", false, TierNone},
		{"tierC-CentOS7", "3.10.0-1160.el7.x86_64", false, "", "/sbin/auditctl", "/sbin/ausearch", true, TierNone},
		{"内核解析失败", "not-a-version", true, "falco", "", "", true, TierNone},
		{"5.7归tierB", "5.7.19", false, "", "/sbin/auditctl", "/sbin/ausearch", true, TierAuditd},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := fakeProbe(tc.release, tc.btf, tc.falco, tc.auditctl, tc.ausearch, tc.auditd)
			got := Decide(p.Detect())
			if got.Tier != tc.wantTier {
				t.Fatalf("tier=%s want=%s reason=%s", got.Tier, tc.wantTier, got.Reason)
			}
			if got.Reason == "" {
				t.Fatal("决策必须带人可读 reason（台账上报口径）")
			}
		})
	}
}

// tier A 决策时 Reason 必须包含 falco 实际路径（台账可追溯）。
func TestDecideTierAReasonCarriesFalcoPath(t *testing.T) {
	p := fakeProbe("6.8.0-40-generic", true, "/usr/bin/falco", "", "", false)
	d := Decide(p.Detect())
	if d.Tier != TierFalco {
		t.Fatalf("tier=%s", d.Tier)
	}
	for _, want := range []string{"/usr/bin/falco", "6.8.0-40-generic"} {
		if !contains(d.Reason, want) {
			t.Errorf("reason 缺 %q: %s", want, d.Reason)
		}
	}
}

// 降级 Reason 必须点名缺失项（fail-fast 且可运维）。
func TestDecideDegradedReasonNamesMissing(t *testing.T) {
	p := fakeProbe("6.8.0-40-generic", false, "", "", "", false)
	d := Decide(p.Detect())
	for _, want := range []string{"BTF", "falco"} {
		if !contains(d.Reason, want) {
			t.Errorf("降级 reason 缺 %q: %s", want, d.Reason)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

// Detect 打真机：hostPID 视角 /proc 存在 → HostPIDRunning 不 panic；
// Uname 在 Linux 上能读到 release（macOS 构建可跑测试但不断言真值）。
func TestNewProbeDetectDoesNotPanic(t *testing.T) {
	p := NewProbe()
	caps := p.Detect()
	_ = caps.KernelRelease
	if caps.KernelParsed && caps.Kernel[0] == 0 {
		t.Fatalf("解析成功但 major=0: %+v", caps.Kernel)
	}
}
