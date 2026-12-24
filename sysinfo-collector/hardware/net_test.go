package hardware

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// getIfaceIPsNetlink 只依赖标准库 net 接口（回退路径的取地址与排序逻辑），全平台可跑；
// 带 sysfs/iproute2 的完整回退链路见 net_linux_test.go（lo 命名与 sysfs 路径都是 Linux 专属）。
func TestGetIfaceIPsNetlink_OrderAndLoopback(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list interfaces: %v", err)
	}
	var lo *net.Interface
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagLoopback != 0 {
			lo = &ifaces[i]
			break
		}
	}
	if lo == nil {
		t.Skip("no loopback interface on this host")
	}

	ips := getIfaceIPsNetlink(lo.Name)
	if len(ips) == 0 {
		t.Fatalf("getIfaceIPsNetlink(%s) is empty, want at least the loopback address", lo.Name)
	}
	// 回退实现保证 IPv4 在前、IPv6 在后（与 ip 命令输出顺序一致）。
	seenIPv6 := false
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			seenIPv6 = true
		} else if seenIPv6 {
			t.Fatalf("getIfaceIPsNetlink(%s) = %v: IPv4 address listed after an IPv6 address", lo.Name, ips)
		}
	}
	if !slices.ContainsFunc(ips, func(ip string) bool {
		return !strings.Contains(ip, ":") && strings.HasPrefix(ip, "127.")
	}) {
		t.Fatalf("getIfaceIPsNetlink(%s) = %v, want an IPv4 loopback 127.0.0.0/8 address", lo.Name, ips)
	}
}

func TestReadOneLine_NonExist(t *testing.T) {
	if got := readOneLine(filepath.Join(t.TempDir(), "no-such")); got != "" {
		t.Errorf("missing file: got %q, want empty", got)
	}
}

func TestReadOneLine_TrimsAndOnlyFirstLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.txt")
	content := "  first-line  \nsecond-line\nthird"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := readOneLine(path)
	if got != "first-line" {
		t.Errorf("got %q, want %q", got, "first-line")
	}
}

func TestReadOneLine_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(path, []byte{}, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := readOneLine(path)
	if got != "" {
		t.Errorf("empty file: got %q, want empty", got)
	}
}

func TestReadUint64(t *testing.T) {
	dir := t.TempDir()

	// 合法数字
	okPath := filepath.Join(dir, "num.txt")
	if err := os.WriteFile(okPath, []byte("12345\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readUint64(okPath); got != 12345 {
		t.Errorf("readUint64 num = %d, want 12345", got)
	}

	// 非法数字
	badPath := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(badPath, []byte("not_a_number"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readUint64(badPath); got != 0 {
		t.Errorf("readUint64 bad = %d, want 0", got)
	}

	// 文件不存在
	if got := readUint64(filepath.Join(dir, "missing")); got != 0 {
		t.Errorf("readUint64 missing = %d, want 0", got)
	}
}
