//go:build linux

package hardware

import (
	"slices"
	"strings"
	"testing"
)

// 未安装 iproute2 的系统（PATH 里找不到 ip）退回 netlink 取地址，IPv4 在前、IPv6 在后。
// 完整链路依赖 Linux sysfs（/sys/class/net），放 linux 专属文件，
// 取地址与排序逻辑的全平台覆盖见 net_test.go。
func TestGetIfaceIPs_FallsBackToNetlink(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	ips := getIfaceIPs("lo")
	if !slices.Contains(ips, "127.0.0.1/8") {
		t.Fatalf("getIfaceIPs(lo) = %v without iproute2, want it to contain 127.0.0.1/8", ips)
	}
	seenIPv6 := false
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			seenIPv6 = true
		} else if seenIPv6 {
			t.Fatalf("getIfaceIPs(lo) = %v: IPv4 address listed after an IPv6 address", ips)
		}
	}
}
