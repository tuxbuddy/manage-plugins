package config

import "testing"

// 随仓分发的 app.conf.yml 必须能通过统一加载器的严格键面判定
// （manage-plugins#6）：配置与结构体漂移时该用例先红。
func TestShippedAppConf_StrictLoad(t *testing.T) {
	if _, err := NewAppConfig("../app.conf.yml"); err != nil {
		t.Fatalf("shipped app.conf.yml must load under strict mode: %v", err)
	}
}
