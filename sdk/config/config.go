// Package config 统一插件 YAML 配置加载，基于 github.com/oekit/core/config
// （manage-plugins#6：替换各插件手写的 os.ReadFile + yaml.Unmarshal）。
//
// 统一后的行为：
//   - 展开 ${VAR} / ${VAR:default} 环境变量占位（与主仓 manage-agent 等同源语义）；
//   - 严格键面判定（WithStrict）：拼错/已下线的键报错并附该层合法键清单与
//     近似拼写建议，不再静默忽略；
//   - 解码后接线结构体 tag（env 覆盖 → 默认值 → 校验），插件已有的
//     applyDefaults 逻辑保持不变，仍在其后执行。
//
// 例外：relay 插件清单形态（app.conf.yml 里 manifest 键与 relay: 段共存）
// 需要先做形态识别，只对 relay: 子文档启用严格判定，见 relay/config。
package config

import (
	"bytes"
	"fmt"

	ekitconfig "github.com/oekit/core/config"
	"gopkg.in/yaml.v3"
)

// LoadFile 读 path 指向的 YAML 配置并解码到 dst（严格模式）。
// 语义与 oekit config.LoadFile + WithStrict 一致；插件运行时配置的标准入口。
func LoadFile(path string, dst any) error {
	return ekitconfig.LoadFile(path, dst, ekitconfig.WithStrict())
}

// Unmarshal 解码 YAML 字节到 dst（严格模式）——与 LoadFile 同一套错误面，
// 配置来自 API 下发 / 模板产物 / 测试夹具时用。
func Unmarshal(data []byte, dst any) error {
	return ekitconfig.Unmarshal(data, dst, ekitconfig.WithStrict())
}

// UnmarshalLenient 解码 YAML 字节到 dst（不启用严格判定）。
// 仅限存量兼容形态：旧版平铺 relay 配置（无 relay: 包裹）允许含历史键，
// 升级路径收敛后应移除。
func UnmarshalLenient(data []byte, dst any) error {
	return ekitconfig.Unmarshal(data, dst)
}

// ExtractSection 从 YAML 文档中按顶层键摘取子文档并重新序列化为字节。
// 用于「插件清单 + 功能段」形态的配置（如 agent 插件清单 name/exec_path 等
// 字段与 vuln_scanner: 段共存）：清单字段归 agent 消费，插件侧对摘出的
// 功能段子文档做严格判定，互不越界。
// 返回 found=false 表示文档中没有该顶层键。
func ExtractSection(data []byte, key string) (sub []byte, found bool, err error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, false, fmt.Errorf("parse config: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, false, nil
	}
	mapping := doc.Content[0]
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			node := mapping.Content[i+1]
			var buf bytes.Buffer
			enc := yaml.NewEncoder(&buf)
			enc.SetIndent(2)
			if err := enc.Encode(node); err != nil {
				return nil, true, fmt.Errorf("re-encode %s section: %w", key, err)
			}
			_ = enc.Close()
			return buf.Bytes(), true, nil
		}
	}
	return nil, false, nil
}
