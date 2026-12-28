# manage-plugins — TuxBuddy Manage 插件仓

TuxBuddy Manage 套件的**插件侧独立仓库**：插件 SDK、协议契约、共享契约库与全部内置插件。
本仓自 [tuxbuddy/manage-agent](https://github.com/tuxbuddy/manage-agent) 的 `plugins/` 目录拆出（`git subtree split`，保留完整提交历史），方便插件开发者独立迭代、提 PR 与按插件节奏发版。

宿主 `manage-agent` 通过 Go modules 依赖本仓的共享库，并按本仓的整仓版本 tag 构建插件二进制与清单一起分发。宿主侧的插件管理器（`internal/plugin`）、数据通道服务端（`internal/datachan`）、遥测管道等仍在 `manage-agent` 仓。

## 仓库结构

| 目录 | Go module | 说明 |
| --- | --- | --- |
| `sdk/` | `github.com/tuxbuddy/manage-plugins/sdk` | 插件 → 宿主推送 SDK：Unix socket 帧协议、握手/版本协商、`Capabilities` 模型、指标/事件推送、`matcher`、`kmsg`、`containerattr` |
| `protocol/` | `github.com/tuxbuddy/manage-plugins/protocol` | protobuf 契约（`.proto` 与生成代码）：`agent`（插件数据/指标/日志等受管节点消息）。旧 tms 协议包（asset/command/common/data/file/heartbeat/task）随 legacy TCP/tRPC 下线已于 2026-12-24 移除 |
| `bpfevent/` | `github.com/tuxbuddy/manage-plugins/bpfevent` | `bpf-event/v1` 契约校验器：与 `system-monitor` 共享同一份黄金向量，CI 对账防漂移 |
| `policy/` | `github.com/tuxbuddy/manage-plugins/policy` | 节点本地策略引擎（`Config` / `Engine` / `ParseYAML`）：宿主与插件（如 `ebpf-sensor -policy-file`）共用同一套裁决语义 |
| `docs/metrics-help.csv` | — | 采集面指标字典（`os_monitor` / `kernel_monitor` / `kmsg_monitor` / `relay` / `ebpf_sensor` 分组），各插件字典漂移门读取 |
| `sample/` | `github.com/tuxbuddy/manage-plugins/sample` | 新插件起步模板，配套开发指引见 [sample/README.md](sample/README.md) |
| `scripts/` | — | 可选组件抓取（`fetch-trivy.sh` / `fetch-lynis.sh` / `fetch-exporters.sh`）与 BPF 事件黄金向量同步（`sync-bpf-event-vectors.sh`） |
| `.github/workflows/ci.yml` | — | 模块矩阵（build / vet / test -race / linux-arm64 交叉编译）、打包布局、契约向量、bpf2go 漂移门禁 |

### 内置插件一览

| 目录 | 清单 `name` | 构建产物（`bin/plugins/…`） | 缺省 `enable` | 说明 |
| --- | --- | --- | --- | --- |
| `os-monitor/` | `os_monitor` | `os_monitor/os_monitor` | true | OS 基础指标采集（CPU / 内存 / 网络 / 磁盘 / cgroup / 容器） |
| `sysinfo-collector/` | `sysinfo_collector` | `sysinfo_collector/sysinfo_collector` | true | 资产 / 硬件 / 软件包 / 软件源 / 服务采集 |
| `kernel-monitor/` | `kernel_monitor` | `kernel_monitor/kernel_monitor` | true | 内核压力与网络深度采集（procfs / cgroupfs / sysfs / rtnetlink，零 eBPF） |
| `kmsg-monitor/` | `kmsg_monitor` | `kmsg_monitor/kmsg_monitor` | true | 内核日志规则监测（`/dev/kmsg`） |
| `exporter-bridge/` | `exporter_bridge` | `exporter_bridge/exporter_bridge` | false | 通用 Prometheus exporter 桥接底座（子进程 / 端点 + 回环 scrape） |
| `relay/` | `relay` | `relay/relay` | false | 通用多跳中继（L4 隧道 + 层级前缀路由，也可独立运行） |
| `vuln-scanner/` | `vuln-scanner` | `vuln_scanner/vuln_scanner` | false | trivy 漏洞深扫插件（trivy 可选组件由 `scripts/fetch-trivy.sh` 按需落位） |
| `baseline-scanner/` | `baseline-scanner` | `baseline_scanner/baseline_scanner` | false | 安全基线扫描：oscap+SSG 优先 / Lynis 兜底（`scripts/fetch-lynis.sh`） |
| `disk-health/` | `disk_health` | `disk_health/disk_health` | true | 磁盘健康：SMART / EDAC / hwmon / 内核日志证据 |
| `ebpf-sensor/` | `ebpf_sensor` | `ebpf_sensor/ebpf_sensor` | false | eBPF 内核级观测与诊断探针（`-doctor` 能力探测 / `-probe` 常驻探针） |
| `security-sensor/` | `security_sensor` | `security_sensor/security_sensor` | true | 运行时入侵检测 daemon：Falco tier A / auditd tier B / 显式降级 tier C（TuxBuddy#35 二期，`-doctor` 三档实测决策） |
| `sample/` | `sample` | — | — | 最小插件示例（模板，不参与打包） |

插件清单文件（`*_monitor.yml` / `disk_health.yml` / `ebpf_sensor.yml` / `relay.yaml` 等）随构建复制到产物根 `bin/plugin-conf/`，即宿主 `plugins_conf_dir` 扫描的配置目录。

## 快速开始

```bash
# 构建全部插件（缺省 GOOS=linux、CGO_ENABLED=0；产物落 bin/plugins + bin/plugin-conf）
make build

# 交叉编译 ARM64 目标
GOARCH=arm64 make build

# 产物根改到别处（宿主 manage-agent 构建时用 BIN_ROOT 指向自己的 bin/）
BIN_ROOT=/path/to/out make build

# 全量校验
make vet
make test

# 单模块
cd os-monitor && go test ./... -count=1
```

> 平台提示：macOS 可跑全量测试；`sysinfo-collector/hardware` 中依赖 Linux sysfs 的用例放在 `//go:build linux` 文件里，非 Linux 平台自动跳过编译。

## 模块与版本约定

- **共享库独立发版**：`sdk` / `protocol` / `bpfevent` / `policy` 是独立 Go module，版本 tag 带目录前缀：
  `sdk/v0.1.0`、`protocol/v0.1.0`、`bpfevent/v0.1.0`、`policy/v0.1.0`。
  外部插件作者直接 `require github.com/tuxbuddy/manage-plugins/sdk v0.1.0` 即可（模块的 `go.mod` 写真实版本号，不依赖仓内 `replace`）。
- **整仓打包版本**：根 tag `v0.1.0` 对应「一套可被宿主直接消费的插件包」。宿主 `manage-agent` 的 Dockerfile / 构建脚本按 `PLUGINS_VERSION` 拉取对应根 tag 构建插件与清单。
- **仓内开发**：各插件模块的 `go.mod` 用 `replace` 指向本地兄弟目录（`../sdk`、`../protocol`、`../bpfevent`、`../policy`），改共享库即时生效；共享库自身的 `go.mod` 只写发布版本 + 本地 `replace`（依赖方会忽略非主模块的 `replace`，解析到已发布版本）。

## 如何写一个新插件

1. 复制 `sample/` 为新目录（或在本仓根下新建 `my-plugin/`），改 `go.mod` 的 module 名与清单 `*.yml`。
2. 按 [sample/README.md](sample/README.md) 的完整开发指引实现采集逻辑（`sdk.PushMetricsData` / `sdk.Push` / 事件与直方图）。
3. 如需随仓打包：加 `build.sh`（参考已有插件：`BIN_ROOT` 可覆盖产物根）、写进根 `Makefile` 的 `PLUGINS`、写进 CI 的 module 矩阵。
4. 在 `docs/metrics-help.csv` 登记指标字典行——`os-monitor` / `kernel-monitor` / `kmsg-monitor` / `relay` / `ebpf-sensor` 的字典测试会做双向对账，漏登记或残留行会判红。
5. `make vet && make test` 后提交 PR。

## 与 manage-agent 的集成方式

- `manage-agent` 以 Go modules 依赖 `github.com/tuxbuddy/manage-plugins/{sdk,protocol,bpfevent,policy}`（钉在具体版本），宿主侧代码（`internal/plugin`、`internal/httpreport`、`internal/datachan` 等）直接引用这些共享库。
- 宿主构建插件二进制时按 `PLUGINS_VERSION`（根 tag）拉取本仓源码，执行 `make build` 并把 `bin/` 内容并入安装包 / 镜像（与历史 `manage-agent/plugins` 的产物布局一致）。
- 宿主 `Dockerfile` 会按需调用本仓的 `scripts/fetch-lynis.sh` 等可选组件脚本。

## 贡献与 CI

欢迎以 Issue / PR 形式一起迭代（缺陷、新插件、新采集面、文档修正均可）。PR 到 `main`；CI 门禁：

- **模块矩阵**：16 个 module 逐个 `go build` / `go vet` / `go test -race` 与 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` 交叉编译；
- **bundle 布局**：`make build` 后断言 `bin/plugins/<bin>/<bin>` 与 `bin/plugin-conf/<清单>` 齐全；
- **契约向量**：`bpfevent` 黄金向量与 `tuxbuddy/system-monitor` main 对账；
- **bpf2go 绑定**：`ebpf-sensor` 下 `go generate ./...` 后无 diff / 无未跟踪产物。

提交信息沿用仓内约定（如 `feat(plugin): ...`、`fix(plugin): ...`、`chore(deps): ...`）。新增目录/模块/指标时请同步更新 CI 矩阵、`Makefile` 与 `docs/metrics-help.csv`。

## 许可证

本项目采用 **GNU General Public License v2.0 only**（SPDX: `GPL-2.0-only`，见 [`LICENSE`](./LICENSE)）。自 `tuxbuddy/manage-agent` 的 `plugins/` 目录拆出并源自 OpenCloudOS OCManager / ocm-agent（GPL-2.0）的归属声明、第三方组件与同步数据说明见 [`NOTICE`](./NOTICE)。
