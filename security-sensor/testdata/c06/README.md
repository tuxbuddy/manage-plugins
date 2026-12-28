# C06 · 安全事件样例与启动条件

[插件 #9](https://github.com/tuxbuddy/manage-plugins/issues/9) · [宿主 #138](https://github.com/tuxbuddy/manage-agent/issues/138) · [入账 #153](https://github.com/tuxbuddy/manage-service/issues/153) · [检索 #39](https://github.com/tuxbuddy/manage-frontend/issues/39) · [部署 #52](https://github.com/tuxbuddy/deploy/issues/52) · [组织决定 #35](https://github.com/tuxbuddy/TuxBuddy/issues/35)

**默认关闭。** 复核基线为 [宿主 acfe331](https://github.com/tuxbuddy/manage-agent/commit/acfe33174fef703a79668e03418dcf11565953a5) 和本目录同版本的插件。清单与调试配置沿用 [3efecf9](https://github.com/tuxbuddy/manage-plugins/commit/3efecf99829380c0bbe64104834547e21a778867)，清单 v1.0.0、SDK 1、事件 v1。插件有修正，复跑按提交和制品摘要固定，不能只认清单版本。

## 两层开关和能力

| 清单 enable | 插件 enabled | 行为 |
| --- | --- | --- |
| 关 | 任意 | 宿主不调度，无子进程 |
| 开 | 关 | 仅驻留等停止，跳过探测，不采集 |
| 开 | 开 | 选择满足实测条件的引擎，配置指定的引擎不能越过能力检查 |
| 运行中停用 | 任意 | 宿主停止守护进程。正常、缺能力等待和启动失败等待均可响应终止。引擎结束后停止转发，10 分钟后复测，无空事件 |

| 合成条件 | 预期 | 尚需真机验证 |
| --- | --- | --- |
| A · 6.8 或 5.14，BTF 和可执行 Falco 都在 | falco，缺一项即降级 | Ubuntu 24.04 与相关发行版，分别验 amd64 和 arm64，确认引擎、规则制品和实际加载 |
| B · 4.18 至 5.7，auditctl、ausearch 和 auditd 进程均在 | auditd，缺组件或服务停止时降级 | RHEL 8 系，分别验架构、工具版本、数据格式与可用规则 |
| C · 3.10、未知内核、缺依赖或指定引擎不匹配 | 不采集，给出原因，保留原基线流程 | 实测缺依赖、补装、停止和回收，单列受限时段 |

使用 [Linux 内核文档](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) 给出的 `/sys/kernel/btf/vmlinux`。BTF 存在和能找到程序只说明可尝试启动，未验证真实引擎、规则质量或覆盖面。启停仍遵循部署方审批。回放不安装引擎、不修改节点规则。

## 同一份 [samples.json](samples.json)

样本版本 `c06-samples/v1`，SHA-256 为 `9f3aacd4c1a9cea33629156edeb08e8b138d5c9c24f339f40a75485a41a5a7ed`。所有节点、项目、规则和事件均为合成代号。

- 仅 `deliveries[].event` 是插件 stdout 事件。规则取 `kind`，发生时刻取 `observed_at`。样例不带原始日志、命令、账号和业务字段。插件检查 12 条，其中 3 条格式无效，9 条可序列化，过滤线 high 时输出 6 条。宿主和服务还须独立核对来源、归属和重试。
- 外层 `event_id` 是核对用的独立编号，`received_at` 是注入顺序。`node` 与 `nodes` 代表测试台的已认证归属及能力快照。它们不写入 v1，不接受事件自己声明的项目。C 档 node-d 是受限状态，不伪造告警或正常事件。正式的跨重启标识、去重保留期和能力上报仍待评审。
- 预期入账 S101、S102、S103、S104、S105。S104 晚到 60 秒，按发生时间排序。S101、S104 各有一次原样重试。S106–S108 分别是无效级别、时间和版本，S109 节点矛盾，最后一条 S101 同号异文。合计 5 条入账、2 条重复、5 条无效。独立开关都启用时仅 S101、S104、S105 可进测试告警。ops 只能看到前两条告警，不能借 S105 跨项目查详情。

## 复跑与清理

在 security-sensor 目录使用 Go 1.27.5。CI 同时检查插件模块、清单和 Linux arm64 构建。

```sh
GOWORK=off go test -race -count=1 ./...
GOWORK=off go vet ./...
shasum -a 256 testdata/c06/samples.json security_sensor.yml security_sensor.conf.yml
```

测试以临时子进程和模拟时钟覆盖缺能力、重测、断流、队列满与退出。停用时先取消调度，停止守护进程，复核无遗留子进程、无新输出，保留既定审计，清理实验容器及临时目录。开销按 [B02](https://github.com/tuxbuddy/manage-agent/issues/127) 单列进程树 RSS、五分钟单核 CPU、丢失和退出时间。未取得可标注真实事件，真实检出和误报率均未测。后续按各档分别报告已复核事件数、误报数、未知数和观察时长，禁止用合成数代替。
