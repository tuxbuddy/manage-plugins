# security-sensor — 运行时入侵检测 daemon 插件（TuxBuddy#35 二期）

节点侧插件复用现有检测引擎，输出 `security-event/v1` JSON Lines。
宿主自动转发 46 和正式台账仍待联调。默认保持关闭。
[C06 可复跑样例](testdata/c06/README.md) 单列已测能力、拒绝与未测项。

## 三档引擎选择（启动时 doctor 实测，**不猜**）

| 档 | 内核 | 引擎 | 前提（doctor 实测项） |
| --- | --- | --- | --- |
| A（falco） | ≥5.8 且有 BTF | Falco modern eBPF | BTF 存在 + falco 二进制可寻（捆绑目录 → PATH） |
| B（auditd） | 4.18–5.7 | auditd 规则面 | auditctl + ausearch 在 PATH（audit ≥3.0）且 auditd 运行 |
| C（不支持） | <4.18 | —（显式降级 + reason） | 不承诺运行时检测（D3），建议仅基线扫描 |

降级语义：前提缺失时 doctor 给结构化 reason（缺什么、怎么补），daemon 空转
驻留并每 10 分钟重测——**引擎后装无需重启插件**。

## 双层默认关

- 外层：插件清单 `security_sensor.yml` 的 `enable: false`（agent 不拉起）；
- 内层：`security_sensor.enabled: false`（拉起后空转驻留，零检测零外呼）。

## doctor（能力报告）

```bash
./security_sensor            # 默认 -doctor
```

输出 JSON：tier 决策 + 实测事实（kernel release / BTF / falco 路径 /
auditctl/ausearch / auditd 运行态）。`supported=false` 属预期环境状态，
不以非零码退出。

## daemon 模式

```bash
./security_sensor -daemon -config /path/to/security_sensor.conf.yml
# 清单形态（MANAGE_PLUGIN_CONFIG 指向 <name>.yml）自动识别 security_sensor: 段
```

行为：doctor → 引擎选择（`engine: auto` 取最高可用档；显式指定但不可用
→ 结构化降级）→ 采集循环（falco spawn JSON 输出 / auditd ausearch 轮询）
→ `severity_floor` 过滤 → stdout 事件流。SIGTERM/SIGINT 优雅停止。

## 事件契约（security-event/v1）

```json
{"schema":"security-event/v1","kind":"Terminal shell in container",
 "severity":"high","observed_at":"2026-12-27T00:00:00Z","engine":"falco",
 "output":"shell spawned (user=root)","fields":{"container.name":"web-1"}}
```

severity ∈ info|low|medium|high|critical（falco priority 词映射见
internal/event；未知词保守降 medium）。D4 规定仅达到 high 及以上
且满足入账与告警开关条件时才允许内呼告警，进度见
[manage-service#153](https://github.com/tuxbuddy/manage-service/issues/153)。

## 配置（严格键面，sdk/config 加载）

| 键 | 缺省 | 说明 |
| --- | --- | --- |
| `enabled` | false | 内层开关（默认关） |
| `engine` | auto | auto/falco/auditd |
| `falco_path` | —（doctor） | falco 二进制显式路径 |
| `falco_rules` | —（默认规则集） | falco 规则集文件 |
| `auditd_key` | MANAGE_SENSOR | auditctl -k 规则关键字 |
| `poll_interval_sec` | 15 | auditd 轮询间隔（下限 5） |
| `severity_floor` | info | 输出事件 severity 下限 |

## 构建

```bash
bash build.sh   # 产出 bin/plugins/security_sensor/security_sensor + 清单
```

## 引擎物料

- **falco**（tier A）：官方包安装（`falcosecurity` 仓库）或二进制落位到
  `/opt/manage-agent/plugins/security_sensor/falco`（捆绑目录，doctor 优先
  搜索）；规则集默认 falco 内置 rules，站点自定义经 `falco_rules` 注入。
- **auditd**（tier B）：RHEL 系原生组件零安装；节点规则面以
  `auditctl -a always,exit -F arch=b64 -S execve -k MANAGE_SENSOR` 等
  关键字打标，采集器按 key 过滤（audit ≥3.0 需支持 `--format json`）。
