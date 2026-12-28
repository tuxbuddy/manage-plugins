# 内核遥测抽查与十项判据

[B03 · #8](https://github.com/tuxbuddy/manage-plugins/issues/8) · [组织台账](https://github.com/tuxbuddy/TuxBuddy/blob/d121596a01ad8173c90a0b8ccdc9f65dfcbee0ed/docs/correctness-ledger.md) · [环境缺口 #52](https://github.com/tuxbuddy/deploy/issues/52) · [C09 门槛 5、6](https://github.com/tuxbuddy/TuxBuddy/issues/36)

2026-12-28 UTC，在 QEMU TCG 中启动 4 套 Linux 来宾内核。按各场景的 `assertions.txt` 计，32 个组合中 27 个通过，5 个因能力不足跳过。AMD64 的 5.10、6.8 和 ARM64 的 6.8 均跑通块 IO、主缺页和中断对账。4.19 只跑通主缺页、阻塞等待和采样栈三个场景。**最需要复测的是原生 ARM64 的开销和旧内核的受限行为。** 此次未在裸机验证，也未签署发布门槛。

## 证据索引

三个作业的检出日志均指向 [manage-plugins f4f5bb3](https://github.com/tuxbuddy/manage-plugins/tree/f4f5bb3f46bee6a3d950fdfa3d1f3497836746e1/ebpf-sensor) 和 [deploy 804279f](https://github.com/tuxbuddy/deploy/tree/804279f25a6c5bf6cfcf612b24f5bb72c2ac69f4/scripts/ci)。`doctor` 自报 v0.2.0，以提交号区分构建。每档 11 个探针，挂载表按矩阵判定计数，一些已提供部分能力的探针会归入降级列。下面的场景通过数单列 SKIP。矩阵的 `correctness_ok` 包含允许跳过的场景，不能单独用它报告覆盖。

| 来宾与矩阵档位 | 挂载 / 降级 / 未评 | 场景通过 / 跳过 | 固定记录与原作业 |
| --- | --- | --- | --- |
| AMD64 Debian 10，4.19.0-27，old419 | 2 / 9 / 0 | 3 / 5 | [摘要](./52253411845.json) · [作业](https://github.com/tuxbuddy/deploy/actions/runs/52253411845/job/161589777477) |
| AMD64 Debian 11，5.10.0-46，old | 11 / 0 / 0 | 8 / 0 | [摘要](./52250383809.json) · [作业](https://github.com/tuxbuddy/deploy/actions/runs/52250383809/job/161580067061) |
| AMD64 Ubuntu 24.04，6.8.0-155，new | 11 / 0 / 0 | 8 / 0 | [同一作业第二档](./52250383809.json) · [作业](https://github.com/tuxbuddy/deploy/actions/runs/52250383809/job/161580067061) |
| ARM64 Ubuntu 24.04，6.8.0-155，arm64 | 9 / 1 / 1 | 8 / 0 | [摘要](./52250389964.json) · [作业](https://github.com/tuxbuddy/deploy/actions/runs/52250389964/job/161580085232) |

### 直接观测与对照

| 观测量 | AMD64 4.19 | AMD64 5.10 | AMD64 6.8 | ARM64 6.8 |
| --- | ---: | ---: | ---: | ---: |
| 块 IO 发起 / 完成 / diskstats 增量 | 跳过 | 218350 / 218330 / 218131 | 192005 / 191825 / 191600 | 76602 / 76565 / 76423 |
| 碰撞 / 完成时无起点 / 请求表满 | — | 762 / 312 / 0 | 367 / 36 / 0 | 80 / 11 / 0 |
| 碰撞窗口 / 窗口总数 | — | 8/8 | 8/8 | 7/8 |
| 延迟事件标注降级 / 总数 | — | 14/14 | 12/12 | 11/12 |
| 慢 IO 明细发出 / 丢弃 | — | 0 / 0 | 29 / 120 | 25 / 7 |
| 主缺页累计 / 探针存活期 pgmajfault 增量 | 51/59 | 40/45 | 58/76 | 43/62 |
| 用户缺页 tracepoint 计数 | 5617 | 5518 | 5078 | 不可用 |
| 中断入口 / 出口 | — | 407920 / 407921 | 347954 / 347953 | 116933 / 116924 |
| 软中断发射 / 系统增量 | — | 404927 / 405596 | 345259 / 346446 | 42893 / 46380 |
| 硬中断发射 / 数字行增量 | — | 2999 / 3026 | 2703 / 2737 | 74028 / 87922 |

- **块 IO**。同扇区并发直写，5.10 用 dd，两个 6.8 用 fio direct。按场景脚本的完成数区间 `0.3 × 增量 − 16` 到 `3 × 增量 + 16` 判断数量级。碰撞时保留最早发起并标明不确定。`slow_dropped` 同时包含[限速与发送失败](../../ebpf-sensor/internal/probes/blockio/bpf/blockio_kern.c)，两种原因无法从该计数再拆分。它和无起点、碰撞不可相加。明细丢弃不代表同数目的 IO 未进入直方图。
- **主缺页**。清页缓存再触页，基线为探针启动时读数。累计等于窗口统计和，位于系统增量的 50% 至 100%，四档错误标签数均为 0。ARM64 缺 `exceptions:page_fault_user`，按 vmstat-only 运行。4.19 缺 `sys_enter_openat2`，保留可用的主缺页路径。每档均有一次 VFS 退出无开始、一次孤儿清理，未发现类型不匹配或起点表满。
- **中断**。以 `/proc/softirqs` 逐向量和 `/proc/interrupts` 数字行为对照，保留窗口与 Top-K 差异。三个运行档的无起点、截断、越界均为 0。入口与出口可跨窗口，不能按总量差推算丢弃。
- **能力不足**。4.19 没有可用 ring buffer，块 IO、OOM、ext4、内核异常未加载。TCP 缺 BTF。调度、回收和中断探针加载失败，分别保留校验器或重定位原因。矩阵接受预先声明的失败方式。ARM64 的 `kernel_anomaly` 没有进入本轮 runner，按 NOTE 留空。完整原因见各摘要的 `probes`。

### 开销与卸载

| 档位与原始曲线 | 浸泡时间 / 采样点 | 峰值 RSS | CPU 均值，含恢复 / 仅 steady | RSS 回落 | 程序数，前 / 中 / 后 | Map 数，前 / 中 / 后 |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| old419 | 未跑 | — | — | — | 无 bpftool | 无 bpftool |
| [old](./old-perf.csv) | 240 s / 28 | 38.6 MiB | 0.84% / 0.82% | 10 s | 9 / 59 / 9 | 0 / 65 / 0 |
| [new](./new-perf.csv) | 420 s / 46 | 39.7 MiB | 0.99% / 0.95% | 10 s | 13 / 63 / 13 | 1 / 66 / 1 |
| [arm64](./arm64-perf.csv) | 420 s / 46 | 40.6 MiB | 9.22% / 3.51% | 20 s | 13 / 61 / 13 | 1 / 66 / 1 |

沿用[部署脚本](https://github.com/tuxbuddy/deploy/blob/804279f25a6c5bf6cfcf612b24f5bb72c2ac69f4/scripts/ci/ebpf-kernel-matrix.sh)的进程采样算法，恢复与稳定两段合计 12 / 30 / 30 点。仅稳定段 6 / 24 / 24 点供定位差异。ARM64 恢复首点达到 160.55%，单看稳定段仍超过 1%。本轮仅 new 执行 50 MiB、1% 等硬判，old 与 arm64 为观察档。三档均观察到 profile 启动、卸载、RSS 回落至均值 105% 以内及 TERM 退出。程序和 Map 计数来自同档的挂载对照，不能据此推断所有对象身份均相同。

[历史压测报告](https://github.com/tuxbuddy/deploy/blob/804279f25a6c5bf6cfcf612b24f5bb72c2ac69f4/docs/PERF_EBPF_MATRIX.md) 来自其他构建。全进程树预算和常驻路径仍看 [manage-agent#127](https://github.com/tuxbuddy/manage-agent/issues/127)，此处仅计传感器。暂不以 TCG 推算真机吞吐和生产占用。

## 十项如何复核

下表沿用[组织 #10](https://github.com/tuxbuddy/TuxBuddy/issues/10) 的顺序。第 1–6、8–10 项在本页固定的插件提交复核，测试路径均在 `ebpf-sensor` 模块。M 指上述四档实跑，G 指下方的 Go 测试，K 是独立的 kind 联调。历史记录可从[逐项台账](https://github.com/tuxbuddy/TuxBuddy/blob/d121596a01ad8173c90a0b8ccdc9f65dfcbee0ed/docs/correctness-ledger.md)、[矩阵扩面 #17](https://github.com/tuxbuddy/deploy/issues/17) 和[旧版 K8s 实跑](https://github.com/tuxbuddy/manage-agent/actions/runs/49241348452) 追溯。

| 判据与测试 | 真值、复跑项目 | 本轮边界 |
| --- | --- | --- |
| 1 [块 IO 配对](../../ebpf-sensor/internal/probes/blockio/blockio_test.go) | G `./internal/probes/blockio` 同扇区、部分完成、重排。M `blockio` 与 diskstats 对照 | 三档通过。4.19 跳过。无请求 ID 时配对仍有歧义 |
| 2 [主缺页](../../ebpf-sensor/internal/probes/vfs/vfs_test.go) | G `./internal/probes/vfs` 校验基线、读数失败和停探针。M `vfs` 与 vmstat 对照 | 四档通过。ARM64 没有用户缺页 tracepoint |
| 3 [中断配对](../../ebpf-sensor/internal/probes/irq/irq_test.go) | G `./internal/probes/irq` 嵌套、连发、越界。M `irq` 对照软硬中断分母 | 三档通过。4.19 加载失败 |
| 4 [阻塞与等待](../../ebpf-sensor/internal/probes/offcpu/offcpu_test.go) | G `./internal/probes/offcpu` 检查分级与符号化。M `offcpu` 以受控睡眠与切出进程对照 | 四档通过。运行队列延迟不等同自愿睡眠时长 |
| 5 [用户栈和 Build ID](../../ebpf-sensor/internal/probes/profile/usersym_test.go) | G `./internal/probes/profile` 检查 ELF、去符号与回退。M `profile` 核对样本与折叠栈 | 四档通过。缺调试符号仍会保留地址 |
| 6 [探针租约](../../ebpf-sensor/internal/lease/lease_multiprocess_test.go) | G `./internal/lease` 同时争抢、进程复用和损坏恢复。M 检查 `lease.status` | 四档观察到取得租约。虚拟机内未另做跨进程争用 |
| 7 [容器归属](../../ebpf-sensor/internal/cri/cri_test.go) | G `./internal/cri` 检查负缓存和缺 CRI。K 以 Pod 和运行时标识对照 | 见下文。其他运行时和十集群未测 |
| 8 [本地容量](../../ebpf-sensor/internal/budget/budget_test.go) | G `./internal/budget` 并发预留和超限。M 记录 Map 预留估算与卸载 | 上限 33554432 B，估算峰值 4.19 为 12500896 B，其余为 15216988 B。未测持久化磁盘上限和完整进程树 |
| 9 [进度与实现](../../ebpf-sensor/internal/readmecheck/readmecheck_test.go) | G `bash scripts/reconcile-readme.sh --check` 对照探针注册表 | 本插件验证通过。未评其他实现 |
| 10 [多内核与架构](https://github.com/tuxbuddy/deploy/blob/804279f25a6c5bf6cfcf612b24f5bb72c2ac69f4/scripts/ci/kernel-matrix-tiers.yaml) | M 以 [8 个场景脚本](../../ebpf-sensor/scripts/correctness-scenarios.sh) 和能力声明对照。档位源摘要见 JSON | 四档按矩阵预期结束。原生 ARM64、4.19 卸载核对与独立安全传感器均待补 |

**K 的独立补充**。[宿主 acfe331 的实跑作业](https://github.com/tuxbuddy/manage-agent/actions/runs/52257520674/job/161603134584) 使用 [插件标签 v0.2.0](https://github.com/tuxbuddy/manage-plugins/tree/b32677ab576eef64aec79cc4867ed03dc6e16a34)、kind v0.33.0、Kubernetes v1.37.0 和 Linux AMD64 7.0.0-1024-azure。长生命周期 Pod 命中 6 条带标签事件，短生命周期 Pod 命中 3 条，缺 CRI socket 时返回显式降级。计数是事件条数，不能折算成采集率。它与矩阵插件的 `ebpf-sensor/internal/cri` 目录一致，构建提交不同。复跑时仅在独立的一次性 Linux 环境使用 [宿主脚本](https://github.com/tuxbuddy/manage-agent/blob/acfe33174fef703a79668e03418dcf11565953a5/scripts/ci/k8s-enrichment-e2e.sh)，指定独立的插件检出目录 `PLUGINS_DIR`，执行 `K8S_E2E_STRICT=1 bash scripts/ci/k8s-enrichment-e2e.sh`。不要复用已有集群。

### 复跑

1. **本地摘要**。在插件仓执行 `python3 -B docs/b03/check.py`（Python 3.11 以上）。若仍可下载原始 Actions 归档，保留 ZIP 原始字节，按运行号命名，例如 `52250383809.zip`。执行 `python3 -B docs/b03/check.py --archives /path/to/archives`。本次核过三份归档和 245 个场景文件。作业归档有保留期，仓内长期保留汇总、曲线和摘要，未复制来宾磁盘或原始日志。
2. **G**。在插件仓的 `ebpf-sensor` 执行 `go test -count=1 ./...`、`go vet ./...` 及 `bash scripts/reconcile-readme.sh --check`。本地 Go 1.27.5、macOS ARM64 的 22 个包通过，按 Go 事件计 290 个含子测试的通过结果。`TestReadProcMapsSelf` 因缺少 Linux procfs 跳过。本地结果仅验证代码路径。
3. **M**。在独立 Linux 测试机按[工作流](https://github.com/tuxbuddy/deploy/blob/804279f25a6c5bf6cfcf612b24f5bb72c2ac69f4/.github/workflows/ebpf-kernel-matrix.yaml)准备 QEMU、固件、cloud-image-utils 和 jq。先运行 `bash scripts/ci/ebpf-kernel-matrix.sh --self-test`（本次 34 项通过）。手动工作流参数分别为 `tier=both, perf=true`、`tier=arm64, perf=true` 和 `tier=old419, perf=false`，都关闭保留 VM 与启动诊断。工作流默认取当时的插件主线，云镜像也会更新。重跑必须核对两个检出及实际内核。要固定源码，用同级目录检出上文两个 SHA，每档用干净目录运行以下命令，`TIER` 取 `both`、`arm64` 或 `old419`。

```sh
set -eu
case "$TIER" in
  arm64) arch=arm64; perf=1 ;;
  both) arch=amd64; perf=1 ;;
  old419) arch=amd64; perf=0 ;;
  *) exit 2 ;;
esac
(cd manage-plugins/ebpf-sensor && GOARCH="$arch" bash build.sh)
cd deploy
bash scripts/build-offline-bundle.sh --no-images --no-chart \
  --out "dist/bundle-$TIER" --ebpf-sensor ../manage-plugins/bin/plugins/ebpf_sensor
PERF="$perf" bash scripts/ci/ebpf-kernel-matrix.sh --tier "$TIER" \
  --bundle "dist/bundle-$TIER" --out "dist/results-$TIER"
```

## 留给下一轮

优先复核原生 ARM64 的恢复段和稳定段，保留峰值与丢弃，再看 4.19 可获得 bpftool 的隔离镜像，以及 ARM64 内核异常探针为何未纳入。安全事件 46、Falco / auditd 可用性及默认关闭的成本须由 [deploy#52](https://github.com/tuxbuddy/deploy/issues/52) 独立验证。双集群的身份和时间窗另见 [deploy#34](https://github.com/tuxbuddy/deploy/issues/34)。
