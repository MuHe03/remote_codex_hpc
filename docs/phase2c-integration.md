# Phase 2C 离线发布候选

`integration/phase2c` 面向离线合成验证。此版本已通过本地回环链路测试。跨机器通信、真实历史同步、自动续跑和生产部署均未验收。这里的操作限于隔离环境。

## 数据流与权限

1. [Sender](../apps/host-agent/metadata-only/v1/README.md) 使用临时合成输入。共享配置只由一个 Index 采集。Node 角色只注册、心跳和释放。每个来源的私有 SQLite 库保存随机来源标识、别名、待发送页及确认摘要。写入队列后再发送，收到匹配 ACK 才更新进度，最后一页确认后提交快照。状态缺失或冲突时停止核对，切勿重建队列跳过错误。
2. 传输限回环 TLS 1.3 和临时双向认证。只允许 register、heartbeat、events、release。投影允许来源和项目别名、会话标识、已确认的线程标识、有限的时间与证据字段。标识和时间仍可关联活动。禁止传输正文、提示、预览、路径、技能、命令、凭据和原始记录。
3. Gateway 依证书映射确定权限。`nodeOnly` 禁止提交事件，`allowRuntime` 仅显式允许的来源可以声明运行时证据，两者互斥。历史 Sender 省略运行时证据。标准 v1 响应须一次编码成 UTF-8，成功和错误响应的唯一 Content-Length 等于实际字节数。拒绝分块响应，不把失败当作确认。详见[接口勘误](../tests/phase2b/contract/AGENT-CONTRACT-V1.md)。
4. Relay 持久化来源与批次，维护 SQLite 增量投影。Portal 根据版本、游标和筛选条件分页，展示来源、聚合计数及用户标注。过期证据不得推断为活跃状态。
5. 旧 H3 同步通道独立。启动器先重置审批，再加载受信任的私有 Bash 配置，核对 observe 和字面 true。env -i 显式传必要标志。Agent 在依赖导入、游标、尾读和发现前校验主入口及三项环境条件。环境变量可由同账号伪造，仅防误启。审批旧 observe 会开放旧数据路径。合成测试保持 RELAY_SYNC_APPROVED=false，正向启动器测试只运行替身。

## 分支与构建

统一基准为 `integration/phase2b` 的 `42c73ba54c04`。Laptop 维护安全修复和集成，HPC 维护 Sender，VM 维护服务端和验收。按下列次序使用保留父提交的合并，先核对来源 SHA。若来源变化，先复核差异。

| 顺序 | 已审核版本 | 内容 |
|---|---|---|
| 1 | 4e26e06c5c28 | H3 安全恢复、入口与生成器 |
| 2 | 069bc2178a97 | HPC 合成 Sender 和独立回归 |
| 3 | 1df54ecfcff4 | 联合测试，已含服务端 431e91cd37da |

不要重新套用交付补丁。后续功能从已确认基线单独建分支。保留上游许可证。构建旧 Agent 仅在固定上游 `51d4fcc7a12f` 的干净临时源码副本中，用 Python 3.10+ 执行本候选的 `tools/patch.py agent`，比较生成的 agent.js 和 codex-app-server-runner.js。已集成源码无需重复生成。

## 合成回归

需要完整 Git 历史和 Node 24。Windows 或 Linux 在仓库根目录运行以下命令。2B 测试按 SHA 校验从 Git 提取的迁移基线。

```sh
node tests/phase2b/offline.cjs
node --test tests/metadata-response.test.cjs
node tests/phase2c/fixture-parity.cjs
```

独立 Sender 固定其传输校验器。服务端使用 cloud/metadata-v1.cjs 执行额外授权，服务端测试复用 2B 契约。共享 JSON 必须逐字节相同。修改协议时同时验证两套行为，保留各自权限边界。

Linux 需 Bash、OpenSSL 3、iproute2、coreutils、procfs、本地 SQLite 文件锁和 Node 24 内置 SQLite。用独立非特权环境，只读源码、仅 lo 网卡、私有临时文件系统、空 HOME 指向 /tmp，移除凭据和真实数据挂载。设置私有可写 ARTIFACT_DIR，保持 SENDER_ROOT 未设置以测试当前源码。Node 和 OpenSSL 须在隔离 PATH 可见。以下命令从仓库根逐条运行。

```bash
export RELAY_SYNC_APPROVED=false
node tests/h3/check.cjs
bash tests/h3/launcher.sh
node tests/phase2c/tests/pages.cjs
bash apps/host-agent/metadata-only/v1/verify.sh bench
runner=tests/phase2c/acceptance/run.sh
bash "$runner" regression
bash "$runner" first
bash "$runner" performance 101
for suite in faults multi privacy journals; do bash "$runner" "$suite" || exit 1; done
```

[联合测试说明](../tests/phase2c/README.md)包含外部原始 Sender 校验、独立临时证书、双浏览器和 A/B 复现方法。禁止关闭 Chromium 沙箱。不要提交输出、测试身份或数据文件。

## 性能与下一步

[已知性能问题](metadata/PERFORMANCE.md)包括限额下投影维护和首屏延迟波动。万条数据的首屏曾达约 579 ms，超过 200 ms 目标。保留配额和负载信息，交替测量新旧版本，记录每页事务、投影开销、限流和内存。在验证 ACK、标注和过期语义之前不调整数据库持久性。

Phase 2C-3 计划先确认站点及项目许可、限时连接方式、独立身份和撤销流程。只使用隔离测试服务与合成数据，从 101 条开始，核验断线重连、租期、重放、证书撤销、停止与清理。此阶段没有通用跨机传输适配器，禁止直接将回环测试指向生产。任何真实数据授权均需独立审核。
