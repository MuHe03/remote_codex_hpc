# Phase 2B · 离线会话元数据

独立开发模块，Linux 和 Node 24。零 npm 依赖。未接入 Agent 入口，没有真实环境 CLI、传输、消息游标、技能扫描、命令轮询、runner 或 writer 探测。旧版 observe 保持原行为，**不要将旧版连接到真实历史库进行元数据测试**。

## 复核

在本目录、独立进程内以 Node 24 执行以下命令。仅使用合成数据，使用本地临时磁盘。dry-run 不接受任何参数，输出单个 JSON。基准程序一次测一个规模，逐次串行运行。没有后台任务。

```bash
bash verify.sh
TMPDIR=/tmp node dry-run.cjs
TMPDIR=/tmp node bench.cjs 1000
TMPDIR=/tmp node bench.cjs 5000
TMPDIR=/tmp node bench.cjs 10000
```

verify.sh 生成私有临时目录，清空继承环境，植入合成标记，检查成功和失败输出。test-barrier.cjs 将测试进程的 CommonJS 依赖限制在指定内置模块和本目录的已知文件，防止误引入网络、Agent、子进程与消息模块。这是回归检查，不能替代正式部署时的文件系统和网络权限。不要在日志中输出任意异常对象。

## 内部接口

1. config.cjs 的 configure 接受显式配置对象。example.config.json 使用虚构路径，目录必须存在。每个服务器固定 serverId，配置 hostSuffix，在运行机器上从 os.hostname 获取短主机名，组成 hostId。配置不能覆盖节点。每个逻辑历史库在不同节点使用相同 profileId，实际挂载点可不同。禁止把同一目录的两个别名登记成两个 Profile。跨机器是否同一存储需要所有者登记，不能从路径推断。
2. 各 Profile 维护授权项目根的本地映射。只解析已登记根下的绝对 cwd，按真实路径的最长目录边界匹配。未分配为 null。跳过失效目录、越界链接、父级跳转与相似前缀。注销项目、挂载点或目录拓扑改变后重新 configure 并重建 collector。目录改指期间不承诺一致快照。
3. collector.cjs 的 createCollector(cfg).scan() 返回 records、changed 和 metrics。一个实例可多次扫描。invalidate 清除增量状态，inspectCache 仅供合成测试。在内存中按随机密钥摘要保存文件标识、属性签名和投影。缓存不含原始文件名、目录、消息或完整索引对象。每次重启重新扫描。签名基于 dev、inode、size、mtimeNs 和 ctimeNs；仅用于变化检测。
4. adapter.cjs 的 project 与 serializeDryRun 根据已批准配置重新构造局部白名单。输出 format 固定 local-dry-run。额外字段丢弃，非法标量拒绝。未实现线上协议。后续需要对模式、项目授权、版本、分页、重放、删除和隔离单独验收，未分类记录默认不应出站。

## 读取和身份

- 先处理 session_index.jsonl。仅投影 id 或 sessionId、created_at 和 updated_at。索引可能缺失且没有可信原生身份和 cwd，因此再处理 sessions 内的 rollout-*.jsonl。支持根目录和按年、月、日的标准层次。忽略其他布局、归档目录和非预期文件。目录通过 Linux 文件描述符固定，不跟随历史目录、索引或 rollout 链接，拒绝多硬链接文件。打开前后比对文件签名，扫描不稳定则留待下轮。
- projection.cjs 不对整行做 JSON.parse。按字节跳过非目标值，只解码有限键名和指定标量。索引分块处理，rollout 仅投影首个换行终止的对象，读取块 256 字节。最后一块可能包含后续行字节，但不解析后续消息。单行上限 64 KiB，最多 48 层，复用并清零缓冲。超限、损坏、截断或元信息在后续行时，降级为候选或 unknown，不为提高命中率继续翻阅正文。索引更新时整份重投影。
- model.cjs 只接受结构化 session_meta.payload.id、或另一路由已认证 app-server 提供的 thread/started.params.thread.id 作为可确认来源。后者是 trustedThreadStarted 的显式调用前提，尚未连接真实事件源；不得将文件、命令或用户 JSON 直接交给它。文件中伪造的同名通知不会进入该路径。元信息证明记录标识，不证明进程、锁、账号或文件来源经过签名认证。
- 合法的 sessionId、索引 ID 和文件名只提供待确认候选。冲突值隔离。没有确认身份时 nativeThreadUUID 为 null。多来源不一致不得按时间或文件位置强制合并。确认身份的逻辑键是 serverId、profileId、nativeThreadUUID。输出保留逐条观察，同键逻辑合并由 Relay 执行。不同项目可引用同一线程。
- 观察者为当前实际物理节点，不能推断执行节点。writerActive、runtimeStatus 和 runningNode 均为 unknown，runtimeEvidence 为 none。时间是数据源声称的时间。索引更新仅为活动代理，非最后命令执行证据。无来源、非法日历、无时区或逆序时间会被舍弃或标记冲突。绝不使用 mtime 推断活跃。
- observationRef 仅在一个采集器实例内稳定，不能作跨进程持久键。不存在的记录不发墓碑。errors、unstable、invalidRows 和 skipped 要分开处理，不能从未发现推断删除。缓存命中仍有每文件元数据请求，网络文件系统代价必须另测。

## 明确不在本阶段的功能

不协商真实注册、心跳、事件或传输包，不复用 v1 发现的拆包兼容路径，不生成执行命令，不自动开启任何同步。只有 VM 契约明确并获准后才单独实现。现有 H3 源码无需改动即可回退。
