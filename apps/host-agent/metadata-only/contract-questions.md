# Phase 2B · 接口对齐

以下为离线开发结果，尚未提交网络请求或接入生产。补丁仅新增 apps/host-agent/metadata-only 目录，以 2.4.12 固定提交 51d4fcc7a12fa62b2a5293a1555f653e7ee6ac5d 和 H3 补丁为基线。

## 模型及安全边界

首版只返回内存观察记录，未生成任何线上请求。候选记录内部可见，待确认区与 VM 的具体对接方式需由契约决定。可用 node dry-run.cjs 生成 4 条合成观察样例。测试根目录和伪项目名称不会替代真实注册配置。

| 字段 | 语义 |
|---|---|
| serverId、profileId、projectId | 每台服务器使用稳定服务器别名。共享一套历史库时由所有者给不同挂载点相同的 profileId，独立历史库不能共用。项目可跨 Profile，多目录可映射到同一项目。无法匹配为 null。 |
| physicalNodeId、observedNode、hostId | 前两项取实际小写短主机名，第三项由短主机名和配置后缀组成。不能通过配置覆盖观察节点。未注册任何新 ID。 |
| observationRef | 由实例随机密钥生成的本地不透明引用。只在本进程及同一相对条目下稳定，不能替代持久身份或跨节点合并键。 |
| nativeThreadUUID、threadEvidence、confirmed | 首行 session_meta.payload.id 或单独可信事件入口 thread/started.params.thread.id。确认列由适配器生成。只有来源合格、格式合法且无候选矛盾的身份可供 VM 按 (serverId, profileId, confirmedNativeThreadUUID) 归并。 |
| candidateUUID | sessionId、索引 id、文件名仅为候选，nativeThreadUUID=null。缺失或冲突时两种 UUID 均为空，证据为 unknown 或 conflict。不得用候选 ID、标题或路径推断跨节点身份。 |
| createdAt、createdSource | 元信息时间、首行事件时间、索引创建时间或可信 thread 创建时间。否则 null 和 unknown。 |
| lastActivityAt、activitySource、timeConflict | 索引 updated_at 或可信 thread 更新时间，仅为活动代理，不能证明最后一轮交互。逆序时清空活动时间并标记冲突。来源不一致时保留优先来源并标记。拒绝无时区字符串和无效日期。不读取 mtime 推断活跃。 |
| writerActive、runningNode、runtimeStatus、runtimeEvidence | 固定 unknown、unknown、unknown、none。没有查询或推断锁、进程、执行节点。最终类型与 VM 协商。 |

**信任限度**。可信 thread.id 的入口要求未来调用方确认通知来自自己持有的受信 app-server 通道，本轮仅在合成测试中显式调用。普通 JSONL 即使形似该协议也不能进入可信分支。session_meta 是结构化来源，不是文件真实性的密码学证明。接口定稿前，这些本地分类不构成线上授权。

**读取限度**。索引只投影标识及时间。索引缺少可信原生证据和项目 cwd，故读取标准 sessions 布局下 rollout 首个完整行。每块最多 256 字节，首行上限 64 KiB。索引分块扫描，单条同样受限。只解码允许的标量和结构键，跳过标题、文本、环境、工具及其余值，不构造整行对象。最后一块可能读入下一行的部分字节，未解析后续消息，没有形成消息缓存，工作缓冲会清零。因此这不是操作系统层面的零正文触读。若站点要求完全不读取潜在正文字节，必须使用另外获准的纯元数据清单。真实目录未用于验证。

**本地状态**。绝对路径仅用于本地配置与扫描。使用规范目录边界、最长匹配，越界链接和不存在的目标无法归类，链接派生分类每轮重算。缓存只保留随机键摘要、文件属性签名、结构化字段和变化指纹。普通目录改挂载、配置或项目拓扑变化后需要重建采集器。索引变更触发整份索引重读。没有持久状态、墓碑、增量确认或重试协议。

## 与 Phase 2 五项契约对应及待 VM 决定的问题

| 原审查项 | 本轮已完成 | 等待 AGENT-CONTRACT-V1.md |
|---|---|---|
| 1 身份与范围 | 显式服务器、实际节点、Profile、项目映射；确认与候选分开 | 注册表如何绑定证书、hostId、节点与允许的 Profile？一个 Agent 能否声明多个 Profile？未分类项能否传输？测试库和正式库如何隔离？ |
| 2 标识与时间 | 提供本地 UUID、来源、空值、时间冲突和来源标记 | 确认 UUID 的最终字段名是什么？threadEvidence 是枚举还是对象？哪些来源可确认？可否传原始 UUID？候选引用如何跨重启稳定和升级？时间是否需降精度？ |
| 3 版本与批次 | 仅本地白名单、全量与变化集，未写网络适配 | 如何协商 metadata-only 且拒绝退回旧协议？register/heartbeat 和 session.discovery 用何封装？批量上限、增量确认、重放、断档、删除、重连和缓存隔离怎么处理？ |
| 4 运行与冲突 | 只提供 unknown 和 none，未实现执行能力 | writerActive 能否使用 null 或三态枚举？如何区分未知、明确无写入和多方冲突？证据、时效和过期显示如何约定？ |
| 5 旧数据、权限和回滚 | H3 源码无改动，独立提交和补丁；无线上存储变更 | 如何授权旧记录迁移，避免详情、搜索、技能、通知及旧标题回填？归档、收藏、别名、手工分类与多项目可见性按哪个键保留？撤销授权后如何清理？ |

**未验证**。真实历史库、线上 metadata-only 请求、VM SQLite 去重、Portal 展示与长期资源开销均未测试。后续只能在契约确认和另获准许后实施。保持 RELAY_SYNC_APPROVED=false，H4、自动启动、自动续跑和命令轮询关闭。回滚只需停止使用开发副本，H3 无需恢复。
