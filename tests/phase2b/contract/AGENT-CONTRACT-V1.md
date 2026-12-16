# Codex Relay · metadata-only v1 · HPC Agent 独立实现契约

2026-12-15 · Phase 2B 开发协议。仅离线实现与合成验证。生产 r1 不支持此协议，本文件不授权真实扫描、同步、登录或启用 H4。所有示例均为合成值。

## 1. 范围与身份

实现独立的 metadata-only 发送路径。唯一能力为 metadata.discovery.v1。只发送这里列出的字段，所有对象均为封闭结构。不要复用旧 Agent 的 register/heartbeat 序列化器、assistantCursor、tailer、日志、事件队列、技能清单或命令循环。不能通过关闭预览把 observe 变成此模式。禁止命令轮询、watch、detail、search、控制、写入原始文件、会话创建/恢复/迁移、诊断或错误上报。仅允许本地独立、受保护的同步进度存储和远端目录元数据更新。

沿用 TLS 1.3 双向认证、link-root 和服务端公网 IP SAN 验证。所有者预先将专用叶证书 SHA256、hostId、模式、serverId、profileId、nodeId、默认项目及 projectIds 白名单在 VM 一致绑定。一个 hostId 对应一个固定来源环境和物理节点。不同并行环境用不同 hostId 和叶证书。共享 HOME 的不同节点配置相同 serverId、profileId。物理节点用 nodeId 表达，相同服务器上保持唯一。保留原 H3 字符串指纹映射用于获准空环境；metadata-only 身份不能走原 H3，H3 身份也不能走 v1。不得把同一证书授权给两种模式。不要将 HOME 路径、工作目录或路径的可逆编码用作 ID。

未完成 register 或响应版本、模式、能力不完全匹配时立即停止。不可自动降级、重定向、重试旧接口。客户端先以白名单构造新对象，再验证序列化结果。禁止发送原始标题、cwd、codexHome、路径、技能、环境变量、认证材料、原文、预览、助手游标、JSONL、异常文本或任何扩展字段。绝不能把消息编码进 ID、时间或头。服务器能验证结构和授权，无法证明合法 ID 的生成过程，Agent 自身必须可信。

## 2. 传输规则

仅允许下列精确路径和 POST，禁止查询串、额外尾斜杠、重定向、压缩、分块、重复 JSON 键、非 UTF-8、BOM。每个请求使用 Host（网关 IPv4，可带 :443）、Content-Type: application/json、Content-Length（UTF-8 字节数，1–262144），可选 Connection: keep-alive 或 close。不要发送其他头，包括 User-Agent、Cookie、Authorization、自定义租约和调试头。推荐 Node https.request 显式设置 Content-Length，不用会附加默认头的客户端。TLS 证书用于传输认证，应用 JSON 中不携带令牌。错误响应和非 200 不作成功处理。

**v1 响应勘误**　Gateway 返回的成功响应和标准错误响应均须使用 UTF-8 JSON，明确发送唯一的 `Content-Length`，其值等于最终响应体的真实字节数。先一次性编码再发送同一字节串。不得使用 `Transfer-Encoding` 分块、压缩或重定向。客户端继续严格校验。分块响应即使是 HTTP 200 也可导致 `BAD_RESPONSE`，此时不得把未验证的响应当作 ACK。TLS 握手失败可能没有 HTTP 响应。此勘误不改变 `version=1`、JSON 字段、身份、能力或请求头白名单。

来源权限由服务端在证书映射中配置。设置 `nodeOnly: true` 的来源只能注册、心跳和释放。普通历史来源没有 `allowRuntime: true` 时不得声明 local_runner、明确 running/stopped 或布尔 writerActive。两种授权不能同时启用，且均不在 v1 请求中传输。

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | /api/agent/metadata/v1/register | 唯一入口，协商并读取已提交进度 |
| POST | /api/agent/metadata/v1/heartbeat | 同一实例保活及查询进度，不续期运行证据 |
| POST | /api/agent/metadata/v1/events | 每次一个 session.discovery 批次 |
| POST | /api/agent/metadata/v1/release | 主动离线，不删除进度或记录 |

原 H3 独立接口 POST /api/agent/register、heartbeat、events、release 以及 GET /api/agent/commands 仅适用于既有 H3 身份，metadata-only 全部拒绝。Portal、Web 登录和执行类 API 永不通过此入口提供。

## 3. 所有请求的顶层公共字段

全部必填，非 null，无默认值。register、heartbeat、release 的 body 只有以下七个字段。events 另加第 5 节的字段。公共字段每次必须与证书授权一致。

| 名称 | 类型与值 |
|---|---|
| version | JSON 整数 1 |
| mode | 字符串 metadata-only |
| hostId | 匹配 ^[a-z][a-z0-9-]{0,61}$ |
| serverId、profileId、nodeId | 各为字符串，匹配 ^[a-z0-9][a-z0-9_.-]{0,62}$，由部署者提供 |
| agentInstanceId | 进程启动生成的小写标准 UUIDv4，每次启动重新生成，同一进程重连保持不变。不能当作认证密钥 |

register 显式请求版本和模式就表示请求唯一能力。HTTP 200 成功响应公共字段为 ok=true、version=1、mode="metadata-only"。register 另返回 capabilities，必须精确等于单元素字符串数组 ["metadata.discovery.v1"]，以及 leaseMs=90000、evidenceMs=60000、maxSessions=100、maxBytes=262144。检查所有能力和上限再继续。注册成功即记录最近联系时间。单一 hostId 同时只允许一个未过期实例，旧实例占用时不得抢占。仅 register 与 heartbeat 更新 90 秒在线租期。建议按批准频率约 30 秒心跳，站点限制优先；不允许这种频率时先停下协商。release 或超时后重新 register。Relay 重启清空在线租约，保留进度。

**register 请求**

```json
{"version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001"}
```

**register 成功**

```json
{"ok":true,"version":1,"mode":"metadata-only","capabilities":["metadata.discovery.v1"],"leaseMs":90000,"evidenceMs":60000,"maxSessions":100,"maxBytes":262144,"nextSeq":1,"openScan":null,"fullComplete":false}
```

**heartbeat 请求**

```json
{"version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001"}
```

**heartbeat 成功示例，第一页已提交**

```json
{"ok":true,"version":1,"mode":"metadata-only","nextSeq":2,"openScan":{"scanId":"20000000-0000-4000-8000-000000000001","sync":"full","nextPage":2},"fullComplete":false}
```

## 4. 来源记录

| 名称 | 类型、必填性、含义 |
|---|---|
| sessionId | 必填，小写 UUIDv4。来源内持久化随机 ID，首次分配后不变；不得直接取未经确认的原生 ID，不按路径、标题或 conversationKey 推断 |
| projectId | 必填，和 serverId 同一语法，必须在该来源授权列表内 |
| observedAt | 必填，实际观察时间，UTC 毫秒 ISO 格式 |
| threadEvidence | 可选，省略为 unknown。仅 unknown、session_meta、thread.id 三种，禁止 null |
| nativeThreadId | 可选且可为 null，默认 null。unknown 时只能省略或 null；有可信证据时必填，小写标准 UUID，版本 1–8、RFC variant |
| createdAt、createdSource | 可选对，均缺失或 null 表示未知；有值时为时间和来源 session_meta 或 thread.id |
| lastActivityAt、activitySource | 可选对，均缺失或 null 表示未知；有值时为时间和来源 event、thread.id 或 mtime。mtime 仅作弱排序信息 |
| runtimeStatus | 可选，省略为 unknown，枚举 unknown、running、stopped，禁止 null |
| writerActive | 可选，省略或 null 为未知；true 为明确正在写，false 为权威确认当前未写。不可用 0、1 或字符串 |
| runtimeEvidence、evidenceAt | 可选对，默认均为 null。runtimeStatus 为 running 或 stopped 时必须为字符串 local_runner 和证据时间；unknown 时只能缺失或 null，writerActive 必须为未知。true 仅允许 running |

所有时间都用 YYYY-MM-DDTHH:mm:ss.sssZ 的真实 UTC 日期，范围 1970 年起。createdAt ≤ lastActivityAt（均已知时），两者及 evidenceAt 不晚于 observedAt。observedAt 最多比 Relay 快 5 秒。旧证据可入库但不能恢复运行状态。只把可信原生 session_meta.payload.id 或 Codex 原生 thread.id 分别标为 session_meta 或 thread.id，必须与该来源严格匹配。文件名、UUID 外形、父会话、标题、路径、旧 sessionId 回填均为 unknown，不发送候选 UUID。r1 的 owner 仅是 Portal 内部核验标记，线上协议不接受。

local_runner 表示由该物理节点直接持有、可核实身份和生命周期的本地运行器确认。stopped 指该来源的相关运行已明确结束；writerActive=false 也需要明确证据。普通历史扫描一律省略全部运行和写入字段。不得为取得证据主动恢复或执行会话。证据自 evidenceAt 起 60 秒有效，同时要求在线、同一注册期、同一实例、未被更新观察覆盖。时钟超前的证据有效期不超过接收后 60 秒。重发、心跳、重新注册不能延长旧证据。

逻辑身份仅为 (serverId, profileId, confirmedNativeThreadUUID)。未知身份按来源环境和 sessionId 独立展示。项目、hostId、nodeId 和实例不参与已确认逻辑键。observedNodes 保留发现过的物理节点。runningNode 仅在唯一有效运行节点时为该 ID，否则 null，runningNodes 列出全部有证据者。任一有效 running 则为 running，全部来源明确 stopped 才为 stopped，其他为 unknown。writerActive 任一明确 true 则 true，全部明确 false 才 false，其他为 null。writerConflict 仅在至少两个不同物理节点明确有效写入时为 true，表示已检测冲突；false 不保证没有未知写入。时间按来源保留，聚合 createdAt 取最早，lastActivityAt 和 lastObservedAt 取最晚。未看到新文件不代表停止或删除。

## 5. 批次与恢复

events 在公共字段外再附以下八个必填字段，无 null。禁止旧 event/events 包装。seq 和 page 为 1 到 2147483647 的整数。batchId 与 scanId 各为小写 UUIDv4。type 固定 session.discovery，sync 是 full 或 delta，final 是布尔，sessions 是 0–100 条上述记录的数组。仅 final=true 允许空页。每页和每次扫描内同一个 sessionId 只发一次。不可用同一 sessionId 更换已确认 UUID。未确认可提升，已确认不因后续缺少证据而清除。

**events 请求，首次全量第一页**

```json
{
  "version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001",
  "type":"session.discovery","seq":1,"batchId":"30000000-0000-4000-8000-000000000001","scanId":"20000000-0000-4000-8000-000000000001","sync":"full","page":1,"final":false,
  "sessions":[
    {"sessionId":"40000000-0000-4000-8000-000000000001","projectId":"demo-project","observedAt":"2026-12-15T00:00:00.000Z","nativeThreadId":"0191a0bb-2023-7b34-832d-3b1a47ef8470","threadEvidence":"session_meta","createdAt":"2026-10-01T12:00:00.000Z","createdSource":"session_meta","lastActivityAt":"2026-11-01T14:30:00.000Z","activitySource":"event","runtimeStatus":"unknown","writerActive":null},
    {"sessionId":"40000000-0000-4000-8000-000000000002","projectId":"demo-project","observedAt":"2026-12-15T00:00:00.000Z"}
  ]
}
```

**events 成功**

```json
{"ok":true,"version":1,"mode":"metadata-only","ackSeq":1,"duplicate":false,"nextSeq":2,"openScan":{"scanId":"20000000-0000-4000-8000-000000000001","sync":"full","nextPage":2},"fullComplete":false}
```

**events 请求，首次全量完成**

```json
{"version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001","type":"session.discovery","seq":2,"batchId":"30000000-0000-4000-8000-000000000002","scanId":"20000000-0000-4000-8000-000000000001","sync":"full","page":2,"final":true,"sessions":[]}
```

**events 成功**

```json
{"ok":true,"version":1,"mode":"metadata-only","ackSeq":2,"duplicate":false,"nextSeq":3,"openScan":null,"fullComplete":true}
```

**events 请求，增量状态示例，仅本地运行器有可靠证据时使用**

```json
{"version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001","type":"session.discovery","seq":3,"batchId":"30000000-0000-4000-8000-000000000003","scanId":"20000000-0000-4000-8000-000000000002","sync":"delta","page":1,"final":true,"sessions":[{"sessionId":"40000000-0000-4000-8000-000000000001","projectId":"demo-project","observedAt":"2026-12-15T00:05:00.000Z","runtimeStatus":"running","runtimeEvidence":"local_runner","evidenceAt":"2026-12-15T00:04:58.000Z","writerActive":true}]}
```

**events 成功**

```json
{"ok":true,"version":1,"mode":"metadata-only","ackSeq":3,"duplicate":false,"nextSeq":4,"openScan":null,"fullComplete":true}
```

1. 每 hostId 一个串行流，seq 从 1 严格递增，进程或 Relay 重启不重置。每轮扫描新 scanId，page 从 1 递增，不交错。首次必须 full；完成后可多次 delta 或新 full。fullComplete 表示至少一次 full 已完成。openScan 为 null 或上述精确进度对象。nextSeq 为首个未提交序号。批次必须先落 Agent 私有待发送队列，ACK 后再推进本地进度。
2. 每页独立原子提交。验证任一条失败则全页回滚，前页保留。同一 seq、batchId 和相同载荷重发返回 duplicate=true 和当前进度，不更新观察时间。对象键顺序不影响摘要，数组顺序必须一致；仅重新注册后的 agentInstanceId 可以变化。不同内容复用 seq 或 batchId 一律冲突。迟到的较旧观察不覆盖较新行，仍计入本轮发现。单一来源在不同观察版本使用严格递增 observedAt。
3. 断线后 register，按 openScan 和 nextSeq 精确续发。ACK 丢失可重发原页确认。丢失本地扫描进度且无法还原时停下核查，不能把不完整扫描标为 final。仅 full 最后一页成功才将本来源未见项标为 not_seen。增量缺项不改变可见性。所有来源记录、别名、归档、收藏均保留。v1 不支持 tombstone 或删除 API，真实删除须另行审批和设计。
4. Agent 离线不意味着会话停止。关闭时 release，不传任何附加原因或错误文本。

**release 请求**

```json
{"version":1,"mode":"metadata-only","hostId":"demo-g1-home","serverId":"demo","profileId":"home","nodeId":"g1","agentInstanceId":"10000000-0000-4000-8000-000000000001"}
```

**release 成功**

```json
{"ok":true,"version":1,"mode":"metadata-only","released":true}
```

## 6. 失败与重试

错误体示例 `{"ok":false,"code":"OUT_OF_ORDER"}`。无可解析 JSON、非预期成功结构或未知错误时停止同步并核查，不打印原始内容或完整请求 URL。

| HTTP | code | Agent 动作 |
|---|---|---|
| 400 / 415 | INVALID / MEDIA | 不重试原始错误页，离线修正白名单、类型、时间、头或编码 |
| 403 | DENIED | 停止，核对证书、路由、身份和项目授权，不尝试其他模式 |
| 409 | REGISTER_REQUIRED / INSTANCE_BUSY | 重新注册或等待当前实例到期，禁止抢占 |
| 409 | OUT_OF_ORDER / BATCH_CONFLICT / IDENTITY_CONFLICT | 先读取进度，再从缺口续传；内容冲突、ID 复用或无法还原则停止核查 |
| 413 | TOO_LARGE | 仅拆分未提交页，重新编号并持久化 |
| 422 | PROTOCOL | 停止，核对版本及能力，不自动降级 |
| 503 | UNAVAILABLE | 网络中断或临时不可用时仅重试同一页，指数退避加抖动，建议 2–120 秒并遵守站点频率限制，连续 5 次失败暂停 |

TLS 或证书错误必须先处理信任问题，不得关闭校验。网络、进程崩溃、TLS 拒绝或旧服务可能没有标准错误体。成功响应中的 ackSeq 是本次请求序号，duplicate、fullComplete、released 是布尔，所有序号和毫秒值是整数。错误码与 HTTP 不匹配时按较严格策略停止。
