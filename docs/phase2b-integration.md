# Phase 2B 源码整合

此分支用于离线评审。没有启动入口变更会自动开启元数据同步。HPC 模块仅生成本地观察记录，尚未实现 v1 网络发送、授权身份与进度存储。不要把旧 observe 入口指向真实历史库进行测试。

## 分支与复现

| 阶段 | 基线 | 变更 |
| --- | --- | --- |
| main | 51d4fcc7a12fa62b2a5293a1555f653e7ee6ac5d | 原始上游及完整祖先历史 |
| hpc/bootstrap | main | H3 回环绑定、mTLS 网关、主机策略与启动模板 |
| feature/session-catalog | hpc/bootstrap | VM 2A r1 目录与页面 |
| feature/metadata-relay | feature/session-catalog | VM 2B 数据存储、网关与契约测试 |
| feature/metadata-agent | hpc/bootstrap | HPC 2B 独立离线模块 |
| integration/phase2b | 两条 2B 分支 | 保留双亲合并，另含验证说明和入口 |

H3 的三个应用文件由固定版本补丁生成。VM r1 的上游累积补丁已包含回环监听和网关，在独立快照中重建并验证后只提交相对于 H3 的增量。2B 网关逐文件衔接 r1。HPC 补丁只新增 metadata-only 目录。已在分支中包含的补丁无需重新应用。

## H3 基线边界

当前 H3 从参考工具恢复。站点构建记录提到的 RELAY_SYNC_APPROVED 拦截逻辑未在已交付补丁中找到。此树的旧入口不会主动检查该变量。请勿将此树替换到运行环境或以此变量作为同步保护。后续应导入经过审核的独立安全增量并验证拒绝路径。

## 配置差异

- 移除了站点特定的主机映射和表单预填值。使用者需明确绑定来源。示例中的身份、指纹及请求均为合成数据。
- 目录写入的浏览器来源比较使用 RELAY_PORTAL_ORIGIN。设置为受信任入口的精确 HTTPS origin，不带尾斜杠。未设置时不接受带远程 Origin 的目录写入。回环测试规则保留。
- GATEWAY_BIND 必须明确指定本机已分配的 RFC 1918 私网 IPv4。部署时应选择专用网卡，避免绑定网页入口。保留原有证书和客户端指纹检查。
- 通用脚本和模板供评审。凭据及生产配置保持在仓库之外。

## 离线验证

在含完整历史的本分支根目录使用 Node 24 和 Git 运行：

```sh
node tests/phase2b/offline.cjs
```

脚本从 2A 提交提取旧版目录模块，先检查其 SHA256，再用临时数据库做迁移、回退和重启验证。其余测试涵盖请求响应、拒绝分支、策略及三档合成规模。无需启动服务或安装依赖。

Linux HPC 模块另在独立测试环境运行：

```sh
bash apps/host-agent/metadata-only/verify.sh
```

该模块要求 Linux 文件系统语义。保留平台检查。网络集成和浏览器测试不属于 offline.cjs。在仅有回环网卡、非特权、无生产凭据的隔离 Linux 环境中，tests/phase2b/tests/smoke.sh 使用临时证书。http.cjs 的 BOOTSTRAP_TREE 需指向独立的 H3 源码副本，BROWSER 可指定隔离浏览器。不要指向运行中的安装目录。

参阅 [协议](../tests/phase2b/contract/AGENT-CONTRACT-V1.md) 和 [客户端接口问题](../apps/host-agent/metadata-only/contract-questions.md)。接口问题保留了交付时的视角，接入前按契约逐项核对。契约测试直接导入 cloud/metadata-v1.cjs，避免维护两份实现。
