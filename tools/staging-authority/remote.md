# 独立 synthetic-remote-v1 签发入口

远程入口是受信任 Windows 操作员的本地工具。仅供获得单独授权的单次合成测试。它没有连接 Gateway、配置防火墙或启动服务的能力。与原 authority.cjs 回环入口分离。操作员、本机软件和私有台账属于同一个信任域，文件、环境变量和本机操作许可都无法抵御有权修改本机代码的人员。

## 预置

使用专用、非同步、本地 NTFS 用户目录。检查当前 SID 独占读写，拒绝未知 ACL、路径重定向、日志录制、预加载项、调试器和代理。TEMP 和本地应用数据目录须同盘。固定 Node 24 和受信任的 OpenSSL 3 绝对路径，按原说明设置 AUTHORITY_OPENSSL。三端使用同一提交、LF 工作树和同步的 UTC 时钟。通过独立渠道核对 VM manifest 与签发工具的 codeSha256。

在仓库外新建 INPUT，仅允许以下五个文件。所有传输使用二进制方式，严禁提交到 Git。

- target.json 使用原字段，开窗起止指 Sender。必须是两空格缩进、UTF-8 无 BOM、LF 末尾一行换行。id 是独立随机 Campaign，vip 和 sourcePolicy 来自获准的 B1。优先 allowlist，egress 列出 1–8 个实测且已批准的 IPv4。动态出口须明确选 dynamic-mtls 并填空数组，禁止用伪造出口或通配地址替代。站点许可仍为必需，portalName 固定 catalog-lab.test。两台对端、门户地址和网卡由 VM 复核。会话数固定 101，单 Index，预算 120 次包含心跳和释放，心跳间隔 30 秒。
- gateway.csr、portal.csr 由 VM 独立生成。沿用原 CN 规则，建议 lab-gateway 和 lab-portal，使用 P-256，无请求扩展。签发结果分别为唯一 IP 和唯一 DNS SAN 的 serverAuth。
- public 目录原样接收 preflight 的 client.csr 和 request.json。客户端必须为 lab-index-01，P-256，clientAuth。保留来源工作区、密钥和数据库，禁止发送这些内容。确认请求摘要、全部 CSR 的原始 SHA256 和来源，签发方重建内容哈希。不要改写 JSON 键顺序。

## 单次操作

在本目录运行以下独立步骤。尖括号仅表示本地参数。身份、请求、目标、代码或时间有变更时重新审查，不能复用已消费的操作。

1. node remote.cjs INPUT 默认只读，输出文件摘要和计划摘要。没有已验证的云记录时 operation 为 null，不能批准。用 B1 的 verify 刷新受限本地目录内的 verified.json，手工核对资源 ID、生产地址排除、出口、控制台和站点证据。重新 dry-run，核对 operation。再次比对云端证明、scope.json 的原始摘要与 journal.json 中五项资源的数字 ID、所有者、链接和当前状态。清理中或失配会拒绝。此记录只表明云资源检查通过。
2. 获得独立操作许可后，node remote.cjs INPUT approve-once 在本地交互终端复核完整摘要并确认。审批记录只适用这个计划和同一份五分钟内的云证明。随后在 90 秒内运行 node remote.cjs INPUT issue。默认提前至少 3 分钟，建议提前 10 分钟签发。不要在这两步之间刷新证明。任何失败或超时都停止并对账。用新 Campaign 重新申请，禁止回滚台账。签发前消耗许可，在写出授权签名前持久化窗口和 run 占用。
3. 输出保存在本地应用数据目录的 .relay-synthetic-ledger/b1/ID/issued。运行 node remote.cjs INPUT verify OUTPUT。VM 仅接收 vm 目录中的公开材料。其 approval.json 是独立模板，全部审核开关保持 false，过滤摘要必须由现场人员审查填写。Sender 只接收 lab-index-01 目录的六个文件到原有 work/reply，含 server.crt 供预检核对，文件 0600，目录 0700。接收人从另一条已认证渠道核对 inventory.json 中 approverFileSha256，不能从同包自取信任。签名为对 approval.json 精确字节计算的 64 字节 Ed25519，证书 DER、SPKI、PEM 原始字节各有独立用途。
4. Sender 默认 600 秒，最短 120 秒，最长 1740 秒。VM 前后各留 30 秒，总时长上限 1800 秒。云清理截止须晚于 VM 结束至少 120 秒。提前传输全部文件和独立 anchor。开始前只能核对传输摘要，Sender 会拒绝未来窗口。在授权生效后先只读 inspect，再 install，再复查，最后仅按现场授权操作。少于 60 秒预检会拒绝。错过时段、预算不足或检查失败立即退出，不延长签名。
5. node remote.cjs ID revoke 在本地留痕并拒绝复验。已分发签名不会远程失效。立即通知两端停止、拒绝指纹并释放租约，回收转发规则和临时信任，保留窗口占用及审计记录。

## 离线测试

运行 node remote.test.cjs 及 node selftest.cjs。前者只对远程格式执行预检和临时 SQLite 测试，无公网签名。Linux 另需隔离网络仅 lo、普通用户、独立临时文件系统、RELAY_SYNC_APPROVED=false、支持 -not_before 的 OpenSSL 及 Python 3。使用真实生成器和 preflight 通过回环桥接完成原始文件校验、导入、幂等和错误 anchor 检查。在仓库根运行 node staging/tests/joint/authority.cjs "$PWD/tools/staging-authority/joint-issuer.cjs"。该适配器仅接受 VM 测试夹具的回环地址及固定高端口，不接收门户密钥。正式公网签发和真机链路需要另行批准后验收。
