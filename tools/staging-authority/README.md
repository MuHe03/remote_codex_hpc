# 临时合成测试签发工具

原入口 authority.cjs 仅为隔离的回环测试签发 `synthetic-selftest-v1`。所有签名固定到回环地址和高端口。公网目标只能执行只读预检。该入口没有正式 CA 初始化、远程签发或部署命令，也不会修改信任库。请勿导入自测 CA。

## Windows 离线验证

需要 Node 24、OpenSSL 3 和 Windows PowerShell 或 PowerShell 7。在独立用户环境中使用可信可执行文件，清除预加载、调试、代理和额外信任设置。临时目录及本地应用数据目录必须位于非同步、本地、仅本人可写的存储。不要从网络共享或存在目录重定向的路径运行。

```powershell
$env:AUTHORITY_OPENSSL = (Get-Command openssl.exe -CommandType Application).Source
$env:RELAY_SYNC_APPROVED = 'false'
node --disable-warning=ExperimentalWarning tools/staging-authority/selftest.cjs
```

若 OpenSSL 未进入 PATH，可将 AUTHORITY_OPENSSL 直接设为受信任程序的绝对路径，必要时指定该安装的 OPENSSL_CONF。命令只打印测试状态。Windows 使用独立模拟目标，Linux 额外调用真实的资源生成、绑定、客户端加载和 VM manifest。Linux 需要 Python 3 和本机私有临时文件系统。两个场景各有隔离的台账，测试结束删除该次创建的临时路径。

## 输入约定

公开输入在仓库之外存放。每个设备独立生成叶密钥，仅提交自签名验证通过的 PKCS#10 PEM。只有目标保留其私钥。签发方通过独立渠道复核 CSR 摘要、SPKI、来源和目标。CSR 证明持有密钥，不能证明提交者身份。

- 输入根包含 target.json、gateway.csr、portal.csr。建议 CN 分别为 lab-gateway 和 lab-portal，也接受与目标相符的数字地址和 DNS 名。
- 每个来源在根目录提供以 hostId 命名的 .csr 以及 hostId 子目录内的 request.json。客户端主题只能含精确 CN。使用 EC P-256/P-384 或 RSA 2048 位以上、指数 65537，SHA-256/384/512。推荐无扩展请求。服务端可以只请求唯一且匹配的 SAN。禁止请求额外用途。签发策略取自 staging/leaf.example.cnf。
- 目标文件的字段为 id、vip、egress、nic、wg、portalName、portalIP、peers、sources、sessions、start 和 end。前八项沿用 [VM 字段](../../staging/campaign.example.json)。id 是 lab- 后附 12 位小写十六进制，独立于每个客户端生成的 UUID v4。默认 sources 为 1，sessions 为 101，最多 1000。仅可另选三来源。UTC Epoch 毫秒 end 默认在 start 后 600000，最长 1800000。
- 本地自测目标固定 vip 为 127.0.0.1、portalIP 为 127.0.0.3，egress、peers 为空数组。使用 eth0、wgtest 等不同接口占位名和 catalog-lab.test 等独立名称。可同时省略 start、end，签完叶证书后计时。此目标会被 VM 实际部署检查拒绝。
- 公网预检要求指定 start、未来结束时间、独立的外部目标、获批的出口列表、两个隧道对端和隧道内门户地址。验证只在内存中进行，不发请求。快照时间与真实部署时的路由、权限、ACL 和墙钟需分开确认。

| 来源 | 角色 | 节点 | 请求预算 |
|---|---|---|---:|
| lab-index-01 | index | node-01 | 120 |
| lab-node-02 | node | node-02 | 90 |
| lab-node-03 | node | node-03 | 90 |

首轮仅 Index。三来源模拟上限 300，两个 Node 的 count 均为 0。固定使用 lab-synthetic、profile-a、project-a、project-b 和 unclassified。工具调用 Sender 的 plan，按原生成器重算数据摘要，并与 VM policies 比较。binding 来源于目标文件系统，签发端只能检查格式和唯一性，客户端加载时重新计算。绝不传递生成记录或数据库。

## 命令与交付边界

以下 ARG 表示由本人指定的仓库外路径或值。在工具目录下运行。

```text
node authority.cjs dry-run INPUT [PUBLIC_CERT_DIR]
node authority.cjs issue-local INPUT
node authority.cjs verify-local INPUT OUTPUT ANCHOR
node authority.cjs revoke-local CAMPAIGN_ID
```

dry-run 不生成签名、密钥、证书或授权文件。它验证外部请求、身份、时间、目标、配额和 CSR，报告 CSR SPKI 摘要。可提供仅含 VM 命名公开证书的目录以校验两个独立根、证书链、用途、唯一 SAN、CSR 公钥和时间覆盖，并计算配置摘要。缺少证书时不代表 TLS 已就绪。无本地台账时会报告未查重。

issue-local 仅接收自测目标。每次创建独立受限临时目录，Windows 对新目录设置当前 SID 的 ACL。两个直接签发根使用不同密钥，短期 CA 私钥以随机口令加密，口令经标准输入传递。生成后删除临时签发目录，Ed25519 私钥仅在内存中。无私钥导出。一次性 CA 和叶证书有效期一天，实际测试受更短授权窗口约束。请在测试后删除本次输出目录。

- vm 子目录保存 link-ca.crt、ui-ca.crt、gateway.crt、portal.crt、来源公证书、campaign.json 和独立 VM approval.json。只有 Link 根使用严格主题 CN=Synthetic Test Root。UI 根只签 Portal。VM 的站点、网络过滤、执行和清理批准字段始终为 false，过滤摘要待人工复核。不得将本地模板用于部署。
- 每个来源子目录含 ca.crt、client.crt、approver.pub、approval.json 和原始 64 字节 approval.sig。只向相应测试端提供这五个文件。客户端私钥留在原设备。不得复制根目录 inventory.json 或 VM 审批文件到 Sender 根。控制台返回临时目录、独立公钥文件摘要和 Campaign ID。通过另一条可信渠道确认 ANCHOR。
- inventory.json 区分证书 DER SHA256、SPKI DER SHA256、公钥 PEM 原始字节摘要、配置及审批文件原始字节摘要、按 run 和 count 重建的合成内容摘要。JSON 是 UTF-8 无 BOM、LF 结尾。Ed25519 对落盘的同一字节串直接签名。不要经过文本编辑、格式化、换行转换或 PowerShell 文本重定向。

verify-local 要求原始输入、签发输出和独立 ANCHOR，复核台账、清单、签名、证书和配置。签发机单用户 SQLite 台账存放在本地应用数据目录的 .relay-synthetic-ledger 下，Linux 使用本人主目录。禁止移动、重置或并行使用多份台账规避冲突。事务拒绝重复 Campaign、重复 run 与同来源相交的半开时间窗口。撤销记录独立保存，仍保留窗口占用。revoke-local 仅记录本地拒绝，无法令已复制的签名失效。未来部署还需 VM 拒绝指纹、终止连接和租约、回收凭据并核对状态。

设备验收见[独立门户操作单](devices.md)。[独立的受控远程签发入口](remote.md) 不改变原回环工具的权限。
