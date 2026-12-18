# Phase 2D 单次授权

仅在明确取得对应数据和站点授权后使用。默认只计算决策摘要。每个控制目录使用独立的生产 Ed25519 密钥，公钥 PEM 原始字节 SHA256 须另行传至站点。签发端私钥为带口令的加密 PKCS8，保存在 Windows 当前用户独占、非同步的目录内。不得从 B1 复用密钥。控制目录变化或恢复台账时暂停签发，先独立核对最新状态。

在 LOCALAPPDATA 下 RelayProductionAuthority 目录中，以站点 Linux 控制目录绝对路径的 UTF-8 SHA256 为子目录名。放置 issuer.pk8、本地固定的 request.json 及被核准的 config.json 原始字节。request.json 仅含 scope、control、start、end、anchor、config、head、preview、endpoint。control 为 Linux 路径。时间用 UTC 毫秒，最多 30 分钟。anchor 为公钥文件摘要，config 为原始配置摘要。全部摘要用小写 SHA256 十六进制。核对独立审批记录，不能从待审文件推断许可。

| scope | 读取历史 | 联网 | 补充输入 |
| --- | --- | --- | --- |
| metadata-local-audit | 是 | 否 | 仅配置，优先此步骤 |
| provision | 否 | 否 | 空状态首次登记 |
| metadata-preview | 是 | 否 | 当前 head.json |
| metadata-publish | 否 | 是 | 当前 head.json、人工确认的 preview 摘要与 endpoint.json |
| restore | 否 | 否 | 当前 head.json，仅恢复同一映像 |

无关字段填 null，无关文件移出工作区。head 和 endpoint 分别绑定原文件字节。每次独立审批，核对站点最新 head、epoch、revision 与台账。禁止回退、并发或重叠窗口。台账只能检测已见状态，无法发现未上报的新 head 或签发端整库回退。每次备份签发记录和高水位，禁止用新建空台账绕过拒绝。

使用 pwsh -NoProfile -File tools/phase2-release/grant.ps1 -Workspace $W 预览。仅在明确获批后追加 -Issue，在本机交互复核范围和决策摘要并输入口令。输出子目录仅含 approver.pub、grant.json 与 64 字节 grant.sig。禁止发出台账或私钥。站点独立验证 anchor、文件权限、配置与 nonce。失败后检查已消耗决策和部分文件，不重签同一决策。将 nonce 放入 revoke.txt 后执行 node tools/phase2-release/grant.cjs $W revoke 记录撤销，立即由站点隔离未用票据并停止相关进程。离线撤销无法远程阻止已交付的签名。
