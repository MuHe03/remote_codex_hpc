# Phase 2 发布候选管理

当前状态为离线候选。生产分支齐备并经独立验收前保持 HOLD。首次合成联网须另获 B1 GO，必须切换到 integration/phase2c3 的独立工作树并执行其开窗操作单。生产部署另行审批，合成结果不能替代生产授权。

## 组件、版本和责任

| 组件 | 源码 | 责任和边界 |
| --- | --- | --- |
| 生产运行包 | production | build.py 读取 Git 白名单，rollout.py 协调备份、迁移和回滚。单独核验 manifest.json 的文件集合及 SHA256。 |
| Gateway | cloud | VM 复用现有主网卡内网地址的 443 与生产公网映射，按 IP SAN、mTLS 和客户端指纹放行指定身份。公网不提供 Portal。 |
| Relay、目录与状态库 | apps/relay | 仅回环，执行服务端权限、来源身份、批次、分页和聚合。不要用客户端校验代替服务端授权。 |
| Portal | apps/mobile-web | 仅经 WireGuard 访问。复用生产私有名称或地址和原 443，不能使用临时测试名称或端口。 |
| Agent、launcher | apps/host-agent、hpc | 站点负责生产 Agent。现有 H3 审批及拒绝路径保持。合成发送器不得改装为生产入口。 |
| 共享及构建 | shared、config、package.json、package-lock.json、LICENSE | 使用固定依赖及受信的运行时。保留 MIT 声明。 |
| 隔离验证和管理 | staging、tests、tools/staging-*、tools/phase2-release | 管理、签发与测试代码不随生产服务安装。 |

[sources.lock.json](sources.lock.json) 固定统一基线、H3、旧目录版本、VM 测试运行清单和协议。sources 中的 null 表示该来源尚未纳入。生产 Agent 和服务端已分别锁定。B1 使用独立工作树和运行清单，禁止用生产 library.js 替换 B1 文件。仅在确定真实远端完整 SHA 后更新。生产版本先用完整提交和清单摘要索引，不提前分配正式标签或改动 upstream 版本号。

1. 从受信任的 fork 显式获取两条生产分支。固定远端完整 SHA，复核共同祖先、每个新增提交、文件范围、作者和邮箱，检查回退、删除和临时出现的文件。禁止重复应用 ZIP、squash 或重写历史。
2. 在 integration/phase2 上依次以 --no-ff 合入各自审查过的提交。遇到旧基线须审查与统一版本的差异。不能机械合并协议校验器。核对新增组件是否已列入清单范围。更新锁文件时保留原基线作为追溯点。
3. 从干净的 LF 工作树重新生成清单和测试证据。使用同一提交、相同锁和各端独立核验过的摘要。出现分支漂移或测试清单漂移，停止并审查。不要直接替换摘要来消除报错。

## 可复现检查

需要完整 Git 历史、Python 3.10+、Node 24、OpenSSL 3。Windows 需要 PowerShell 7.5+。以下命令在仓库根目录、受信任且无注入的本机环境执行。Python 和 OpenSSL 可用已核实的绝对路径。输出目录在 Git 外，文件名须为新名称。

~~~powershell
$env:AUTHORITY_OPENSSL = (Get-Command openssl.exe -CommandType Application).Source
python -I -B tools/phase2-release/release.py check
python -I -B tools/phase2-release/release.py manifest $Manifest
python -I -B tools/phase2-release/release.py verify $Manifest
python -I -B tools/phase2-release/release.py gate
~~~

check 检查合并历史、模板、Git 字节和 VM 运行清单。运行客户端与服务端契约、样例一致性、合成 SQLite 迁移、响应长度、监听、生产授权合成测试及 Windows 模拟回收。manifest 从当前提交的 Git blob 生成按文件名排序的 SHA256、大小、模式和组件归属，记录完整 commit 和 tree。它是版本索引，不能作为可部署的文件白名单。verify 要求逐字节一致，单独经受信渠道核对清单本身的 SHA256。gate 在任一生产来源未锁定时退出非零。即使来源齐备也不会授权部署。

在 Linux 的只读源码快照、私有临时存储及仅回环的网络命名空间运行 H3 check、launcher、站点 preflight、VM controls、remote-plan、authority --laptop 和 recovery、budget、expiry。VM readiness.py 测试需要一次性用户命名空间内的 UID 0 和指定 Node 路径。参考 [VM 运行说明](../../staging/READINESS.md)。未执行真实服务、系统单元、网络或终端验收的项目仍需单独测试。

当前候选的普通用户入口是 bash tools/phase2-release/verify-linux.sh。只在专用只读副本、空白 HOME、无外网的 lo 命名空间执行。临时目录使用独立 ext4 或 XFS，生产 Agent 拒绝 tmpfs。该入口只执行合成测试。新 [生产 Agent](../../apps/host-agent/metadata-only/v1/production/README.md) 的授权范围、输入头、归档、高水位、预览摘要、端点绑定、恢复和只运行一次的 nonce 必须由生产负责人另行审核。生产 grant 不兼容 B1 的 approval.json。测试签发器不签生产授权。


## 配置、升级与回退

[production.example.json](production.example.json) 是禁用启动的配置核对模板，不是可直接加载的服务配置。所有 null 仅在生产端的独立私有目录内填写。生产 Link CA、UI CA、叶密钥及证书、指纹、授权、登录秘密、Cookie、数据库、队列和备份均与 staging 分开。私钥始终留在生成端。禁止把测试证明或临时信任迁入生产。复用现有 VM 和主公网 IPv4，不保留测试转发、临时目标或地址。

1. 先完成 B1 撤场和账单核对。记录生产提交、依赖锁、主地址与监听、策略摘要、容量和健康状态，确认有独立管理入口和回滚负责人。先用合成数据演练，不读取用户历史。
2. 生产升级须获授权后停写和排空发送队列，记录租约、批次序号和游标。通过一致性备份机制保存服务端数据库和相关状态，验证完整性、外键、迁移前后表定义、来源绑定、别名、归档、收藏和进度。不要单独热拷贝运行中的 SQLite 主文件。升级前在隔离副本确认新旧读写兼容和恢复耗时。现有合成测试覆盖旧目录到 v1、旧版回读及重新升级，新生产 schema 必须增加自己的迁移用例。
3. 从只读版本目录安装已锁定且审核过的组件，按锁文件在隔离构建环境完成依赖构建。先升级回环 Relay 和存储，再更新 Gateway、私网 Portal，最后单个生产 Agent。检查身份、证书链、能力映射、预算、响应长度、幂等、暂停与释放。站点审批和生产数据范围未明确时不启动 Agent。禁止自动续跑、H4 和默认历史同步。
4. 如私网边界、mTLS、游标、数据库、容量或健康检查不符合预期，立即停发和撤销本轮授权。先隔离新写入，再切回验证过的旧版本。只有确认向后兼容时才允许旧进程接入新库。否则从一致性备份恢复到新目录，保留故障库，核对升级后写入和重复批次，得到负责人确认再恢复流量。不能靠删除客户端预算或重建数据库解决问题。

## Windows 和 iPhone

生产只使用原 WireGuard 私网、生产 UI 证书链和独立登录。确认 DNS、路由、证书 SAN 和信任链匹配，Windows 用独立浏览器配置，iPhone 用 Safari 独立会话。遇到警告停止。核对退出、重新登录、只读目录和分页。生产设备不得导入 Link CA。B1 专用临时根与 DNS 的安装和清理按[设备操作单](../staging-authority/devices.md)执行。

## 公开发布前

检查每个新增提交和所有父提交的差异，人工复核脚本、配置模板、测试、文档、二进制及提交元数据。自动扫描不能识别所有真实内容。用私有清单额外比对真实账号、地址、项目、部署路径和主机映射。严禁提交任何真实请求、证书、密钥、审批、日志、原始包、备份、数据库、截图、会话和缓存。只使用明确 refspec，随后以 ls-remote 核对。暂不修改 main、不创建 PR、标签或 Release。

## 生产证据

按 [VM 构建说明](../../production/README.md) 在仓库外构建，保留清单原始字节与完整提交。productionRuntime 是 manifest.json 中 files 字典按 Python json.dumps(sort_keys=True) 编码的 SHA256。源码清单独立生成。Linux 验证还需只读 CANDIDATE、已锁定的 R1_LIBRARY 及支持 sqlite3 的 ROLLOUT_PYTHON。生产 Agent 授权流程见 [授权说明](grants.md)。

## 风险清单

动态来源不要求站点固定 IP。若能核准出口，优先缩窄来源。公网 TCP 443 可能遭遇扫描、握手资源耗尽、流量费用增长。生产只复用现有 Gateway，要求独立生产 CA、指纹、单来源撤销、站点许可和请求预算。生产 Portal 始终位于私网。任何无证书 HTTP 响应或目的地址漂移都应停止验收。不得沿用临时 VIP、测试授权或状态库。
