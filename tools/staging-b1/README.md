# B1 临时测试资源控制器

Windows PowerShell 7.5 以上，使用已登录的原生 gcloud 和 Compute v1 API。默认 plan，不注册任务。只有 provision 和 teardown 可使用 -Apply。verify -Record 仅更新受保护的本地签发证明。程序不会更新项目默认层级、现有 VM、生产地址或原有规则。各阶段都要有独立的现场负责人，模拟通过不构成开窗许可。

## 私有输入及前提

在仓库外、当前用户独占的本地 NTFS 文件夹内准备一个无 BOM UTF-8 JSON。不要使用云同步目录、重解析点、共享登录、转录、调试或有凭据输出的代理。使用已确认的个人账号，并排除身份模拟、环境凭据覆盖及自定义 API 端点。使用可信 pwsh 和 gcloud 安装。所有标识从只读查询中获得。

| 字段 | 填写依据 |
| --- | --- |
| id | lab- 加 12 个随机小写十六进制字符，每次独立生成 |
| project, vm, vmId, network, tag | 项目 ID、实例名、数字 ID 字符串、网络名、仅该实例使用的标签 |
| primaryName, primaryId, primary | 生产静态 IP 的名称、数字 ID 字符串和地址，只用于排除与基线对比 |
| egress | IPv4 数组。allowlist 填 1–8 个独立批准的地址，各自仅放行 /32。dynamic-mtls 必须显式填空数组 |
| sourcePolicy | 优先 allowlist。仅经评审的动态来源选 dynamic-mtls，仍只允许独立 VIP /32 的 TCP 443 |
| deadline | UTC Epoch 毫秒，首次创建与附加时均需距现在大于 10 分钟且不超过 1 小时 |
| review | 下面的独立复核对象，缺任何一项拒绝创建 |

review.id、review.sourcePolicy、review.egress 与顶层相同。principalHash 是当前 gcloud 账号去除两端空白后的 UTF-8 SHA256，resource 是 Compute v1 的完整网络 selfLink。checked 为一小时内的 UTC 毫秒时间，until 至少覆盖清理截止。permissions 为 compute.networks.get、compute.networks.use、compute.networks.updatePolicy 数组。必须有资源级 IAM 评估或管理员核实的证据，项目权限通过或接口返回 404 都不充分。siteEvidence、iamEvidence、alarmEvidence 分别为同目录 site.evidence、iam.evidence、alarm.evidence 原始字节的小写 SHA256。内容需由操作员核对，包括现场许可、来源策略与适用的出口清单、有效权限、独立超时告警和接手人。摘要只能防误换文件，无法证明材料的真实性。

在独立 PowerShell 终端使用下列只读命令。$cfg 为私有输入绝对路径，$cli 为已审核 gcloud.cmd 绝对路径。不要在自动化流水线中拼接确认输入。

~~~powershell
pwsh -NoProfile -File ./b1.ps1
pwsh -NoProfile -File ./offline.tests.ps1
pwsh -NoProfile -File ./b1.ps1 -Action preflight -Config $cfg -Gcloud $cli
~~~

## 获得单独批准后才可执行的阶段

1. 复核项目及实例权限、生产基线、目标标签唯一性、有效策略、站点出口、配额、区域规则计费和 VM 监听。控制器要求 us-west1、us-west1-b、单主网卡，项目没有其他区域转发规则，目标区没有其他 target instance。任一额外分层策略、优先级不高于 810 的其他入站规则、非生产主内网 /32 的现有 443 匹配都需停止复核。更小的优先级数字先匹配。
2. provision 只读演练。后续明确授权后才追加 -Apply 并人工核对配置摘要。先注册并核查当前用户的 Windows 清理任务。按顺序保留 STANDARD 区域外部 IPv4，创建仅适用于 VIP /32 的拒绝全部规则 810 和按来源策略限定的 TCP 443 放行规则 800，再建立指向既有实例的 zonal target instance。此时尚无转发规则。控制器保存生产快照摘要及本次资源的数字 ID、selfLink、创建时间、owner 哈希、操作 UUID 和独立标记。
3. VM 端先核对客体防火墙、精确绑定、回程路径前提和紧急停机能力。在受保护目录读取新 VIP，独立核对地址归属。provision -Attach 复核，另行确认后才加 -Apply。控制器在附加前后读取有效规则和基线，显式使用 STANDARD、EXTERNAL、TCP 443 及独立 VIP。若云端无法同时证明两条规则生效，停止并回收，不创建宽泛备选规则。
4. verify 再次核对资源及有效策略。签发前仅一次加 -Record 写入五分钟有效的本地证明。私有目录为当前用户本地应用数据下 .relay-synthetic-ledger/b1/ID。不要分发目录，尤其是 scope.json、journal.json、verified.json 和 issued。运营人员独立审核 VM 客体路由、nft、非本地绑定禁用、两个隧道对端及回程源地址。另见仓库中的 staging/README.md。
5. teardown 默认只读。用原始配置和相同账号进行授权回收时追加 -Apply。与预先注册的超时任务共用排他锁。先失效本地证明，再撤转发并验证消失，删除 target，撤放行、拒绝，最后释放此次地址。删除前读取两次核实身份，标记、ID、时间、链接或依赖不匹配立即停手。云端按名称删除没有跨请求原子比较保证，窗口内须保持资源命名空间独占，禁止并发管理。
6. audit 必须显示无残留且生产摘要一致。用 VM 只读证据确认临时路由、监听、过滤例外已撤销及生产未变。按账单导出逐项复核实际时长和流量，账单可能延迟。日志估算只按控制请求间隔计算，忽略免费额度与计费取整。首组区域规则约 0.025 美元每小时，绑定地址免费，未绑定保留地址约 0.01 美元每小时。协议转发另按入站处理量和互联网出站流量收费。参考 [Google Cloud 网络定价](https://cloud.google.com/vpc/network-pricing) 和 [网络层级定价](https://cloud.google.com/network-tiers/pricing)。

## 回收与故障

- 在任何云写入前先持久化意图。失败后立即尝试逆序清理。创建响应丢失时凭操作 UUID、目标链接、数字目标 ID 与标记核对。遇到长时间 PENDING、权限失效、并发替换或不明归属，不跳过保护规则，不宣称清理通过。由独立值班人员检查操作记录，恢复原有凭据后用原配置重试。严禁仅按名称删除。
- 超时任务保留专用脚本和输入快照，使用已登录的普通用户，在截止后每五分钟重试。启用唤醒及错过计划后补跑。成功对账才取消任务。失败发出本地消息并尝试记录 failure.json，任务返回非零。该任务独立于开发会话，但关机、注销、断网、登录过期和系统休眠策略均可能阻止它运行。开窗前必须另设独立设备告警、指定具备回收权限的后备人员，并在非生产演练环境验证任务。未做演练保持 NO-GO。
- 本控制器不批准站点、不部署 VM、不读取会话、不做线上探测。离线模型覆盖规则掩码、有效优先级、配额基线、错误 ID、创建中断、丢失响应和删除重试。不包含真实计费、Windows 实际定时任务和线上传播时延。
