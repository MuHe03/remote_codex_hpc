# 独立 staging Portal 设备验收操作单

仅供后续单独授权的测试窗口执行。本轮没有修改 DNS、系统信任、隧道或设备。不能用签发工具的回环自测材料作为上线凭据。

## 开窗前

1. 由 VM 端确认独立的 Portal 只绑定现有 WireGuard 隧道地址的 TCP 8443，只允许选定的两台设备。另核对 Relay 仅回环、Gateway 不提供后台。测试名称固定为 catalog-lab.test。与生产使用不同的名称、登录秘密和浏览器会话。不能仅靠端口隔离 Cookie。
2. 提前记录设备原有 DNS 和证书状态。使用已经获准、仅通过隧道可达的私有解析服务，只返回 Portal 隧道 IPv4。不要发布公共记录或指向 Gateway VIP。检查不存在意外 AAAA、代理、加密 DNS 旁路或回退。Windows 以后用 Resolve-DnsName 检查系统实际返回，并用 Test-NetConnection 检查 8443 的目标、源地址和接口。手机没有 hosts 操作步骤，需管理员确认私有解析服务与现有 VPN 兼容，必要时单独审批临时 DNS 配置描述文件。若没有私有解析能力，暂停手机验收。
3. 只分发 UI 测试根的公开证书。通过独立渠道核对证书 DER 的 SHA256、有效期、用途及唯一 DNS SAN。不要以 PEM 文件哈希代替证书指纹，不安装 Link CA。临时根会扩大设备信任范围，限短时和测试专用身份，记录原来是否已存在相同证书。不得覆盖现有信任。

## 设备检查

- Windows 在本人授权后通过证书管理器选择当前用户的受信任根证书颁发机构。仅导入已经核对的临时 UI 根。以独立浏览器配置访问 https://catalog-lab.test:8443/，保持 URL、SNI、Host、DNS、证书和 Origin 完全一致。检查链和叶指纹。参考 [Microsoft 证书导入](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate)。
- iPhone 先验证现有隧道和私有 DNS。经授权在设置中安装经核验的临时 UI 根描述文件。手动安装后在“通用 → 关于本机 → 证书信任设置”中仅启用该根的完全信任。使用 Safari 独立浏览会话输入相同 HTTPS 名称和显式端口。遇到证书、域名或时间警告即停止。参考 [Apple 手动证书信任](https://support.apple.com/102390)。
- 两台设备都须从未登录状态开始。分别使用一次性测试登录秘密，不记录或分享秘密。核对 __Host- 前缀的 Campaign Cookie、Secure、HttpOnly、SameSite=Strict、Path=/、无 Domain，服务端会话绑定隧道对端。生产登录不能复用。仅用合成记录检查计数、分页和刷新。依次退出各自会话，确认回到未认证状态。独立测试门户重启后原登录应失效。

## 结束与回滚

在各端注销，删除仅属于临时名称的网站数据。通过预先核验的指纹移除本轮新增的 Windows 当前用户根。手机先关闭临时根完全信任，再移除临时证书描述文件与单独新增的 DNS 描述文件。撤销临时 DNS 记录并核对原解析恢复。不要删除原有 VPN 或其他设备管理配置。确认无临时信任残留、测试端口已关闭、生产隧道与门户保持原状。若设备受管理且无法独立移除配置，先由管理员确认回滚方案再开始。

## 私有解析与验收顺序

- Windows 优先复用现有隧道可达、已经批准的私有 DNS。若确需变更，由所有者单独批准仅对该名称有效的解析方案。不要默认写 hosts 或全局更换 DNS。先向指定私有解析器核对单一 A 及无 AAAA，再用系统路径核对。检查代理排除、浏览器安全 DNS、实际出接口和 WireGuard 路由。系统解析和浏览器不一致时停止。开窗前不要向公共解析器发送测试名称。
- iOS 先由设备端确认当前隧道是否已经使用该私有解析器。若没有，需经批准的 VPN DNS 或受管理的限定域名 DNS 描述文件。配置需覆盖蜂窝网络和计划使用的无线网络，禁止把生产流量改道。由管理员在测试解析器侧核对仅该测试名称的解析结果，Safari 同时核对域名、证书和 Portal 页面身份。私人中继、加密 DNS 或代理导致绕过时暂停，由所有者处理。参考 [Apple DNS 设置](https://support.apple.com/guide/deployment/dns-settings-payload-settings-dep86469ba99/web)。
- DNS 与 UI 根在 Sender 的 T0 之前完成。只有 VM 启动并确认隔离后才访问 TCP 8443。推荐另开浏览器配置和 Safari 独立浏览会话。两端独立测试登录与登出，不能传递 Cookie。清理后验证无临时解析、信任、会话或测试登录残留。保留受控测试证据，不留带身份的截图。

以下检查仅供未来已获准访问的窗口使用，Resolver 和结果不得写入 Git。

~~~powershell
Resolve-DnsName catalog-lab.test -Server $Resolver -Type A -DnsOnly -NoHostsFile
Resolve-DnsName catalog-lab.test -Server $Resolver -Type AAAA -DnsOnly -NoHostsFile
Resolve-DnsName catalog-lab.test -Type A -DnsOnly
Test-NetConnection catalog-lab.test -Port 8443 -InformationLevel Detailed
~~~
