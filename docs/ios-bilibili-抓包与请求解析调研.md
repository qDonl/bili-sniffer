# iOS 哔哩哔哩 App 抓包与请求解析调研

> 调研目标:为 `bili-sniffer` 项目梳理在 iOS 端捕获并解析哔哩哔哩(哔哩哔哩弹幕网 / Bilibili)App 全部请求信息(HTTP/HTTPS、gRPC、请求头、Cookie、签名参数、protobuf 请求体)的可行方案。
>
> 调研方法:所有实质性结论均追溯至一手来源(工具官方文档、GitHub 仓库源码、官方 App 协议原文、实测抓包结果)。无法验证的结论均标注"待验证 / 社区说法"。
>
> 重要声明:本调研仅用于个人学习与研究。哔哩哔哩曾于 2026 年 1 月向同类开源项目维护者发出律师函(详见 §6),请勿用于任何商业用途、请勿批量/高频请求、请勿对外传播接口细节,并在笔记中彻底脱敏(不出现任何真实账号、SESSDATA、bili_jct 等凭据)。

---

## 1. 抓包环境搭建

### 1.1 通用原理与流程

iOS 上对任意 App 做 HTTPS 抓包的通用流程是三步([mitmproxy 官方文档](https://docs.mitmproxy.org/stable/concepts/certificates/)、[Charles 官方文档](https://www.charlesproxy.com/documentation/using-charles/ssl-certificates/)):

1. **配置系统/网络代理**:把 iOS 设备的 HTTP 代理指向运行代理工具的电脑(真机走 Wi-Fi 代理;模拟器走宿主 macOS 的网络设置)。
2. **安装代理工具的 CA 根证书**:iOS 上安装描述文件(Profile)。
3. **在系统设置中开启对该根证书的完全信任**:iOS 10.3 起,仅安装描述文件不够,必须手动开启完全信任。

Apple 官方文档《Trust manually installed certificate profiles in iOS, iPadOS, and visionOS》(2025-03-26 更新)明确说明:通过邮件或网站下载安装的证书描述文件**不会自动被 SSL 信任**,需要在 `设置 > 通用 > 关于本机 > 证书信任设置` 中,在"启用完全信任的根证书"下打开对应证书;若该入口不出现,说明尚未安装任何附加证书([Apple 官方支持页面](https://support.apple.com/en-us/102390))。

### 1.2 mitmproxy(开源、免费)

- mitmproxy 首次运行时会在配置目录(默认 `~/.mitmproxy`)生成专属 CA,文件包括 `mitmproxy-ca.pem`、`mitmproxy-ca-cert.pem`、`mitmproxy-ca-cert.p12`、`mitmproxy-ca-cert.cer`;每个安装实例的 CA 都是唯一随机生成的,防止他人用同一个 CA 解密你的流量([官方文档 Certificates](https://docs.mitmproxy.org/stable/concepts/certificates/))。
- **快速安装(iOS 真机/模拟器通用)**:启动 mitmproxy → 设备配好代理 → 用浏览器访问 `mitm.it` → 点击对应平台图标下载并安装证书([官方文档 Quick Setup](https://docs.mitmproxy.org/stable/concepts/certificates/))。
- **iOS 完全信任(官方原文)**:较新的 iOS 上还需开启完全信任:`Settings > General > About > Certificate Trust Settings`,在 "Enable full trust for root certificates" 下打开 mitmproxy 证书([官方文档 iOS 小节](https://docs.mitmproxy.org/stable/concepts/certificates/))。
- **iOS 模拟器(官方原文)**:确保运行模拟器的 macOS 机器已在其网络设置中配置为使用 mitmproxy → 在模拟器的 Safari 打开 `mitm.it` 下载证书 → `Settings > General > VPN & Device Management` 安装 → `Settings > About > Certificate Trust Settings` 开启信任([官方文档 iOS Simulator 小节](https://docs.mitmproxy.org/stable/concepts/certificates/))。
- mitmproxy 支持 HTTP/1.x 与 HTTP/2(基于 hyper-h2),HTTP/2 已知限制包括忽略 PRIORITY 帧等([官方文档 Protocols](https://docs.mitmproxy.org/stable/concepts/protocols/));gRPC 流量会以 HTTP/2 流的形式出现,默认以原始字节展示(无内置 protobuf 解码器,见 §4.2)。

### 1.3 Charles(商业、macOS/Windows/Linux,另有 Charles for iOS App)

- 真机步骤([官方 SSL 证书文档](https://www.charlesproxy.com/documentation/using-charles/ssl-certificates/)):`设置 > Wi-Fi` 里把 HTTP 代理指向 Charles → Safari 访问 `https://chls.pro/ssl` → 按提示安装证书 → iOS 10.3+ 进入 `设置 > 通用 > 关于本机 > 证书信任设置` 找到 Charles Proxy 证书并打开完全信任。
- 模拟器:Help 菜单 `SSL Proxying > Install Charles Root Certificate in iOS Simulators` 可一键安装到全部模拟器(同上文档)。
- Charles 自 3.11.4 起支持 App Transport Security(ATS)(同上文档)。
- Charles 内置 Protocol Buffers 查看器(见 §4.3)。

### 1.4 Proxyman(商业、macOS,原生支持 iOS 设备/模拟器)

- 真机步骤([官方文档 iOS Device](https://proxyman.com/docs/debug-devices/ios-device)):`设置 > Wi-Fi` 配置 HTTP 代理(Mac IP + Proxyman 端口,默认 9090)→ Safari 访问 `http://proxy.man/ssl` 或 `http://cert.proxyman.io` 下载证书 → iOS ≥ 12.2:`设置 > 已下载的描述文件 > 安装 Proxyman CA` → 再进入 `设置 > 通用 > 关于本机 > 证书信任设置` 打开 Proxyman CA(**安装描述文件本身并不启用完全信任**)。
- 模拟器([官方文档 iOS Simulator](https://proxyman.com/docs/debug-devices/ios-simulator)):菜单 `Certificate > Install Certificate on iOS > Simulators`,Proxyman 2.19.0+ 使用 Xcode 自带的 `simctl` 自动安装并重启模拟器;也支持手动把证书拖入模拟器后到 `设置 > 通用 > 关于本机 > 证书信任设置` 开启。
- 官方提醒:调试结束后应删除设备上的证书,否则 HTTPS 流量可能被同网络内他人截获([官方文档 iOS Device](https://proxyman.com/docs/debug-devices/ios-device))。
- Proxyman 内置 Protobuf 解码(见 §4.4)。

### 1.5 Surge / Quantumult X(iOS 端 VPN 类代理)

- Surge 官方手册《HTTPS Decryption (MITM)》([manual.nssurge.com](https://manual.nssurge.com/http/mitm.html)):`[MITM]` 段配置 `ca-p12`/`ca-passphrase`/`hostname`;Surge 可在 Dashboard(iOS Config Editor)内**生成新的 CA 证书并直接写入系统 Keychain 使其被信任**;只解密 `hostname` 中声明的域名;官方手册同时指出:若应用做了证书固定(certificate pinning),对这类 host 开启解密会使其连接失败,并会在日志中给出提示。
- Quantumult X 没有官方文档站点(仅 App Store 应用与 GitHub 组织 [crossutility/Quantumult-X](https://github.com/crossutility/Quantumult-X));社区配置 [Orz-3/QuantumultX](https://github.com/Orz-3/QuantumultX) 的 README 给出通用 MITM 步骤:QuanX 内"生成证书"→"配置证书"按提示安装 → 系统 `设置-通用-关于本机` 信任证书 → 开启重写与 MitM([Orz-3/QuantumultX README](https://github.com/Orz-3/QuantumultX))。
- 该仓库同时包含针对哔哩哔哩的 MITM 重写规则 `Bili_Auto_Regions.conf`,对 `app.bilibili.com` / `api.bilibili.com` 的响应执行 `script-response-body` 重写([Bili_Auto_Regions.conf 原文](https://github.com/Orz-3/QuantumultX/blob/master/Bili_Auto_Regions.conf))。这从侧面证明:在 iOS 上对哔哩哔哩主 API 域名做 HTTPS 中间人解密在实践中是可行的(见 §2.1)。

### 1.6 真机 vs 模拟器

| 项目 | 真机 | iOS 模拟器 |
| --- | --- | --- |
| 代理配置 | Wi-Fi 设置中的 HTTP 代理 | 宿主 macOS 系统网络代理(mitmproxy 官方步骤)或 Charles/Proxyman 自动安装 |
| CA 安装 | mitm.it / chls.pro / proxy.man 下载描述文件 + 完全信任 | Safari 下载 + `VPN & Device Management` 安装 + 完全信任;Charles/Proxyman 可一键装 |
| 能否跑 App Store 版 App | 可以 | App Store 分发的 App 是真机专用构建,无法直接装入模拟器运行(社区共识,待验证;App 的 ipa 无模拟器架构切片) |
| 抓 B 站 App 真实流量 | 可行(需真机) | 仅能抓到模拟器内其他 App/浏览器的流量 |

结论:**要抓哔哩哔哩官方 App 的真实请求,必须使用真机**(或对 App 做重打包/注入后自行构建模拟器版本,代价极高且无现成公开方案)。

---

## 2. SSL Pinning / 证书固定绕过

### 2.1 哔哩哔哩 App 是否做了证书固定?

**未发现公开的一手资料表明哔哩哔哩 iOS App 在其主 API 域名(`api.bilibili.com`、`app.bilibili.com`、`grpc.biliapi.net`、`passport.bilibili.com`)上实施了证书固定。** 依据与边界:

- 社区实践中,Quantumult X / Surge 的大量哔哩哔哩 MITM 重写脚本(如 §1.5 的 `Bili_Auto_Regions.js` 响应体重写)只有在 App 接受代理 CA 的前提下才能生效,说明主域名 HTTPS 可被正常解密([Orz-3/QuantumultX 仓库](https://github.com/Orz-3/QuantumultX))。此为**间接的社区实践证据**,不是官方声明。
- bilibili-API-collect 的文档体系(大量请求细节均来自"网络抓包法",见[项目 README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md))同样说明抓包是可行的常规手段。
- 但 B 站的风控主要发生在**应用层**(参数签名、设备指纹、频控,见 §3),并非 TLS 层。抓包可行不代表风控可绕过。
- 判断方法:若 App 完成 TLS 握手后不发请求直接断开,则高度疑似证书固定(Surge 官方手册的检测提示,[manual.nssurge.com](https://manual.nssurge.com/http/mitm.html))。若实测发现某域名有固定,再走 §2.2/§2.3 的绕过方案。

### 2.2 官方文档对证书固定的说明

mitmproxy 官方文档《Certificate Pinning》指出:部分应用会做证书固定,此时 mitmproxy 证书不被接受;不关心其内容的连接可用 `ignore_hosts` 跳过;若要截获,需手动修改 App,并推荐了 objection(基于 Frida,支持 iOS/Android 绕过)与 ssl-kill-switch2(iOS/macOS 黑盒禁用固定)等工具([官方文档](https://docs.mitmproxy.org/stable/concepts/certificates/))。

### 2.3 越狱方案

**Frida(动态插桩基础)**
- 越狱设备:Cydia/Sileo 添加源 `https://build.frida.re` 安装 Frida 包,宿主用 `frida-ps -U` 验证连接([Frida 官方 iOS 文档](https://frida.re/docs/ios/))。
- 非越狱:Gadget 自 Frida 12.7.12 起可自动注入**可调试(debuggable)** 的 App,需 iOS 13+ 并挂载 Developer Disk Image([Frida 官方 iOS 文档 - Without Jailbreak](https://frida.re/docs/ios/))。App Store 版哔哩哔哩不可调试,此路不适用,需结合砸壳重打包(§2.4)。

**objection(Frida 上层工具)**
- `pip3 install objection`([objection README](https://github.com/sensepost/objection))。
- 功能列表明确包含 "Bypass SSL pinning"([objection README](https://github.com/sensepost/objection))。
- iOS 上执行 `ios sslpinning disable`:该命令注册于源码 `agent/src/rpc/ios.ts`([源码](https://github.com/sensepost/objection/blob/master/agent/src/rpc/ios.ts)),具体 Hook 实现在 `agent/src/ios/pinning.ts`([源码](https://github.com/sensepost/objection/blob/master/agent/src/ios/pinning.ts)),覆盖 AFNetworking 的 `AFSecurityPolicy`(把 pinning 模式置为 None、允许无效证书)、NSURLSession 认证挑战代理方法、SecTrust 系列函数等。

**SSL Kill Switch 2(黑盒禁用证书校验)**
- 官方定位:"blackbox tool to disable SSL/TLS certificate validation - including certificate pinning - within iOS and macOS applications"([ssl-kill-switch2 README](https://github.com/nabla-c0d3/ssl-kill-switch2))。
- iOS 端以 Cydia Substrate 越狱插件形式安装(`dpkg -i` 后 respring),安装依赖 Debian Packager、Cydia Substrate、PreferenceLoader;官方 README 声明**已知支持的最高 iOS 版本为 14.2**([README](https://github.com/nabla-c0d3/ssl-kill-switch2))。注意:没有官方 "SSL Kill Switch 3/4" 版本(iOS 侧即第 2 版),较新 iOS 建议改用 Frida/objection。
- 官方警告:该插件会让设备上**所有** SSL/HTTPS 连接暴露于同网段中间人攻击之下(同上 README)。

**Shadow(越狱检测绕过,非证书固定)**
- "A modern jailbreak detection bypass"([jjolano/shadow](https://github.com/jjolano/shadow));B 站 App 有越狱检测/风控相关逻辑,若越狱后 App 行为异常可尝试。安装源 `https://ios.jjolano.me`,包名 `me.jjolano.shadow`;兼容范围:rootful 9–13/14+,rootless 15+,RootHide 15–17([README](https://github.com/jjolano/shadow))。README 同时声明兼容范围为打包声明,并非逐版本实测。

### 2.4 非越狱方案(砸壳 + 重打包)

**frida-ios-dump(砸壳导出解密 IPA)**
- 官方定位:"Pull a decrypted IPA from a jailbroken device"([frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump))。App Store 分发的 App 二进制带 FairPlay 加密(这正是需要"砸壳"的原因;该工具 README 的验证说明提到主程序 `cryptid=1 → 0` 的转变,见[README Support 小节](https://github.com/AloneMonkey/frida-ios-dump))。
- 前提:**必须有一台越狱设备**并运行 frida-server 与 SSH(默认 `root`/`alpine`);宿主机 `python dump.py '显示名'` 或 `python dump.py Bundle标识` 导出 ipa(同上 README)。
- 也就是说:砸壳本身需要越狱;得到解密 ipa 后,后续分析(重打包、静态逆向、模拟器运行)可在非越狱环境进行。

**ipatool(从 App Store 下载 ipa)**
- 官方定位:命令行搜索并下载 App Store 的 `.ipa`/`.pkg` 包,需要配置好 App Store 的 Apple Account([majd/ipatool](https://github.com/majd/ipatool));macOS 可用 `brew install ipatool` 安装(同上 README)。
- 注意:ipatool 下载的是**未砸壳的加密 ipa**(FairPlay 保护仍在),不能直接静态分析或注入;它与 frida-ios-dump 配合才是完整链路(下载 → 在越狱设备安装 → 砸壳导出)。

**重打包注入(objection patchipa)**
- objection 官方 Wiki《Patching iOS Applications》给出非越狱路径:用 `objection patchipa` 把 `FridaGadget.dylib` 注入 ipa 并重签名,需要 Apple 开发者账号(免费账号签名的 App 有效期仅 7 天,需反复重签)、`embedded.mobileprovision` 与 codesign 证书;签名过程仅支持 macOS([objection Wiki](https://github.com/sensepost/objection/wiki/Patching-iOS-Applications))。
- 对哔哩哔哩的可行性:原理上可行(砸壳 → 注入 Gadget → 重签 → 侧载),但 App 体积大、有完整性/越狱/风控检测,重打包后行为可能异常,**社区说法:成功率与稳定性没有保证(待验证)**。

---

## 3. 哔哩哔哩请求特征

> 本节核心来源为 bilibili-API-collect 项目。注意:**原仓库 [SocialSisterYi/bilibili-API-collect](https://github.com/SocialSisterYi/bilibili-API-collect) 已于 2026 年 1 月因律师函关停(默认分支仅剩 deprecation 说明)**,以下文件链接指向仍保留全部内容的社区 fork [rinnein/bilibili-API-collect](https://github.com/rinnein/bilibili-API-collect)(内容与原仓库一致)。

### 3.1 域名与协议总览

项目 README 原文:"B站 API 采用 C/S 结构,大多数接口为 REST API 和 gRPC,少部分接口为 WebSocket;REST API 接口请求数据大多为 url query 表单或 JSON,返回数据大多为 JSON 或 Protobuf,强制使用 https 协议"([README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md))。

| 域名 | 用途 | 来源 |
| --- | --- | --- |
| `api.bilibili.com` | 主 REST API(web/APP 共用,APP 走 `x/v2`、`x/v3` 等前缀) | [README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md) |
| `app.bilibili.com` | APP REST API 与 **gRPC Failover 主机** | [gRPC 文档](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md) |
| `grpc.biliapi.net` | 原生 gRPC 接口主机;文档注明实际应用中 `app.bilibili.com` 速度更快,但需要设置 gRPC 超时等参数时只能使用前者 | [gRPC 文档](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md) |
| `passport.bilibili.com` | 登录、Cookie 刷新等账户接口 | [cookie_refresh.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/cookie_refresh.md) |

实测(2026-12-13):`api.bilibili.com` 返回 HTTP/2 + JSON,响应头含 `bili-status-code`、`bili-trace-id`、`x-bili-trace-id`;`grpc.biliapi.net` 与 `app.bilibili.com` 均正常响应 HTTP/2(服务端 Tengine)。(一手实测,仅作佐证)

### 3.2 APP 签名算法(appkey / appsec / sign)

官方(社区一手)算法文档 [docs/misc/sign/APP.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/APP.md):

1. 参数中加入 `appkey` 字段;
2. 按参数 Key 重新排序;
3. 对 Key-Value 做 url query 序列化,末尾拼接对应 `appsec`(盐),计算 **MD5(32 位小写)**;
4. 将结果作为 `sign` 字段追加到参数尾部一起提交(表单或 Query)。

已知的 iOS 相关 appkey/appsec([APPKey.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/APPKey.md),该文档注明"均来自抓包与逆向工程",且 platform/mobi_app 值"具体值需要抓包确定"):

| appkey | appsec | 用途 |
| --- | --- | --- |
| `4ebafd7c4951b366` | `8cb98205e9b2ad3669aad0fce12a4c13` | iPhone 客户端 |
| `YvirImLGlLANCLvM` | `JNlZNgfNGKZEpaDTkCdPQVXntXhuiJEM` | iOS 视频取流专用 |

要点(同上两文档):
- 不同 App(粉版/概念版/HD/TV/漫画等)、不同平台、不同功能、不同版本都可能用不同 appkey;appkey 与 appsec 一一对应。
- 部分 appkey 只被特定接口接受,错误时返回 `-663` 等错误码(APPKey.md 备注)。
- APP.md 提供了 Python/Java/TS/Swift/C++ 五种语言的完整实现与测试向量(例如 appkey `1d8b6e7d45233436` + appsec `560c52ccd288fed045859ed18bffd973` 对给定参数的签名结果为 `01479cf20504d865519ac50f33ba3a7d`),可直接用于校验自研实现。

### 3.3 WBI 签名(Web 端为主,APP 部分接口亦出现)

自 2023 年 3 月起 B 站 Web 端部分接口采用 WBI 签名(`w_rid` + `wts`),被社区认为是 Web 端风控手段([wbi.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/wbi.md)):

1. 从 `nav` 接口(`https://api.bilibili.com/x/web-interface/nav`,未登录也有)或 `bili_ticket` 接口拿到 `img_url`/`sub_url` 的文件名作为 `img_key`/`sub_key`(实为伪装成图片 URL 的实时口令,无需也不能访问,每日更换)([wbi.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/wbi.md))。
2. `sub_key` 拼在 `img_key` 后,按 64 位重排表 `MIXIN_KEY_ENC_TAB` 取字符,截前 32 位得 `mixin_key`(表见 wbi.md 源码)。
3. 原始参数 + `wts`(秒级时间戳)→ 键名升序排序 → 百分号编码(编码字母大写、空格为 `%20`,同 `encodeURIComponent`)→ 拼 `mixin_key` → MD5 = `w_rid`。

注意:实测(2026-12-13)未登录访问 `x/web-interface/nav` 返回 `{"code":-101,...,"wbi_img":{...}}`,与文档一致。

### 3.4 bili_ticket(降低风控概率)

`bili_ticket` 位于 Cookie,非必需,但"存在可降低风控概率"([bili_ticket.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/bili_ticket.md)):

- 算法:`hexsign = HMAC-SHA256(key="XgwSnGZ1p", msg="ts"+当前秒级时间戳)`;
- 请求 `POST https://api.bilibili.com/bapis/bilibili.api.ticket.v1.Ticket/GenWebTicket`,参数 `key_id=ec02`、`hexsign`、`context[ts]`、`csrf`(可为空);
- 返回的 `ticket` 是 JWT(HS256,kid=s03),有效期约 3 天;同一响应中的 `nav.img`/`nav.sub` 即 WBI 口令(§3.3)。

### 3.5 gRPC 与 Metadata(重点)

官方(社区一手)gRPC 说明 [grpc_api/readme.md](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md):

- **主机**:`grpc.biliapi.net`(原生)/ `app.bilibili.com`(Failover)。
- **鉴权**:登录态在 Metadata 加 `authorization: identify_v1 {access_key}`。
- **Metadata 规则**:gRPC Metadata 本质是 HTTP/2 header 的 key-value 对;key 为 ASCII 字符串,value 可为字符串或二进制;二进制 value 的 key 必须带 `-bin` 后缀且内容 Base64 编码([grpc.io 官方 Metadata 指南](https://grpc.io/docs/guides/metadata/)、[grpc_api/readme.md](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md))。

必带的 Metadata 列表(按文档原文):

Ascii 类:
- `user-agent`:客户端 UA(必需)。文档给出的为 Android 格式示例(含 `grpc-java-cronet/1.36.1` 仅原生 gRPC 主机需要);**iOS 端 UA 具体格式文档未给出,需自行抓包确定(待验证)**;
- `x-bili-mid`:用户 UID,未登录为 0(必需);
- `x-bili-aurora-eid`:登录后必填,算法见下(未登录留空);
- `x-bili-trace-id`:形如 `06e903...64:f75be114...:0:0`,算法见下(必需);
- `x-bili-aurora-zone`:留空(必需);
- `x-bili-gaia-vtoken`:风控令牌,暂时留空;
- `authorization`:`identify_v1 {access_key}`(登录时);
- `buvid`:设备唯一标识(必需?);
- `bili-http-engine`:恒为 `cronet`(仅使用 `app.bilibili.com` 主机时需要);
- `te`:恒为 `trailers`(使用 `app.bilibili.com` 主机时无需)。

Binary 类(`-bin` 后缀、protobuf 编码):
- `x-bili-metadata-bin`:`bilibili.metadata.Metadata` 消息(必需);
- `x-bili-device-bin`:`bilibili.metadata.device.Device`(必需);
- `x-bili-fawkes-req-bin`:`FawkesReq`(必需);
- `x-bili-network-bin`:`Network`(必需);
- `x-bili-restriction-bin`:`Restriction`(一般传空,必需);
- `x-bili-locale-bin`:`Locale`(必需);
- `x-bili-exps-bin`:`Exps`(一般传空,必需)。

`Metadata` proto 原文([metadata.proto](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/bilibili/metadata/metadata.proto)):

```protobuf
package bilibili.metadata;
// gRPC头部:x-bili-metadata-bin
message Metadata {
    string access_key = 1;  // 登录 access_key
    string mobi_app = 2;    // 包类型, 如 `android`
    string device = 3;      // 运行设备, 留空即可
    int32 build = 4;        // 构建id
    string channel = 5;     // APP分发渠道, 如 `master`
    string buvid = 6;       // 设备唯一标识
    string platform = 7;    // 平台类型, 如 `android`
}
```

`Device` proto 原文([device.proto](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/bilibili/metadata/device/device.proto)):含 `app_id`(产品 id:粉=1、蓝=3、HD=5、国际版=14…)、`build`、`buvid`、`mobi_app`、`platform`(注释明确 "ios android")、`device`、`channel`、`brand`、`model`、`osver`、`fp_local`、`fp_remote`、`version_name`、`fp`、`fts`(首次启动毫秒时间戳)共 15 个字段。

`x-bili-aurora-eid` 算法(文档附录 Rust 实现):将 UID 字符串逐字节与 `b"ad1va46a7lza"` 的第 `i % 12` 位异或,结果做 Base64(no padding)([grpc_api/readme.md 附录](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md))。

`x-bili-trace-id` 算法(同上附录):32 位随机串(0-9a-z)→ 取前 24 位 + 当前时间戳按 3 字节转 2 位 hex + 随机串第 31、32 位 → 最终格式 `{random_trace_id}:{random_trace_id[16..32]}:0:0`。

**proto 文件来源**:该仓库 `grpc_api/` 目录按包名存放了完整的 `.proto` 定义(如 `bilibili/app/playurl/v1/playurl.proto`、`bilibili/polymer/app/search/v1/search.proto` 等);文档注明"gRPC 接口定义全部来自对官方粉版(即大陆版本) APP 的逆向工程,一般不会有错误,但是可能有更新,有实际应用需求的建议自行反编译 APP,定位到 `com.bapis.*` 自行补足"([grpc_api/readme.md](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md))。另有社区 Golang 封装 [XiaoMiku01/bilibili-grpc-api-go](https://github.com/XiaoMiku01/bilibili-grpc-api-go)(其 README 同样确认两个 gRPC 主机并强调"每次请求都需要重新生成 metadata 头部")。
- 曾流传的官方镜像仓库 `github.com/bilibili/bapis` 当前无法访问(GitHub API 404),**待验证**,不作为依据。

### 3.6 Cookie 与设备指纹

**登录 Cookie**(登录态三要素,广泛出现在各登录文档中,如 [login_info.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/login_info.md)、[cookie_refresh.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/cookie_refresh.md)):
- `SESSDATA`:登录凭据,`x/web-interface/nav` 等接口"仅可 Cookie(SESSDATA)"鉴权;
- `bili_jct`:CSRF Token(32 位),POST 类操作需与请求体 `csrf` 字段一致;
- `DedeUserID`:用户 UID。
- Cookie 会随敏感接口访问逐渐失效,登录接口会返回 `refresh_token` 需持久化保存,是"一种官方的风控机制实现"([cookie_refresh.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/cookie_refresh.md));刷新流程涉及 `passport.bilibili.com/x/passport-login/web/cookie/info` 及官方 Web 首页 wasm 中的 RSA-OAEP 加密(文档附完整 JWK 公钥,同上)。

**BUVID(APP 端)**([device_identity.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/device_identity.md)):
- APP 首次安装启动时生成/云端匹配;算法:`ID` 取设备特征码(AndroidID/DrmId/MAC 等,MAC 去 `:`、GUID 去 `-`)→ 计算 MD5 → 取第 3、13、23 位(失败默认 000)作为 `ID_E` → 按特征类型加前缀(`XX`=AndroidID、`XU`=DrmId、`XY`=MAC、`XZ`=IMEI、`XW`=GUID)→ 最终 `{Prefix}{ID_E}{ID_MD5}` 共 37 位大写。
- 注:该文档基于 Android 特征码命名;iOS 上对应使用 IDFV 等本地特征,具体映射**待验证**(社区说法:iOS 版亦生成类似结构的 buvid)。

**buvid3 / buvid4 / b_nut(Web 体系,APP 抓包中亦可见)**([buvid3_4.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/buvid3_4.md)):
- `https://api.bilibili.com/x/web-frontend/getbuvid` 仅取 buvid3;
- `https://api.bilibili.com/x/frontend/finger/spi` 同时返回 buvid3/buvid4/b_nut,需手动存回 Cookie。

**fp_local / fp_remote(设备指纹)**([device_identity.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/device_identity.md)):
- 用于账户相关 REST API 与 gRPC Metadata 生成;请求头中 `fp_local` 与 `fp_remote` 设为同一值即可(区别暂不清楚);
- 算法:`md5(BUVID(一般用 XU 前缀) + 设备 Model + 无线电固件版本号)` → 拼接 `yyyyMMddhhmmss` → 拼接 16 位随机 hex(字符集 0123456789abcdef)得 `fp_raw` → 按每 2 字符转 hex 累加(最多 31 组)后 `%256` 得 2 位校验码追加,即最终 fp(文档附完整 Rust 实现)。

**风控相关**:见 §3.7(v_voucher / gaia_vtoken / grisk_id)。

### 3.7 响应编码与风控

- **gzip**:REST 接口大响应使用 gzip。实测(2026-12-13):`api.bilibili.com/x/web-interface/view` 响应头 `content-encoding: gzip`、`content-type: application/json`(一手实测)。
- **protobuf**:gRPC 接口请求/响应体均为 protobuf 二进制(经 HTTP/2 data 帧);部分 REST 接口亦返回 protobuf([README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md))。
- **业务状态码**:REST 用 `code` 字段,如 `0` 成功、`-101` 未登录、`-352` 风控校验失败、`-663` appkey 不被接受;响应头有 `bili-status-code`(实测 + [APPKey.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/APPKey.md))。
- **v_voucher / gaia-vgate 风控流程**([v_voucher.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/v_voucher.md)):同接口短时间内被同用户/IP/UA 高频请求会触发风控,返回 `code=-352`、`data.v_voucher`(或响应头 `x-bili-gaia-vvoucher`)→ 用 `v_voucher` 调 `x/gaia-vgate/v1/register` 换 geetest 验证码 → 人工过码 → `x/gaia-vgate/v1/validate` 换 `grisk_id` → 作为 `gaia_vtoken`(URL 参数)与 `x-bili-gaia-vtoken`(Cookie)恢复访问。文档同时提示:若 WBI 接口被风控,先检查签名与 `User-Agent`/`Referer`/`bili_ticket`/`b_nut`/`buvid3`/`buvid4`,验证码是最后手段,且"不是所有风控都可以通过 captcha 解决"。

---

## 4. 响应解析(protobuf / gRPC)

### 4.1 proto 文件获取途径

1. **直接使用社区已逆向的 proto**:[bilibili-API-collect `grpc_api/` 目录](https://github.com/rinnein/bilibili-API-collect/tree/master/grpc_api)(说明见 §3.5,全套按包名组织,含 metadata/device/network/fawkes/locale 等)。
2. **从 App 二进制自行提取**:对砸壳后的 App 二进制做逆向(文档建议定位 `com.bapis.*` 包,[grpc_api/readme.md](https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md));对抓到的未知 protobuf 载荷可用 [mildsunrise/protobuf-inspector](https://github.com/mildsunrise/protobuf-inspector)(官方描述 "Tool to reverse-engineer Protocol Buffers with unknown definition")做无 schema 结构推断。
3. **曾流传的官方 proto 镜像 `github.com/bilibili/bapis`**:当前无法访问,**待验证**,不作为依据。

### 4.2 mitmproxy:自定义 contentview / addon

- mitmproxy 内置 contentviews 列表(JSON/XML/multipart/GraphQL/MQTT 等)**不包含 protobuf 解码器**([mitmproxy 源码目录 `mitmproxy/contentviews/`](https://github.com/mitmproxy/mitmproxy/tree/main/mitmproxy/contentviews)),gRPC/protobuf 体默认显示为原始字节。
- 官方提供 **Custom Contentviews** 扩展机制:实现 `contentviews.Contentview` 子类(实现 `prettify()`/`render_priority()`),用 `contentviews.add()` 注册,以 `mitmproxy -s contentview.py` 加载,且支持热重载([官方文档 Custom Contentviews](https://docs.mitmproxy.org/stable/addons/contentviews/))。据此可实现"按 Content-Type 匹配 + 用 protobuf 库 + 已知 .proto 解码"的 B 站专用解码插件。
- 更通用的 addon 体系(事件钩子、自定义命令等)见[官方 Addon Development 文档](https://docs.mitmproxy.org/stable/addons/overview/)。
- 社区有多个小型 mitmproxy protobuf/gRPC addon(如 [aarnaut/mitmproxy-grpc](https://github.com/aarnaut/mitmproxy-grpc) 等),但均非主流维护项目,**建议以官方 contentview 机制自研**(本项目 bili-sniffer 的定位即在此)。

### 4.3 Charles:内置 Protobuf 查看器

- 官方文档 [Protocol Buffers](https://www.charlesproxy.com/documentation/using-charles/protocol-buffers/):当 HTTP 体的 `Content-Type` 为 `application/x-protobuf` 或 `application/x-google-protobuf` 时,提供 **Protobuf Text Viewer** 与 **Protobuf Structured Viewer** 两个查看器;需要提供 FileDescriptorSet(`*.desc` 文件)与完整消息类型名(可通过 Content-Type 中的 `desc`、`messageType` 参数指定,或导入到 Charles)。
- `*.desc` 用 protoc 生成:官方示例 `protoc -oModel.desc Model.proto`(或 `--descriptor_set_out`,同上文档);支持单消息与连续(分隔)多消息两种形态。
- 注意:gRPC(HTTP/2 + `-bin` metadata + length-prefixed 消息)在 Charles 中主要按 HTTP/2 流查看,其 Protobuf 查看器针对的是普通 HTTP 体内的 protobuf。

### 4.4 Proxyman:内置 Protobuf 解码

- 官方文档 [Protobuf](https://proxyman.com/docs/advanced-features/protobuf):可解码 HTTP/HTTPS 请求、响应及 WebSocket 消息中的 protobuf;支持单个消息与多个 Delimited(Length-Prefix)消息;导入 `*.desc` 描述文件后读取全部 Message Types;支持 proto2/proto3,自动导入 Google 常见类型。
- 生成 `*.desc`:`brew install protobuf` 后 `protoc --descriptor_set_out=output.desc --include_imports -I=目录 目录/*.proto`,再到 Proxyman `Tools → Protobuf…` 导入(同上文档)。
- 使用:定义 Protobuf 规则(选择 Schema + 根消息 Message Type,须含包名)或从 `Content-Type: application/x-protobuf` 头自动识别(同上文档)。

### 4.5 命令行 protoc 解码流程

1. 安装官方编译器 protoc([protobuf.dev 安装页](https://protobuf.dev/installation/))。
2. 有 schema:`protoc --decode=<包名.消息类型> schema.proto < body.bin`;`--decode=MESSAGE_TYPE` 即"Read a binary message of the given type from standard input and write it in text format to standard output"(实测 `protoc --help`,libprotoc 35.1)。
3. 无 schema:`protoc --decode_raw < body.bin` 输出原始 tag/value 对(`--decode_raw`:Read an arbitrary protocol message ... raw tag/value pairs,同上实测),用于现场推断字段结构(与 §4.1 的 protobuf-inspector 互补)。
4. 对 mitmproxy 抓到的 gRPC 流:先剥离 HTTP/2 data 帧中的 5 字节 length-prefix(gRPC framing:1 字节压缩标志 + 4 字节长度,见 [gRPC 官方 wire format 说明](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md)),再对每段消息执行 `--decode`。

---

## 5. 工具对比表

| 工具 | 平台/许可 | iOS CA 安装 | 内置 Protobuf | HTTP/2 / gRPC | 脚本化/自动化 | 适合 B 站抓包场景 |
| --- | --- | --- | --- | --- | --- | --- |
| mitmproxy | 开源免费,跨平台 | mitm.it + 完全信任([官方](https://docs.mitmproxy.org/stable/concepts/certificates/)) | 无内置,需自定义 contentview/addon([官方](https://docs.mitmproxy.org/stable/addons/contentviews/)) | 支持,原始字节展示([官方](https://docs.mitmproxy.org/stable/concepts/protocols/)) | 极强(Python addon API、`-s` 热重载) | **首选**:免费、可编程,适合做 bili-sniffer 的采集引擎 |
| Charles | 商业(macOS/Win/Linux + iOS App) | chls.pro/ssl + 完全信任([官方](https://www.charlesproxy.com/documentation/using-charles/ssl-certificates/)) | 内置 Text/Structured Viewer,需 .desc([官方](https://www.charlesproxy.com/documentation/using-charles/protocol-buffers/)) | 支持 | 弱(界面操作、Rewrite/Mirror) | 适合人工分析单个请求,不适合大规模自动化采集 |
| Proxyman | 商业(macOS,免费版有限制) | proxy.man/ssl + 完全信任;模拟器 simctl 一键([官方](https://proxyman.com/docs/debug-devices/ios-device)) | 内置,导入 .desc + Message Type 规则([官方](https://proxyman.com/docs/advanced-features/protobuf)) | 支持 | 中(内置 Scripting/Addons) | 交互体验最好,macOS+iOS 调试首选之一 |
| Surge | 商业(iOS/macOS) | 内置生成 CA 并写入系统信任([官方手册](https://manual.nssurge.com/http/mitm.html)) | 无 protobuf 解码 | 支持 HTTP/2 解密 | 中(JS 脚本、HTTP API) | 适合长期挂机 + MITM 重写,不适合深度解析 protobuf |
| Quantumult X | 商业(iOS) | 生成证书 + 系统信任([社区 README](https://github.com/Orz-3/QuantumultX)) | 无 | 支持 MITM 解密 | 中(JS 脚本、重写) | 与 Surge 类似;社区已有大量 B 站重写脚本 |
| Frida + objection | 开源,越狱/重打包 | 不代理,直接改 App 行为 | 不适用 | 不适用 | 极强(JS 插桩) | 兜底方案:仅当发现证书固定/需要动态分析签名生成时使用 |

选型建议(基于上述一手资料):**以 mitmproxy 为采集引擎**(免费、可编程、支持 HTTP/2),配合 bilibili-API-collect 的 proto 定义写自有 contentview/addon 解码 protobuf;人工核对时用 Charles 或 Proxyman;仅当实测发现证书固定或签名算法更新无法静态推导时,再引入越狱 + Frida 方案。

---

## 6. 风险与注意事项

### 6.1 法律边界(重要)

- **哔哩哔哩已实际维权**:2026 年 1 月 28 日,bilibili-API-collect 维护者收到 B 站委托律所律师函,指控该仓库"通过技术手段对哔哩哔哩平台非公开的 API 接口及其调用逻辑、参数结构、访问控制及安全认证机制进行系统性收集、整理,并以技术文档、代码示例等形式向不特定公众传播",仓库随即永久关停并删除全部文档与源码([原仓库 deprecation README 原文](https://github.com/SocialSisterYi/bilibili-API-collect/blob/deprecated/README.md))。
- 同类项目 [MoyuScript/bilibili-api](https://github.com/MoyuScript/bilibili-api) 亦已被删除,现存 [nemo2011/bilibili-api](https://github.com/nemo2011/bilibili-api) 为其 fork 延续(其在 README/文档中保留了原律师函背景,见[项目说明](https://nemo2011.github.io/bilibili-api/))。
- 哔哩哔哩用户协议见[《哔哩哔哩弹幕网用户使用协议》](https://www.bilibili.com/protocal/licence.html)(2025-04-30 更新、2025-05-07 生效);对平台非公开接口的收集整理与传播存在明确的法律风险先例。
- **本项目的边界建议**:仅限个人学习研究;不对外发布接口细节文档与签名算法实现;不商业化;不帮助他人绕过风控。bilibili-API-collect 原项目自述其研究方法包括"网络抓包法、逆向分析、拆包反编译"([原 README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md)),其被律师函处理的教训在于**系统性整理 + 对外传播**,而非抓包本身。

### 6.2 风控与封号风险

- 高频/异常请求会触发风控:返回 `-352` 风控校验失败与 `v_voucher`,需人工过 geetest 验证码才能恢复,且并非所有风控都能靠验证码解除([v_voucher.md](https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/v_voucher.md))。
- 携带 `bili_ticket` 可降低风控概率(§3.4);签名错误、UA/Referer 异常、设备指纹缺失都会加剧风控(§3.7)。
- 不要使用真实主力账号做抓包实验;封号/风控后果自负。

### 6.3 数据脱敏(硬性要求)

- bilibili-API-collect 原项目 README 第 6 条声明:"上传任何信息时请注意脱敏,删去账户密码、敏感 cookies 等可能泄漏个人信息的数据(例如 `SESSDATA`、`bili_jct` 之类的 cookies)"([README](https://github.com/rinnein/bilibili-API-collect/blob/master/README.md))。
- 本项目笔记/日志/抓包存档中**禁止出现**任何真实账号数据:真实 SESSDATA、bili_jct、DedeUserID、access_key、buvid、fp 指纹、个人 UID、昵称、头像等,一律以占位符(`xxx`/示例值)代替。

### 6.4 设备与工具安全

- 安装 SSL Kill Switch 2 类插件会让设备上所有 TLS 连接暴露于中间人攻击([官方 README 警告](https://github.com/nabla-c0d3/ssl-kill-switch2));调试结束后删除代理 CA 证书(Proxyman 官方同样提醒,[iOS Device 文档](https://proxyman.com/docs/debug-devices/ios-device))。
- 重打包侧载需要 Apple 账号签名,免费账号仅 7 天有效([objection Wiki](https://github.com/sensepost/objection/wiki/Patching-iOS-Applications));越狱本身会降低设备安全性并可能触发 App 的越狱检测(可用 [Shadow](https://github.com/jjolano/shadow) 尝试绕过)。

---

## 7. 参考资料

### 官方文档(工具)
1. mitmproxy 官方文档 — Certificates(iOS / iOS Simulator / CA 文件 / 证书固定):https://docs.mitmproxy.org/stable/concepts/certificates/
2. mitmproxy 官方文档 — Protocols(HTTP/1、HTTP/2 支持与限制):https://docs.mitmproxy.org/stable/concepts/protocols/
3. mitmproxy 官方文档 — Custom Contentviews:https://docs.mitmproxy.org/stable/addons/contentviews/
4. Apple 官方支持 — Trust manually installed certificate profiles in iOS, iPadOS, and visionOS:https://support.apple.com/en-us/102390
5. Charles 官方文档 — SSL Certificates(iOS 设备/模拟器安装、ATS):https://www.charlesproxy.com/documentation/using-charles/ssl-certificates/
6. Charles 官方文档 — Protocol Buffers(Protobuf Text/Structured Viewer、.desc):https://www.charlesproxy.com/documentation/using-charles/protocol-buffers/
7. Proxyman 官方文档 — iOS Device:https://proxyman.com/docs/debug-devices/ios-device
8. Proxyman 官方文档 — iOS Simulator:https://proxyman.com/docs/debug-devices/ios-simulator
9. Proxyman 官方文档 — Protobuf:https://proxyman.com/docs/advanced-features/protobuf
10. Surge 官方手册 — HTTPS Decryption (MITM):https://manual.nssurge.com/http/mitm.html
11. Frida 官方文档 — iOS(越狱与 Without Jailbreak):https://frida.re/docs/ios/
12. gRPC 官方文档 — Metadata:https://grpc.io/docs/guides/metadata/
13. Protocol Buffers 官方 — 安装与 protoc:https://protobuf.dev/installation/

### GitHub 仓库(工具)
14. AloneMonkey/frida-ios-dump(砸壳导出解密 IPA):https://github.com/AloneMonkey/frida-ios-dump
15. sensepost/objection(Frida 移动安全探索工具、SSL pinning 绕过):https://github.com/sensepost/objection
16. objection 源码 — agent/src/rpc/ios.ts(注册 ios sslpinning 命令):https://github.com/sensepost/objection/blob/master/agent/src/rpc/ios.ts
17. objection 源码 — agent/src/ios/pinning.ts(AFSecurityPolicy/NSURLSession/SecTrust Hook):https://github.com/sensepost/objection/blob/master/agent/src/ios/pinning.ts
18. objection Wiki — Patching iOS Applications(patchipa 非越狱重打包):https://github.com/sensepost/objection/wiki/Patching-iOS-Applications
19. nabla-c0d3/ssl-kill-switch2(iOS/macOS 禁用证书校验,支持至 iOS 14.2):https://github.com/nabla-c0d3/ssl-kill-switch2
20. jjolano/shadow(越狱检测绕过):https://github.com/jjolano/shadow
21. majd/ipatool(App Store 命令行下载 ipa):https://github.com/majd/ipatool
22. mildsunrise/protobuf-inspector(无 schema 逆向 protobuf 结构):https://github.com/mildsunrise/protobuf-inspector

### 哔哩哔哩 API 资料(社区一手,原仓库已关停,链接指向内容一致的 fork)
23. 原仓库(已关停说明/律师函原文):https://github.com/SocialSisterYi/bilibili-API-collect/blob/deprecated/README.md
24. fork — 项目 README(REST/gRPC/WebSocket、JSON/Protobuf、强制 HTTPS):https://github.com/rinnein/bilibili-API-collect/blob/master/README.md
25. fork — APP 签名算法(APP.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/APP.md
26. fork — APPKey/APPSec 表(iOS appkey):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/APPKey.md
27. fork — WBI 签名(wbi.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/wbi.md
28. fork — bili_ticket(bili_ticket.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/bili_ticket.md
29. fork — v_voucher 风控(v_voucher.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/sign/v_voucher.md
30. fork — 设备标识与 fp 指纹(device_identity.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/device_identity.md
31. fork — buvid3/buvid4/b_nut(buvid3_4.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/misc/buvid3_4.md
32. fork — Cookie 刷新(cookie_refresh.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/cookie_refresh.md
33. fork — 登录基本信息(login_info.md):https://github.com/rinnein/bilibili-API-collect/blob/master/docs/login/login_info.md
34. fork — gRPC 接口说明与 Metadata(grpc_api/readme.md):https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/readme.md
35. fork — Metadata proto(x-bili-metadata-bin):https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/bilibili/metadata/metadata.proto
36. fork — Device proto(x-bili-device-bin):https://github.com/rinnein/bilibili-API-collect/blob/master/grpc_api/bilibili/metadata/device/device.proto
37. XiaoMiku01/bilibili-grpc-api-go(gRPC 主机与 metadata 实践的独立实现):https://github.com/XiaoMiku01/bilibili-grpc-api-go
38. Orz-3/QuantumultX(社区配置与 B 站 MITM 重写脚本 Bili_Auto_Regions):https://github.com/Orz-3/QuantumultX
39. nemo2011/bilibili-api(原 bilibili-api 的 fork 延续):https://github.com/nemo2011/bilibili-api

### 官方协议/法律
40. 哔哩哔哩弹幕网用户使用协议:https://www.bilibili.com/protocal/licence.html
