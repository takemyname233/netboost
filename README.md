# Net Boost 网络加速器

免 Root 的 Android 独立 DNS 加速 App。纯 Java 实现，无第三方库，不需要远端服务器。它通过 Android `VpnService` 建立一条只承载 DNS 的本地 VPN 通道：系统 DNS 查询由一个本地智能解析器接管，网页、视频、下载等其他流量继续走原来的网络。

> 这不是全局流量加速器，不做网页代理，也不会提高运营商带宽。真正的全局加速仍然需要 VPN 节点。

## 版本与下载

- 最新 APK：`1.0.0` → [dist/NetBoost-1.0.0.apk](dist/NetBoost-1.0.0.apk)
- 校验文件：[dist/NetBoost-1.0.0.apk.sha256](dist/NetBoost-1.0.0.apk.sha256)
- 包名：`io.github.ccch1mneyyy.netboost`
- 最低 Android 6.0（API 23），targetSdk 33
- 签名证书 SHA-256：`54cb05a5da7641735707904ad42a9671f54a51edca4e4039b800fac2c80e555f`（公钥：[dist/NetBoost-signing-cert.pem](dist/NetBoost-signing-cert.pem)）
- 面向安装用户的完整说明：[README-standalone.md](README-standalone.md)

## 功能

- **只接管 DNS**：VPN 只加一条指向虚拟 DNS 的路由；其他流量不经过本应用。
- **智能模式**：系统/运营商 DNS、公共 DNS 与 DoH 竞速，首个有效结果获胜，失败自动兜底并缓存。
- **加密优先模式**：DoH 优先，启动时预热连接，约 0.7 秒未返回再回退普通 DNS。
- **完整 DNS 转发**：支持 UDP DNS、TCP DNS、EDNS 与 TC 截断后的 TCP 重试。
- **TTL 感知内存缓存**：正/负缓存，LRU 上限 600 条；不保存历史查询记录。
- **网络体检**：TCP 延迟、抖动、失败率、DoH 响应时间及建议。
- **测速**：下载约 1.5MB 公共文件估算链路速度。
- **Private DNS 检查**：显示系统当前模式，提示“指定主机名”可能绕过本应用。

## 安装

1. 下载 APK 后用文件管理器安装；需要允许“安装未知应用”。
2. 打开 App，点「开启 DNS 加速」。Android 13 会先请求通知权限，随后出现 VPN 连接请求；允许后即可运行。
3. 状态卡显示「DNS 加速运行中」即已启动。可在 App 内或通知栏停止。

系统 Private DNS 建议保持“自动”或“关闭”；如果设为“指定主机名”，它可能绕过本 App。重启手机后需要手动开启。

## 代码结构

- `src/.../MainActivity.java`：单页原生界面、VPN 授权与状态、体检/测速交互。
- `src/.../DnsVpnService.java`：`VpnService`、TUN 读写、UDP/TCP DNS 转发、通知与生命周期。
- `src/.../SmartResolver.java`：UDP/DoH 竞速、回退、缓存与统计。
- `src/.../DohClient.java`：DoH POST 客户端（AliDNS / DNSPod），连接复用。
- `src/.../DnsWire.java`：DNS 报文解析/构造、响应校验、错误与截断响应。
- `src/.../NetPackets.java`：IPv4/UDP/TCP 包解析与构造、校验和。
- `src/.../NetDiagnostics.java`：TCP 探测、DoH 延迟与下载测速。
- `test/`：Java 层真实网络测试（DNS 协议、解析器、体检与测速）。

## 构建

`build.sh` 依次执行：aapt2 编译资源 → aapt2 link → javac（Java 8）→ d8 → 组装 APK → zipalign → apksigner 签名与校验。

依赖：JDK 17、Android 平台 `android.jar`（API 33）、Android build-tools 中的 `d8.jar` 与 `apksigner.jar`、aapt2 和 zipalign。默认工具目录与 `build.sh` 顶部的路径一致；可用 `NETBOOST_TOOLS` 等变量覆盖。

签名密钥不提交。通过环境变量提供：

```sh
NETBOOST_KEYSTORE=/path/to/release.jks \
NETBOOST_KEYSTORE_PASS='***' \
NETBOOST_KEY_ALIAS=netboost \
sh build.sh
```

密钥密码可以继续用 `NETBOOST_KEY_PASS` 单独提供；未提供时使用 keystore 密码。构建产物在 `build/NetBoost-1.0.0.apk`。

## 已验证与限制

纯 Java 的 DNS 协议、UDP/DoH 竞速、缓存、NXDOMAIN、加密模式、体检与测速已用真实网络验证；APK 通过清单、zipalign 与 v1/v2/v3 签名检查。VPN 授权和系统 DNS 实际接管需要在真机上由用户手动点一次授权后验证。

更多范围与注意事项见 [README-standalone.md](README-standalone.md)。
