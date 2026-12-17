<!-- source-sha256: 952a7c5e682da058fad7e79802412159563e6ba6fc31e1bf44b93755ec5adfd4 -->
# 在 Android 上使用 Latchet

在 Android 10 或更高版本上打开 [GitHub 发布页](https://github.com/latchet-dev/latchet-android/releases)。64 位 ARM 手机下载 `latchet-arm64-v8a.apk`，x86_64 设备下载 `latchet-x86_64.apk`。不清楚手机型号时，选 `latchet-universal.apk`。打开安装包，按提示允许浏览器安装未知应用。安装后可以关闭这项权限。

登录 Latchet 账号，在浏览器中确认加入这台手机。也可以扫描二维码或粘贴加入密钥。按 Android 提示允许建立 VPN 连接。用「连接」开关断开或重新连接。

在浏览器中输入私网服务的完整域名就能访问。只有 Latchet 在手机上分配的地址段和私网 IPv4 路由经过 VPN。其他域名交给手机原有的 DNS 解析。自行使用加密 DNS 的应用可能找不到私网域名。能访问哪些服务由网络的访问规则决定。
