<!-- source-sha256: 680e1798f277fac54080f8be8c9a243ca2cf460ea940224d15b8ef49d79085ba -->
# 在 Android 上使用 Latchet

在 Android 10 或更高版本上下载[最新 APK](https://get.latchet.dev/android/latchet.apk)。[GitHub 发布页](https://github.com/latchet-dev/latchet-android/releases)另有按处理器分开的安装包，体积更小。打开安装包，按提示允许浏览器安装未知应用。安装后可以关闭这项权限。

登录 Latchet 账号，在浏览器中确认加入这台设备。也可以扫描二维码或粘贴加入密钥。按 Android 提示允许建立 VPN 连接。用「VPN」开关断开或重新连接。

在浏览器中输入私网服务的完整域名就能访问。只有 Latchet 在设备上分配的地址段和私网 IPv4 路由经过 VPN。其他域名交给设备原有的 DNS 解析。自行使用加密 DNS 的应用可能找不到私网域名。能访问哪些服务由网络的访问规则决定。

网络里有一个批准过的[出口节点](../reference/recipe-full-tunnel-linux.md)时，应用里会出现「使用出口节点」开关。打开后，全部 IPv4 流量从出口节点出去。网络提供多个出口节点时，应用会改为显示「出口节点」选项，可以选择「不使用」、「自动」或指定的出口节点。局域网照常可用。IPv6 会被拦下，避免绕过出口节点。网站域名仍由设备当前的网络解析。
