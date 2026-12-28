<!-- source-sha256: 9e3ddc185740d7f90202aa39e55b6839cf3689cbc4273f9cfc81154a31def8c4 -->
# 在 Android 上使用 Latchet

在 Android 10 或更高版本上下载[最新 APK](https://get.latchet.dev/android/latchet.apk)。[GitHub 发布页](https://github.com/latchet-dev/latchet-android/releases)另有按处理器分开的安装包，体积更小。打开安装包，按提示允许浏览器安装未知应用。安装后可以关闭这项权限。

登录 Latchet 账号，在浏览器中确认加入这台设备。也可以扫描二维码或粘贴加入密钥。按 Android 提示允许建立 VPN 连接。用「VPN」开关断开或重新连接。

在浏览器中输入私网服务的完整域名就能访问。普通模式下，只有 Latchet 在设备上分配的地址段、私网 IPv4 路由以及网络分配的 `/48` IPv6 前缀（如有）经过 VPN。公网 IPv6 流量仍走设备原本的物理网络。其他域名交给设备原有的 DNS 解析。自行使用加密 DNS 的应用可能找不到私网域名。能访问哪些服务由网络的访问规则决定。

网络里有一个批准过的[出口节点](../reference/recipe-full-tunnel-linux.md)时，应用里会出现「使用出口节点」开关。打开后，全部 IPv4 流量从出口节点出去。网络提供多个出口节点时，应用会改为显示「出口节点」选项，可以选择「不使用」、「自动」或指定的出口节点。局域网照常可用。使用出口节点期间，所有 IPv6 流量（包括网络的 `/48` IPv6 路由）都会被拦下，避免绕过出口节点。网站域名仍由设备当前的网络解析。
