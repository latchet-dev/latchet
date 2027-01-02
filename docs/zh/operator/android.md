<!-- source-sha256: 47704fd632ec69da5c544d5ebf553b8173fe0767e3db00da5dff8262fcac50f0 -->
# 在 Android 上使用 Latchet

在 Android 10 或更高版本上下载[最新 APK](https://get.latchet.dev/android/latchet.apk)。[GitHub 发布页](https://github.com/latchet-dev/latchet-android/releases)另有按处理器分开的安装包，体积更小。打开安装包，按提示允许浏览器安装未知应用。安装后可以关闭这项权限。

登录 Latchet 账号，在浏览器中确认加入这台设备。也可以扫描二维码或粘贴加入密钥。按 Android 提示允许建立 VPN 连接。用「VPN」开关断开或重新连接。

在浏览器中输入私网服务的完整域名就能访问。只有 Latchet 在设备上分配的地址段和私网 IPv4 路由经过 VPN。不使用出口节点时，其他域名交给设备原有的 DNS 解析。自行使用加密 DNS 的应用可能找不到私网域名。能访问哪些服务由网络的访问规则决定。

网络里有批准过的[出口节点](../reference/recipe-full-tunnel-linux.md)时，应用里会出现「使用出口节点」开关。打开后，全部 IPv4 流量从出口节点出去。局域网照常可用。IPv6 会被拦下，避免绕过出口节点。网站域名也由出口节点解析，设备当前所在的网络看不到你打开了哪些网站。这需要出口节点运行 Latchet 0.2.9 或更高版本；出口节点版本较旧时，网站域名仍由设备当前的网络解析。以 `.lan`、`.home.arpa`、`.localdomain` 结尾的名字始终如此。如果 Android 的「私人 DNS」填了服务商，Android 会改为经出口节点去问这个服务商，出口路由需要放行 `tcp:853`。
