<!-- source-sha256: 5f3e22bc91ce434516a2e10c21e3f423a6d02b54c5704fd457d5d3fbda2277c9 -->
# Latchet

Latchet 是给程序用的私有网络。程序引入 Latchet 库就能加入你的网络，访问其他机器上允许访问的服务。它以普通用户身份运行，不在公网开端口。流量端到端加密，密钥交换采用抗量子混合算法（X25519 加 ML-KEM-768）。未发布的端口不可达，已发布端口的访问权限由访问规则决定。托管面板创建的第一个网络默认允许网内所有节点互通（用 `latchet-server init` 自建的网络初始规则相同）；通过托管 API 创建的网络初始没有任何规则。

## 连接一台机器

不需要密钥。运行一条命令，再在浏览器里确认。

- [把一台机器接入你的网络](operator/install.md)：Linux、macOS、Windows。

## 在程序里使用

程序用面板里的加入密钥加入网络。

- [快速开始](quickstart.md)：把两个 Python 进程接入托管网络，并从一个访问另一个。
- [在程序里用 SDK](reference/install-sdk.md)：用 pip、npm、cargo 或 go get 安装；Android 用 Kotlin 绑定、iOS 用 Swift 绑定，需要从源码构建。
- 用 coding agent 接入？[把这份说明交给它](AGENT.md)。

## 常用操作

- [让程序 A 访问程序 B](reference/policy-guide.md)
- [给私网服务配域名](reference/recipe-split-domain.md)
- [用自己的反向代理把私网里的 TCP/UDP 服务开放到公网](reference/recipe-public-tcp-udp.md)
- [在 Kubernetes 里运行](operator/kubernetes.md)
- [排查问题](troubleshooting.md)

## 自建服务端

- [运行自己的服务端](operator/server.md#run-a-server)：自行运行控制服务器和中继。

## 参考

[CLI](reference/cli.md) · [错误码](reference/error-codes.md) ·
[协议规范](spec/README.md) · [威胁模型](threat-model.md) ·
[体积与内存](resource-usage.md) · [校验发布包](verify.md)
