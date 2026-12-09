<!-- source-sha256: e8294d62501c293360b1a700cb8a4ac8d38599788b0a495d9481e456700aa9db -->
# Latchet

Latchet 是给程序用的私有网络。程序引入 Latchet 的库，就能加入你的网络，访问其他机器上允许访问的服务。它以普通用户身份运行，不在公网开端口。流量端到端加密，密钥交换用抗量子的混合算法（X25519 加 ML-KEM-768），策略没允许的访问一律不通。

## 开始

- [在一台机器上试用](quickstart.md)：在自己电脑上跑一个控制服务器和两个节点。
- [在程序里用 SDK](reference/install-sdk.md)：Rust、Go、Python、Node、Kotlin、Swift。
- [在服务器上安装节点](operator/install.md)：Linux、macOS、Windows。
- [运行自己的服务端](operator/server.md#run-a-server)：为你的网络运行控制服务器和中继。
- 用 coding agent 接入？[把这份说明交给它](AGENT.md)。

## 常用操作

- [让程序 A 访问程序 B](reference/policy-guide.md)
- [给私网服务配域名](reference/recipe-split-domain.md)
- [用自己的反向代理把私网里的 TCP/UDP 服务开放到公网](reference/recipe-public-tcp-udp.md)
- [在 Kubernetes 里运行](operator/kubernetes.md)
- [排查问题](troubleshooting.md)

## 参考

[CLI](reference/cli.md) · [错误码](reference/error-codes.md) ·
[协议规范](spec/README.md) · [威胁模型](threat-model.md) ·
[体积与内存](resource-usage.md) · [校验发布包](verify.md)
