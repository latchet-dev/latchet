# Latchet

[English](README.md) | 简体中文

Latchet 给应用和 AI agent 提供私有网络。在进程里引入 SDK 或运行本机守护进程，就能加入网络，节点之间端到端加密，密钥交换用抗量子的混合算法（X25519 加 ML-KEM-768）。端口要由目标节点发布，并且策略允许，才能访问。SDK 和守护进程的回环模式都不需要 root、虚拟网卡或公网端口。

SDK 支持 Rust、Python、Node.js、Go、Kotlin 和 Swift；也可以直接用 CLI 发布现有服务，不用改应用代码。控制服务器和中继在单独的 [`latchet-dev/latchet-server`](https://github.com/latchet-dev/latchet-server) 仓库。

## 安装

用[节点安装脚本](docs/operator/install.md)和加入密钥把 Linux、macOS 或 Windows（x64、ARM64）主机接入网络；Docker 和 Kubernetes 用环境变量、Helm chart 和 `ConfigMap` 声明节点配置。

也可以直接下载发行包：先[校验发行包](docs/verify.md)，再解压，把 `bin/latchet`（Windows 上为 `latchet.exe`）加入 `PATH`。

## 文档

在线文档（含中文和日文译文）位于 [docs.latchet.dev/zh/](https://docs.latchet.dev/zh/)。仓库内源文件：

- [本机快速开始](docs/quickstart.md)：起两个节点，发布并访问一个服务。
- [安装 SDK](docs/reference/install-sdk.md) 与 [CLI 参考](docs/reference/cli.md)。
- [coding agent 接入指南](docs/AGENT.md)：接入应用，并起草待审批的策略。
- [校验发行包](docs/verify.md)、[校验审批日志](docs/audit.md)、[排查连接问题](docs/troubleshooting.md)与[威胁模型](docs/threat-model.md)。
- [各 SDK 内存占用](docs/resource-usage.md)（英文）。

## 许可证

SDK、CLI、协议和语言绑定采用 Apache-2.0；控制服务器和中继采用 AGPL-3.0。见 [NOTICE](NOTICE)。
