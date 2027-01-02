# Latchet

[English](README.md) | 简体中文

Latchet 让你的应用通过端到端加密的私有网络访问其他机器上的服务。应用引入一个库就能加入，不需要 root 或虚拟网卡，也不用对公网开放端口。

```python
import psycopg
from latchet import sync

with sync.up(name="app", state_dir="./latchet-state") as node:  # 读取 LATCHET_JOIN
    forward = node.forward(15432, "db", 5432)  # 节点 db 的 5432 端口
    with psycopg.connect("host=127.0.0.1 port=15432 user=app") as conn:
        print(conn.execute("select 1").fetchone())
```

- **SDK**：Rust、Python、Node.js 和 Go 可以从各自的包管理器安装。Android 和 iOS 用 Kotlin 和 Swift 绑定，需要从源码构建。
- **不改代码**：用 `latchet` 命令发布和访问现有服务。
- **访问权限**：没有发布的端口无法访问，已发布的端口由访问规则决定谁能访问。托管服务上的新网络一开始没有任何规则，你允许了什么才通什么。用 `latchet-server init` 创建的网络一开始有一条规则，任何节点都能访问任何已发布的端口。
- **托管或自建**：可以用 [app.latchet.dev](https://app.latchet.dev)，也可以自己运行本仓库里的控制服务器和中继。

SDK 和 CLI 使用 Apache-2.0，服务端和中继使用 AGPL-3.0。

## 安装

[安装 Android 应用](docs/zh/operator/android.md)，通过系统 VPN 访问私网服务。

一条命令把 Linux、macOS 或 Windows（x64、ARM64）主机接入托管服务 [app.latchet.dev](https://app.latchet.dev)：

```sh
curl -fsSL https://get.latchet.dev | sh
```

Windows（PowerShell）：

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

脚本会打印一个链接，在浏览器里确认这台机器可以加入就行。加入密钥只用在无人值守的场合（CI、容器、Kubernetes、批量部署），见[节点安装脚本](docs/zh/operator/install.md)；Docker 和 Kubernetes 用环境变量、Helm chart 和 `ConfigMap` 声明节点配置。

应用里用 SDK 的话，从包管理器安装：`pip install latchet`、`npm install latchet`、`cargo add latchet` 或 `go get latchet.dev/latchet`（见[安装 SDK](docs/zh/reference/install-sdk.md)）。

也可以直接下载发行包：先[校验发行包](docs/verify.md)，解压后把 `latchet`（Windows 上为 `latchet.exe`）加入 `PATH`。发行包里附带 systemd 和 launchd 服务单元文件。

## 不注册先试一下

有 Docker 就行。下面的命令会启动一个控制服务器、一个只监听自己容器 `127.0.0.1` 的 Postgres，以及一个通过 Latchet 查询它的应用：

```sh
git clone --depth 1 https://github.com/latchet-dev/latchet
cd latchet/examples/private-database
docker compose run --rm app
```

```text
plain TCP to the database: Connection refused
through Latchet: PostgreSQL 17.12
a port nobody published: port_not_published
```

[它运行了什么、怎么删除](examples/private-database/README.md)（英文）。

## 文档

在线文档（含中文译文）位于 [docs.latchet.dev/zh/](https://docs.latchet.dev/zh/)。仓库内源文件：

- [快速开始](docs/zh/quickstart.md)：把两个 Python 进程接入托管网络，让一个访问另一个提供的 HTTP 服务。
- [安装 SDK](docs/zh/reference/install-sdk.md) 与 [CLI 参考](docs/reference/cli.md)。
- [Agent 接入指南](docs/AGENT.md)：接入应用，并起草待审批的策略。
- [更新记录](docs/zh/changelog.md)、[校验发行包](docs/verify.md)、[校验审批日志](docs/audit.md)、[排查连接问题](docs/troubleshooting.md)与[威胁模型](docs/threat-model.md)。
- [各 SDK 内存占用](docs/resource-usage.md)（英文）。

## 目录与许可证

| 路径 | 内容 | 许可证 |
|---|---|---|
| `crates/` | Rust crate：协议、节点运行时、SDK、C ABI、CLI 和守护进程 | Apache-2.0 |
| `crates/latchet-server/`、`crates/latchet-relay/` | 控制服务器和中继 | AGPL-3.0-only |
| `bindings/` | Python 和 Node.js SDK（建在 Rust SDK 上的原生扩展），以及走 C ABI 的 Go、Kotlin、Swift SDK | Apache-2.0 |
| `docs/`、`site/` | 指南、参考、协议规格和文档站 | Apache-2.0 |
| `agent-kit/` | 给 Agent 的指南和 skill | Apache-2.0 |
| `lab/` | 用真实节点、中继和服务器搭的容器网络实验环境，以及基准测试 | Apache-2.0；`lab/evil-server/` 为 AGPL-3.0-only |
| `fuzz/` | 所有网络输入解析器的模糊测试 | Apache-2.0 |
| `examples/` | 使用 SDK 的小程序 | Apache-2.0 |
| `packaging/` | Docker、Helm、Kubernetes、systemd 和 launchd 文件 | Apache-2.0 |
| `scripts/` | 构建、发布、检查和镜像同步脚本 | Apache-2.0 |
| `third_party/` | 来自 crates.io 的 `quinn-proto` 加我们的补丁 | MIT 或 Apache-2.0 |

Apache-2.0 的 crate 不依赖 AGPL-3.0 的 crate，`make check` 会检查这一点。许可证全文见 [LICENSE-APACHE](LICENSE-APACHE) 和 [LICENSE-AGPL](LICENSE-AGPL)，另见 [NOTICE](NOTICE)。

[`latchet-go`](https://github.com/latchet-dev/latchet-go)（Go 模块 `latchet.dev/latchet`）、[`latchet-docs`](https://github.com/latchet-dev/latchet-docs) 和 [`latchet-skills`](https://github.com/latchet-dev/latchet-skills) 是由 `scripts/sync-mirrors.sh` 从本仓库生成的镜像。

## 参与开发

提交改动前先跑 `make check`。流程见 [CONTRIBUTING.md](CONTRIBUTING.md)，人和 Agent 都要遵守的规则见 [AGENTS.md](AGENTS.md)（英文）。

## 自己运行服务器

```sh
cargo build --release -p latchet-server -p latchet-relay
latchet-server --data /var/lib/latchet init --advertise net.example.com
latchet-server --data /var/lib/latchet run
```

容器镜像是 `ghcr.io/latchet-dev/latchet-server` 和 `ghcr.io/latchet-dev/latchet-relay`，有 amd64、arm64、riscv64 三种架构；`packaging/docker/compose.yml` 同时启动这两个。要开放哪些端口、怎么管理，见[运行控制服务器](docs/operator/server.md)和[运行中继](docs/operator/relay.md)（英文）。
