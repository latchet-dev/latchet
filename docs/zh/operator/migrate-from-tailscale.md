<!-- source-sha256: ef6ea4c682bb712cd367a2d16e549ca67156eec5043389b7d9bedd6443e0aef4 -->
# 从 Tailscale 迁移

你可以在同一台主机上并行运行 Latchet 和 Tailscale，按服务逐个切换。修改应用连接地址会重新建立连接，所以在每个服务验证通过前请保留 Tailscale。

默认安装会配置系统服务，因此 Linux 和 macOS 上的命令需要加 `sudo`（例如 `sudo latchet status`）。使用 `--user` 安装或 Windows 上不需要加 `sudo`（在 Windows 上，执行安装器的账号可用普通 PowerShell 运行常规命令，但 `latchet login` 和 `latchet down` 后重新启动服务需要管理员 PowerShell）。

## 对照表

| Tailscale | Latchet | 说明 |
|---|---|---|
| `tailscale login` | `sudo latchet login` | 打印 `https://app.latchet.dev` 的浏览器登录链接和验证码（Windows 需用管理员 PowerShell）。 |
| `tailscale up --auth-key=<key>` | `LATCHET_JOIN=<key>` 配合[安装器](install.md#用加入密钥无人值守安装) | 一把加入密钥默认只接入一台节点，多台共用时在创建时改**使用次数**。不带参数运行 `latchet up` 会启动已停止的已安装服务；如需运行独立的前台守护进程，请显式指定 `--state-dir`。 |
| `tailscale status` | `sudo latchet status`、`sudo latchet peers` | `peers` 显示 `NAME`、`ONLINE`、`PATH`、`RTT`、`PORTS`；`ip6`、`tun_addr`、`kx` 等字段仅在 `--json` 中输出。 |
| `tailscale ping <peer>` | `sudo latchet ping <node>` | 显示 `direct` 或 `relay:<id>` 路径以及往返延迟。 |
| `tailscale serve <port>` | `sudo latchet expose add <port>` | `tailscale serve` 是带自动证书的 HTTPS 代理；`latchet expose` 只转发原始 TCP 或 UDP 到本机端口。 |
| `tailscale funnel <port>` | **公网入口** 或[自己的 nginx](../reference/recipe-public-tcp-udp.md) | 面板里的 **公网入口** 只支持 HTTPS。原始 TCP 或 UDP 用自己的 nginx。 |
| `--advertise-routes=<cidr>` | `sudo latchet set router on` + 策略 `routes` | 路由节点角色和已批准的策略路由缺一不可。 |
| 出口节点 | 在出口节点运行 `sudo latchet set router on` + 策略 `0.0.0.0/0` 路由，再在客户端运行 `sudo latchet set exit-node on`（或从 `sudo latchet exit-node list` 选定 `<peer>`） | 仅承载 IPv4，支持 Linux、macOS 和 Windows。选定具体 `<peer>` 后，该节点离线时会阻断公网流量。 |
| `tailscale down` / `logout` | `sudo latchet down` / `sudo latchet logout` | `down` 暂停守护进程但保留本地状态；运行 `sudo latchet up`（或见[回退](#回退)）可重新启动服务。 |
| MagicDNS | 私有域名（`<node>.<suffix>`、**DNS**） | 节点没有共享 IPv4；TUN 会把域名映射到本机专用地址段。见[给私网服务起名字](../reference/recipe-split-domain.md)。 |
| `tsnet` | [Latchet SDK](../reference/install-sdk.md) | 支持 Rust、Go、Python、Node.js、Kotlin、Swift。 |
| Tailscale SSH | 无对应功能 | Tailscale SSH 按用户身份直接登录。你可以运行 `sudo latchet expose add 22` 转发 SSH，但认证仍使用常规 SSH 密钥或证书。 |

完整参数见 [CLI 参考](../reference/cli.md)。

## 迁移前需要了解的差异

- **一开始什么都不通。** 新网络没有任何规则，需要什么访问就允许什么；批准自己的电脑加入时，可以勾选**可以访问所有节点**。
- **策略里没有用户和分组。** 和 Tailscale 一样，Latchet 策略也是默认拒绝、没有 deny 规则，并且支持策略测试。但选择器只有 `*`、`tag:<name>` 和 `node:<name>`，而且访问同时需要匹配规则和 `latchet expose add` 发布端口。
- **已发布服务默认转发到 `127.0.0.1`，且看到的来源地址也是 `127.0.0.1`。** `latchet expose add <port>` 未指定 `--target <host:port>` 时会转发到 `127.0.0.1:<port>`，因此仅监听 Tailscale 地址的服务在 `expose add` 后无法访问，需让服务同时监听 `127.0.0.1` 或传入 `--target`。如果 `--target` 指向 Tailscale 地址，停用 Tailscale 后会失效：停用前需先让服务监听 `127.0.0.1`，再运行 `sudo latchet expose del <port>` 和 `sudo latchet expose add <port>`。此外，服务看到的来源地址是 `127.0.0.1`，会影响 `pg_hba.conf`、IP 白名单和访问日志；如果服务支持 PROXY protocol v2，可加上 `--proxy-protocol`（见 [PROXY protocol 示例](../reference/recipe-proxy-protocol.md)）。
- **只转发 TCP、UDP 和 ping。** 不支持完整的 site-to-site。要让路由节点后面的机器访问某一个服务，在路由节点上开一个转发：`latchet forward add 10.0.1.10:5432 db:5432`，其中 `10.0.1.10` 是路由节点在那个局域网里的地址。
- **出口节点仅承载 IPv4，支持 Linux、macOS 和 Windows。**

## 改写策略

将 Tailscale 的用户、分组和标签映射为 `node:`、`tag:` 或 `*`，保持 `"endpoints": []`，并加入至少一条 `expect: "deny"` 测试：

```json
{
  "rules": [{"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]}],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

如果还需要迁移子网路由，请在 `"routes"` 中指定已安装的路由节点（见[部署路由节点](../reference/recipe-router.md)）。运行 `sudo latchet policy draft-check latchet-policy.json` 可在本地检查草案——它只是单节点或离线语法检查，只能看到当前节点可见的对端和路由。如需全网检查并查看收窄草案可能阻断的近期观测流量，请在面板 **访问** 中运行**检查草稿**（或调用 `POST .../policy/draft-check`）。查看**当前生效策略**（而非草案）请在 `web` 上运行 `sudo latchet policy explain self api tcp:8000`。详见[策略指南](../reference/policy-guide.md)。

## 与 Tailscale 并行运行

当 `tailscale0` 占用 `100.64.0.0/10` 时，Latchet TUN 模式会跳过 `100.127.0.0/16`，改用 `198.19.0.0/16`（若 `198.18.0.0/15` 也被占用则用 `10.213.0.0/16`，见[本地地址段](node-networking.md#the-local-address-block)）。

- 不要同时开启两个出口节点，先关闭 Tailscale 的出口节点。
- 不要同时在两边宣告同一个子网 CIDR。在 Linux 上，Tailscale 的路由写在路由表 52 中，系统会优先查表 52。请按 CIDR 逐个切换，或在测试时改用 `sudo latchet forward add --via` 或 `sudo latchet proxy`。
- 不想启用 TUN 时：加 `--no-tun`（仍是系统安装）或 `--user --local-proxy`（无需 root）。Windows 请使用 PowerShell 安装器：`& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -NoTun`（无需管理员权限时改用 `-User -LocalProxy`）。

## 切换步骤

1. **在两台主机上安装、登录并命名节点：**

   ```sh
   curl -fsSL https://get.latchet.dev | sh -s -- --name api   # 后端主机
   curl -fsSL https://get.latchet.dev | sh -s -- --name web   # 客户端主机
   ```

   在浏览器打开安装器打印的登录链接并核对验证码（`https://app.latchet.dev`）。无人值守安装时，先在 **加入密钥**页为每台主机创建一把密钥，并导出为 `LATCHET_JOIN`。

2. **检查两台节点：** `sudo latchet status` 和 `sudo latchet doctor`。
3. **应用上面的策略。** 它会替换当前的整份策略。在发布端口前完成：在面板 **访问** 提交，检查后选**批准并应用**。
4. **在 `api` 上发布端口：** `sudo latchet expose add 8000`。
5. **在 `web` 上验证：** `sudo latchet ping api` 和 `sudo latchet doctor --connect api:8000`。
6. **更新应用配置：** 将 Tailscale IP 或 `.ts.net` 域名改为 Latchet 私有域名（或本地转发 / SDK），按服务逐个重复。

## 回退

- **单个服务：** 把客户端改回 Tailscale，需要时运行 `sudo latchet expose del <port>`。
- **出口节点：** 运行 `sudo latchet set exit-node off`。
- **暂停与重启 Latchet：** `sudo latchet down` 会停止守护进程并保留状态。重新启动已停止的系统安装服务：Linux 和 macOS 运行 `sudo latchet up`，Windows 在管理员 PowerShell 中运行 `latchet up`。使用 `--user` 安装时：Linux 和 macOS 运行 `latchet up`；Windows 上使用 `-User` 安装时不会创建计划任务，请带 `-User` 重新运行安装器。
- **经 Tailscale SSH 登录时：** 如果平时经旧网络 SSH 登录，先在策略里允许你的节点访问 `tcp:22`（替换对应的 deny 测试），运行 `sudo latchet expose add 22`，再经 Latchet 登录。确认能登录后，在这个会话里停用旧网络。
- **下线 Tailscale：** 确认 `sudo latchet doctor` 通过后先运行 `sudo tailscale down`（等一切正常后再考虑 `sudo tailscale logout`）。如需恢复，运行 `sudo tailscale up`。移除 `tailscale0` 后，Latchet 会继续保留已选定的本地地址段。

## 自建服务器

在你自己的[服务器](server.md)上步骤相同，区别是：

- 服务器要开放 TCP 7300 和 UDP/TCP 7301。
- 新网络自带一条允许所有流量的规则，发布端口前先应用你的策略。
- 没有登录页。用 `latchet-server --data /var/lib/latchet admin key create` 为每台主机创建加入密钥（`--tags app` 指定标签，`--reusable` 允许多台共用）。
- 在服务器上提交并应用策略：

  ```sh
  latchet-server --data /var/lib/latchet admin policy propose latchet-policy.json
  latchet-server --data /var/lib/latchet admin policy apply <id>
  ```
- 用 `tailscale funnel` 开放原始 TCP 的，改用带 `--gateway` 启动的节点和策略里的 `endpoints`（见[策略指南](../reference/policy-guide.md#self-hosted)）。
