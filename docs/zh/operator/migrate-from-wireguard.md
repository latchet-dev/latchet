<!-- source-sha256: 3ce925992ead42a5682c29bee678a2c98216f97a884b9cd02974879db3374b5b -->
# 从 WireGuard 迁移

你可以在同一台主机上并行运行 Latchet 和 `wg0`，按服务逐个切换，全部验证通过后再下线 `wg0.conf`。修改应用连接地址会重新建立连接，所以在每个服务验证通过前请保留 `wg0`。

默认安装会配置系统服务，因此 Linux 和 macOS 上的命令需要加 `sudo`（例如 `sudo latchet status`）。使用 `--user` 安装或 Windows 上不需要加 `sudo`（在 Windows 上，执行安装器的账号可用普通 PowerShell 运行常规命令，但 `latchet login` 和 `latchet down` 后重新启动服务需要管理员 PowerShell）。

## 对照表

| WireGuard（`wg` / `wg-quick`） | Latchet | 说明 |
|---|---|---|
| `wg genkey` / `wg pubkey` 与 `[Peer]` 配置 | 加入密钥（`LATCHET_JOIN`）+ 自动 network map | 每个节点自动生成 `node.key`。加入密钥默认只允许接入一台节点（多台共用需加 `--reusable`）。 |
| 手工轮换密钥 | 移除节点或重新加入 | 移除节点后，下一次 network map 更新即撤销其访问权限。 |
| `AllowedIPs = 10.0.0.2/32` | `latchet-policy.json` + `sudo latchet expose add` | 访问同时需要目标发布端口和策略允许。 |
| `AllowedIPs = 10.20.0.0/24` + 网关 `ip_forward`/NAT | `sudo latchet set router on` + 策略 `routes` | 路由节点在用户态转发，网关无需配置 `ip_forward` 或 NAT（WireGuard 客户端本来就不需要这些，只有网关需要）。 |
| `Endpoint`、`ListenPort`、`PersistentKeepalive` | 直连 QUIC + 中继回退 | 节点只发起出站连接。自建 `latchet-server` 仍需开放 TCP 7300 和 UDP/TCP 7301（见[服务端指南](server.md)）。 |
| `wg-quick up wg0` / `down wg0` | 已安装服务 / `sudo latchet down` | `latchet up` 在前台运行，机器上已有已安装服务时会拒绝启动，除非显式指定 `--state-dir`。重启服务见[回退](#回退)。 |
| `wg show` | `sudo latchet status`、`sudo latchet peers` | `peers` 显示 `NAME`、`ONLINE`、`PATH`、`RTT`、`PORTS`；`ip6`、`tun_addr`、`kx` 等字段仅在 `--json` 中输出。 |
| 静态 IP（`Address = 10.x.x.x/24`） | 私有域名（`<node>.<suffix>`、**Names**） | TUN 会把域名映射到本机专用 IPv4 地址段（[节点网络配置](node-networking.md)）。 |
| 内核 `wg0` 或用户态 WireGuard | TUN、`--user --local-proxy`、`latchet forward` 或 [SDK](../reference/install-sdk.md) | WireGuard 同样可以在用户态无 root 运行；Latchet 在 TUN 之外内置了无 root 代理、端口转发和 SDK 模式。 |

完整参数见 [CLI 参考](../reference/cli.md)。

## 迁移前需要了解的差异

- **首个网络默认全放行。** 面板中创建的第一个网络，以及用 `latchet-server init` 初始化的网络，默认带有一条允许所有流量的规则（`*` 到 `*` 的 `*` 端口）。发布端口前请先替换为最小权限策略。
- **策略选择器只有 `*`、`tag:` 和 `node:`。** 没有用户或分组。
- **已发布服务默认转发到 `127.0.0.1`，且看到的来源地址也是 `127.0.0.1`。** `latchet expose add <port>` 未指定 `--target <host:port>` 时会转发到 `127.0.0.1:<port>`，因此仅监听 `wg0` 地址的服务在 `expose add` 后无法访问，需让服务同时监听 `127.0.0.1` 或传入 `--target`。如果 `--target` 指向 `wg0` 地址，停用 `wg0` 后会失效：停用前需先让服务监听 `127.0.0.1`，再运行 `sudo latchet expose del <port>` 和 `sudo latchet expose add <port>`。此外，服务看到的来源地址是 `127.0.0.1`，会影响 `pg_hba.conf`、IP 白名单和访问日志；如果服务支持 PROXY protocol v2，可加上 `--proxy-protocol`（见 [PROXY protocol 示例](../reference/recipe-proxy-protocol.md)）。
- **只转发 TCP、UDP 和 ping，不支持 site-to-site。** 路由节点后面的机器无法主动向 Latchet 网络内发起连接。
- **出口节点仅承载 IPv4，仅支持 Linux 和 macOS。**
- **自建服务端需要开放 TCP 7300 和 UDP/TCP 7301。**

## 策略

用一份 `latchet-policy.json` 替代 `AllowedIPs`，声明精确端口并加入至少一条 `expect: "deny"` 测试：

```json
{
  "rules": [{"src": ["tag:app"], "dst": ["node:db"], "ports": ["tcp:5432"]}],
  "tests": [
    {"src": "tag:app", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
    {"src": "tag:app", "dst": "node:db", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

如果还需要迁移子网路由，请在 `"routes"` 中指定已安装的路由节点（见[部署路由节点](../reference/recipe-router.md)）。运行 `sudo latchet policy draft-check latchet-policy.json` 可在本地检查草案——它只能看到当前节点可见的对端和路由，完整检查请在面板 **Access** 提交提案（或运行 `latchet-server --data /var/lib/latchet admin policy propose latchet-policy.json`，再运行 `latchet-server --data /var/lib/latchet admin policy apply <id>`）。查看**当前生效策略**（而非草案）请在 `app` 上运行 `sudo latchet policy explain self db tcp:5432`。详见[策略指南](../reference/policy-guide.md)。

## 安装方式

- **Linux / macOS 系统安装（TUN）：** `curl -fsSL https://get.latchet.dev | sh`（加 `--no-tun` 为不启用 TUN 的系统安装）。
- **Windows（PowerShell）：** `& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))`（加 `-NoTun` 跳过 TUN，无需管理员权限时加 `-User -LocalProxy`）。
- **Linux / macOS 无 root 安装：** `curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy`（或 `--user` 配合 `latchet forward add`）。只加 `--no-tun` 仍是系统安装，无 root 需要 `--user`。
- **嵌入应用进程：** 接入 [Latchet SDK](../reference/install-sdk.md)（Rust、Go、Python、Node.js、Kotlin、Swift）。

## 切换步骤

1. **检查网段和路由重叠。** TUN 默认选用 `100.127.0.0/16`，并自动跳过已被占用的网段（[本地地址段](node-networking.md#the-local-address-block)）。若 `wg0` 路由了准备迁移的子网，正式切换前请先保留在 `wg0` 上。

2. **为每台主机创建各自的加入密钥：** 在 `https://app.latchet.dev` 或自建服务端运行 `latchet-server --data /var/lib/latchet admin key create`（客户端可加 `--tags app`，多台同标签主机共用时加 `--reusable`）。

3. **分别在 `db` 和 `app` 上安装**，各自使用对应的密钥和节点名：

   ```sh
   # 在数据库主机上（粘贴 db 的加入密钥）
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name db
   unset LATCHET_JOIN

   # 在客户端主机上（粘贴 app 的加入密钥）
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name app
   unset LATCHET_JOIN
   ```

4. **应用上面的策略。** 它会替换当前的整份策略。在发布端口前完成：在面板 **Access** 提交，或运行 `latchet-server --data /var/lib/latchet admin policy propose latchet-policy.json`，再运行 `latchet-server --data /var/lib/latchet admin policy apply <id>`。
5. **在 `db` 上发布端口：** `sudo latchet expose add 5432`。
6. **在 `app` 上验证：**

   ```sh
   sudo latchet status
   sudo latchet peers
   sudo latchet ping db
   sudo latchet doctor --connect db:5432
   ```

7. **切换客户端：** 把 WireGuard IP 改为 `db.<suffix>:5432`、面板 **Names** 自定义域名或 `sudo latchet forward add 15432 db:5432`。若需在切换重叠子网前经路由节点测试目标主机，可运行 `sudo latchet forward add 15432 <host>:5432 --via <router>`。
8. **经 `wg0` SSH 登录时：** 如果平时经旧网络 SSH 登录，先在策略里允许你的节点访问 `tcp:22`（替换对应的 deny 测试），运行 `sudo latchet expose add 22`，再经 Latchet 登录。确认能登录后，在这个会话里停用旧网络。
9. **下线 `wg0.conf`：** 运行 `sudo wg-quick down wg0 && sudo systemctl disable wg-quick@wg0`，不再需要时关闭原 UDP `ListenPort` 防火墙规则。

## 回退

- **切换期间保留 `wg0.conf`，** Latchet 不会改动 WireGuard 接口或配置文件。
- **单个服务：** 把客户端改回原来的 WireGuard IP。
- **停止与重启 Latchet：** `sudo latchet down` 保留状态（`sudo latchet logout` 删除状态）。重新启动系统安装的服务：Linux 运行 `sudo systemctl start latchet`，macOS 运行 `sudo launchctl kickstart system/com.latchet.daemon`，Windows 在管理员 PowerShell 中运行 `Start-ScheduledTask -TaskName Latchet`。使用 `--user` 安装时：Linux 运行 `systemctl --user start latchet`，macOS 运行 `launchctl kickstart gui/$(id -u)/com.latchet.agent`；Windows 上使用 `-User` 安装时不会创建计划任务，请带 `-User` 重新运行安装器。
- **如果已停掉 `wg0`：** 运行 `sudo systemctl enable --now wg-quick@wg0`，如果关闭过原 UDP `ListenPort` 防火墙规则则重新放行，并用 `sudo wg show` 确认恢复，再执行 `sudo latchet down`。
