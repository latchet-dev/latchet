<!-- source-sha256: 6ccb859d70a575ba293da68c94929a5db19199ef2defb99c51cc4fc16da9dd89 -->
# 从 WireGuard 迁移

用 Latchet 的加入密钥、自动分发的 network map、默认拒绝 JSON 策略以及带中继回退的直连 QUIC NAT 穿透，替代静态 `wg0.conf` 对端文件、手工密钥分发和必须 root 权限的 TUN 网卡。Latchet 可以和现有 WireGuard 接口并行运行，验证连通性后再逐台下线 `wg0.conf`。

## 配置与命令对照

| WireGuard（`wg` / `wg-quick`） | Latchet | 说明 |
|---|---|---|
| `wg genkey` 与 `wg pubkey` | 加入时自动生成 Ed25519 身份 | 节点首次加入时自动生成密钥对并保存在状态目录（`node.key`），不需要在对端之间手工复制公钥。 |
| 每个 `wg0.conf` 里的 `[Peer]` `PublicKey = ...` | 加入密钥（`LATCHET_JOIN`）+ 自动 network map | 控制面自动向各节点分发当前对端列表。增删主机时不必批量修改全网配置文件。 |
| 手工轮换密钥（逐台修改 `wg0.conf`） | 撤销/移除节点或用新加入密钥重新加入 | 从网络移除节点后，下一次 network map 更新即在所有对端撤销其访问权限。 |
| `AllowedIPs = 10.0.0.2/32`（对端身份与访问权限耦合） | 默认拒绝 `latchet-policy.json` + `latchet expose add` | WireGuard 把路由与访问控制混在 `AllowedIPs` 里。Latchet 将两者分离：目标节点必须发布该端口，且策略允许对应 `src`、`dst` 和 `ports`。 |
| `AllowedIPs = 10.20.0.0/24`（子网转发与 `iptables`） | `latchet set router on` + 策略 `routes` | 客户端无需手工维护 `ip_forward` 或 `PostUp`/`PostDown` NAT 脚本。策略直接声明精确的 `targets`、`ports` 和允许的 `src`。 |
| `Endpoint = 203.0.113.10:51820` + `ListenPort = 51820` | 自动 QUIC NAT 穿透 + 中继回退 | 节点只发起出站连接，防火墙不必开放入站 UDP 端口。NAT 允许时建立直连路径，否则自动走端到端加密中继。 |
| `PersistentKeepalive = 25` | 自动 QUIC 会话与路径保活 | Latchet 自动维护控制面与对端路径活性，不需要按对端手调保活间隔。 |
| `wg-quick up wg0` / `wg-quick down wg0` | `latchet up` / `latchet down`（或已安装的 systemd/launchd 服务） | 通过安装器部署的主机会作为系统或用户服务运行。见[接入一台机器](install.md)。 |
| `wg show` | `latchet status` 与 `latchet peers` | 查看对端在线状态、`direct` 或 `relay:<id>` 路径、RTT、密钥交换（`X25519MLKEM768`）以及已发布端口。脚本调用可加 `--json`。 |
| 必须使用 root 权限创建 `wg0` TUN 接口 | 可选 TUN、`--local-proxy`、`latchet forward` 或 SDK | 需要主机级路由时开启 TUN；无 root 场景可用 `--user --local-proxy`、`latchet forward add` 或嵌入式 SDK。 |

完整命令和参数见 [CLI 参考](../reference/cli.md)。

## 概念对照

| WireGuard 概念 | Latchet 对应项 | 对运维方式的影响 |
|---|---|---|
| 静态全互联或星型 `wg0.conf` | 控制面 + 按节点最小化的 network map | 每个节点只收到策略允许通信的对端和路由，成员管理集中在一处，不再同步配置文件。 |
| 每台对端的静态 IPv4（`Address = 10.x.x.x/24`） | 私有域名（`<node>.<suffix>` 与自定义 **Names**） | 节点通过私有域名连接，不再硬编码 WireGuard IP。TUN 模式下 Latchet 将域名映射到本机专用 IPv4 地址段（不跨主机复制）。见[节点网络配置](node-networking.md)。 |
| 三层报文隧道（需额外配 `iptables` 做端口过滤） | 端口级默认拒绝策略 + 显式端口发布 | 加入网络默认暴露零个端口，不必维护宿主机防火墙脚本来拦截隧道上的 SSH 或管理端口。 |
| 每台主机都需要 root 内核/TUN 设备 | 用户态 SDK、`--local-proxy`、`latchet forward` 或 `--tun` | 容器、CI 任务和开发机在没有 `CAP_NET_ADMIN` 或 root 权限时也能接入网络。见[安装 SDK](../reference/install-sdk.md)和[本地代理](local-proxy.md)。 |
| 公网可达的中心节点 / 转发机 | 直连 QUIC + 无状态加密中继 | UDP 打洞成功时点对点直连，失败时经中继转发且中继看不到明文。见[威胁模型](../threat-model.md)。 |

## 用策略规则和路由替代 `AllowedIPs`

在 WireGuard 中，如果不在外层叠加 `iptables` 或 `nftables`，`AllowedIPs` 会放开对端或整个子网上的所有监听端口。在 Latchet 中，维护一份声明具体服务和端口的 `latchet-policy.json`，并自带允许与拒绝测试：

```json
{
  "rules": [
    {"src": ["tag:app"], "dst": ["node:db"], "ports": ["tcp:5432"]},
    {"src": ["tag:ops"], "dst": ["tag:app"], "ports": ["tcp:22"]}
  ],
  "routes": [
    {
      "name": "vpc-internal",
      "via": "node:gw1",
      "targets": ["10.20.0.0/24"],
      "ports": ["tcp:443", "tcp:5432"],
      "src": ["tag:app"]
    }
  ],
  "tests": [
    {"src": "tag:app", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
    {"src": "tag:app", "dst": "node:db", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

在面板 **Access** 页提交前（或自建服务端执行 `latchet-server admin policy propose` 前），先在本地校验草案：

```sh
latchet policy draft-check latchet-policy.json --json
```

完整语法和注意事项见[策略指南](../reference/policy-guide.md)与[部署路由节点](../reference/recipe-router.md)。

## 为每台主机选择接入模式

原先运行 `wg0` 的机器不必全部开启 TUN：

- **需要现有工具直接解析域名的 Linux、macOS 或 Windows 服务器**：使用默认系统安装（`curl -fsSL https://get.latchet.dev | sh`），开启 TUN 和 DNS。
- **无特权容器、CI 任务或无 root 权限的开发机**：使用 `--user --local-proxy`（或 `--no-tun`）安装，配合 `latchet forward add` 或 `eval "$(latchet local-proxy --env)"`。
- **Rust、Go、Python、Node.js、Kotlin 或 Swift 自研服务**：直接链接 Latchet SDK，让进程在用户态加入网络，不需要 sidecar 或 root TUN 设备（见[快速开始](../quickstart.md)和[安装 SDK](../reference/install-sdk.md)）。

## 并行运行与切换步骤

Latchet 可以和 `wg0` 在同一台主机上并行运行，按服务逐步切换。

1. **检查地址段与路由是否重叠。**
   Latchet TUN 模式默认使用 `100.127.0.0/16`，如果主机已有接口或路由占用该网段，会自动顺延到 `198.19.0.0/16`、`198.18.0.0/16` 或 `10.213.0.0/16`（见[本地地址段](node-networking.md#the-local-address-block)）。如果 `wg0.conf` 路由了某个你准备改由 Latchet 路由节点提供的子网，在正式切换前保留它在 WireGuard 上，或先通过 `latchet forward add --via` 验证。

2. **创建加入密钥**：在面板（`https://app.latchet.dev`）或自建服务端（`latchet-server admin key create`）创建带有所需标签（例如 `tag:app`）的加入密钥。

3. **在服务端和客户端主机安装 Latchet**：

   ```sh
   read -rs LATCHET_JOIN && export LATCHET_JOIN
   curl -fsSL https://get.latchet.dev | sh -s -- --name db
   ```

   暂时不需要 TUN 设备的主机可以加上 `--no-tun` 或 `--user --local-proxy`。

4. **在服务端节点发布目标端口**：

   ```sh
   latchet expose add 5432
   ```

   如果该服务器同时负责转发原 `wg0` 承载的私网子网，在同一节点上开启路由角色：

   ```sh
   latchet set router on
   ```

5. **在面板 Access 页（或自建服务端 `latchet-server admin policy propose` / `apply`）批准策略**。

6. **修改客户端配置前先验证连通性**：

   ```sh
   latchet status
   latchet peers
   latchet ping db
   latchet doctor --connect db:5432
   ```

   核对 `latchet peers` 显示 `path: direct`（严格 NAT 下为 `relay:<id>`），且 `latchet doctor` 的 `control`、`relay`、`path`、`policy`、`connect:db:5432` 均为 `ok`。如果 `wg0` 仍持有同一子网 CIDR，`tun-routes` 会提示跳过该重叠路由，待从 `wg0.conf` 移除该 CIDR 后就会自动生效（见 [tun-routes](../troubleshooting.md#tun-routes)）。

7. **切换客户端**：把客户端配置里的 WireGuard IP（如 `10.0.0.2:5432`）改为 Latchet 私有域名（`db.<suffix>:5432`、面板 **Names** 自定义域名，或通过 `latchet forward add 15432 db:5432` 创建的本地端口转发）。

8. **下线 `wg0.conf`**：确认该主机上所有服务都已通过 Latchet 正常通信后，停用 WireGuard：

   ```sh
   sudo wg-quick down wg0
   sudo systemctl disable wg-quick@wg0
   ```

   不再需要 `wg0` 后，关闭原防火墙上放行的 UDP `ListenPort`（如 `51820`）。

## 回退检查

- **切换期间保留 `wg0.conf`。** 启动 Latchet 不会改动现有的 WireGuard 接口或 `wg0.conf`。
- **回退单个服务**：将客户端目标改回原来的 WireGuard IP。
- **停止主机上的 Latchet**：运行 `latchet down`（保留节点身份和设置）或 `latchet logout`（从网络移除该节点）。
- **如果已经停掉了 `wg0`**：运行 `sudo wg-quick up wg0` 并用 `wg show` 确认恢复，再执行 `latchet down` 停止 Latchet。
