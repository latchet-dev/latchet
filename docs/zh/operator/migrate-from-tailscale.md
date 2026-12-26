<!-- source-sha256: 2745982223061f4a7036b650db0cc3f7958a7f79d462c550388e3d37230f99cb -->
# 从 Tailscale 迁移

把机器、服务、DNS 名称、访问规则、子网路由、出口节点以及嵌入式应用从 Tailscale 迁到 Latchet，同时不中断现有流量。Latchet 可以和 Tailscale 在同一台主机上并行运行，因此可以按服务逐个切换，在所有检查通过前保留 Tailscale 作为回退路径。

## 命令对照

| Tailscale | Latchet | 说明 |
|---|---|---|
| `tailscale login` | `latchet login` | 打印托管服务（`https://app.latchet.dev`）的登录链接和验证码，或把节点身份保存到已安装的服务目录。通过 SSH 连接时加上 `--no-browser`。 |
| `tailscale up --auth-key=<key>` | `LATCHET_JOIN=<key> latchet up --name <node>` | 优先使用环境变量 `LATCHET_JOIN` 而不是 `--join`，避免密钥进入进程参数。托管主机见[用加入密钥无人值守安装](install.md#用加入密钥无人值守安装)。 |
| `tailscale status` | `latchet status` 与 `latchet peers` | 所有命令都支持 `--json` 输出。节点可以连接其他对端后，`latchet status --ready` 返回 0。 |
| `tailscale ping <peer>` | `latchet ping <node>` | 显示当前路径是 `direct` 还是 `relay:<id>` 以及往返延迟。 |
| `tailscale serve <port>` | `latchet expose add <port>` | 把本机端口发布到私有网络，并持久化保存，重启后自动恢复。可传第二个参数（如 `latchet expose add 8000 127.0.0.1:8080`）或 `--udp`。 |
| `tailscale funnel <port>` | 托管 **Public ingress**、自建 `--gateway` 或[用自己的 nginx](../reference/recipe-public-tcp-udp.md) | 托管服务的公网 HTTPS 入口在面板的 **Public ingress** 里配置；自建服务端使用 `--gateway` 节点并在策略的 `endpoints` 中声明。 |
| `tailscale set --advertise-routes=<cidr>` | `latchet set router on` 加策略 `routes` | 两侧都需要启用：路由节点运行 `latchet set router on`，同时管理员在策略中批准对应的 `routes` 条目。 |
| `tailscale set --advertise-exit-node` | `latchet set router on` 加策略出口路由（`0.0.0.0/0`） | 见[策略指南](../reference/policy-guide.md#exit-routes)。 |
| `tailscale set --exit-node=<node>` | `sudo latchet set exit-node on` | 在 Linux 和 macOS 上把未命中更具体路由的默认流量发往已批准的出口路由。关闭用 `sudo latchet set exit-node off`。 |
| `tailscale down` | `latchet down` | 停止守护进程，移除 TUN 设备、系统路由和主机 DNS 配置。 |
| `tailscale logout` | `latchet logout` | 退出网络、删除本地节点状态并停止守护进程。 |
| `tailscale netcheck` | `latchet doctor` | 检查控制面、中继、路径、策略、服务、路由和 TUN 状态。加 `--connect <node>:<port>` 可测试指定对端端口。 |

完整命令和参数见 [CLI 参考](../reference/cli.md)。

## 概念对照

| Tailscale 概念 | Latchet 对应项 | 主要差异 |
|---|---|---|
| MagicDNS（`<node>.<tailnet>.ts.net`） | 私有域名（`<node>.<suffix>` 与面板 **Names** 中的自定义域名） | 节点在网络内没有共享的 IPv4 地址。应用通过私有域名（或派生 IPv6 Latchet IP）连接；TUN 模式会把域名映射到本机专用的 IPv4 地址段。见[给私网服务起名字](../reference/recipe-split-domain.md)。 |
| ACL / Grants（HuJSON） | 默认拒绝的 `latchet-policy.json` | 一次连接必须同时满足端口已发布（`latchet expose add`）和策略允许。策略文档没有 deny 规则和顺序依赖，并内置 `tests`，测试不通过会直接拦截提案。见[策略指南](../reference/policy-guide.md)。 |
| Auth key | 加入密钥（`LATCHET_JOIN`） | 在面板或 `latchet-server` 中按网络创建，可附加标签（`tag:<name>`）及有效期或使用次数限制。 |
| Subnet router | 路由节点（`latchet set router on`）+ 策略 `routes` | 路由精确列出 `targets`（IP、CIDR 或 `*.domain` 主机名）、`ports` 和 `src`。新增或扩大路由会被标记为放宽访问，需人工批准。见[部署路由节点](../reference/recipe-router.md)。 |
| Exit node | 出口路由（`0.0.0.0/0`）+ `latchet set exit-node on` | 除非另有路由明确列出，私网、回环、链路本地、组播和 `100.64.0.0/10` 地址在出口路由下默认拒绝。见[通过出口节点转发本机流量](../reference/recipe-full-tunnel-linux.md)。 |
| `tsnet`（Go 嵌入式节点） | Latchet SDK（Rust、Go、Python、Node.js、Kotlin、Swift） | 直接在应用进程内接入网络，不需要 root 权限和虚拟网卡。见[安装 SDK](../reference/install-sdk.md)。 |
| Tailscale SSH / 端口可达性 | 显式 `latchet expose add` + `latchet forward add` | 加入 Latchet 网络默认不发布任何端口。只发布服务真正需要的端口（例如需要 SSH 时运行 `latchet expose add 22`）。 |

## 将 ACL 改写为 `latchet-policy.json`

Tailscale ACL 使用 HuJSON 定义 `acls` 和可选的 `tests`。Latchet 使用标准 JSON 文档（`latchet-policy.json`），包含三个必需顶级字段（`rules`、`tests`、`endpoints`）以及可选的 `routes` 字段。

1. 把每条规则里的分组或标签映射为 `node:<name>` 或 `tag:<name>` 选择器。
2. 把端口号写成小写 `<proto>:<port>` 形式，例如 `tcp:5432` 或 `udp:514`。
3. 至少加入一条 `expect: "allow"` 测试和一条 `expect: "deny"` 测试，避免提案意外放开端口。
4. 托管服务上保持 `"endpoints": []`（公网 HTTPS 入口在面板 **Public ingress** 中单独管理）。

下面是一个包含 Web 到 API 规则、数据库规则和子网路由的 `latchet-policy.json` 示例：

```json
{
  "rules": [
    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]},
    {"src": ["tag:worker"], "dst": ["node:db"], "ports": ["tcp:5432"]}
  ],
  "routes": [
    {
      "name": "corp-db",
      "via": "node:router1",
      "targets": ["10.20.0.5", "10.20.0.0/24"],
      "ports": ["tcp:5432"],
      "src": ["tag:worker"]
    }
  ],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

在面板 **Access** 页提交前（或自建服务端运行 `latchet-server admin policy propose` 前），先在本地校验草案：

```sh
latchet policy draft-check latchet-policy.json --json
latchet policy explain self db tcp:5432 --json
```

`latchet policy draft-check` 会运行文档里的 `tests`，并对照节点本地的 network map 显示变更是否放宽访问。随后在面板 **Access** 提交提案，核对可达性差异后点击 **Approve and apply**。

## 与 Tailscale 零停机并行运行

启动 Latchet 时不需要先停掉 Tailscale。当主机上的 `tailscale0` 占用了 `100.64.0.0/10` 网段时，Latchet 在 TUN 模式下会检测到冲突，自动跳过默认本地地址段 `100.127.0.0/16`，改用 `198.19.0.0/16`。如果 Clash、Mihomo 或 Surge 等代理软件同时占用了 `198.18.0.0/15`，Latchet 会继续顺延到 `10.213.0.0/16`。完整顺延顺序见[本地地址段](node-networking.md#the-local-address-block)。

如果 Latchet 已经在 `100.127.0.0/16` 上运行，之后才启动 Tailscale，Latchet 会把 TUN 设备、系统路由和 DNS 解析器迁移到 `198.19.0.0/16`，并在 `latchet status` 和 `latchet doctor` 中记录这次切换（见 [tun-block](../troubleshooting.md#tun-block) 和 [tun-addr](../troubleshooting.md#tun-addr)）：

```text
tun      Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because the interface tailscale0 uses 100.64.0.0/10, which contains 100.127.0.0/16.
```

两者并行期间请注意以下几点：

- **不要同时开启两个出口节点。** 运行 `sudo latchet set exit-node on` 之前，先关闭 Tailscale 出口节点。
- **避免在同一台客户端上重叠宣告相同的子网路由。** 如果 Tailscale 和 Latchet 同时宣告同一 CIDR，Latchet 会跳过重叠的系统路由，并在 `latchet doctor --json` 的 `tun-routes` 中列出（见 [tun-routes](../troubleshooting.md#tun-routes)）。可以按 CIDR 逐个切换，或在测试阶段改用 `latchet forward add --via` 或 `latchet proxy`。
- **不使用 TUN 的评估方式。** 如果初期不想改动主机路由或 DNS，可以用 `--no-tun` 或 `--user --local-proxy` 安装（见[接入一台机器](install.md)和[本地代理](local-proxy.md)），或直接在应用中接入 Latchet SDK。

## 切换步骤

1. **在试点主机上并行安装 Latchet**（例如一台客户端和一台后端服务）：

   ```sh
   curl -fsSL https://get.latchet.dev | sh
   ```

   无人值守主机或 CI 先导出 `LATCHET_JOIN`（见[用加入密钥无人值守安装](install.md#用加入密钥无人值守安装)）。

2. **在每台主机上验证并行状态**：

   ```sh
   latchet status
   latchet doctor
   ```

   确认 `tun-block` 显示 `198.19.0.0/16`（或 `10.213.0.0/16`），且 `control`、`relay`、`path`、`tun-addr` 均为 `ok`。

3. **在后端节点发布服务端口**：

   ```sh
   latchet expose add 8000
   ```

4. **在面板 Access 页（或自建服务端）批准最小权限策略**，至少包含一条 `expect: "deny"` 测试。

5. **按需配置自定义私有域名**：如果客户端依赖固定域名而不是 `<node>.<suffix>`，在面板 **Names** 中添加自定义域名（见[给私网服务起名字](../reference/recipe-split-domain.md)）。

6. **在客户端节点测试端到端连通性**：

   ```sh
   latchet ping api
   latchet doctor --connect api:8000
   ```

   如果服务位于路由节点之后，运行 `latchet routes` 检查路由状态，并通过 TUN 或 `latchet forward add 15432 --via router1 10.20.0.5:5432` 验证。

7. **切换应用配置**：把客户端配置里的 Tailscale IP 或 `.ts.net` 域名改为 Latchet 私有域名（或本地转发端口 / SDK 调用）。

8. **按服务逐个重复上述步骤**，直到所有业务不再依赖 `tailscale0`。

## 回退与下线检查

- **回退单个服务**：把客户端改回原来的 Tailscale 主机名或 IP；如需停止发布 Latchet 端口，运行 `latchet expose del <port>`。
- **回退出口节点**：运行 `sudo latchet set exit-node off`，并确认 `latchet status` 显示 `exit-node off`。
- **临时暂停主机上的 Latchet（保留身份）**：运行 `latchet down`，Tailscale 流量不受影响。
- **下线主机上的 Tailscale 前**：运行 `latchet doctor`，核对所有必需的对端、服务端口和路由均正常，然后执行 `tailscale down`（或 `tailscale logout`）。`tailscale0` 移除后，Latchet 会继续保留已选定的本地地址段（`198.19.0.0/16`），不会引起已缓存地址跳变。
