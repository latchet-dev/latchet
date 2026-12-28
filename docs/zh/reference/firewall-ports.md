<!-- source-sha256: 64eb18dd2750e025293d460fba69f1b7da11da3501dcacca4c95beb0a9af8b45 -->
# 防火墙端口与 NAT 穿透

常规 Latchet 节点只发起出站连接，不需要配置任何入站防火墙规则。只有自建控制服务器、中继以及提供公网入口（public ingress）的 `--gateway` 节点需要配置入站规则。

默认情况下，各组件使用独立端口（控制通道 TCP 7300，中继 UDP 与 TCP 7301）。在自建服务端上，`latchet-server run --single-port 0.0.0.0:443` 可以在同一个端口上同时提供控制通道和内置中继的 TCP 回退（客户端通过 ALPN 选择协议；初始化网络时需用 `latchet-server init --listen` 指定同一端口，使加入密钥指向该端口）。中继 UDP 仍保留在单独的端口上。

## 端口矩阵

### 托管服务（`app.latchet.dev`）

| 方向 | 协议与端口 | 目标 | 用途 | 是否必需 |
|---|---|---|---|---|
| 出站 | TCP 443（HTTPS） | `app.latchet.dev` | 浏览器登录（`latchet login`）、短加入密钥发现和 Web 控制台 | 登录与控制台必需 |
| 出站 | TCP 443（HTTPS） | `get.latchet.dev` | 安装脚本、CLI 更新和发布包下载 | 安装与更新必需 |
| 出站 | TCP 443（HTTPS） | `status.latchet.dev` | 托管服务状态页 | 可选 |
| 出站 | TCP（加入密钥中的控制端口，默认 7300） | 加入密钥中的控制端点 | 控制通道（mTLS 1.3，ALPN `latchet-ctl/1`） | 必需 |
| 出站 | UDP（network map 中的中继端口，默认 7301） | network map 下发的托管中继 | 直连 UDP 不可用时的首选转发路径 | UDP 中继必需 |
| 出站 | TCP（network map 中的中继端口，默认 7301） | network map 下发的托管中继 | UDP 被拦截时的中继 TLS 1.3 回退（ALPN `latchet-relay/1`） | UDP 被拦截时必需 |
| 出站 | UDP 临时端口 | network map 中的对端地址 | 点对点直连 QUIC 会话与路径探测（`PING`/`PONG`/`CALLME`） | 建议放行以走直连 |

在托管网络中，加入密钥的 `u` 字段包含准确的控制服务器主机和端口；托管中继的地址和端口通过 network map 动态下发。

### 自建部署

| 组件 | 方向 | 协议与端口 | 用途 | 是否必需 |
|---|---|---|---|---|
| 节点 | 出站 | TCP 7300（或自定义的 `--advertise` 端口） | 连接 `latchet-server` 的控制通道（mTLS 1.3，ALPN `latchet-ctl/1`） | 必需 |
| 节点 | 出站 | UDP 7301（或自定义的 `--relay-advertise` 端口） | 连接内置或独立中继的首选 UDP 流量 | UDP 中继必需 |
| 节点 | 出站 | TCP 7301（或自定义的 `--relay-advertise` 端口） | UDP 被拦截时的中继 TLS 1.3 回退（ALPN `latchet-relay/1`） | UDP 被拦截时必需 |
| 节点 | 出站 | UDP 临时端口 | 点对点直连 QUIC 会话与路径探测 | 建议放行以走直连 |
| 网关节点（`--gateway`） | 入站 | 策略中配置的 TCP 端口（`endpoints[].listen`） | 策略定义的公网入口监听端口 | 提供公网入口时必需 |
| `latchet-server` | 入站 | TCP 7300（或 `--single-port`，如 TCP 443） | 控制通道监听（`latchet-server init --listen`，默认 `:7300`），或通过 `latchet-server run --single-port` 与中继 TCP 回退共用同一端口 | 必需 |
| `latchet-server`（内置中继） | 入站 | UDP 7301 与 TCP 7301 | 内置中继监听（`latchet-server init --relay`，默认 `:7301`；启用 `--single-port` 时，中继 TCP 共用控制端口，中继 UDP 保持独立） | 除非仅用独立中继，否则必需 |
| `latchet-relay`（独立中继） | 入站 | UDP 7301 与 TCP 7301 | 独立中继监听（`latchet-relay run --listen`，默认 `:7301`） | 每台独立中继主机必需 |

自建控制服务器的部署与端口说明见[运维 Latchet 控制服务器](../operator/server.md#run-a-server)；独立中继、1:1 云厂商 NAT 以及多网卡绑定/广播配置见[运维 Latchet 中继](../operator/relay.md#running-a-relay-behind-cloud-nat)。

## 节点的纯出站行为

常规 Latchet 节点（CLI 守护进程或 SDK 进程）在本机和路由器上都不需要入站规则或端口转发：

- 状态防火墙会放行出站 TCP 控制连接、出站中继连接以及出站 UDP 打洞探测的回包。
- 通过 `latchet expose` 或 SDK `serve` 发布的服务只能经网络内的加密对端会话访问，不会在主机上开放入站端口。
- 符合条件的守护进程节点作为对端中继（peer relay）时，复用已有的数据面 UDP 套接字，不会打开额外的监听端口（见[对端中继规范](../spec/peer-relay.md)）。
- 例外情况是自建网络中的 `--gateway` 节点，它会在主机上监听策略 `endpoints` 数组中声明的公网入口入站 TCP 端口（见[策略指南](policy-guide.md#self-hosted)）。

## NAT 穿透与中继回退

Latchet 优先在临时 UDP 端口上建立点对点直连 QUIC 会话：

1. 节点通过中继获知自身观测到的公网 UDP 地址，并通过 network map 和 `CALLME` 消息交换候选端点。
2. 对端之间互发带签名的 UDP `PING`/`PONG` 报文，穿透状态防火墙和锥形 NAT。
3. 当防火墙拦截出站 UDP，或节点位于对称 NAT、多层 NAT 之后时，流量会自动回退到 UDP 中继（默认 7301 端口）。
4. 当访问中继的出站 UDP 同样被拦截时，节点会回退到中继的 TLS 1.3 TCP 监听端口（默认 7301 端口，或在自建服务端上为 `--single-port` 指定的端口）。

经中继转发的流量在两个节点之间仍然保持端到端加密。中继只转发密文，无法读取应用数据。

放行出站临时 UDP 端口并避免多层 NAT，可以让 Latchet 将中继连接升级为 `direct` 直连路径。

## TLS 拦截与出站代理

Latchet 使用公钥固定（pinning），不依赖 WebPKI 证书链：

- 控制通道使用双向 TLS 1.3（`latchet-ctl/1`），按加入密钥里的服务器 Ed25519 公钥校验对端。
- 中继 TCP 回退使用 TLS 1.3（`latchet-relay/1`），按 network map 中 `relays[].key` 校验中继的自签名 Ed25519 证书。
- 两条通道都会拒绝 TLS 1.2 和 0-RTT。

由于证书绑定了 Ed25519 公钥，任何会解密并重签 TLS 流量的企业防火墙或代理都会导致控制通道和中继连接失败。发往控制服务器的 TLS 连接被拦截时，会报告为 `control_unavailable`；如果证书被替换，则报告为 `server_key_changed`。

在有出站代理或 TLS 审计防火墙的环境中：

- 将控制端点和中继端点排除在 TLS 解密规则之外。
- 将控制端点（必要时连同中继主机）加入 `NO_PROXY`，或改用只以 `CONNECT` 转发 TCP、不终止 TLS 的代理（`LATCHET_PROXY`、`HTTPS_PROXY` 或 `ALL_PROXY`）。

## 使用 `latchet doctor` 验证连通性

在节点上运行 `latchet doctor`（系统级安装时加 `sudo`）或 `latchet doctor --json`，检查防火墙和 NAT 连通性：

```sh
latchet doctor
latchet doctor --json
```

与防火墙和 NAT 相关的检查项包括：

- **`control`**：验证到控制服务器的出站 TCP 与固定公钥 mTLS 1.3 连接。出站 TCP 被拦截时返回 `control_unavailable` 或 `timeout`；代理拦截 TLS 时返回 `control_unavailable`，证书被替换时返回 `server_key_changed`。
- **`proxy`**：配置了 `LATCHET_PROXY`、`HTTPS_PROXY` 或 `ALL_PROXY` 时出现，用于判断代理是转发 TCP 还是终止 TLS。
- **`relay`**：先通过 UDP 探测 network map 中的所有中继，仅在 UDP 响应缓慢或失败时才尝试 TCP/TLS 回退。若只有 TCP 响应则给出警告，没有任何中继响应时返回 `relay_unavailable`。
- **`path`**：报告每个对端走 `direct` 还是中继（`relay:...` 或 `relay-tcp:...`）。若对端在初始探测结束后仍停留在托管中继，可查看 `latchet doctor --json` 中的 `fallback_reasons`，确认是否出现 `udp_blocked`、`hole_punch_timeout`、`direct_blackhole` 或 `direct_send_error`。

要测试到指定对端服务的端到端连通性，可以运行：

```sh
latchet doctor --connect <peer>:<port>
```

完整的错误码说明和排查步骤见[故障排查](../troubleshooting.md)。

## 协议规范参考

- [控制通道](../spec/control.md)：mTLS 1.3 传输、Ed25519 公钥固定与 ALPN `latchet-ctl/1`。
- [中继](../spec/relay.md)：UDP 中继协议与 TLS 1.3 TCP 回退（`latchet-relay/1`）。
- [路径层](../spec/path.md)：UDP 首字节分流、`PING`/`PONG`/`CALLME` 与中继封装。
