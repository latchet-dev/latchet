<!-- source-sha256: 0e79ec67e75dfbe48e65d7b3cc7fc7f7e69798576b2812c9141b10c0dc63579d -->
# 哪些接口是稳定的

## 承诺

**稳定**的接口在同一个次版本内升级时保持可用（例如从 `X.Y.0` 升到 `X.Y.4`）。1.0 之前，新的次版本可以改动稳定接口，每一处改动都会在发布说明里列出，并附迁移步骤。1.0 起，稳定接口只在新的主版本里改动。

**实验性**接口在任何一个版本里都可能改动或删除。

新版本可以增加函数、选项、错误码、事件类型和 JSON 字段。请忽略未知字段，为未知事件和错误码保留默认分支。

## 稳定

| 接口 | 涵盖范围 |
| --- | --- |
| Rust SDK | `latchet` crate 导出并写入文档的全部内容。它的 struct 和 enum 都是 `#[non_exhaustive]`，所以匹配时要带通配分支。 |
| Python SDK | `latchet` 包：`up`、节点、连接、UDP、`latchet.sync`、`latchet.asgi`、`latchet.httpx`、`LatchetError`。 |
| Node.js SDK | `index.d.ts` 声明的全部内容。 |
| Go SDK | 默认构建下该包导出的 API。 |
| C ABI | [C ABI](c-abi.md) 列出的基础符号、`latchet_options`、状态码和错误对象。其中任何一项改动时，`LATCHET_ABI_VERSION` 随之改变。 |
| 节点 IPv6 地址 | `ip6` 由网络和节点公钥推导，推导方式见[身份与凭据](spec/identity.md)，不会改变。 |
| 错误码 | [错误码表](spec/errors.md)里的错误码。错误码不会改名，也不会被复用。错误信息和提示可能改写措辞。 |
| CLI | 命令名、参数和 `--json` 输出的字段。面向人的文字可能改写措辞。 |
| 各 SDK 共有的名称和行为 | [SDK 与 CLI 功能](api-parity.md)描述的内容：密钥存放位置、关闭时的行为、拨号超时和 UDP 大小上限。 |

## 实验性

| 接口 | 范围 |
| --- | --- |
| 包模式 | C ABI 里的 packet 符号，以及 Go API 中 `latchet_packet` 构建标签后面的部分。 |
| 网络锁 | 在[网络锁（实验性）](spec/lock.md)里标为实验性。 |
| TUN 模式的本机地址 | 一台机器从中挑选的地址段列表、它挑中的地址段，以及 `--json` 输出里的 `tun_addr` 和 `tun.local_block` 字段。程序和配置里请用名字；这些地址只在一台机器上有意义。 |
| 调优开关 | `LATCHET_DATA_PLANE_THREAD`、`LATCHET_WORKER_THREADS` 这类环境变量。 |

## 不属于公开接口

- 内部库 crate（`latchet-core`、`latchet-proto` 和其他 `latchet-*` crate），以及标了 `#[doc(hidden)]` 的内容。
- 本地 CLI 与守护进程之间的协议。
- 状态目录里文件的格式。

## 网络协议

协议版本和兼容规则见[协议版本](spec/compat.md)。

协议版本 2 随 0.2.0 发布，没有更老的版本可以和它并存：0.1 与 0.2.0 互相拒绝，见下面的升级说明。

从 0.2.0 之后第一个把协议升过版本 2 的发布起，托管服务同时支持当前和上一个协议版本。停用较老的那个版本之前，`latchet status` 和面板会提前至少 6 个月显示提示。

## 从 0.2.6 升级到 0.2.7

0.2.6 和 0.2.7 的节点、服务端和中继可以互相配合，升级顺序不限。升到 0.2.7 还要再运行一次安装命令，以后用 `latchet update` 就行。

- **`latchet update`。** 先核对新版本的签名，再开始改动。有新版本时，`latchet status` 会提示。见[更新](reference/cli.md#update)。
- **Windows 系统安装。** 升级时，节点状态会从 `%ProgramFiles%\Latchet\state` 移到 `%ProgramData%\Latchet\state`。脚本和备份里用到旧路径的地方要改。
- **Linux 上使用出口节点。** 机器走出口节点时，公网 IPv6 流量会被拒绝，不再绕过出口节点直接出去。Latchet 地址和外面连进来的连接不受影响。见[让一台机器的全部流量走出口节点](reference/recipe-full-tunnel-linux.md)。
- **Go、Kotlin 和 Swift SDK。** 现在可以读取节点的事件和路由。在 Kotlin 和 Swift 里，`status.code` 会说明节点失败的原因，例如被管理员移除。

## 从 0.2.5 升级到 0.2.6

0.2.5 和 0.2.6 的节点、服务端和中继可以互相配合，升级顺序不限，现有配置不用改。

- **出口节点。** 节点运行时可以用 `latchet set exit-node on` 和 `off` 切换。启动命令里带 `--exit-node` 的节点会一直打开，并拒绝这条命令；想用命令切换，先从启动命令里去掉它。见[让一台机器的全部流量走出口节点](reference/recipe-full-tunnel-linux.md)。
- **TUN 模式下传输停住。** 两端同时发送、其中一端读得慢时，连接不会再停住。用 TUN 模式的机器都要升级。
- **自建服务端。** 内置中继的密钥现在保存在数据目录里。以前每次启动都会换一个。

## 从 0.2.4 升级到 0.2.5

0.2.5 修复了节点、服务端、中继、安装脚本和 Kubernetes operator 里的安全问题，请全部升级。0.2.4 和 0.2.5 的节点、服务端和中继可以互相配合，升级顺序不限。

- **Kubernetes operator。** 不能再发布 `ExternalName` 类型的 Service。之前发布过的，operator 会删掉它的代理。请改为发布选中 Pod 的那个 Service。
- **按域名访问路由目标。** 域名解析出的地址，现在要通过和直接写这个地址一样的检查。内网地址必须有覆盖它的路由；只有出口路由，再加一条端口相同但不包含它的路由，不会放行。
- **macOS 系统服务。** 改为从 `/Library/Latchet` 运行。已经装好的服务，重新运行一次安装命令就会换过去。

## 从 0.2.3 升级到 0.2.4

0.2.3 和 0.2.4 的节点、服务端和中继可以互相配合，升级顺序不限。

- **Docker Compose 文件有了项目名。** 如果之前用旧文件启动过 `compose-node.yml` 或 `compose-sidecar.yml`，换成新文件会启动一个新节点，用的是空的数据卷。要保留原来的节点，每条命令都加上 `-p docker`（或原来存放文件的目录名）。
- **Kubernetes operator。** Helm 不会更新 CRD。运行 `helm upgrade` 之前，先用新 chart 里的文件执行 `kubectl apply -f crds/connectors.yaml`。
- **Go SDK 需要 Go 1.24**，用 cgo 构建也一样。
- **虚拟网卡启动不了时，`latchet set tun on` 会报错**，节点保留原来的设置。以前会在没有 TUN 模式的情况下继续运行。

## 从 0.2.0 升级到 0.2.2

给每个持久化 SDK 节点单独分配一个状态目录。要用守护进程的状态目录启动 SDK 节点，请先停止守护进程。

请检查 `latchet_stream_wait_closed` 的返回值。它现在会报告发送失败，不再误报成功。

## 从 0.1 升级到 0.2.0

0.2.0 改动了稳定接口。升级前请先读完这一节。

- **网络不再给节点分配 IPv4 地址。** 请用节点名或节点 ID 访问节点。每个节点仍有 `ip6` 地址，但只有在 TUN 模式下才能用它拨号；SDK、本机代理和 `forward` 只认节点名和节点 ID，不认 IP 地址。TUN 模式下，每台机器自己为名字挑选本机地址；不同机器上的地址不一样，不要把一台机器上的地址抄到另一台。脚本或配置文件里如果写着节点原来的 IPv4 地址，请换成节点名。
- **下面这些字段和参数已经删除。** 请改用 `ip6` 或节点名。
  - 协议里的 `ip` 字段，以及随它一起的网络地址段。
  - SDK 的状态和对端：Rust、Python、Node.js、Go、Kotlin、Swift 各 SDK 里的 `status.ip` 和 `peer.ip`。SDK 为收到的连接报告的对端身份带 `ip6`，不带 `ip`。
  - 用节点 IPv4 地址当拨号目标的写法（Rust 里的 `Target::Ip`）。
  - CLI 的 `--json` 输出：`status` 里的 `ip`、`peers` 每一项里的 `ip`，以及 `tun` 对象里的 `tun.overlay` 和 `tun.overlay6`（IPv6 前缀是 `tun.ip6_prefix`）。
  - C ABI 的 JSON：状态、对端列表和对端身份里的 `ip` 成员。
  - `latchet-server init --overlay`。
- **协议升到版本 2。** 0.2.0 的节点拒绝 0.1 的服务端，反过来也一样。请把服务端、中继和所有节点一起升级。每台机器先停掉旧的守护进程，再启动新的；在每台机器上重新运行安装脚本，就是先停后启。
- **网络达到节点数上限后，会用 `node_limit` 拒绝再加入的节点。** 0.1 可能告诉这样的节点它已被移除（`node_removed`）。加入节点的程序请处理这个错误码，提示见[错误码表](spec/errors.md)。
- **C ABI 版本是 2。** 用到 C ABI、Go SDK、Swift 包或 Kotlin 库的程序，请对着新的 `latchet.h` 重新构建。官方绑定会替你比对版本；纯 C 程序不会。请在其他调用之前自己调用 `latchet_abi_version()`，并和 `LATCHET_ABI_VERSION` 比对。按版本 1 构建的程序如果跳过这一步，可能读错新的 JSON。
