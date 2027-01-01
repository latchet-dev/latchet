<!-- source-sha256: c0aa35726b120e2f5ea4adf08392f93a731fa6978b1a09215769473aa293217e -->
# 哪些接口是稳定的

## 承诺

**稳定**的接口在同一个次版本内升级时保持可用（例如从 `X.Y.0` 升到 `X.Y.4`）。1.0 之前，新的次版本可以改动稳定接口，每一处改动都会列在[更新记录](changelog.md)里，并附迁移步骤。1.0 起，稳定接口只在新的主版本里改动。

**实验性**接口在任何一个版本里都可能改动或删除。

新版本可以增加函数、选项、错误码、事件类型和 JSON 字段。请忽略未知字段，为未知事件和错误码保留默认分支。

## 稳定

| 接口 | 涵盖范围 |
| --- | --- |
| Rust SDK | `latchet` crate 导出并写入文档的全部内容。它的 struct 和 enum 都是 `#[non_exhaustive]`，所以匹配时要带通配分支。 |
| Python SDK | `latchet` 包：`up`、节点、连接、UDP、`latchet.sync`、`latchet.asgi`、`latchet.httpx`、`LatchetError`。 |
| Node.js SDK | `index.d.ts` 声明的全部内容。 |
| Go SDK | 默认构建下 `latchet.dev/latchet` 和 `latchet.dev/latchet/latchethttp` 导出的 API。 |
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

协议版本 2 随 0.2.0 发布，没有更老的版本可以和它并存：0.1 与 0.2.0 互相拒绝，见[更新记录](changelog.md)。

从 0.2.0 之后第一个把协议升过版本 2 的发布起，托管服务同时支持当前和上一个协议版本。停用较老的那个版本之前，`latchet status` 和面板会提前至少 6 个月显示提示。
