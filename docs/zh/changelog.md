<!-- source-sha256: 384a1f190d0d598b2167995590d9c5af1a8eefeeb5fe4938f47cae1a96549fc4 -->
# 更新记录

每个版本对使用者有什么变化，新版本在前。升级可能改变哪些接口，见[哪些接口是稳定的](stability.md)。

## 未发布

### 新增

- 装不了 Latchet 的[打印机、摄像头等机器](operator/gateway.md)可以通过局域网里的 `latchet-gateway` 各自成为一个节点，有自己的名字和访问规则，也可以访问你放行的节点端口。
- `latchet-gateway` 可以直接下载，支持 x64 和 ARM64 的 Linux，不用再从源码构建。
- [MCU 网关](operator/gateway.md#单片机)可以用在 <https://app.latchet.dev> 上的网络。加入密钥可以允许离线后仍保留的子节点。
- 用 Operator 令牌安装时，[Kubernetes Operator](operator/kubernetes-operator.md) 会自动为 Connector 和 Pod sidecar 创建并续期加入密钥。
- `latchet exit-node list` 会列出这台机器加入的每个网络。

### 变化

- 程序 `latchet-mcu-gateway` 改名为 `latchet-gateway`。原来的状态目录继续可用，除了 `--state-dir`，也可以用 `LATCHET_GATEWAY_STATE_DIR` 指定。
- `latchet update --dry-run` 现在会校验发布签名，在真正升级会失败的地方同样报错，并说明升级是否需要 root（Windows 上是管理员权限），`--json` 里是 `needs_elevation`。
- Node.js：Windows x64 的插件拆成单独的包 `latchet-windows-x64`，只在 Windows x64 上安装，`latchet` 在各个平台的下载都变小了。
- 到另一个节点的直连很慢或经常丢包、经过网络里第三个节点转发明显更好时，节点现在会改走转发，直连恢复后再切回来。以前只要直连能通就一直用直连。
- `latchet login --name` 现在只是预先填好确认页上的名字，节点使用在那里确认的名字。以前 `--name` 会盖过它。
- Kubernetes Operator 无法配置某个 Service 时，会在这个 Service 上写一条事件，说明原因和该检查什么，用 `kubectl describe service` 可以看到。
- `latchet status` 在节点没有列出其他节点时会说明可能的原因。
- Node.js 和 Python SDK：读取已经中断的连接时，现在报告 `peer_unreachable` 或 `policy_denied`，不再是 `io_error`。
- 自托管网络里等待处理的访问请求很多时，每个节点只能有一条在等待。
- 自托管服务端的访问请求日志达到 64 MiB 后不再接受新请求；写入这个日志失败时会报告。

### 修复

- Windows：有些电脑打开出口节点后会整台断网。网卡开着 IP 转发或 weak host send 时会这样，虚拟机和网络共享软件常会打开它们。现在使用出口节点期间会关掉 weak host send，停用后恢复。开着 IP 转发时不使用出口节点，`latchet status` 会说明原因。如果在使用出口节点期间才打开转发，关掉之前什么都发不出去。没插网线的网卡也不会再被选中。
- Linux：systemd-resolved 对整台机器开启 DNS over TLS（`DNSOverTLS=yes`）时，现在可以解析 Latchet 的名字了。
- 经出口节点上网时，同时打开很多连接不再出现「connection reset」。以前出口节点对每台设备每秒只接受 16 条新连接、最多同时 64 条，现在是 512 条和 1,024 条。限制在出口节点上，所以要更新的是出口节点。
- `latchet set exit-node on` 会检查 Latchet 还能不能连上自己的服务端。连不上就自动关掉出口节点，并给出错误。
- 访问规则里还写着已移除的节点时，其他规则可以正常修改了。以前必须把这些名字一次全部去掉。规则写了从来没有过的节点，仍然会被拒绝。
- 连接中途断开时，另一端现在也会收到错误。以前另一端看到的是正常结束，可能把传了一半的内容当成完整的。发布的端口、转发、代理、路由节点、出口节点和 TUN 都已改正，Go、Swift、Kotlin SDK 的连接也一样。C 程序在读到文件结束后调用 `latchet_stream_end()`。
- Go、Swift、Kotlin SDK 和 C 库：对方还在发送时关闭连接，自己已经写入的内容不会再丢掉结尾。
- 直连断开改走中继（或反过来）时，已有的连接在线路切换后马上继续传输，并能达到新线路的速度。以前可能要再等几秒，新线路更远时还会一直很慢。
- 打开出口节点并设置了出站代理时，`latchet doctor` 现在像节点一样绕过出口节点连接代理（macOS 和 Windows）。
- 对已停止的节点执行 `latchet logout`，现在走环境变量里设置的出站代理。以前在这样的代理后面，节点会一直留在服务端列表里。
- 设备断网后重新连接时，不再那么容易被报告为节点密钥重复。
- 加入多个网络时，`latchet forward list` 和 `latchet expose list` 会列出未连接网络里保存的内容；某个网络移除了这台设备时，`latchet status` 会说明。
- 自托管服务端在写入失败后，会先修复审批日志，再追加标签或跨组织记录。此前它可能无法再次启动。
- 自托管服务端在写审批日志时，持久子节点加入不再让其他节点跟着等待。

### 升级前要知道

- Go SDK：`node.HTTPClient()` 和 `node.HTTPTransport()` 移到了 `latchet.dev/latchet/latchethttp` 包，不用 `net/http` 的程序不再链接它。请导入 `latchet.dev/latchet/latchethttp`，把 `node.HTTPClient()` 改为 `latchethttp.Client(node)`，把 `node.HTTPTransport()` 改为 `latchethttp.Transport(node)`。

## 0.2.8（2026-12-31）

0.2.7 和 0.2.8 的节点、服务端和中继可以互相配合，升级顺序不限。用 `latchet update` 升级；用 Homebrew 或 WinGet 装的，用包管理器升级。升级前先看[升级前要知道](#升级前要知道)。

### 新增

- SDK：`whois` 还可以传入服务接受这条连接时使用的本地地址（Rust 里是 `whois_on`，Go 里是 `WhoisOn`）。两个地址都传时，回答只针对这一条连接。Python 的 `PeerMiddleware` 会自动这样做；如果传给它的是自己写的对象，请给它的 `whois` 加上第二个参数 `local`。
- 装不了 Latchet 的机器（比如打印机）可以通过同一局域网里的节点使用网络里的某一个服务：`latchet forward add 10.0.1.10:5432 db:5432`。见 [Forwards for other machines](reference/cli.md#forwards-for-other-machines-on-the-local-network)。
- `latchet-mcu-gateway`（需从源码构建）让局域网里的单片机各自成为一个节点，有自己的名字和访问规则。需要自己部署的服务端。见 [MCU gateway](operator/gateway.md#单片机)。创建第一个带 `--delegable-persistent` 的密钥之后，服务端不能再退回 0.2.7，除非用在那之前做的备份恢复。核对记录了这类节点的审批日志导出，要用这个版本的 `latchet audit verify`。
- `latchet status`、`peers`、`doctor` 等命令在终端里用颜色区分内容。设置 `NO_COLOR=1` 可以关掉。
- `latchet policy draft-check --offline` 支持在没有运行守护进程时本地校验策略草案，可选 `--nodes <file>` 提供节点样例以运行自测。
- 一台设备可以同时加入多个网络：再运行一次 `latchet login` 就会加入另一个。见 [Several networks](reference/cli.md#several-networks)。
- `latchet completion bash|zsh|fish|powershell` 输出对应 shell 的补全脚本。
- `--join -` 从标准输入读取加入密钥，密钥不会出现在命令行里。
- `latchet cross-org draft`、`inspect` 和 `revoke` 用来起草、查看和撤销跨组织访问的授权。
- `latchet ping <节点> -c N` 连续 ping `N` 次；`--until-direct` 等到直连就停，`--timeout` 限制每次等多久。
- `latchet doctor` 列出每个中继能不能连上，以及往返时间。
- 安装脚本会显示下载进度，并说明节点何时启动。
- 系统安装下，`latchet status` 这类只读命令权限不够时，会用 `sudo` 重新运行。
- SDK：Node.js 新增 `node.socks5Proxy()`，与 `node.proxy()` 共用同一个缓存回环代理，直到 `shutdown()`。
- SDK：路径事件现在会说明流量为什么走中继（Node.js、Swift 和 Kotlin 里是 `fallbackReason`，Python 里是 `fallback_reason`，Go 里是 `FallbackReason`）。
- SDK：Python 和 Node.js 程序现在可以作为子网路由节点运行，并在运行中切换路由角色（`set_router` / `setRouter`）。
- 不用 cgo 的 Go SDK：节点可以加入启用了网络锁的网络。
- SDK：节点可以撤销它为子节点生成的加入密钥。服务端也要是同一版本。
- 所有 SDK 和 C ABI 都可以 ping 其他节点，并列出每个节点发布的端口。
- Packet 模式：支持节点之间的 IPv6，可以选择出口节点，一个接口可以承载多个网络。
- `latchet exit-node list` 列出可用的出口节点，`latchet set exit-node <名字>` 固定使用其中一个。它离线时，互联网流量会被拦住，不会直接出去。
- Windows 设备也可以使用出口节点。开着时，发往互联网的 IPv6 流量会被拦住，macOS 现在也一样。
- `latchet nc <节点> <端口>` 把标准输入输出接到某个节点的端口，例如用作 SSH 的 `ProxyCommand`。
- 运行 `latchet down` 之后，`latchet up` 会重新启动已安装的服务。
- 用 Homebrew 或 WinGet 安装的，运行 `latchet update` 会给出对应包管理器的命令。
- `latchet update --dry-run` 只告诉你会装哪个版本，不做任何改动。

### 变化

- 签名策略过期后，已建立的连接上也会拒绝新建流。
- macOS 上开着出口节点时，其他程序发往服务器、中继和其他节点地址的流量，现在也经过出口节点。
- 一个节点最多发布 64 个端口，TCP 和 UDP 合在一起算。以前恢复已保存的 TCP 端口时，不计入启动参数或配置文件里的 UDP 端口。
- 撤销一个能为子节点生成密钥的加入密钥时，用它生成、还没用过的密钥也一起失效。已经加入的子节点不受影响。
- 服务器的密钥和以前不同时，节点会继续重试，并在 `latchet status` 里说明。
- `latchet-relay` 会忽略 `--hellos-per-sec` 和 `--hellos-burst`。它们从来不起作用。
- 守护进程会向系统申请打开更多文件。同一个网络的节点连到这台设备发布的端口、或经它的路由转发的连接，加起来最多占其中四分之一，且不超过 16384 条。
- 各个网络更平均地分享守护进程的内存和 CPU：正在使用的连接分享固定大小的缓冲内存；同一个网络最多保持 4096 个节点连接，内存不到 2 GB 的机器更少；很大的网络更新时会间歇处理。

### 修复

- 多个已发布的服务同时有很多连接时，SDK 的 `whois()` 也能给出正确的节点。
- 服务用一个套接字同时监听 IPv6 和 IPv4 时（Node.js 默认就是这样），`whois()` 也能找到节点。
- 程序停止一个节点后继续运行时，不再一直占着这个节点的 UDP 套接字和内存。
- 自建服务端保存到一半遇到磁盘故障时，不会再用比磁盘上更旧的数据回答。
- 经子网路由的连接，刚建立时或之后不会再停住几秒。以前路由节点自己的地址落在它转发的网段里时会这样。
- 设备被网络移除后加入另一个网络时，不再带着原来保存的端口、转发、路由角色和出口设置。
- 使用虚拟网卡时，撤掉通往路由节点后面私有网络的路由之前，会先断开走这条路由的 TCP 连接。对方已经关闭，或路由节点刚离开时也一样。
- 一个名称或路由由多个节点提供、其中一个节点的签名成员资格已过期时，连接现在会改走其他节点。
- 到某个节点的路断了时，程序经 TUN 设备或 packet 接口建立的连接会被重置。以前它像正常传完一样结束，下载到一半的文件看起来可能是完整的。
- `latchet peers | head -1` 这类命令不再以 panic 信息结束。
- 审核策略改动时，还没有节点匹配的新路由也会列出来，并标为放宽权限。

### 升级前要知道

- 控制服务器自己的主机名，不再能直接用作自定义名字或路由目标：节点必须不经网络就能找到服务器。覆盖它的通配符不受影响。
- 在 Windows 上，命令只和以系统服务、管理员或同一用户身份运行的节点通信。
- 在已加入网络的设备上运行 `latchet login`，现在会再加入一个网络。如果环境里还留着以前的 `LATCHET_JOIN`，就会用那个密钥加入。
- 旧版本只运行第一个网络；如果你已经退出了第一个网络，旧版本启动后是未加入状态。用旧版本卸载之前，先退出其他网络，否则它们的密钥会留在状态目录的 `networks` 文件夹里。`claims.json` 也会留下，里面有名字和路由，没有密钥。
- 已加入某个网络的节点，如果服务器说它在另一个网络里，会报 `netmap_invalid` 并停止。
- 旧版本不使用其他网络的出口节点，再次升级后这个选择会恢复。不想要的话，降级前先关掉。
- 从源码编译 Rust crate 需要 Rust 1.91。
- 路由节点不再把自己经 Latchet 才能到的地方转给别人：别的子网路由、出口节点，以及它为自己用户开的转发端口。以前靠两个路由节点接力到达的网络，请直接给节点开通第二条路由。
- 发布端口时，如果目标是本机自己要经 Latchet 才能到的地方，就不再转发过去。请在运行那个服务的节点上发布端口。
- 用 `--exit-node` 启动的节点，现在也可以运行 `latchet set exit-node on`。它会保存设置，以后去掉启动参数，出口节点仍然开着。
- 只替换程序文件时，要重启后台服务。重启之前，除 `latchet down` 外的命令会提示版本不一致。
- macOS 上开着出口节点时，另一块网卡或另一个 VPN 后面的节点改走中继，不再直连。
- 使用虚拟网卡时，节点只承载本机的流量。以前让别的机器经它转发的，请在那台机器上也安装 Latchet。由宿主机做地址伪装（masquerade）的容器不受影响，Docker 默认就是这样。
- `latchet doctor --report` 只写文件，不再同时把报告打印出来。要打印请用 `latchet doctor --report -`。
- `packet-extension` 构建最多接受 1 MiB 的网络地图，约 2,000 台设备；加入多个网络时由它们平分。超过时节点会停止，并报错 `netmap_too_large`。

## 0.2.7（2026-12-26）

### 修复

- 在 macOS 上开关出口节点时，不会再中断中继连接。
- 服务端繁忙而拒绝节点的第一次加入时，节点会用同一个密钥重试，不再误报“已被移除”。
- 控制服务端在核心数多的机器上占用的内存更少。

### 升级说明

0.2.6 和 0.2.7 的节点、服务端和中继可以互相配合，升级顺序不限。升到 0.2.7 还要再运行一次安装命令，以后用 `latchet update` 就行。

- **`latchet update`。** 先核对新版本的签名，再开始改动。有新版本时，`latchet status` 会提示。见[更新](reference/cli.md#update)。
- **Windows 系统安装。** 升级时，节点状态会从 `%ProgramFiles%\Latchet\state` 移到 `%ProgramData%\Latchet\state`。脚本和备份里用到旧路径的地方要改。
- **Linux 上使用出口节点。** 机器走出口节点时，公网 IPv6 流量会被拒绝，不再绕过出口节点直接出去。Latchet 地址和外面连进来的连接不受影响。见[让一台机器的全部流量走出口节点](reference/recipe-full-tunnel-linux.md)。
- **Go、Kotlin 和 Swift SDK。** 现在可以读取节点的事件和路由。在 Kotlin 和 Swift 里，`status.code` 会说明节点失败的原因，例如被管理员移除。

## 0.2.6（2026-12-25）

### 新增

- `latchet expose add all` 发布本机的全部 TCP 端口，只对策略允许的节点开放。
- 可以把一个节点分享给另一个网络。
- 网络名可以和 DNS 后缀不同，节点会显示这两个名字。

### 升级说明

0.2.5 和 0.2.6 的节点、服务端和中继可以互相配合，升级顺序不限，现有配置不用改。

- **出口节点。** 节点运行时可以用 `latchet set exit-node on` 和 `off` 切换。启动命令里带 `--exit-node` 的节点会一直打开，并拒绝这条命令；想用命令切换，先从启动命令里去掉它。见[让一台机器的全部流量走出口节点](reference/recipe-full-tunnel-linux.md)。
- **TUN 模式下传输停住。** 两端同时发送、其中一端读得慢时，连接不会再停住。用 TUN 模式的机器都要升级。
- **自建服务端。** 内置中继的密钥现在保存在数据目录里。以前每次启动都会换一个。

## 0.2.5（2026-12-23）

### 升级说明

0.2.5 修复了节点、服务端、中继、安装脚本和 Kubernetes operator 里的安全问题，请全部升级。0.2.4 和 0.2.5 的节点、服务端和中继可以互相配合，升级顺序不限。

- **Kubernetes operator。** 不能再发布 `ExternalName` 类型的 Service。之前发布过的，operator 会删掉它的代理。请改为发布选中 Pod 的那个 Service。
- **按域名访问路由目标。** 域名解析出的地址，现在要通过和直接写这个地址一样的检查。内网地址必须有覆盖它的路由；只有出口路由，再加一条端口相同但不包含它的路由，不会放行。
- **macOS 系统服务。** 改为从 `/Library/Latchet` 运行。已经装好的服务，重新运行一次安装命令就会换过去。

## 0.2.4（2026-12-23）

### 新增

- Go SDK 不用 cgo 也能用。
- 一条路由可以写备用路由节点，第一个离线时由备用的接手。
- 新增[连接 AWS VPC](operator/aws-vpc.md) 的 Terraform 模块和教程。

### 修复

- 两个节点同时互相连接时，两边都能连上。
- 中继换了密钥重新上线后，节点能重新连上它。
- C 库：已关闭的流又收到数据时，不会再让整个程序退出。

### 升级说明

0.2.3 和 0.2.4 的节点、服务端和中继可以互相配合，升级顺序不限。

- **Docker Compose 文件有了项目名。** 如果之前用旧文件启动过 `compose-node.yml` 或 `compose-sidecar.yml`，换成新文件会启动一个新节点，用的是空的数据卷。要保留原来的节点，每条命令都加上 `-p docker`（或原来存放文件的目录名）。
- **Kubernetes operator。** Helm 不会更新 CRD。运行 `helm upgrade` 之前，先用新 chart 里的文件执行 `kubectl apply -f crds/connectors.yaml`。
- **Go SDK 需要 Go 1.24**，用 cgo 构建也一样。
- **虚拟网卡启动不了时，`latchet set tun on` 会报错**，节点保留原来的设置。以前会在没有 TUN 模式的情况下继续运行。

## 0.2.3（2026-12-22）

### 修复

- Windows 安装脚本会把 `latchet` 加进 `PATH`。

## 0.2.2（2026-12-21）

### 升级说明

给每个持久化 SDK 节点单独分配一个状态目录。要用守护进程的状态目录启动 SDK 节点，请先停止守护进程。

请检查 `latchet_stream_wait_closed` 的返回值。它现在会报告发送失败，不再误报成功。

## 0.2.0（2026-12-16）

### 从 0.1 升级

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
