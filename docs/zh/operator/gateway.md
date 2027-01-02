<!-- source-sha256: 260de20901ce2a5d27c364b01e1933cd5f30d0e056bb515a3e9e572f283e3258 -->
# 把装不了 Latchet 的设备接入网络

`latchet-gateway` 运行在局域网里的一台 Linux 主机上，给每个设备一个自己的节点，有自己的名字、标签和访问规则。其他节点在任何地方都可以用名字访问它。两类设备可以用：

| 设备 | 设备上要改什么 | 网关靠什么认它 |
|---|---|---|
| [打印机、摄像头等机器](#打印机摄像头等机器) | 不用改 | 它在局域网里的地址 |
| 自己写固件的[单片机](#单片机) | 固件要支持一个很小的 TLS 1.3 协议 | 设备自己的密钥 |

一台网关可以同时接这两类，最多 256 个设备。两个办公室都用 `10.0.1.0/24` 也没有关系，别的节点用的是名字，不是网关后面的地址。要接入整个子网，或者任意端口，用[路由节点](../reference/recipe-router.md)。

网关保存着这些设备的节点密钥，也看得到它们的流量，所以要放在你自己管理的主机上。见[威胁模型](../threat-model.md#64-a-compromised-mcu-gateway)。

## 1. 安装网关

在 x64 或 ARM64 的 Linux 主机上下载网关并解压。第三条命令必须输出 `OK`。要连签名一起校验，见[校验发布包](../verify.md)。

```sh
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://get.latchet.dev/latchet-gateway-linux-$arch.tar.gz"
curl -fsSL https://get.latchet.dev/SHA256SUMS | grep "gateway-linux-$arch" | sha256sum -c
sudo tar --no-same-owner -xzf "latchet-gateway-linux-$arch.tar.gz" -C /usr/local/bin
```

以后升级时，再运行一遍这些命令，然后重启网关。

其他架构从[源码仓库](https://github.com/latchet-dev/latchet)构建：`cargo build --release -p latchet-gateway`。

## 2. 创建网关的加入密钥

在面板里打开你的网络，进入**加入密钥** > **新建密钥**。**标签**填 `gateway`，再展开**高级：节点有效期与选项**：

| 字段 | 填什么 |
|---|---|
| **允许发子凭证** | 打开 |
| **子凭证可授予的标签** | `device`，设备会带上这个标签 |
| **子凭证最长有效期** | 10 分钟 |
| **最多子节点数** | 这台网关最多接多少个设备，上限 256 |
| **子节点离线后保留** | 打开 |

**仅限临时节点**保持关闭。每个设备算组织里的一个节点。

## 3. 启动网关

只有第一次启动需要密钥。

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run
```

要接单片机，还要加上[它们连接的地址](#给单片机开端口)。不加时，网关不会在局域网里为设备打开端口。和其他 Latchet 节点一样，网关和每个设备的节点还各用一个 UDP 端口和其他节点连接。

网关会一直在前台运行。下面的命令在同一台主机的另一个终端里、用同一个用户运行，那里也要设置 `LATCHET_GATEWAY_STATE_DIR`。所有命令都可以加 `--json`。

## 4. 开机自动启动

网关不运行时，它的设备都会离线。要交给 systemd 运行，先停掉终端里的网关，再创建 `/etc/systemd/system/latchet-gateway.service`，填上你的用户名：

```ini
[Unit]
Description=Latchet gateway
Wants=network-online.target
After=network-online.target

[Service]
User=YOUR_USER
ExecStart=/usr/local/bin/latchet-gateway --state-dir /var/lib/latchet-gateway run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now latchet-gateway
```

网关之前已经加入过网络，这里不需要加入密钥。为单片机用了 `--listen` 时，把它加在 `run` 后面。

## 打印机、摄像头等机器

### 添加机器

先给机器一个固定地址，在机器上设置，或者在路由器的 DHCP 里绑定。然后填上名字、标签和允许别人访问的端口，端口最多 4 个：

```sh
latchet-gateway add printer-1 10.0.1.23 --tag device --publish tcp:9100
latchet-gateway devices
```

地址必须在网关主机所在的子网里。这台机器会出现在面板的**节点**里，详情会写明是哪台网关添加的。

然后在面板里打开**访问**，选择**允许访问**：**谁**填要打印的人或节点，**访问谁**填 `printer-1`，**端口**填 `9100`。如果网络里有一条让所有节点互相访问的规则，新机器也适用那条规则。

网关不转发 UDP 和广播，所以电脑不会自动找到打印机，要用名字和端口手动添加。

### 让机器访问你的节点

打印机不需要这一步。录像机或控制器可能要把数据发给你的某个节点，用 `--forward` 在网关主机上给它开一个端口，每台机器最多 4 个：

```sh
latchet-gateway add recorder-1 10.0.1.40 --tag device --forward tcp:5432=db:5432
```

1. 在录像机上填网关输出的地址，例如 `10.0.1.10:5432`。
2. 在 `db` 上用 `latchet expose add 5432` 发布这个端口。
3. 允许访问：**谁**填 `recorder-1`，**访问谁**填 `db`，**端口**填 `5432`。
4. 网关主机有防火墙时，放行录像机到这个端口的连接。

节点 `db` 看到的是 `recorder-1`，不是网关。其他机器连这个端口，网关会拒绝。录像机需要有 IPv4 地址。

机器自己也有端口要给别人访问时，`--publish` 和 `--forward` 可以一起写。

### 靠什么认出这台机器

这台机器没有密钥，网关只能靠地址认它：

- 局域网里谁占用了这个地址，谁就会收到发给 `printer-1` 的内容。
- 网关会记住第一台使用转发的机器的网卡，以后别的机器拿到同一个地址也用不了。如果有人连网卡地址也一起复制，就会得到 `recorder-1` 的访问权限，所以只放行它需要的端口。
- 不要添加路由器的地址，否则它后面的所有机器都会得到同样的权限。有的 Wi-Fi 中继会把机器的网卡地址换成自己的，网关也就分不清它后面的机器。
- 网关和机器之间的流量和现在在局域网里一样。从网关到其他节点这一段由 Latchet 加密。

只有别的节点来访问时，网关才连接这台机器；只有机器设置了转发，网关才打开端口。网关每 10 秒检查一次这个地址是否还在自己的网络里，不在就停止代理，并断开已有的连接。

### 修改机器

要换地址、端口或转发，用 `change`。它的节点和写了它名字的访问规则都不变。`--publish` 会替换原来的全部端口，`--no-publish` 去掉所有端口，`--forward` 会替换全部转发，`--no-forward` 去掉所有转发。每台机器至少保留一个端口或转发；不再需要它时用 `forget`。不再适用的连接会断开。

```sh
latchet-gateway change printer-1 --address 10.0.1.24
```

## 单片机

固件要支持 [MCU 网关规格](../spec/mcu-gateway.md)里的协议，可以从 C 语言的示例 [`examples/mcu-device`](https://github.com/latchet-dev/latchet/tree/main/examples/mcu-device) 开始。

### 给单片机开端口

停掉网关，用设备要连接的地址重新启动：

```sh
latchet-gateway run --listen 10.0.1.10:7443
```

`--listen` 要写这台主机的一个具体地址，不能写 `0.0.0.0` 或 `::`。写私有地址时，只有同一子网的机器能连。要允许别的网段，用 `--from`，每个网段写一次，例如 `--from 10.0.2.0/24`。写公网地址时必须带 `--from`。能连上网关的机器都可以尝试 TLS 握手，但只有你批准过的设备能继续。新设备最多只能提出申请，而且只在接受申请期间。

### 把网关公钥写进固件

```sh
latchet-gateway key
```

它会输出网关的公钥（SubjectPublicKeyInfo DER，91 字节，十六进制）和指纹。把公钥写进固件。没有写入公钥的设备会记住它第一次连上的网关；如果两边显示的代码不一致，重置设备。

### 批准设备

开始接受申请，最长 10 分钟，然后给设备通电。

```sh
latchet-gateway claim open --for 5m
latchet-gateway devices
```

核对列表里的代码和设备显示的代码。不一致就不要批准。一致时，给它名字、标签和它提供服务的端口，最多 4 个：

```sh
latchet-gateway approve ABCD-EFGH-JKLM-NPQR --name sensor-1 --tag device --publish tcp:80
latchet-gateway claim close
```

设备现在有了自己的节点，在面板的**节点**里可以看到，详情里写着是哪台网关添加的。

没有访问规则时，设备不能访问别人，别人也不能访问它。例如让 `sensor-1` 访问节点 `api` 的 8000 端口：在面板里打开**访问**，点**允许访问**，**谁**填 `sensor-1`，**访问谁**填 `api`，**端口**填 `8000`。规则写标签 `device` 时，对所有设备生效，包括以后添加的设备。

如果网络里有一条“所有节点可以互相访问”的规则，新设备也会被它放行。先删掉那条规则。

## 出问题时

`devices` 里的 `ready` 表示网关正在代理这个设备。按地址添加的机器关机时也是 `ready`，这时别的节点连接会报错。有转发的机器下面还会显示上一次连接为什么失败。

节点停了的设备显示 `failed` 和错误码。网关会自动重试，除非节点已经从网络里移除或过期。`server_key_changed` 表示服务器地址上应答的一方用了另一把密钥。如果一直这样，要查清原因：网关只连接它认识的那把密钥。

| 代码 | 原因 | 处理办法 |
|---|---|---|
| `gateway_not_ready` | 网关还在连接 | 过几秒再试。如果一直这样，看网关的输出。 |
| `delegation_denied` | 网关的加入密钥不允许添加长期保留的子节点，或者已被撤销 | 按第 2 步新建密钥，移除网关的节点，再用新密钥和空的状态目录启动网关。 |
| `delegation_limit` | 设备数已经到了**最多子节点数** | 移除不再使用的设备。 |
| `name_taken` | 这台网关的另一个设备已经用了这个名字，或者还有访问规则写着已移除的设备 | 换一个名字，或者在**访问**页删除那条规则。 |
| `already_added`、`already_approved` | 这个地址或名字已经添加过 | 运行 `devices` 查看。机器要换地址或端口，用 `change`。 |
| `address_not_local` | 地址不在这台主机的任何子网里 | 在和机器同一子网的主机上运行网关。 |
| `address_is_this_host` | 这是网关主机自己的地址 | 要发布这台主机上的服务，直接在上面运行 Latchet。 |
| `address_not_allowed` | 这是本机回环、链路本地或组播地址，或者是子网的第一个或最后一个地址 | 填机器自己在局域网里的地址。 |
| `policy_denied`、`not_found` | 没有访问规则允许这台机器访问转发的目标，或者没有节点叫这个名字 | 核对名字，再在**访问**页放行。 |
| `machine_changed` | 别的机器占用了这个地址，并且想用它的转发 | 如果是你换了机器，运行 `latchet-gateway change recorder-1 --address 10.0.1.40`。如果不是，查一下是谁占用了地址，网关的输出里有两张网卡的地址。 |
| `machine_unknown` | 网关查不到这台机器的网卡 | 把机器接到网关所在的局域网里，中间不要隔着路由器。 |
| `port_in_use` | 网关主机上的其他程序占用了转发的端口 | 给转发换一个端口。 |
| `listen_failed` | 网关没有权限打开转发的端口 | 换成 1023 以上的端口，或者用 root 运行网关。 |

如果这台网关以外的节点已经用了这个名字，新设备的名字后面会加上数字，例如 `sensor-1-2`，网关会提示。写给 `sensor-1` 的规则对它不生效。

## 移除设备

在面板的**节点**里打开这个设备，点**移除**就可以了，网关随后停止代理，并删除它的密钥。

也可以在网关上运行 `latchet-gateway forget sensor-1`。网关不再接受这个设备，但它的节点还在网络里，要到面板里移除。命令会输出节点密钥的开头（如果知道的话），面板里的**节点 ID** 就是这几个字符，移除前可以核对。

新设备不会继承已移除设备的规则。只要还有访问规则写着 `printer-1`，用这个名字添加设备就会报 `name_taken`。先在**访问**页删除写着它的规则，再重新添加。

不想让网关再添加设备、但保留已有的设备时，在面板的**加入密钥**里打开它的密钥，点**撤销**。

移除网关的节点，会同时移除它的所有设备节点。如果不再信任网关主机，移除网关的节点，不要只移除单个设备。

## 自建服务器

锁定的网络暂时不能使用网关。在你[自己的服务器](server.md)上这样创建加入密钥：

```sh
latchet-server --data /var/lib/latchet admin key create --tags gateway \
    --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 32 --delegable-persistent --yes-delegable
```

创建第一个带 `--delegable-persistent` 的密钥之后，服务端不能再退回 0.2.7，除非用在那之前做的[备份](server.md#backup-and-restore)恢复。

`latchet-server init` 创建的网络自带一条规则，允许所有节点访问所有已发布的端口。添加第一个设备之前先换掉它。把需要的规则写进 `policy.json`，下面这条让 `sensor-1` 访问节点 `api` 的 8000 端口：

```json
{"rules":[{"src":["node:sensor-1"],"dst":["node:api"],"ports":["tcp:8000"]}],"tests":[],"endpoints":[]}
```

第一条命令会输出提案编号，填到第二条里：

```sh
latchet-server --data /var/lib/latchet admin policy propose policy.json
latchet-server --data /var/lib/latchet admin policy apply 1 --yes-i-reviewed 1
```

查看和移除设备的节点：

```sh
latchet-server --data /var/lib/latchet admin node list
latchet-server --data /var/lib/latchet admin node remove sensor-1
```

如果访问规则还写着设备的名字，添加时不会报错，而是加上数字，例如 `printer-1-2`。要用回原名，先把它从规则里去掉，移除 `printer-1-2`，再重新添加。

恢复服务器备份会移除备份之后添加的设备：网关会删除它们的密钥，恢复期间网关没有运行也一样。需要重新添加。
