<!-- source-sha256: cef408c0f97e6252099268a95e8b31a70db2c5e40f117dbbb1800697e7728dfa -->
# 把单片机接入网络

单片机跑不了 Latchet 节点。`latchet-gateway` 运行在同一局域网的一台 Linux 主机上，给每个设备一个自己的节点，有自己的名字、标签、发布的端口和访问规则。设备和网关之间用一个很小的 TLS 1.3 协议通信，见 [MCU 网关规格](../spec/mcu-gateway.md)。固件要支持这个协议，可以从 C 语言的示例 [`examples/mcu-device`](https://github.com/latchet-dev/latchet/tree/main/examples/mcu-device) 开始。

网关保存着每个设备的节点密钥，也看得到它们的流量，所以要放在你自己管理的主机上。见[威胁模型](../threat-model.md#64-a-compromised-mcu-gateway)。

## 1. 安装网关

在 x64 或 ARM64 的 Linux 主机上下载网关并解压。第三条命令必须输出 `OK`。要连签名一起校验，见[校验发布包](../verify.md)。

```sh
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://get.latchet.dev/latchet-gateway-linux-$arch.tar.gz"
curl -fsSL https://get.latchet.dev/SHA256SUMS | grep "gateway-linux-$arch" | sha256sum -c
sudo tar -xzf "latchet-gateway-linux-$arch.tar.gz" -C /usr/local/bin
```

以后升级时，再运行一遍这些命令，然后重启网关。

其他架构从[源码仓库](https://github.com/latchet-dev/latchet)构建：`cargo build --release -p latchet-gateway`。

## 2. 创建网关的加入密钥

在面板里打开你的网络，进入**加入密钥** > **新建密钥**。**标签**填 `mcu-gateway`，再展开**高级：节点有效期与选项**：

| 字段 | 填什么 |
|---|---|
| **允许发子凭证** | 打开 |
| **子凭证可授予的标签** | `device`，设备会带上这个标签 |
| **子凭证最长有效期** | 10 分钟 |
| **最多子节点数** | 这台网关最多接多少个设备，上限 256 |
| **子节点离线后保留** | 打开 |

**仅限临时节点**保持关闭。每个设备算组织里的一个节点。

## 3. 启动网关

在网关主机上，把密钥放进 `LATCHET_JOIN`，用设备要连接的地址启动网关。只有第一次启动需要密钥。

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run --listen 10.0.1.10:7443
```

`--listen` 是网关给设备开的唯一端口，要写这台主机的一个具体地址，不能写 `0.0.0.0` 或 `::`。写私有地址时，只有同一子网的机器能连。要允许别的网段，用 `--from`，每个网段写一次，例如 `--from 10.0.2.0/24`。写公网地址时必须带 `--from`。能连上网关的机器都可以尝试 TLS 握手，但只有你批准过的设备能继续。新设备最多只能提出申请，而且只在接受申请期间。和其他 Latchet 节点一样，网关和每个设备的节点还各用一个 UDP 端口和其他节点连接。

网关会一直在前台运行。下面的命令在同一台主机的另一个终端里、用同一个用户运行，那里也要设置 `LATCHET_GATEWAY_STATE_DIR`。

## 4. 把网关公钥写进固件

```sh
latchet-gateway key
```

它会输出网关的公钥（SubjectPublicKeyInfo DER，91 字节，十六进制）和指纹。把公钥写进固件。没有写入公钥的设备会记住它第一次连上的网关；如果两边显示的代码不一致，重置设备。

## 5. 批准设备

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

## 6. 允许访问

没有访问规则时，设备不能访问别人，别人也不能访问它。例如让 `sensor-1` 访问节点 `api` 的 8000 端口：在面板里打开**访问**，点**允许访问**，**谁**填 `sensor-1`，**访问谁**填 `api`，**端口**填 `8000`。规则写标签 `device` 时，对所有设备生效，包括以后批准的设备。

如果网络里有一条“所有节点可以互相访问”的规则，新设备也会被它放行。先删掉那条规则。

## 7. 开机自动启动

网关不运行时，它的设备都会离线。要交给 systemd 运行，先停掉终端里的网关，再创建 `/etc/systemd/system/latchet-gateway.service`，填上你的用户名和地址：

```ini
[Unit]
Description=Latchet gateway
Wants=network-online.target
After=network-online.target

[Service]
User=YOUR_USER
ExecStart=/usr/local/bin/latchet-gateway --state-dir /var/lib/latchet-gateway run --listen 10.0.1.10:7443
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now latchet-gateway
```

网关之前已经加入过网络，这里不需要加入密钥。

## 出问题时

`devices` 里，节点正常运行的设备显示 `ready`；节点停了的显示 `failed` 和错误码；网关自己的节点没有运行时也会写明。网关会自动重试，除非节点已经从网络里移除或过期。`server_key_changed` 表示服务器地址上应答的一方用了另一把密钥。如果一直这样，要查清原因：网关只连接它认识的那把密钥。

| 批准时的错误码 | 原因 | 处理 |
|---|---|---|
| `delegation_denied` | 网关的加入密钥不允许长期保留的子节点，或者已经撤销 | 按第 2 步新建密钥，移除网关的节点，再用新密钥和空的状态目录启动网关。 |
| `delegation_limit` | 设备数已经到了**最多子节点数** | 移除不再使用的设备。 |
| `name_taken` | 这台网关的另一个设备已经用了这个名字 | 换一个名字。 |

如果别的节点已经用了这个名字，或者还有访问规则写着它，设备的名字后面会加上数字，例如 `sensor-1-2`，`approve` 会提示。写给 `sensor-1` 的规则对它不生效。

## 移除设备

在面板的**节点**里打开这个设备，点**移除**就可以了，网关随后会删除它的密钥。

也可以在网关上运行 `latchet-gateway forget sensor-1`。网关不再接受这个设备，但它的节点还在网络里，要到面板里移除。命令会输出节点密钥的开头（如果知道的话），面板里的**节点 ID** 就是这几个字符，移除前可以核对。

不想让网关再添加设备、但保留已有的设备时，在面板的**加入密钥**里打开它的密钥，点**撤销**。

移除网关的节点，会同时移除它的所有设备节点。如果不再信任网关主机，移除网关的节点，不要只移除单个设备。

所有命令都可以加 `--json`。

## 自建服务器

锁定的网络暂时不能使用网关。在你[自己的服务器](server.md)上这样创建加入密钥：

```sh
latchet-server --data /var/lib/latchet admin key create --tags mcu-gateway \
    --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 32 --delegable-persistent --yes-delegable
```

创建第一个带 `--delegable-persistent` 的密钥之后，服务端不能再退回 0.2.7，除非用在那之前做的[备份](server.md#backup-and-restore)恢复。

`latchet-server init` 创建的网络自带一条规则，允许所有节点访问所有已发布的端口。批准第一个设备之前先换掉它。把需要的规则写进 `policy.json`，下面这条让 `sensor-1` 访问节点 `api` 的 8000 端口：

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

恢复服务器备份会移除备份之后批准的设备：网关会删除它们的密钥，恢复期间网关没有运行也一样。需要重新批准。
