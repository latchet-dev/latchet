<!-- source-sha256: 34a491aaa273d43e0a6ce0bf5f4dc2acd7a9026c7fb3150db635119c47217975 -->
# 把打印机、摄像头等设备接入网络

有些机器装不了 Latchet：打印机、录像机、工业控制器。`latchet-gateway` 运行在同一子网的一台 Linux 主机上，给每台机器一个自己的节点，有自己的名字、标签和访问规则。其他节点在任何地方都可以用 `printer-1:9100` 打印，打印机上什么都不用改。

两个办公室都用 `10.0.1.0/24` 也没有关系。别的节点用的是名字，不是网关后面的地址。

要接入整个子网，或者任意端口，用[路由节点](../reference/recipe-router.md)。自己写固件的单片机，见[把单片机接入网络](mcu-gateway.md)。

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

在面板里打开你的网络，进入**加入密钥** > **新建密钥**。**标签**填 `gateway`，再展开**高级：节点有效期与选项**：

| 字段 | 填什么 |
|---|---|
| **允许发子凭证** | 打开 |
| **子凭证可授予的标签** | `device`，这些机器会带上这个标签 |
| **子凭证最长有效期** | 10 分钟 |
| **最多子节点数** | 这台网关最多接多少台机器，上限 256 |
| **子节点离线后保留** | 打开 |

**仅限临时节点**保持关闭。每台机器算组织里的一个节点。

## 3. 启动网关

只有第一次启动需要密钥。

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run
```

网关会一直在前台运行，不会在局域网里为设备打开端口。下面的命令在同一台主机的另一个终端里、用同一个用户运行，那里也要设置 `LATCHET_GATEWAY_STATE_DIR`。

网关不运行时，它的机器都会离线。要开机自动启动，见[开机自动启动](mcu-gateway.md#7-开机自动启动)，去掉其中的 `--listen`。

## 4. 添加机器

先给机器一个固定地址，在机器上设置，或者在路由器的 DHCP 里绑定。然后填上名字、标签和允许别人访问的端口，端口最多 4 个：

```sh
latchet-gateway add printer-1 10.0.1.23 --tag device --publish tcp:9100
latchet-gateway devices
```

地址必须在网关主机所在的子网里。这台机器会出现在面板的**节点**里，详情会写明是哪台网关添加的。

## 5. 允许访问

在面板里打开**访问**，选择**允许访问**：**谁**填要打印的人或节点，**访问谁**填 `printer-1`，**端口**填 `9100`。如果网络里有一条让所有节点互相访问的规则，新机器也适用那条规则。

## 靠什么认出这台机器

这台机器没有密钥，网关只能靠地址认它：

- 局域网里谁占用了这个地址，谁就会收到发给 `printer-1` 的内容。
- 网关和机器之间的流量和现在在局域网里一样。从网关到其他节点这一段由 Latchet 加密。
- 网关保存着这些节点的密钥，也看得到它们的流量，所以要放在你自己管理的主机上。

只有别的节点来访问时，网关才连接这台机器。网关每 10 秒检查一次这个地址是否还在自己的网络里，不在就停止代理，并断开已有的连接。

## 出问题时

`devices` 里的 `ready` 表示网关正在代理这台机器，机器关机时也是 `ready`。这时别的节点连接会报错。

| 代码 | 原因 | 处理办法 |
|---|---|---|
| `address_not_local` | 地址不在这台主机的任何子网里 | 在和机器同一子网的主机上运行网关。 |
| `address_is_this_host` | 这是网关主机自己的地址 | 要发布这台主机上的服务，直接在上面运行 Latchet。 |
| `address_not_allowed` | 这是本机回环、链路本地或组播地址，或者是子网的第一个或最后一个地址 | 填机器自己在局域网里的地址。 |
| `already_added`、`already_approved` | 这个地址或名字已经添加过 | 运行 `devices` 查看。要换地址或端口，用 `change`。 |
| `gateway_not_ready` | 网关还在连接 | 过几秒再试。如果一直这样，看网关的输出。 |
| `name_taken` | 其他节点已经用了这个名字，或者还有访问规则写着已移除的那台机器 | 换一个名字，或者在**访问**页删除那条规则。 |
| `delegation_denied` | 网关的加入密钥不允许添加长期保留的子节点，或者已被撤销 | 按第 2 步新建密钥，移除网关的节点，再用新密钥和空的状态目录启动网关。 |
| `delegation_limit` | 已经达到**最多子节点数** | 移除不再使用的机器。 |

## 修改或移除机器

机器换了地址或端口，用 `change`。它的节点和写了它名字的访问规则都不变。`--publish` 会替换原来的全部端口。连到旧地址或被去掉的端口的连接会断开。

```sh
latchet-gateway change printer-1 --address 10.0.1.24
```

要移除，在面板的**节点**里打开这台机器，选择**移除**，网关随后停止代理。移除网关的节点，会同时移除它添加的所有机器。

新机器不会继承已移除机器的规则。只要还有访问规则写着 `printer-1`，用这个名字添加机器就会报 `name_taken`。先在**访问**页删除写着它的规则，再重新添加。

网关不转发 UDP 和广播，所以电脑不会自动找到打印机，要用名字和端口手动添加。这台机器也不能用自己的节点主动连接你的其他节点；需要时用[给其他机器用的转发](../reference/cli.md#forwards-for-other-machines-on-the-local-network)。

## 自建服务器

用自己的[服务器](server.md)时，用[单片机接入说明](mcu-gateway.md#自建服务器)里的命令创建加入密钥。

在这样的网络里，如果访问规则还写着机器的名字，添加时不会报错，而是改用 `printer-1-2`。要用回原名，先把它从规则里去掉，移除 `printer-1-2`，再重新添加。
