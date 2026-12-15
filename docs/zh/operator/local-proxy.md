<!-- source-sha256: 4e69869a08429637bec0e165f8f31c89e309951907117f1975608386f107b7d2 -->
# 在浏览器、curl 和 git 里使用私有域名

节点会在本机开一个小代理。在用户模式（非 root、非临时节点）下打开后，Latchet 会把系统自动代理配置（PAC）指向 `http://127.0.0.1:7378/latchet/proxy.pac`，浏览器马上就能直接用私有域名访问私网里的服务，看到的是服务自己的证书。不用虚拟网卡，也不改系统 DNS。

私有域名由 Latchet 转发，其他地址由本机直接连，所以代理可以一直开着，不影响别的访问；守护进程停止时，浏览器会回落直连。

```sh
latchet set local-proxy on
```

如果本机已经有自己的系统代理或 PAC，Latchet 不会覆盖，只打印一句话告诉你发生了什么、可以怎么做。关掉代理（`latchet set local-proxy off`）、停止节点或卸载时，会自动还原之前的设置。用 Clash、Surge 这类代理软件的话，可以由你或 coding agent 往规则里加 Latchet（见 [agent 指南](../reference/browser-access.md)）。

## 启动代理

在运行中的节点上，用 `latchet set local-proxy on` 打开。这个设置会保存下来，下次启动仍然有效。设置它会让守护进程在自己的进程内重新启动节点，需要几秒钟，节点身份不变。也可以在启动时用命令行参数、环境变量或配置文件；启动时声明的设置优先于 `latchet set`。默认地址是 `127.0.0.1:7378`。

```sh
latchet set local-proxy on                   # 127.0.0.1:7378（简写：latchet local-proxy on）
latchet set local-proxy 127.0.0.1:9000       # 换一个端口
latchet set local-proxy off                  # 关掉（简写：latchet local-proxy off）
latchet up --local-proxy                     # 127.0.0.1:7378
latchet up --local-proxy=127.0.0.1:9000      # 换一个端口
LATCHET_LOCAL_PROXY=on latchet up            # 同上，用环境变量
```

配置文件（见[声明式配置](node-networking.md)）里写 `local-proxy` 或 `local-proxy 127.0.0.1:9000`，JSON 里写 `"local_proxy": true`。文件里的地址只在守护进程启动时读取，改了之后下次启动才生效。

代理不需要密码，所以只监听回环地址。

**本机上的任何程序都能用这个代理。** 和 TUN 模式一样，本机的程序能访问这个节点能访问的一切。只在你信任的机器上开，并给节点配一份只放行本机所需的策略。

## 命令行程序（可选）

浏览器读系统自动代理配置，而 `curl`、`git`、`npm`、`pip` 等大多数命令行程序读代理环境变量。Latchet 不会改你的 shell 配置文件。需要让当前终端走本机代理时，运行 `latchet local-proxy --env`，里面的地址就是代理实际监听的地址。

```sh
eval "$(latchet local-proxy --env)"
```

想加到 shell 启动文件（`~/.zshrc`、`~/.bashrc`）里，同时避免 Latchet 停止时打开终端报错，可以写成：

```sh
eval "$(latchet local-proxy --env 2>/dev/null || true)"
```

打印出来的有 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`（SOCKS5，域名由代理解析）和 `NO_PROXY=localhost,127.0.0.1`，每个还有一份小写的，因为有的程序只读小写。脚本里要取值，用 `latchet local-proxy --env --json`。

Windows 上打印的是 PowerShell 语句：

```powershell
latchet local-proxy --env | Invoke-Expression
```

放进 PowerShell profile 时同样可以忽略未启动时的报错：

```powershell
if ($lines = latchet local-proxy --env 2>$null) { $lines | Invoke-Expression }
```

试一下，一个私有域名，一个公网地址：

```sh
curl https://wiki.example.com/
curl https://example.org/
git clone https://git.example.org/team/project.git
```

## 浏览器和系统

在用户模式（`--user` / `-User` 安装，或由非 root 普通用户直接启动的非临时节点）下启动 `local-proxy` 时，只要本机没有其他系统代理、PAC 或 WPAD，Latchet 会自动把自动代理 URL 设为 `http://127.0.0.1:7378/latchet/proxy.pac`（或你指定的端口）：

- **Windows 与 Linux（GNOME / KDE）**：只修改当前用户的自动代理设置，不需要管理员权限。
- **macOS**：通过 `networksetup` 为已启用的网络服务设置自动代理 URL（常规 macOS 管理员账户不用 `sudo` 就能设置；受限账户下代理仍正常运行，并打印手动配置说明）。注意 macOS 的网络服务代理是整机配置，生效期间会作用于**本机所有本地用户**。

改写前原设置会先记在 `<状态目录>/system-proxy.json` 里，关闭 `local-proxy`、停止节点或卸载时按原样还原；如果还原失败，备份文件会保留，并打印一行可执行的手动恢复命令。守护进程停止时，浏览器对无法连上的本机代理会回落直连。如果系统里已经有其他代理、PAC 或 WPAD，Latchet 不会覆盖，只打印一行说明。

系统级服务（Linux `systemd`、macOS `launchd`、Windows `SYSTEM` 计划任务）、`root`/`sudo` 运行以及 `--ephemeral` 临时节点**一律不改系统代理设置**，只打印一行带 PAC 地址的手动配置说明。

在无桌面环境的 Linux、其他桌面环境，或自带代理设置的浏览器（如 Firefox）里，也可以手动配置 PAC URL 或手动代理。最省事的手动代理是 HTTP 和 HTTPS 代理都填 `127.0.0.1`，端口填 `7378`；这样公网网站也会经过这个代理，由本机用本机的 DNS 直接连出去。

如果要手动把自动代理配置指向 PAC 脚本（只把私有域名交给代理，其余直连）：

macOS（服务名用 `networksetup -listallnetworkservices` 列出来的）：

```sh
networksetup -setautoproxyurl "Wi-Fi" http://127.0.0.1:7378/latchet/proxy.pac
```

关闭：`networksetup -setautoproxystate "Wi-Fi" off`。

Linux 的 GNOME：

```sh
gsettings set org.gnome.system.proxy mode 'auto'
gsettings set org.gnome.system.proxy autoconfig-url 'http://127.0.0.1:7378/latchet/proxy.pac'
```

关闭：`gsettings set org.gnome.system.proxy mode 'none'`。

Windows（PowerShell）：

```powershell
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL -Value 'http://127.0.0.1:7378/latchet/proxy.pac'
```

关闭：`Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL`。

Firefox 有自己的代理设置：在「设置 → 网络设置」里选「自动代理配置的 URL」，填同一个地址。用浏览器扩展管理代理的话，在扩展里新建一个 PAC 配置，地址也填它。

## 哪些走 Latchet，哪些直连

走 Latchet 的有：

- 你能看到的节点，写短名（`db`）或完整域名（`db.<网络后缀>`）；
- 网络后缀下的其他域名（不是节点的，网络会拒绝）；
- 网络里配的自定义域名（`wiki.example.com`）；
- 你有权使用的路由里的域名和网段。

其余的都由本机直接连，用本机自己的 DNS 和网络，和没设代理时一样。私有域名不会拿去问公网 DNS。

Latchet 代理会直接连公网地址，不经过公司代理。如果公司要求公网流量必须走公司代理，就只把私有域名交给 Latchet，用上面的 PAC 脚本就行。

代理在同一个端口上支持 HTTP（`CONNECT` 和普通请求）和 SOCKS5。HTTPS 只转发字节，TLS 握手在程序和服务之间完成，所以程序看到的是服务自己的证书，域名就是你输入的域名。私有和公网的连接用同样的上限，端口只接受本机的连接。

## 查看这台机器的情况

```sh
latchet local-proxy --json
```

它会打印代理和各个规则文件的地址，以及这台机器的现状：系统代理有没有设、设成了什么，默认路由是不是被别的程序的隧道占了，机器上有哪些代理软件的配置。`latchet doctor` 里的 `local-proxy` 和 `proxy-app` 两项检查给出同样的信息，并告诉你怎么处理。

## 限制

- 只支持 IPv4。
- 只代理 TCP。UDP 应用要用 TUN 模式或 SDK。
- 规则文件里只有域名和网段，没有密钥。
- 规则由代理软件按自己的间隔拉取，所以新加的节点要过一会儿才会出现。

## 参考：规则文件和代理软件

### 端口上的规则文件

运行 `latchet local-proxy` 可以看到各个地址，脚本里用 `latchet local-proxy --json`。规则文件按当前的 network map 生成，新加的节点或域名下次拉取就会出现。

| 路径 | 用途 |
|---|---|
| `/latchet/proxy.pac` | 浏览器和系统用：私有域名走代理，其余直连 |
| `/latchet/rules/clash.yaml` | Clash 和 Mihomo 的 `rule-providers`（`behavior: classical`） |
| `/latchet/rules/sing-box.json` | sing-box 的 `rule_set`（source 格式） |
| `/latchet/rules/surge.list` | Surge 和 Shadowrocket 的规则列表 |
| `/latchet/rules/domains.txt` | 一行一个域名，其他工具可以直接用 |
| `/latchet/providers/clash.yaml` | Clash 和 Mihomo 的 `proxy-providers`，里面只有一个叫 Latchet 的代理 |
| `/latchet/providers/surge.list` | Surge 的 `policy-path`，里面只有一个叫 Latchet 的代理 |
| `/latchet/dns/clash.yaml` | 只有域名，用于 Clash 和 Mihomo 的 DNS 规则 |
| `/latchet/dns/sing-box.json` | 只有域名，用于 sing-box 的 DNS 规则 |
| `/latchet/dns/surge.conf` | Surge 的 `[Host]` 内容 |

只有请求的 `Host` 头是监听地址（`127.0.0.1:7378` 或 `localhost:7378`）时才返回这些文件，所以网页没法借一个指向你本机的域名读到它们。

同一个地址的 UDP 端口也回答这些域名的 DNS。开了 TUN 模式并带 `--dns` 时，回答的是 TUN 模式给这个名字分的本机地址。没开 TUN 时回答 `100.127.255.254`，这个地址没有任何路由，直接按地址连它什么也连不上，私网只能经代理、用私有域名访问。

### 在 Clash、Mihomo、sing-box、Surge 里使用

如果你已经在用这几个软件，就别把系统代理指向 Latchet，系统代理归它们管。给软件配三样东西：Latchet 代理、私有域名的规则，以及一条 DNS 规则，让这些域名不发给公网 DNS。规则由软件自己拉取，按它自己的间隔更新。

#### Clash 和 Mihomo

加到配置里。Clash Verge 的话，加到对应配置的 Merge 文件里：

```yaml
proxy-providers:
  latchet:
    type: http
    url: http://127.0.0.1:7378/latchet/providers/clash.yaml
    path: ./latchet-proxy.yaml
    interval: 3600
rule-providers:
  latchet:
    type: http
    behavior: classical
    format: yaml
    url: http://127.0.0.1:7378/latchet/rules/clash.yaml
    path: ./latchet-rules.yaml
    interval: 300
  latchet-names:
    type: http
    behavior: classical
    format: yaml
    url: http://127.0.0.1:7378/latchet/dns/clash.yaml
    path: ./latchet-names.yaml
    interval: 300
proxy-groups:
  - name: Latchet
    type: select
    use:
      - latchet
rules:
  - PROCESS-NAME,latchet,DIRECT
  - RULE-SET,latchet,Latchet
  # ... 你原有的其他规则放在下面
dns:
  fake-ip-filter:
    - "rule-set:latchet-names"
  nameserver-policy:
    "rule-set:latchet-names": "udp://127.0.0.1:7378"
```

`rules` 里的这两行要放在兜底规则前面。`dns` 里原有的其他项不用动。`fake-ip-filter` 让私有域名不被换成假地址，`nameserver-policy` 让这些域名去问 Latchet，不去问公网 DNS。

#### sing-box

把下面这些字段加进配置，`dns`、`outbounds`、`route` 要和你已有的内容合并。

```json
{
  "dns": {
    "servers": [
      {"type": "udp", "tag": "latchet-dns", "server": "127.0.0.1", "server_port": 7378}
    ],
    "rules": [
      {"rule_set": "latchet-names", "action": "route", "server": "latchet-dns"}
    ]
  },
  "outbounds": [
    {"type": "http", "tag": "latchet", "server": "127.0.0.1", "server_port": 7378}
  ],
  "route": {
    "rule_set": [
      {"type": "remote", "tag": "latchet", "format": "source", "url": "http://127.0.0.1:7378/latchet/rules/sing-box.json", "download_detour": "direct"},
      {"type": "remote", "tag": "latchet-names", "format": "source", "url": "http://127.0.0.1:7378/latchet/dns/sing-box.json", "download_detour": "direct"}
    ],
    "rules": [
      {"process_name": ["latchet"], "outbound": "direct"},
      {"rule_set": "latchet", "outbound": "latchet"}
    ]
  }
}
```

sing-box 没法从 URL 导入出站，所以 `http` 出站要直接写在配置里。两条路由规则要放在所有兜底规则前面。

#### Surge 和 Shadowrocket

```ini
[Proxy Group]
Latchet = select, policy-path=http://127.0.0.1:7378/latchet/providers/surge.list, update-interval=3600

[Rule]
PROCESS-NAME,latchet,DIRECT
RULE-SET,http://127.0.0.1:7378/latchet/rules/surge.list,Latchet
```

DNS 部分，把 `http://127.0.0.1:7378/latchet/dns/surge.conf` 里的内容复制到 `[Host]` 段。

#### 代理软件自己开了 TUN 模式时

代理软件开了自己的 TUN 模式，就会接管所有流量，包括 Latchet 连其他节点用的 UDP。直连路径会因此失败，只剩中继。上面每段配置的第一条规则（`PROCESS-NAME,latchet,DIRECT`，sing-box 里是 `process_name`）让 Latchet 进程绕开代理软件。Windows 上这个进程叫 `latchet.exe`。如果默认路由被别的程序的隧道占了，`latchet doctor` 会提醒你。

如果同时开了 Latchet 自己的 TUN 模式，代理软件的 TUN 路由就不能包含 Latchet 用的本机地址段。`latchet status` 里的 `tun.local_block` 就是它（例如 `100.127.0.0/16`）。上面的规则只列名字和路由网段，不列节点地址，所以不会覆盖这个地址段，要在代理软件里另外排除。
