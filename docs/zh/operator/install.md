<!-- source-sha256: 6aba6fa0957bab58f1abf698fc8c68472a5e910e4e09db02869c39c1f58a526b -->
# 安装 Latchet 节点

把 Linux、macOS、Windows、Docker、Kubernetes 或 Android 节点接入你的网络。CI、容器和没人守着的机器，用[加入密钥](#用加入密钥无人值守安装)代替浏览器确认。

接入网络不会把这台机器暴露出去。其他节点只能访问你发布的端口，而且要有策略规则允许。

<!-- starlight-tabs:platform -->
<!-- starlight-tab:Linux -->

**默认安装（开启 TUN）**：将 `latchet` 安装到 `/usr/local/bin`，配置 systemd 服务，并开启虚拟网卡与私有 DNS。

```sh
curl -fsSL https://get.latchet.dev | sh
```

**不安装虚拟网卡（无 TUN）：**

```sh
# 系统安装时跳过 TUN（使用端口转发）
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# 只给当前用户安装并开启本地 HTTP 代理（无需 root）
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

详见 [Linux 和 macOS 详情](#linux-和-macos)、[选项](#选项) 与 [校验下载包](#校验下载包)。

<!-- /starlight-tab -->
<!-- starlight-tab:macOS -->

**默认安装（开启 TUN）**：将 `latchet` 安装到 `/usr/local/bin`，配置 launchd 服务，并开启虚拟网卡与私有 DNS。

```sh
curl -fsSL https://get.latchet.dev | sh
```

**不安装虚拟网卡（无 TUN）：**

```sh
# 系统安装时跳过 TUN（使用端口转发）
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# 只给当前用户安装并开启本地 HTTP 代理（无需 root）
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

详见 [Linux 和 macOS 详情](#linux-和-macos)、[选项](#选项) 与 [校验下载包](#校验下载包)。

<!-- /starlight-tab -->
<!-- starlight-tab:Windows -->

**默认安装（开启 TUN）**：在 PowerShell 5.1 或更新版本中运行。开启虚拟网卡与私有 DNS。

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

**不安装虚拟网卡（无 TUN）：**

```powershell
# 系统安装时跳过 TUN
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -NoTun

# 当前用户安装并开启本地 HTTP 代理（无需管理员权限）
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -User -LocalProxy
```

详见 [Windows 详情](#windows)、[Windows 选项](#windows-选项) 与 [校验下载包](#校验下载包)。

<!-- /starlight-tab -->
<!-- starlight-tab:Docker -->

首次启动时设置 `LATCHET_JOIN`，运行官方非 root 镜像 `ghcr.io/latchet-dev/latchet:latest`（支持 amd64、arm64、riscv64）：

```sh
docker run -d --name latchet --restart unless-stopped \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN \
    -v latchet-state:/var/lib/latchet \
    ghcr.io/latchet-dev/latchet:latest
```

详见 [Docker 配置](#docker)（Docker Compose 与服务发布），或 [在 Docker 里开启 TUN 模式](#在-docker-里开启-tun-模式)。

<!-- /starlight-tab -->
<!-- starlight-tab:Kubernetes -->

使用官方 OCI Helm Chart 部署，无需 root 权限、虚拟网卡或 `NET_ADMIN`：

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

详见[在 Kubernetes 里运行 Latchet 节点](kubernetes.md)（Helm values、独立清单与路由），或 [Kubernetes operator](kubernetes-operator.md)。

<!-- /starlight-tab -->
<!-- starlight-tab:Android -->

在 Android 10 或更高版本上下载并打开[最新通用 APK](https://get.latchet.dev/android/latchet.apk)。体积更小的单架构 APK 可在 [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases) 获取。

```sh
curl -fSLO https://get.latchet.dev/android/latchet.apk
```

详见 [Latchet Android 版](android.md)（浏览器登录、二维码或加入密钥、私有 DNS 与出口节点）。

<!-- /starlight-tab -->
<!-- /starlight-tabs -->

## Linux 和 macOS

**首次为所有用户安装时默认开启 TUN，会添加一张虚拟网卡。** 不想装网卡，可以选下面一条命令。

```sh
# 用端口转发
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# 只给当前用户安装，开启 HTTP 代理
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

要用默认设置，运行下面的命令。

```sh
curl -fsSL https://get.latchet.dev | sh
```

安装脚本会打印一个链接和一个验证码；有浏览器的话会直接帮你打开链接。在浏览器里确认这台机器可以加入，脚本就会自己装完。自己部署的服务器没有登录页面，请用加入密钥。

安装脚本把 `latchet` 放到 `/usr/local/bin`，状态存在 `/var/lib/latchet`，并注册开机自启服务（Linux 用 systemd，macOS 用 launchd）。用 `sudo` 看状态：

```sh
sudo latchet status
```

安装脚本已经托管了后台服务，装完后不需要再运行 `latchet up`。检测到已有系统安装或 `--user` 安装时，不带 `--state-dir` 运行 `latchet up` 会直接拒绝启动第二个守护进程，而 `latchet status`、`latchet login` 等客户端命令会自动使用对应服务的状态目录（`/var/lib/latchet` 或 `~/.latchet`）；确实需要额外起一个前台守护进程时，请显式传入 `--state-dir <dir>`。

支持 x64 和 ARM64。Linux 还支持 RISC-V 64 位，要求 glibc 2.34 或更新（Ubuntu 22.04、Debian 12 及以后）。没有 systemd 的 Linux 上，守护进程在后台运行，重启机器后不会自己再启动；安装脚本会打印启动它的命令。

RHEL 及其衍生系统的 `sudo` 不在 `/usr/local/bin` 里找命令。在这些系统上，本页写 `sudo latchet` 的地方要写成 `sudo /usr/local/bin/latchet`。

### 选项

| 选项 | 作用 |
| --- | --- |
| `--user` | 不用 root，装到 `~/.local/bin`，状态放在 `~/.latchet`。 |
| `--tun` | 开启 TUN（见[三种接入方式](#三种接入方式)）。需要 root，所以不能和 `--user` 一起用。 |
| `--no-tun` | 首次安装时不开启 TUN。已安装系统服务的机器用 `sudo latchet set tun off` 关闭 TUN。 |
| `--local-proxy` | 开启本机 HTTP 代理（见[三种接入方式](#三种接入方式)）。可以和其他选项一起用。 |
| `--name <node-name>` | 设置节点名。 |
| `--router` | 允许这个节点按策略放行的路由替其他节点转发流量。 |
| `--gateway` | 允许这个节点在 1024 以下的端口提供公网入口。 |
| `--ephemeral` | 节点身份只留在内存里，配合临时加入密钥使用。 |
| `--network <network>` | 在确认页预先选中这个网络。面板里复制的安装命令自带它。 |
| `--version <version>` | 安装指定版本（如 `0.2.7` 或 `v0.2.7`），不装最新版。 |
| `-h`, `--help` | 列出所有选项。 |

用 `--user` 安装时，节点在你登录时启动：Linux 上是 systemd 用户服务，macOS 上是 LaunchAgent。Linux 没有用户级 systemd 的话，节点在后台运行，重启后不会自动再启动。安装脚本不会开启 lingering，所以你最后一个会话结束时，用户服务也会停。安装脚本把 `latchet` 放到 `~/.local/bin`，不会自动改你的 shell 配置文件；如果 `~/.local/bin` 还没在 `PATH` 里，照着安装脚本最后打印的命令执行一次（比如 `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`）再重开终端，或者直接用 `~/.local/bin/latchet` 调用。

`--local-proxy` 配合 `--user` 安装时，Latchet 还会把系统的自动代理（PAC）指向这个代理，浏览器就能直接打开私有域名。Linux GNOME 和 KDE 上只对当前用户生效，macOS 上对整台机器生效。已有系统代理时不会覆盖。系统安装、root 运行和 `--ephemeral` 节点不改系统代理，只打印 PAC 地址。`curl` 和 `git` 要用的话，运行 `eval "$(latchet local-proxy --env)"`。已经装好的节点，运行 `latchet set local-proxy on` 打开它。

## 用加入密钥无人值守安装

在 CI 里，把加入密钥存成机密变量 `LATCHET_JOIN`，然后直接运行安装命令。

手动安装时，在 Bash 或 zsh 里运行下面这行，粘贴密钥后按回车。

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN
```

在常驻服务器上，安装程序从 `LATCHET_JOIN` 读取加入密钥。

```sh
curl -fsSL https://get.latchet.dev | sh
unset LATCHET_JOIN
```

安装临时节点时，用临时加入密钥设置 `LATCHET_JOIN`。

```sh
curl -fsSL https://get.latchet.dev | sh -s -- --user --ephemeral
```

## 再运行一次安装命令

升级时运行 `latchet update`（见[更新](../reference/cli.md#update)）。0.2.7 之前的版本没有这个命令，要去掉 `LATCHET_JOIN`，再运行一次安装命令。两种方式都会保留节点的身份和设置。

退出网络（logout）之后，或者管理员移除节点之后，把新的加入密钥放进 `LATCHET_JOIN`，再运行一次安装脚本就能重新加入。退出网络会清掉保存的设置；在用 systemd 的 Linux 上，如果节点之前开着 TUN，安装脚本会重新打开它。

首次加入失败时，安装脚本会停掉节点，保留已装好的 `latchet`，并打印卸载它的命令。

`--tun`、`--local-proxy`、`--gateway`、`--router` 会打开节点的一项设置，和 `latchet set tun on` 等命令效果一样。重跑时带上其中某一个，只会打开这一项，其他的不受影响。要关掉就用 `latchet set`，例如 `latchet set local-proxy off`；见[设置](../reference/cli.md#settings)。

TUN 和公网入口还需要服务有相应的权限：建网卡要网络管理权限，公网入口要能监听 1024 以下的端口。设置打开时安装脚本会给这个权限；你关掉设置后，下次重跑安装会收回。如果服务没有这个权限，`latchet set tun on` 会失败，节点照常运行。这时改为带 `--tun` 重跑安装。

Windows 上，`-Tun`、`-Router` 和 `-LocalProxy` 打开的是同样的设置。

## 重启后的端口和转发

用 `latchet expose add` 发布的端口、用 `latchet forward add` 开的转发，会存在节点的状态目录里。服务重启（重启机器或升级）后它们自己回来，不用再敲一遍命令。`latchet expose del` 和 `latchet forward del` 会停掉它们并删掉保存的记录。用 `--ephemeral` 安装的节点什么都不保存。用 `LATCHET_EXPOSE`、`LATCHET_FORWARD` 或配置文件声明的端口，每次启动时按声明重新应用；详见[已保存的端口和转发](../reference/cli.md#saved-ports-and-forwards)。

## 三种接入方式

节点可以用三种方式让本机程序访问网络：

- **HTTP 代理**（`--local-proxy`）：不需要 root，不改系统 DNS。浏览器直接打开私有域名，其余流量照旧。`curl`、`git` 可以用 `latchet local-proxy --env` 接入。见[在浏览器、curl 和 git 里使用私有域名](local-proxy.md)。
- **端口转发**：不需要 root，不改系统设置。`latchet forward add 18000 api:8000` 把一个服务转到本机端口。
- **TUN**（`--tun`）：需要 root，Windows 上需要管理员权限。节点会添加网卡、路由和 DNS 设置，所有程序都能直接用节点名访问其他节点，包括 `ping` 和 `ssh`，不读代理设置的程序也一样。支持 Linux、macOS 和 Windows。见 [TUN DNS 集成](node-networking.md#tun-dns-integration)。

用 SDK 的程序不需要以上任何一种。

## Windows

在 PowerShell 5.1 或更新版本中运行。Windows 会弹出一次管理员授权，选「是」，安装会在新窗口里继续，按回车后窗口才关闭。和 Linux 上一样，脚本会打印一个链接和一个验证码，等你在浏览器里确认：

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

在 CI 里，把加入密钥存成机密变量 `LATCHET_JOIN`，然后直接运行安装命令。

手动安装时，在 PowerShell 里运行下面这行，粘贴密钥后按回车。

```powershell
$env:LATCHET_JOIN = [System.Net.NetworkCredential]::new('', (Read-Host 'Join key' -AsSecureString)).Password
```

常驻服务器用上面的安装命令。装好后运行 `Remove-Item Env:LATCHET_JOIN`。升级时运行 `latchet update`。

安装临时节点时，用临时加入密钥设置 `LATCHET_JOIN`。

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -User -Ephemeral
```

安装脚本会把加入密钥写进新建文件夹 `%TEMP%\latchet-<随机串>` 里名为 `key` 的文件，交给管理员窗口。只有你本人和管理员能读。窗口读完立刻删除该文件，安装脚本结束时删除整个文件夹。如果安装脚本中途被强行结束，文件夹可能残留，里面还有密钥。请手动删除；账户有其他人共用的话，再撤销这把密钥。

安装脚本把程序放到 `%ProgramFiles%\Latchet`，把节点身份和设置放到 `%ProgramData%\Latchet\state`，并注册一个开机以 SYSTEM 身份自启的 `Latchet` 计划任务。状态目录只有 SYSTEM 和管理员能打开。从 0.2.6 或更早版本升级时，状态会从 `%ProgramFiles%\Latchet\state` 自动搬过来。用 `-User` 安装时，两者都在 `%LOCALAPPDATA%\Latchet`。

运行安装脚本的那个 Windows 账户，在普通 PowerShell 里就能用所有 `latchet` 命令，例如 `latchet status`、`latchet expose`、`latchet logout`。这台电脑上的其他账户要用管理员身份打开 PowerShell。有几件事总要管理员 PowerShell：`latchet login`、`latchet uninstall`、在节点停止时改设置，以及 `latchet down` 之后重新启动节点（或者重启电脑）。

安装脚本把这个账户记在 `%ProgramData%\Latchet\state\operator.sid`，这个文件夹只有管理员能改。要换成另一个账户，用那个账户再运行一次安装脚本。`latchet uninstall` 会删掉这条记录。

除非指定 `-Ephemeral`，安装脚本会把安装目录加入 `PATH`。

### Windows 选项

| 选项 | 作用 |
| --- | --- |
| `-User` | 不要管理员权限，装到 `%LOCALAPPDATA%\Latchet`。 |
| `-Ephemeral` | 启动只留在内存里的临时节点。 |
| `-Name <node-name>` | 设置节点名。 |
| `-Router` | 允许这个节点按策略放行的路由替其他节点转发流量。 |
| `-Network <network>` | 在确认页预先选中这个网络。 |
| `-LocalProxy` | 开启本机 HTTP 代理。 |
| `-Tun` | 开启 TUN，所有程序都能直接用节点名访问其他节点，例如 `ping <node-name>`。需要管理员权限，所以装到整台电脑，不能和 `-User`、`-Ephemeral` 一起用。 |
| `-NoTun` | 首次安装时不开启 TUN。之后要关闭 TUN，运行 `latchet set tun off`。 |
| `-Version <version>` | 安装指定版本（如 `0.2.7` 或 `v0.2.7`），不装最新版。未指定时回退读取环境变量 `LATCHET_VERSION`。 |

`-LocalProxy` 配合 `-User`（且不带 `-Ephemeral`）安装、本机又没有其他系统代理时，Latchet 会设置当前用户的自动代理 URL（PAC）。浏览器直接可用，不需要管理员权限。系统安装（SYSTEM 身份）和 `-Ephemeral` 节点不改代理设置，只打印 PAC 地址。要让当前 PowerShell 里的 `curl` 或 `git` 也走代理，运行 `latchet local-proxy --env | Invoke-Expression`。

在管理员授权提示里选「否」，就什么都不装。想不装网卡，改用 `-User -LocalProxy`。

首次为所有用户安装时默认开启 TUN。开启 TUN 时，安装脚本还会从 `www.wintun.net` 下载 WireGuard 项目的网卡驱动 Wintun，核对 SHA-256 校验和与 WireGuard LLC 的签名，再把 `wintun.dll` 放到 `latchet.exe` 旁边。见 [Windows](node-networking.md#windows)。

## Docker

### 选哪种做法

按谁要访问谁来选对应写法：

- **把容器里的服务提供给其他节点**：在同一个 Docker 网络里旁挂一个 Latchet 容器（或用 `network_mode: service:latchet` 做 sidecar），用 `LATCHET_EXPOSE` 声明要发布的端口；不需要 TUN 或额外权限（保持 `cap_drop: [ALL]`）。
- **让某个容器访问其他节点**：把应用容器通过 `network_mode: service:latchet` 挂到 Latchet sidecar 上，访问固定端口用 `LATCHET_FORWARD` 转到 `127.0.0.1`，需要通过共享 TUN 网卡与 DNS 访问其他节点就给 sidecar 开 `--tun --dns=resolv-conf`（加 `--user 0`、`/dev/net/tun`、`NET_ADMIN`、`LATCHET_STATE_DIR=/var/lib/latchet-tun`，见[只给其他容器使用](#只给其他容器使用network_mode-servicelatchet)）。
- **用 Docker 让整台宿主机访问私网**：给 Latchet 容器配 `network_mode: host` 并开启 `--tun`（加 `--user 0`、`/dev/net/tun`、`NET_ADMIN`、`LATCHET_STATE_DIR=/var/lib/latchet-tun`，并挂载 `/etc/hosts` 或配合 `/etc/resolv.conf` 与 `--dns=resolv-conf`，见[宿主机全局访问私网](#宿主机全局访问私网network_mode-host)）。
- **两者都要**：在同一个 Latchet 容器里同时配置 `LATCHET_EXPOSE` 和 `LATCHET_FORWARD`（或 `--tun`）。

用官方镜像 `ghcr.io/latchet-dev/latchet:latest`，首次启动时设置 `LATCHET_JOIN`。镜像有 amd64、arm64、riscv64 三种架构，默认以非 root 用户 `latchet`（uid `10001`）运行，环境变量 `LATCHET_STATE_DIR` 默认指向 `/var/lib/latchet`（属主 `10001:10001`）。把命名卷挂到 `/var/lib/latchet` 就能在重建容器时保留节点身份；如果改用宿主机目录挂载或自定义 `--state-dir`，请先对该目录执行 `chown 10001:10001`。

发布的服务、本地转发和路由开关，用环境变量（`LATCHET_EXPOSE`、`LATCHET_FORWARD`、`LATCHET_ROUTER`）或挂载的配置文件（`LATCHET_CONFIG`）声明。要用容器名连到另一个容器（例子里的 `app`），先把两者放进同一个 Docker 网络：

~~~sh
docker network create web
docker network connect web app
docker run -d --name latchet --restart unless-stopped --network web \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN \
    -e LATCHET_NAME=web \
    -e LATCHET_EXPOSE='8080 --target app:80' \
    -v latchet-state:/var/lib/latchet \
    ghcr.io/latchet-dev/latchet:latest
~~~

在 Docker Compose 里，可以把 Latchet 当 sidecar，和应用容器共用网络命名空间（`network_mode: service:latchet`）：

~~~yaml
services:
  latchet:
    image: ghcr.io/latchet-dev/latchet:latest
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    environment:
      LATCHET_JOIN: "${LATCHET_JOIN:-}"
      LATCHET_NAME: web-sidecar
      LATCHET_EXPOSE: "8080 --target 127.0.0.1:80"
    volumes:
      - latchet-state:/var/lib/latchet
    restart: unless-stopped

  app:
    image: nginx:1.30.7-alpine
    network_mode: service:latchet
    depends_on:
      latchet:
        condition: service_healthy
    restart: unless-stopped

volumes:
  latchet-state:
~~~

### 在 Docker 里开启 TUN 模式

Docker 里的 TUN 模式需要 Linux 宿主机提供 `/dev/net/tun`。官方镜像默认以非 root 用户 `latchet`（uid 10001）运行，此时单独加 `--cap-add NET_ADMIN` 不会拿到有效 capability。为了把权限收窄到最低，需要同时传 `--user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true` 并把状态目录设为 `LATCHET_STATE_DIR=/var/lib/latchet-tun`（镜像里该目录属主为 root，所以 uid 0 仅保留 `CAP_NET_ADMIN` 一项权限，不需要 `CAP_DAC_OVERRIDE` 或 `CAP_NET_RAW`）。不开 TUN 的默认用法（`compose-node.yml`、`compose-sidecar.yml`）仍保持非 root 和 `cap_drop: [ALL]` 不变。

#### 宿主机全局访问私网（`network_mode: host`）

让 TUN 网卡直接建在 Linux 宿主机的网络命名空间里，宿主机上所有程序都能按节点名访问私网，效果等同于直接在宿主机安装 CLI。**注意**：这种模式会修改宿主机路由表（添加 `latchet0` 以及本机地址块和放行路由目标的路由），并编辑宿主机的 `/etc/hosts`（若挂载了 `/etc/resolv.conf` 且传了 `--dns=resolv-conf`，也会改写宿主机 `/etc/resolv.conf`）。

挂载 `/etc/hosts:/etc/hosts` 在所有 Linux 宿主机上都可用（包括使用 `systemd-resolved` 的系统），能解析节点名和精确自定义名。如果宿主机的 `/etc/resolv.conf` 是普通文件（不是 `systemd-resolved` 管理的符号链接），可以再挂载 `/etc/resolv.conf:/etc/resolv.conf` 并加上 `--dns=resolv-conf`，获得完整 DNS 解析（搜索域、通配符和路由域名）：

~~~sh
docker run -d --name latchet-tun --restart unless-stopped \
    --network host \
    --user 0 --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true \
    --device /dev/net/tun \
    -e LATCHET_JOIN \
    -e LATCHET_STATE_DIR=/var/lib/latchet-tun \
    -v latchet-tun-state:/var/lib/latchet-tun \
    -v /etc/hosts:/etc/hosts \
    ghcr.io/latchet-dev/latchet:latest \
    up --tun
# 宿主机 /etc/resolv.conf 为普通文件（非 systemd-resolved 符号链接）时，
# 可额外加上 `-v /etc/resolv.conf:/etc/resolv.conf` 并把启动参数改为 `up --tun --dns=resolv-conf`。
~~~

Docker Compose 写法：

~~~yaml
services:
  latchet:
    image: ghcr.io/latchet-dev/latchet:latest
    network_mode: host
    user: "0"
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    security_opt: [no-new-privileges:true]
    devices: ["/dev/net/tun"]
    command: ["up", "--tun"]
    environment:
      LATCHET_STATE_DIR: /var/lib/latchet-tun
      LATCHET_JOIN: "${LATCHET_JOIN:-}"
    volumes:
      - latchet-tun-state:/var/lib/latchet-tun
      - /etc/hosts:/etc/hosts
      # 宿主机 /etc/resolv.conf 为普通文件（非 systemd-resolved）时可取消注释：
      # - /etc/resolv.conf:/etc/resolv.conf
      # 并将 command 改为：["up", "--tun", "--dns=resolv-conf"]
    restart: unless-stopped

volumes:
  latchet-tun-state:
~~~

#### 只给其他容器使用（`network_mode: service:latchet`）

TUN 网卡、路由和 DNS 都只留在 `latchet` 容器自己的网络命名空间里，不改动宿主机的路由表和 DNS。应用容器通过 `--network container:latchet-tun` 或 `network_mode: service:latchet` 接入，共用 `latchet0`、`/etc/hosts` 和 `/etc/resolv.conf`：

~~~sh
docker run -d --name latchet-tun --restart unless-stopped \
    --user 0 --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true \
    --device /dev/net/tun \
    -e LATCHET_JOIN \
    -e LATCHET_STATE_DIR=/var/lib/latchet-tun \
    -v latchet-tun-state:/var/lib/latchet-tun \
    ghcr.io/latchet-dev/latchet:latest \
    up --tun --dns=resolv-conf

# 共用 latchet-tun 网络命名空间的容器可以直接用节点名访问私网服务：
docker run --rm --network container:latchet-tun \
    curlimages/curl:latest http://db.latchet.internal:8080/
~~~

Docker Compose 写法：

~~~yaml
services:
  latchet:
    image: ghcr.io/latchet-dev/latchet:latest
    user: "0"
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    security_opt: [no-new-privileges:true]
    devices: ["/dev/net/tun"]
    command: ["up", "--tun", "--dns=resolv-conf"]
    environment:
      LATCHET_STATE_DIR: /var/lib/latchet-tun
      LATCHET_JOIN: "${LATCHET_JOIN:-}"
    volumes:
      - latchet-tun-state:/var/lib/latchet-tun
    restart: unless-stopped

  app:
    image: your-app:latest
    network_mode: service:latchet
    depends_on:
      latchet:
        condition: service_healthy
    restart: unless-stopped

volumes:
  latchet-tun-state:
~~~

Docker 重启容器时会重建它的网络命名空间，所以重启 `latchet` 之后也要把挂在 `service:latchet` 上的应用容器一起重启（例如 `docker compose restart latchet && docker compose restart app`）。

## Kubernetes

见[在 Kubernetes 里运行 Latchet 节点](kubernetes.md)。

## Android

下载[最新 Android APK](https://get.latchet.dev/android/latchet.apk)，在 [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases) 获取单架构安装包，详见 [Latchet Android 版](android.md)。

## 只装命令行工具

只要 `latchet` 这个程序，不要后台服务，也不走浏览器登录（例如接入你自己的服务器），就自己下载压缩包：

~~~sh
curl -fsSLO https://get.latchet.dev/<version>/latchet-linux-amd64.tar.gz
tar -xzf latchet-linux-amd64.tar.gz latchet
sudo install -m 755 latchet /usr/local/bin/latchet
~~~

压缩包按 `latchet-<系统>-<架构>.tar.gz` 命名：系统是 `linux` 或 `darwin`，架构是 `amd64`、`arm64`，Linux 另有 `riscv64`。Alpine 用带 `-musl` 的包。解压前怎么核对，见[校验发布包](../verify.md)。

## 校验下载包

安装脚本解压前会校验 SHA-256。Windows 的 `System32\OpenSSH` 或 `PATH` 里有 `ssh-keygen`（OpenSSH 8.2 或更新）的话，还会用内置的发布公钥验 `SHA256SUMS.sig`。

没有 `ssh-keygen`，或者已装的读不了内置的发布公钥（Windows 10 自带 OpenSSH 8.1，近期的累积更新会换掉它），安装脚本会明说，并只校验 SHA-256。用哪种校验只取决于本机工具，与下载的签名文件无关。校验了签名但验不过，就会中止安装。手动校验见[校验发布包](../verify.md)。

## 卸载

运行 `latchet uninstall`：

```sh
# Linux 或 macOS 上的系统安装（已经是 root 就省掉 sudo）
sudo latchet uninstall

# 用户安装（--user）
latchet uninstall
```

Windows 上，系统安装在管理员 PowerShell 里运行 `latchet uninstall`，`-User` 安装在普通 PowerShell 里运行。

`latchet uninstall` 会自动识别本机是系统安装还是用户安装（也可以用 `--user` 或 `--system` 显式指定）。它会停掉并移除后台自启服务（systemd unit、launchd daemon / LaunchAgent 或 Windows 计划任务）、断开节点、恢复被 Latchet 改过的系统代理、清理 TUN 留下的 DNS 和路由改动，再删除 `latchet` 程序本身。需要 root 或管理员权限而当前没有时，命令会直接说明怎么用 `sudo` 或提权 PowerShell 重跑，不会自行提权。

状态目录（节点身份和设置）默认保留，命令会用一句话告诉你保留在哪里。加上 `--purge` 才会退出网络（logout）并一并删除状态目录和安装配置（例如 `/etc/latchet`）：

```sh
sudo latchet uninstall --purge
```

脚本或 CI 里可以加上 `--yes` 跳过确认提示（`--json` 输出结构化结果）：

```sh
latchet uninstall --purge --yes --json
```

### 删除内容与保留内容

* **默认会删**：`latchet` 二进制和后台自启服务（systemd unit 及 drop-in、launchd plist、或 Windows 计划任务和启动脚本）。同时恢复被改过的系统代理并清理 TUN 残留的 DNS/路由改动。符号链接和非 Latchet 安装的文件一律不动。
* **默认保留（仅 `--purge` 删除）**：状态目录（`/var/lib/latchet`、`~/.latchet`、`%ProgramData%\Latchet\state` 或 `%LOCALAPPDATA%\Latchet\state`）和 `/etc/latchet`。
* **始终不动**：应用代码和数据、其他服务、非 Latchet 文件，以及服务器上的节点记录（在 <https://app.latchet.dev> 面板的 **Nodes** 标签页删除；自建服务端用 `latchet-server --data /var/lib/latchet admin node remove <node-name>` 删除）。

### 手动卸载（兜底）

如果 `latchet` 程序已损坏或缺失，跑不了 `latchet uninstall`，可以按以下方式手动清理：

* **Linux（系统安装）**：运行 `sudo systemctl disable --now latchet.service 2>/dev/null || true`，删掉 `/etc/systemd/system/latchet.service`、`/etc/systemd/system/latchet.service.d`、`/usr/local/bin/latchet`，需要彻底清理时再删 `/var/lib/latchet` 和 `/etc/latchet`，最后运行 `sudo systemctl daemon-reload`。
* **Linux（`--user`）**：运行 `systemctl --user disable --now latchet.service 2>/dev/null || true`，删掉 `~/.config/systemd/user/latchet.service`、`~/.local/bin/latchet`，需要彻底清理时再删 `~/.latchet`。
* **macOS（系统安装）**：运行 `sudo launchctl bootout system/com.latchet.daemon 2>/dev/null || true`，删掉 `/Library/LaunchDaemons/com.latchet.daemon.plist`、`/Library/Latchet`、`/usr/local/bin/latchet`，需要彻底清理时再删 `/var/lib/latchet`、`/etc/latchet` 和 `/var/log/latchet.log`。
* **macOS（`--user`）**：运行 `launchctl bootout "gui/$(id -u)/com.latchet.agent" 2>/dev/null || true`，删掉 `~/Library/LaunchAgents/com.latchet.agent.plist`、`~/.local/bin/latchet`，需要彻底清理时再删 `~/.latchet`。
* **Windows（系统安装，管理员 PowerShell）**：运行 `Stop-ScheduledTask -TaskName Latchet -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName Latchet -Confirm:$false -ErrorAction SilentlyContinue`，停掉运行中的 `latchet` 进程，清理备注匹配 `latchet*: managed rule*` 的 NRPT 规则和 `%SystemRoot%\System32\drivers\etc\hosts` 里的 `# latchet*: managed host names` 标记块，再删掉 `%ProgramFiles%\Latchet`；要连节点身份一起清除，再删掉 `%ProgramData%\Latchet`。
* **Windows（`-User`）**：停掉运行中的 `%LOCALAPPDATA%\Latchet\latchet.exe` 进程，如浏览器自动代理仍指向 `http://127.0.0.1:7378/latchet/proxy.pac` 则将其恢复，再删掉 `%LOCALAPPDATA%\Latchet`（若要保留节点身份则留下其中的 `state` 子目录）。
