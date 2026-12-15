<!-- source-sha256: bbc9b8115da8811107241a8f79e8bc9fad47f559156af1e8aee22504d1ba699a -->
# 安装 Latchet 节点

把 Linux、macOS 或 Windows 主机（x64 或 ARM64；Linux 还支持 RISC-V 64 位）接入你的网络。再运行一次同样的命令就是升级，节点身份和设置都不变（见[再运行一次安装命令](#再运行一次安装命令)）。

用托管服务 `https://app.latchet.dev` 的话，在浏览器里登录确认就行，不需要密钥。CI、容器、Kubernetes、批量部署和没人守着的机器，才用加入密钥（见[用加入密钥无人值守安装](#用加入密钥无人值守安装)）。

## Linux 和 macOS

```sh
curl -fsSL https://get.latchet.dev | sh
```

安装脚本会打印一个链接和一个验证码；会话里有浏览器的话，它会直接帮你打开链接。在浏览器里确认这台机器可以加入，脚本就会自己接着装完。这一步跑的是 `latchet login`，见 [CLI 参考](../reference/cli.md#daemon)。自己部署的服务器没有登录页面，要按下面的写法传加入密钥。

安装脚本把 `latchet` 放到 `/usr/local/bin`，状态存在 `/var/lib/latchet`，并注册开机自启服务（Linux 用 systemd，macOS 用 launchd）。用 `root` 或 `sudo` 看状态：

```sh
sudo latchet status
```

没有 systemd 的 Linux 主机上，守护进程在后台运行。

RISC-V（riscv64）Linux 上，安装脚本要求 glibc 2.34 或更新，也就是 Ubuntu 22.04、Debian 12 及以后的版本。

加 `--user` 可以不用 root，装到 `~/.local/bin`，状态放在 `~/.latchet`。节点在你登录时启动：Linux 上是 systemd 用户服务，macOS 上是 LaunchAgent。Linux 没有用户级 systemd 的话，节点在后台运行，重启后不会自动再启动。安装脚本不会开启 lingering，所以你最后一个会话结束时，用户服务也会停。

加 `--tun` 开启 TUN（见[用户态还是 TUN](#用户态还是-tun)）。TUN 需要 root，所以 `--tun` 一律装成系统级服务，不能和 `--user` 一起用。

加 `--local-proxy` 会同时打开本机的 HTTP 代理（见[用户态还是 TUN](#用户态还是-tun)）。它能和其他选项一起用，包括 `--user` 和 `--ephemeral`。在用户模式（`--user` 且非临时节点）下，只要没有其他系统代理，Latchet 会自动设置自动代理（PAC，Linux GNOME/KDE 为当前用户，macOS 为整机网络服务），浏览器装完就能直接打开私有域名；已有系统代理时不会覆盖。系统安装、root 运行和 `--ephemeral` 临时节点不改系统代理设置，只打印 PAC 地址说明。命令行工具如 `curl`、`git` 可选运行 `eval "$(latchet local-proxy --env)"`。已经装好的节点，运行 `latchet set local-proxy on` 打开它。

`--name NAME` 设置节点名；`--router` 允许这个节点替其他节点转发流量（子网或出口路由，策略允许的才转发）；`--gateway` 用来在 1024 以下的端口提供公网入口；`--ephemeral` 配合临时加入密钥使用，节点身份只留在内存里。
用浏览器登录时，加 `--kind server` 会把这个节点在账号里记为服务器（默认记为电脑）。`--network ID` 会在确认页预先选中对应网络；从面板复制的安装命令会自带这个参数。

## 用加入密钥无人值守安装

加入密钥让机器不用人在浏览器前也能加入。可以把密钥作为参数传进去，也可以设置 `LATCHET_JOIN` 环境变量、命令行里不写密钥，这样密钥不会留在 shell 参数和历史记录里：

```sh
curl -fsSL https://get.latchet.dev | sh -s -- 'JOIN_KEY'
```

```sh
export LATCHET_JOIN='JOIN_KEY'   # 实际使用时从你的密钥管理里读出来
curl -fsSL https://get.latchet.dev | sh -s -- --user --ephemeral
```

## 再运行一次安装命令

再运行一次同样的命令就是升级，节点的身份和设置都保持原样。

`--tun`、`--local-proxy`、`--gateway`、`--router` 的作用是打开节点的一项设置，设置存在状态目录里，和 `latchet set tun on` 等命令效果一样。要关掉就用 `latchet set`，例如 `latchet set local-proxy off`；见[设置](../reference/cli.md#settings)。重跑时带上其中某一个，只会打开这一项，其他的不受影响。

TUN 和公网入口还需要服务有相应的权限：建网卡要网络管理权限，公网入口要能监听 1024 以下的端口。设置打开时安装脚本会给这个权限；用 `latchet set` 关掉之后，下次重跑安装就会收回。服务没有这个权限时运行 `latchet set tun on` 会失败并说明原因，节点照常运行；这时改为带 `--tun` 重跑安装。

Windows 上，`-Tun`、`-Router` 和 `-LocalProxy` 打开的是同样的设置。

## 重启后的端口和转发

用 `latchet expose add` 发布的端口、用 `latchet forward add` 开的转发，会存在节点的状态目录里。服务重启（重启机器或升级）后它们自己回来，不用再敲一遍命令。`latchet expose del` 和 `latchet forward del` 会停掉它们并删掉保存的记录。用 `--ephemeral` 安装的节点什么都不保存。用 `LATCHET_EXPOSE`、`LATCHET_FORWARD` 或配置文件声明的端口，每次启动时按声明重新应用；详见[已保存的端口和转发](../reference/cli.md#saved-ports-and-forwards)。

## 用户态还是 TUN

节点可以用三种方式让本机程序访问网络：

- **HTTP 代理**（`--local-proxy`）：不需要 root，不改系统 DNS。在用户模式（非 root、非临时节点）且没有其他代理时，会自动设置系统自动代理 URL（PAC；Windows 与 Linux GNOME/KDE 仅影响当前用户，macOS 对整机所有本地用户生效），浏览器直接打开私有域名，其余流量照常直连；系统服务、root 运行和 `--ephemeral` 节点不改系统代理设置，只输出手动 PAC 地址。`curl`、`git` 等命令行工具可选用 `latchet local-proxy --env`。见[在浏览器、curl 和 git 里使用私有域名](local-proxy.md)。
- **端口转发**：不需要 root，不改系统设置。`latchet forward add 18000 api:8000` 把一个服务转到本机端口。
- **TUN**（`--tun`）：需要 root，Windows 上需要管理员权限。节点会添加网卡、路由和 DNS 设置，所有程序都能直接用节点名访问其他节点，包括 `ping` 和 `ssh`，不读代理设置的程序也一样。支持 Linux、macOS 和 Windows。见 [TUN DNS 集成](node-networking.md#tun-dns-integration)。

用 SDK 的程序不需要以上任何一种。

## Windows

在 PowerShell（5.1 及以上）中运行；用 `-Name NAME` 设置节点名。Windows 会弹出一次管理员授权，选「是」，安装会在新窗口里继续，按回车后窗口才关闭。不带密钥的话，和 Linux 上一样，脚本会打印一个链接和一个验证码，等你在浏览器里确认：

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

无人值守安装时传加入密钥：

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -Key 'JOIN_KEY'
```

安装脚本需要向 Windows 申请管理员权限时，会把加入密钥放在新建文件夹 `%TEMP%\latchet-<随机串>` 里一个名为 `key` 的文件中，交给管理员窗口；只有你本人和管理员能读。窗口读完立刻删除该文件，安装脚本结束时整个文件夹也会删除。如果安装脚本在中途被强行结束，这个文件夹可能残留，里面还有密钥；请手动删除，账户有其他人共用的话，再撤销这把密钥。

安装脚本把文件放到 `%ProgramFiles%\Latchet`，并注册一个开机以 SYSTEM 身份自启的 `Latchet` 计划任务。`latchet status`、`latchet expose`、`latchet ping`、`latchet logout` 都要在管理员 PowerShell 里运行。

加 `-User` 可以不要管理员权限，装到 `%LOCALAPPDATA%\Latchet`；加 `-Ephemeral` 启动只留在内存里的临时节点。用浏览器登录时，加 `-Kind server` 会把这个节点记为服务器（默认记为电脑），加 `-Network ID` 会在确认页预先选中对应网络。CI 里设置 `LATCHET_JOIN` 环境变量，不用传 `-Key`。

加 `-LocalProxy` 会同时打开本机的 HTTP 代理。配合 `-User`（且不带 `-Ephemeral`）安装且本机没有其他系统代理时，Latchet 会自动设置当前用户的自动代理 URL（PAC），不需要管理员权限，浏览器直接可用；系统安装（SYSTEM 计划任务）和 `-Ephemeral` 临时节点不改用户代理设置，只打印 PAC 地址说明。要让当前 PowerShell 里的 `curl` 或 `git` 也走代理，可选运行 `latchet local-proxy --env | Invoke-Expression`。

加 `-Tun` 开启 TUN，所有程序都能直接用节点名访问其他节点，例如 `ping NAME`。TUN 需要管理员权限，所以 `-Tun` 安装到整台电脑，不能和 `-User`、`-Ephemeral` 一起用。授权时选「否」就什么都不装；想不装网卡，改用 `-User -LocalProxy`。安装脚本还会从 `www.wintun.net` 下载 WireGuard 项目的网卡驱动 Wintun，核对 SHA-256 校验和与 WireGuard LLC 的签名，再把 `wintun.dll` 放到 `latchet.exe` 旁边。见 [Windows](node-networking.md#windows)。

## Docker

用官方镜像 `ghcr.io/latchet-dev/latchet:latest`（或固定到某个发布标签，比如 `0.2.0`），首次启动时设置 `LATCHET_JOIN`。镜像有 amd64、arm64、riscv64 三种架构。重建容器时保留 `/var/lib/latchet` 数据卷，节点身份才不会变。

发布的服务、本地转发和路由开关，用环境变量（`LATCHET_EXPOSE`、`LATCHET_FORWARD`、`LATCHET_ROUTER`）或挂载的配置文件（`LATCHET_CONFIG`）声明：

~~~sh
docker run -d --name latchet --restart unless-stopped \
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
~~~

要用 TUN 模式，需要传入 `/dev/net/tun`、`NET_ADMIN` 和 `--tun`：

~~~sh
docker run -d --name latchet-tun --restart unless-stopped -e LATCHET_JOIN \
    --user 0 --device /dev/net/tun --cap-add NET_ADMIN \
    -v latchet-tun-state:/var/lib/latchet ghcr.io/latchet-dev/latchet:latest \
    up --state-dir /var/lib/latchet --tun
~~~

## Kubernetes

见[在 Kubernetes 里运行节点](kubernetes.md)（英文）。

## 校验下载包

安装脚本解压前会校验 SHA-256。Windows 的 `System32\OpenSSH` 或 `PATH` 里有 `ssh-keygen`（OpenSSH 8.2 或更新）的话，还会用内置的发布公钥验 `SHA256SUMS.sig`；没有，或者已装的 `ssh-keygen` 读不了内置的发布公钥（Windows 10 自带的 OpenSSH 是 8.1，近期的累积更新会换成 9.5），安装脚本会明说，只校验 SHA-256。这个判断只取决于本机工具和内置公钥，与下载的签名文件无关。`ssh-keygen` 读得了公钥时，签名验不过就会中止安装。手动校验见[校验发布包](../verify.md)。

## 卸载

停止节点，移除自启服务，删除二进制和本地状态目录。

### Linux

系统安装（已经是 root 就省掉 `sudo`）：

```sh
sudo latchet logout --state-dir /var/lib/latchet 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
    sudo systemctl disable --now latchet.service 2>/dev/null || true
fi
sudo rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d
sudo rm -rf /usr/local/bin/latchet /var/lib/latchet /etc/latchet
if command -v systemctl >/dev/null 2>&1; then
    sudo systemctl daemon-reload 2>/dev/null || true
fi
```

用户安装（`--user`）：

```sh
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now latchet.service 2>/dev/null || true
fi
"$HOME/.local/bin/latchet" logout --state-dir "$HOME/.latchet" 2>/dev/null || true
"$HOME/.local/bin/latchet" local-proxy --restore-system-proxy --state-dir "$HOME/.latchet" 2>/dev/null || true
rm -rf "$HOME/.config/systemd/user/latchet.service"
rm -rf "$HOME/.local/bin/latchet" "$HOME/.latchet"
```

### macOS

系统安装：

```sh
sudo launchctl bootout system/com.latchet.daemon 2>/dev/null || true
sudo latchet logout --state-dir /var/lib/latchet 2>/dev/null || true
sudo rm -rf /Library/LaunchDaemons/com.latchet.daemon.plist
sudo rm -rf /usr/local/bin/latchet /var/lib/latchet /etc/latchet
```

用户安装（`--user`）：

```sh
launchctl bootout "gui/$(id -u)/com.latchet.agent" 2>/dev/null || true
"$HOME/.local/bin/latchet" logout --state-dir "$HOME/.latchet" 2>/dev/null || true
"$HOME/.local/bin/latchet" local-proxy --restore-system-proxy --state-dir "$HOME/.latchet" 2>/dev/null || true
rm -rf "$HOME/Library/LaunchAgents/com.latchet.agent.plist"
rm -rf "$HOME/.local/bin/latchet" "$HOME/.latchet"
```

### Windows

系统安装（在提权的 PowerShell 里）：

```powershell
$exe = "$env:ProgramFiles\Latchet\latchet.exe"
if (Test-Path $exe) {
    & $exe logout --state-dir "$env:ProgramFiles\Latchet\state" 2>$null
}
Stop-ScheduledTask -TaskName Latchet -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName Latchet -Confirm:$false -ErrorAction SilentlyContinue
Get-Process -Name latchet -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
# 守护进程被强杀时，TUN 模式会留下一条 DNS 规则和 hosts 文件里的一段内容；
# 还在的话在这里清掉。
Get-DnsClientNrptRule | Where-Object Comment -like 'latchet*: managed rule*' | Remove-DnsClientNrptRule -Force
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$skip = $false
$lines = @(Get-Content -LiteralPath $hosts | ForEach-Object {
    if ($_.Trim() -like '# latchet*: managed host names below, do not edit') { $skip = $true }
    if (-not $skip) { $_ }
    if ($_.Trim() -like '# latchet*: end of managed host names') { $skip = $false }
})
[IO.File]::WriteAllLines($hosts, [string[]]$lines)
Remove-Item -LiteralPath "$env:ProgramFiles\Latchet" -Recurse -Force -ErrorAction SilentlyContinue
```

用户安装（`-User`）：

```powershell
$exe = "$env:LOCALAPPDATA\Latchet\latchet.exe"
if (Test-Path $exe) {
    & $exe logout --state-dir "$env:LOCALAPPDATA\Latchet\state" 2>$null
}
Get-Process -Name latchet -ErrorAction SilentlyContinue |
    Where-Object Path -EQ $exe |
    Stop-Process -Force -ErrorAction SilentlyContinue
if (Test-Path $exe) {
    & $exe local-proxy --restore-system-proxy --state-dir "$env:LOCALAPPDATA\Latchet\state" 2>$null
}
Remove-Item -LiteralPath "$env:LOCALAPPDATA\Latchet" -Recurse -Force -ErrorAction SilentlyContinue
```

### 删除内容与保留内容

* **会删**：`latchet` 二进制；systemd unit、launchd plist、LaunchAgent、Windows 计划任务；Windows TUN 模式留下的 DNS 规则和 hosts 文件里的标记块；本地状态目录（`node.key`、`state.json`、守护进程 socket、日志）；`/etc/latchet`。
* **不动**：应用代码和数据、其他服务，以及控制面上的节点记录（在 <https://app.latchet.dev> 面板的 **Nodes** 标签页删除；自建服务端用 `latchet-server admin node remove NAME` 删除）。
