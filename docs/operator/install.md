# Install a Latchet node

Connect a Linux, macOS, or Windows host (x64 or ARM64; Linux also RISC-V 64-bit)
to your network. Run the same command again to upgrade; the node keeps its
identity and settings (see
[Running the installer again](#running-the-installer-again)).

With the hosted service at `https://app.latchet.dev` you sign in from the
browser and need no key. For CI, containers, Kubernetes, bulk rollouts and
machines nobody sits at, use a join key instead (see
[Unattended installs with a join key](#unattended-installs-with-a-join-key)).

## Linux and macOS

```sh
curl -fsSL https://get.latchet.dev | sh
```

The installer prints a link and a code, and opens the link when the
session has a browser. Confirm in the browser that this machine may join, and
the installer carries on by itself. This runs `latchet login`; see
[Command line reference](../reference/cli.md#daemon). A self-hosted server has
no sign-in page: pass its join key as shown below.

The installer puts `latchet` in `/usr/local/bin`, stores state in
`/var/lib/latchet`, and starts the service at boot (systemd on Linux, launchd
on macOS). Check status with `root` or `sudo`:

```sh
sudo latchet status
```

Without systemd on Linux, the daemon runs in the background.

On RISC-V (riscv64) Linux the installer needs glibc 2.34 or newer, which
means Ubuntu 22.04, Debian 12 and anything newer.

Pass `--user` to install without root under `~/.local/bin`, with state in
`~/.latchet`. The node starts when you log in: a systemd user service on Linux,
a LaunchAgent on macOS. If Linux has no user systemd, the node runs in the
background and does not start again after a reboot. The installer does not turn
on lingering, so a user service stops when your last session ends.

Pass `--tun` to turn on TUN (see [Userspace or TUN](#userspace-or-tun)). TUN
needs root, so `--tun` always installs system-wide and cannot be combined with
`--user`.

Pass `--local-proxy` to also turn on the local HTTP proxy (see
[Userspace or TUN](#userspace-or-tun)). The service starts with it, and it
combines with every other option, `--user` and `--ephemeral` included. With
`--user` (a non-root, non-ephemeral node), Latchet automatically points the
automatic proxy setting (PAC) at it (per-user on Linux GNOME/KDE; machine-wide
on macOS) so browsers open private DNS names directly; an existing proxy is left
unchanged. System installs, root runs, and `--ephemeral` nodes do not change
system proxy settings and print the PAC URL instead. Command line tools like
`curl` and `git` can optionally use `eval "$(latchet local-proxy --env)"`. A
node installed without the option can turn it on later with `latchet set local-proxy on`.

Use `--name NAME` to set the node name, `--router` to let this node forward traffic for routes the policy allows,
`--gateway` when serving public ingress on ports below 1024, or `--ephemeral`
with an ephemeral join key to keep the identity in memory.
When you sign in with the browser, `--kind server` records the node as a server
in your account instead of a computer. `--network ID` selects that network on
the confirmation page, so you only confirm; the panel's install command
carries it.

## Unattended installs with a join key

A join key lets a machine join without anyone at a browser. Pass it as the
argument, or set `LATCHET_JOIN` and omit the argument to keep the key out of
shell arguments and history:

```sh
curl -fsSL https://get.latchet.dev | sh -s -- 'JOIN_KEY'
```

```sh
export LATCHET_JOIN='JOIN_KEY'   # in practice, read from your secret store
curl -fsSL https://get.latchet.dev | sh -s -- --user --ephemeral
```

## Running the installer again

Run the same command again to upgrade. The node keeps its identity and its
settings.

`--tun`, `--local-proxy`, `--gateway` and `--router` turn on a setting of the
node, saved in its state directory, the same as `latchet set tun on` and the
others. Turn one off with `latchet set`, for example `latchet set local-proxy off`;
see [Settings](../reference/cli.md#settings). Passing one of them to a re-run
turns that one on and leaves the rest alone.

TUN and the gateway also need a permission of the service: the network
administration capability for the device, and the right to listen on ports below
1024. The installer grants it while the setting is on, and takes it away on the
next run after `latchet set` turned the setting off. `latchet set tun on` on a node whose
service lacks the permission fails, says so, and the node keeps running as it
was; run the installer again with `--tun` instead.

On Windows, `-Tun`, `-Router` and `-LocalProxy` turn on the same settings.

## Ports and forwards after a restart

A port published with `latchet expose add` and a forward started with
`latchet forward add` are saved in the node's state directory. When the service
restarts, after a reboot or an upgrade, they come back without running the
command again. `latchet expose del` and `latchet forward del` stop them and
delete the saved entry. A node installed with `--ephemeral` saves nothing. Ports
declared with `LATCHET_EXPOSE`, `LATCHET_FORWARD` or a config file are applied
from the declaration at every start instead; see
[Saved ports and forwards](../reference/cli.md#saved-ports-and-forwards).

## Userspace or TUN

A node gives the programs on its machine access to the network in one of three ways:

- **HTTP proxy** (`--local-proxy`): no root and no change to system DNS. In user mode (non-root, non-ephemeral), Latchet sets the system automatic proxy URL (PAC) when no other proxy is in use (per-user on Windows and Linux GNOME/KDE; machine-wide on macOS), so browsers open private DNS names directly while all other traffic goes out directly; system services, root runs, and `--ephemeral` nodes leave system proxy settings unchanged and print the PAC URL instead. Command line tools like `curl` and `git` can opt in with `latchet local-proxy --env`. See [Use private DNS names from a browser, curl and git](local-proxy.md).
- **Port forwarding**: no root and no change to system settings. `latchet forward add 18000 api:8000` makes one service available on a local port.
- **TUN** (`--tun`): needs root, or Administrator on Windows. The node adds a network device, routes and DNS, so every program reaches other nodes by name, `ping` and `ssh` included, also programs that ignore proxy settings. Linux, macOS and Windows. See [TUN DNS integration](node-networking.md#tun-dns-integration).

Programs that use the SDK need none of these.

## Windows

In PowerShell 5.1 or later; add `-Name NAME` to set the node name. Windows
shows one administrator prompt; choose Yes, and the installer continues in a
new window that stays open until you press Enter. Without a key the installer
prints a link and a code, as on Linux, and waits until you confirm in the
browser:

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

For an unattended install, pass a join key:

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -Key 'JOIN_KEY'
```

When the installer has to ask Windows for administrator rights, it hands a join
key to the administrator window through a file named `key` in a new folder
`%TEMP%\latchet-<random>`, readable only by you and by administrators. The
window deletes the file as soon as it has read it, and the folder is removed
when the installer ends. If the installer is killed in between, that folder can
stay behind with the key in it; delete it, and revoke the key if others share
the account.

The installer places files under `%ProgramFiles%\Latchet` and registers a
`Latchet` scheduled task running as SYSTEM at boot. Run `latchet status`,
`latchet expose`, `latchet ping`, or `latchet logout` from an elevated
PowerShell.

Pass `-User` to install under `%LOCALAPPDATA%\Latchet` without Administrator
rights, or `-Ephemeral` for a temporary in-memory node. When signing in with
the browser, pass `-Kind server` to record the node as a server instead of a
computer, and `-Network ID` to preselect that network on the confirmation page.
In CI, set `LATCHET_JOIN` and omit `-Key`.

Pass `-LocalProxy` to also turn on the local HTTP proxy. With `-User` (and
without `-Ephemeral`), Latchet sets the current user's automatic proxy URL (PAC)
when no other system proxy is active, so browsers open private DNS names
directly without Administrator rights. System installs (running as SYSTEM) and
`-Ephemeral` nodes do not change user proxy settings and print the PAC URL
instead. To also point a PowerShell session at it for `curl` or `git`, run
`latchet local-proxy --env | Invoke-Expression`.

Pass `-Tun` to turn on TUN, so every program reaches other nodes by name, for
example `ping NAME`. TUN needs Administrator rights, so `-Tun` installs for the
whole computer and cannot be combined with `-User` or `-Ephemeral`. If you
choose No at the prompt, nothing is installed; run the installer with
`-User -LocalProxy` to use Latchet without a network adapter. The installer also downloads Wintun, the
network adapter driver of the WireGuard project, from `www.wintun.net`, checks
its SHA-256 checksum and its WireGuard LLC signature, and puts `wintun.dll` next
to `latchet.exe`. See [Windows](node-networking.md#windows).

## Docker

Set `LATCHET_JOIN` on first start using the official image
`ghcr.io/latchet-dev/latchet:latest` (or pin a release tag such as `0.2.0`). The
image is built for amd64, arm64 and riscv64. Keep the
`/var/lib/latchet` volume across container replacements to preserve node
identity.

Declare exposed services, local forwards, and router consent through environment
variables (`LATCHET_EXPOSE`, `LATCHET_FORWARD`, `LATCHET_ROUTER`) or a mounted
config file (`LATCHET_CONFIG`):

~~~sh
docker run -d --name latchet --restart unless-stopped \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN \
    -e LATCHET_NAME=web \
    -e LATCHET_EXPOSE='8080 --target app:80' \
    -v latchet-state:/var/lib/latchet \
    ghcr.io/latchet-dev/latchet:latest
~~~

With Docker Compose, run Latchet as a sidecar sharing its network namespace
(`network_mode: service:latchet`):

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

For TUN mode, pass `/dev/net/tun`, `NET_ADMIN`, and `--tun`:

~~~sh
docker run -d --name latchet-tun --restart unless-stopped -e LATCHET_JOIN \
    --user 0 --device /dev/net/tun --cap-add NET_ADMIN \
    -v latchet-tun-state:/var/lib/latchet ghcr.io/latchet-dev/latchet:latest \
    up --state-dir /var/lib/latchet --tun
~~~

## Kubernetes

See [Run a Latchet node in Kubernetes](kubernetes.md).

## Verify the download

The installer verifies SHA-256 before unpacking. If `ssh-keygen` (OpenSSH 8.2
or newer) is in `System32\OpenSSH` on Windows or on `PATH`, it also verifies
`SHA256SUMS.sig` with the embedded release keys. Without it, or when the
installed `ssh-keygen` cannot read the embedded release keys (Windows 10 ships
OpenSSH 8.1 until a recent cumulative update replaces it), the installer says so
and checks SHA-256 only. That choice depends on the tool and the embedded keys,
never on the downloaded signature. When `ssh-keygen` can read the keys, any
signature that does not verify stops the install. For manual checks, see
[Verify a release](../verify.md).

## Uninstall

Stops the node, removes its service, and deletes the binary and local state.

### Linux

System install (omit `sudo` if already root):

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

User install (`--user`):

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

System install:

```sh
sudo launchctl bootout system/com.latchet.daemon 2>/dev/null || true
sudo latchet logout --state-dir /var/lib/latchet 2>/dev/null || true
sudo rm -rf /Library/LaunchDaemons/com.latchet.daemon.plist
sudo rm -rf /usr/local/bin/latchet /var/lib/latchet /etc/latchet
```

User install (`--user`):

```sh
launchctl bootout "gui/$(id -u)/com.latchet.agent" 2>/dev/null || true
"$HOME/.local/bin/latchet" logout --state-dir "$HOME/.latchet" 2>/dev/null || true
"$HOME/.local/bin/latchet" local-proxy --restore-system-proxy --state-dir "$HOME/.latchet" 2>/dev/null || true
rm -rf "$HOME/Library/LaunchAgents/com.latchet.agent.plist"
rm -rf "$HOME/.local/bin/latchet" "$HOME/.latchet"
```

### Windows

System install (in an elevated PowerShell):

```powershell
$exe = "$env:ProgramFiles\Latchet\latchet.exe"
if (Test-Path $exe) {
    & $exe logout --state-dir "$env:ProgramFiles\Latchet\state" 2>$null
}
Stop-ScheduledTask -TaskName Latchet -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName Latchet -Confirm:$false -ErrorAction SilentlyContinue
Get-Process -Name latchet -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
# TUN mode leaves a DNS rule and a block in the hosts file if the daemon was
# killed; remove them if they are still there.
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

User install (`-User`):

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

### What is deleted and what is kept

* **Deleted:** the `latchet` binary, systemd unit / launchd plist / LaunchAgent /
  Windows scheduled task, the DNS rule and the hosts file block that Windows TUN mode
  leaves behind, local state directory (`node.key`, `state.json`, daemon
  socket, logs), and `/etc/latchet`.
* **Kept:** application code and data, other services, and the node record on
  the control plane (remove it on the **Nodes** tab of the panel at
  <https://app.latchet.dev>, or on a self-hosted server with
  `latchet-server admin node remove NAME`).
