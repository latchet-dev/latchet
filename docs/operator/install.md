# Install a Latchet node

Connect a Linux, macOS, Windows, Docker, Kubernetes, or Android node to your
network. For CI, containers and machines nobody sits at, use a
[join key](#unattended-installs-with-a-join-key) instead of the browser.

Joining does not open the machine to the network. Other nodes reach only the
ports you publish, and only when a policy rule allows it.

<!-- starlight-tabs:platform -->
<!-- starlight-tab:Linux -->

**Default install (TUN enabled):** installs `latchet` to `/usr/local/bin`, sets up the systemd service, and enables the virtual network adapter and private DNS.

```sh
curl -fsSL https://get.latchet.dev | sh
```

**Without a virtual network adapter (no-TUN):**

```sh
# Skip TUN on system install (use port forwarding)
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# Install for your user only with local HTTP proxy (no root)
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

See [Linux and macOS details](#linux-and-macos), [Options](#options), and [Verify the download](#verify-the-download).

<!-- /starlight-tab -->
<!-- starlight-tab:macOS -->

**Default install (TUN enabled):** installs `latchet` to `/usr/local/bin`, sets up the launchd service, and enables the virtual network adapter and private DNS.

```sh
curl -fsSL https://get.latchet.dev | sh
```

**Without a virtual network adapter (no-TUN):**

```sh
# Skip TUN on system install (use port forwarding)
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# Install for your user only with local HTTP proxy (no root)
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

See [Linux and macOS details](#linux-and-macos), [Options](#options), and [Verify the download](#verify-the-download).

<!-- /starlight-tab -->
<!-- starlight-tab:Windows -->

**Default install (TUN enabled):** run in PowerShell 5.1 or later. Enables the virtual network adapter and private DNS.

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

**Without a virtual network adapter (no-TUN):**

```powershell
# Skip TUN on system install
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -NoTun

# User install with local HTTP proxy (no Administrator)
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -User -LocalProxy
```

See [Windows details](#windows), [Windows options](#windows-options), and [Verify the download](#verify-the-download).

<!-- /starlight-tab -->
<!-- starlight-tab:Docker -->

Run the official non-root image `ghcr.io/latchet-dev/latchet:latest` with `LATCHET_JOIN` set on first start (amd64, arm64, riscv64):

```sh
docker run -d --name latchet --restart unless-stopped \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN \
    -v latchet-state:/var/lib/latchet \
    ghcr.io/latchet-dev/latchet:latest
```

See [Docker setup](#docker) for Docker Compose and service publishing, or [TUN mode in Docker](#tun-mode-in-docker) for Linux TUN containers.

<!-- /starlight-tab -->
<!-- starlight-tab:Kubernetes -->

Install the official OCI Helm chart without root privileges, a virtual network device, or `NET_ADMIN`:

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

See [Run a Latchet node in Kubernetes](kubernetes.md) for Helm values, the standalone manifest, and routing, or the [Kubernetes operator](kubernetes-operator.md).

<!-- /starlight-tab -->
<!-- starlight-tab:Android -->

On Android 10 or later, download and open the [latest universal APK](https://get.latchet.dev/android/latchet.apk). Smaller single-processor APKs are available on [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases).

```sh
curl -fSLO https://get.latchet.dev/android/latchet.apk
```

See [Latchet for Android](android.md) for browser sign-in, QR code or join key setup, private DNS, and exit nodes.

<!-- /starlight-tab -->
<!-- /starlight-tabs -->

## Linux and macOS

**A fresh system install enables TUN and adds a virtual network
adapter.** To skip the adapter, choose one of these commands.

```sh
# Use port forwarding
curl -fsSL https://get.latchet.dev | sh -s -- --no-tun

# Install for your user only and enable the HTTP proxy
curl -fsSL https://get.latchet.dev | sh -s -- --user --local-proxy
```

For the default settings, run this command.

```sh
curl -fsSL https://get.latchet.dev | sh
```

The installer prints a link and a code, and opens the link if there is a
browser. Confirm in the browser that this machine may join. The installer then
finishes by itself. A self-hosted server has no sign-in page; use a join key.

The installer puts `latchet` in `/usr/local/bin`, keeps state in
`/var/lib/latchet`, and starts the service at boot (systemd on Linux, launchd
on macOS). Check it with `sudo`:

```sh
sudo latchet status
```

Because the installer manages the background service, you do not run
`latchet up` afterwards. When `--state-dir` is omitted, `latchet up` refuses to
start a second daemon alongside an existing system or `--user` install, while
client commands such as `latchet status` and `latchet login` automatically
target that installed service's state directory (`/var/lib/latchet` or
`~/.latchet`). Pass `--state-dir <dir>` explicitly if you want a separate
foreground daemon.

It supports x64 and ARM64. On Linux it also supports RISC-V 64-bit, which needs
glibc 2.34 or newer (Ubuntu 22.04, Debian 12 or newer). Without systemd, the
daemon runs in the background and does not start again after a reboot; the
installer prints the command that starts it.

RHEL and related systems leave `/usr/local/bin` out of the `sudo` search path.
There, write `sudo /usr/local/bin/latchet` where this page says `sudo latchet`.

### Options

| Option | What it does |
| --- | --- |
| `--user` | Install without root, in `~/.local/bin`, with state in `~/.latchet`. |
| `--tun` | Turn on TUN (see [Three ways to connect](#three-ways-to-connect)). Needs root, so it cannot be combined with `--user`. |
| `--no-tun` | Skip TUN on first install. To turn it off on an existing system service, run `sudo latchet set tun off`. |
| `--local-proxy` | Turn on the local HTTP proxy (see [Three ways to connect](#three-ways-to-connect)). Works with every other option. |
| `--name <node-name>` | Set the node name. |
| `--router` | Let this node forward traffic for the routes your policy allows. |
| `--gateway` | Let this node serve public ingress on ports below 1024. |
| `--ephemeral` | Keep the node identity in memory only. Use it with an ephemeral join key. |
| `--network <network>` | Preselect the network on the confirmation page. The panel's install command includes it. |
| `--version <version>` | Install that release, such as `0.2.7` or `v0.2.7`, instead of the latest. |
| `-h`, `--help` | List the options. |

With `--user`, the node starts when you log in: a systemd user service on
Linux, a LaunchAgent on macOS. If Linux has no user systemd, the node runs in
the background and does not start again after a reboot. A user service stops
when your last session ends, because the installer does not turn on lingering.
The installer puts `latchet` in `~/.local/bin` and does not edit your shell
profile; if `~/.local/bin` is not already on `PATH`, run the command the
installer prints (for example
`echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile`) and open a new
terminal, or call `~/.local/bin/latchet` directly.

With `--local-proxy`, a node installed with `--user` also points the system's
automatic proxy setting (PAC) at the proxy, so browsers open private DNS names
directly. It does this per user on Linux GNOME and KDE, and for the whole
machine on macOS. An existing proxy is left unchanged. System installs, root
runs and `--ephemeral` nodes leave system proxy settings alone and print the
PAC URL instead. For `curl` and `git`, run
`eval "$(latchet local-proxy --env)"`. On a node installed without the option,
run `latchet set local-proxy on`.

## Unattended installs with a join key

In CI, store the join key as the secret variable `LATCHET_JOIN` and run the installer directly.

For a manual install, run this in Bash or zsh, paste the key and press Enter.

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN
```

On a persistent server, the installer reads the join key from `LATCHET_JOIN`.

```sh
curl -fsSL https://get.latchet.dev | sh
unset LATCHET_JOIN
```

For a temporary node, set `LATCHET_JOIN` to an ephemeral join key.

```sh
curl -fsSL https://get.latchet.dev | sh -s -- --user --ephemeral
```

## Running the installer again

To upgrade, run `latchet update` ([Update](../reference/cli.md#update)). Releases
before 0.2.7 do not have this command: run the installer again without
`LATCHET_JOIN`. The node keeps its identity and settings either way.

After a logout, or after an administrator removed the node, run the installer
with a new join key in `LATCHET_JOIN` to join again. A logout forgets the saved
settings; on Linux with systemd the installer still turns TUN back on if the
node used it.

If a first join fails, the installer stops the node, leaves `latchet` installed
and prints the command that removes it.

`--tun`, `--local-proxy`, `--gateway` and `--router` turn on a node setting,
the same as `latchet set tun on` and the others. Passing one to a re-run turns
that one on and leaves the rest alone. Turn one off with `latchet set`, for
example `latchet set local-proxy off`; see
[Settings](../reference/cli.md#settings).

TUN and the gateway also need a permission of the service: network
administration for the device, and the right to listen on ports below 1024.
The installer grants it while the setting is on, and takes it away on the next
run after you turn the setting off. If `latchet set tun on` fails because the
service lacks the permission, the node keeps running as it was. Run the
installer again with `--tun` instead.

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

## Three ways to connect

A node gives the programs on its machine access to the network in one of three ways:

- **HTTP proxy** (`--local-proxy`): no root and no change to system DNS. Browsers open private DNS names directly, and other traffic goes out as before. `curl` and `git` can opt in with `latchet local-proxy --env`. See [Use private DNS names from a browser, curl and git](local-proxy.md).
- **Port forwarding**: no root and no change to system settings. `latchet forward add 18000 api:8000` makes one service available on a local port.
- **TUN** (`--tun`): needs root, or Administrator on Windows. The node adds a network device, routes and DNS, so every program reaches other nodes by name, `ping` and `ssh` included, also programs that ignore proxy settings. Linux, macOS and Windows. See [TUN DNS integration](node-networking.md#tun-dns-integration).

Programs that use the SDK need none of these.

## Windows

Run this in PowerShell 5.1 or later. Windows shows one administrator prompt;
choose Yes, and the installer continues in a new window that stays open until
you press Enter. As on Linux, the installer prints a link and a code and waits
until you confirm in the browser:

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

In CI, store the join key as the secret variable `LATCHET_JOIN` and run the installer directly.

For a manual install, run this in PowerShell, paste the key and press Enter.

```powershell
$env:LATCHET_JOIN = [System.Net.NetworkCredential]::new('', (Read-Host 'Join key' -AsSecureString)).Password
```

On a persistent server, run the installation command above. Then run
`Remove-Item Env:LATCHET_JOIN`. To upgrade, run `latchet update`.

For a temporary node, set `LATCHET_JOIN` to an ephemeral join key.

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows))) -User -Ephemeral
```

To hand a join key to the administrator window, the installer writes it to a
file named `key` in a new folder `%TEMP%\latchet-<random>`. Only you and
administrators can read it. The window deletes the file as soon as it has read
it, and the installer removes the folder when it ends. If the installer is
killed in between, the folder can stay behind with the key in it. Delete it,
and revoke the key if others share the account.

The installer puts the program in `%ProgramFiles%\Latchet`, keeps the node's
identity and settings in `%ProgramData%\Latchet\state`, and registers a
`Latchet` scheduled task running as SYSTEM at boot. Only SYSTEM and
administrators can open the state folder. An upgrade from 0.2.6 or earlier moves
the state there from `%ProgramFiles%\Latchet\state`. A `-User` install keeps
both in `%LOCALAPPDATA%\Latchet`.

The Windows account that ran the installer can use every `latchet` command,
such as `latchet status`, `latchet expose` or `latchet logout`, in a normal
PowerShell. Other accounts on the computer need a PowerShell opened as an
administrator. A few things always need one: `latchet login`,
`latchet uninstall`, changing a setting while the node is stopped, and
starting the node again after `latchet down` (or restart the computer).

The installer records that account in
`%ProgramData%\Latchet\state\operator.sid`, a folder only administrators can
change. To hand control to another account, run the installer again from that
account. `latchet uninstall` removes the record.

Unless you use `-Ephemeral`, the installer adds the installation folder to `PATH`.

### Windows options

| Option | What it does |
| --- | --- |
| `-User` | Install under `%LOCALAPPDATA%\Latchet` without Administrator rights. |
| `-Ephemeral` | Run a temporary node that lives in memory only. |
| `-Name <node-name>` | Set the node name. |
| `-Router` | Let this node forward traffic for the routes your policy allows. |
| `-Network <network>` | Preselect the network on the confirmation page. |
| `-LocalProxy` | Turn on the local HTTP proxy. |
| `-Tun` | Turn on TUN, so every program reaches other nodes by name, for example `ping <node-name>`. Needs Administrator rights, so it installs for the whole computer and cannot be combined with `-User` or `-Ephemeral`. |
| `-NoTun` | Skip TUN on first install. To turn it off later, run `latchet set tun off`. |
| `-Version <version>` | Install that release, such as `0.2.7` or `v0.2.7`, instead of the latest. Falls back to `LATCHET_VERSION` when omitted. |

With `-LocalProxy` and `-User` (without `-Ephemeral`), Latchet sets the current
user's automatic proxy URL (PAC) when no other system proxy is active. Browsers
then open private DNS names directly, without Administrator rights. System
installs (running as SYSTEM) and `-Ephemeral` nodes leave proxy settings alone
and print the PAC URL instead. To point a PowerShell session at the proxy for
`curl` or `git`, run `latchet local-proxy --env | Invoke-Expression`.

If you choose No at the administrator prompt, nothing is installed. To use
Latchet without a network adapter, run the installer with `-User -LocalProxy`.

With TUN enabled (the default on a fresh system install), the installer
also downloads Wintun, the network adapter driver of
the WireGuard project, from `www.wintun.net`. It checks the SHA-256 checksum
and the WireGuard LLC signature, and puts `wintun.dll` next to `latchet.exe`.
See [Windows](node-networking.md#windows).

## Docker

### Choose a Docker setup

Pick the setup that matches what needs to reach what:

- **Publish a container's service to other nodes:** run Latchet beside the app on the same Docker network (or as a sidecar with `network_mode: service:latchet`) and declare `LATCHET_EXPOSE`. No TUN device or extra capabilities are needed (`cap_drop: [ALL]`).
- **Let one container reach other nodes:** attach the app to a Latchet sidecar (`network_mode: service:latchet`) and declare `LATCHET_FORWARD` for fixed ports on `127.0.0.1`, or run the sidecar with `--tun` and `--dns=resolv-conf` (`--user 0`, `/dev/net/tun`, `NET_ADMIN`, `LATCHET_STATE_DIR=/var/lib/latchet-tun`; see [Container-only access](#container-only-access-network_mode-servicelatchet)) to reach peers over the shared TUN interface and DNS.
- **Let the whole host reach the private network from Docker:** run Latchet with `network_mode: host` and `--tun` (`--user 0`, `/dev/net/tun`, `NET_ADMIN`, `LATCHET_STATE_DIR=/var/lib/latchet-tun`, plus `-v /etc/hosts:/etc/hosts` or `-v /etc/resolv.conf:/etc/resolv.conf` with `--dns=resolv-conf`; see [Host-wide access](#host-wide-access-network_mode-host)).
- **Both:** combine `LATCHET_EXPOSE` with `LATCHET_FORWARD` or `--tun` in the same Latchet container.

Set `LATCHET_JOIN` on first start using the official image
`ghcr.io/latchet-dev/latchet:latest`. The
image is built for amd64, arm64 and riscv64. It runs as the non-root user
`latchet` (uid `10001`) with `LATCHET_STATE_DIR=/var/lib/latchet` already set
and owned by `10001:10001`. Mount a named volume at `/var/lib/latchet` (and
omit `--state-dir`) to preserve node identity across container replacements; if
you bind-mount a host directory or pass a custom `--state-dir`, `chown 10001:10001`
that directory first.

Declare exposed services, local forwards, and router consent through environment
variables (`LATCHET_EXPOSE`, `LATCHET_FORWARD`, `LATCHET_ROUTER`) or a mounted
config file (`LATCHET_CONFIG`). To reach another container by name, `app` in this
example, put both on the same Docker network:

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

volumes:
  latchet-state:
~~~

### TUN mode in Docker

TUN mode in Docker requires a Linux host with `/dev/net/tun`. The official image
defaults to the non-root `latchet` user (uid 10001), where `--cap-add NET_ADMIN`
does not grant effective capabilities. To run TUN mode with least privilege,
pass `--user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true`
and use `LATCHET_STATE_DIR=/var/lib/latchet-tun` (a root-owned directory in the
image, so uid 0 needs only `CAP_NET_ADMIN` — no `CAP_DAC_OVERRIDE` or `CAP_NET_RAW`).
Default non-TUN containers (`compose-node.yml`, `compose-sidecar.yml`) stay
unprivileged with `cap_drop: [ALL]`.

#### Host-wide access (`network_mode: host`)

Runs the TUN device in the Linux host's network namespace so every program on
the host reaches peers by name, like installing the CLI directly on the host.
**Warning:** this modifies the host's routing table (adds `latchet0` and routes
for the local address block and approved route targets) and edits the host's
`/etc/hosts` (plus `/etc/resolv.conf` if you mount it with `--dns=resolv-conf`).

Mounting `/etc/hosts:/etc/hosts` works on every Linux host (including hosts
running `systemd-resolved`) for node names and exact custom names. On hosts
whose `/etc/resolv.conf` is a regular file (not a `systemd-resolved` symlink),
also mount `/etc/resolv.conf:/etc/resolv.conf` and add `--dns=resolv-conf` for
full DNS (search domains, wildcards, and routed host names):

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
# Add `-v /etc/resolv.conf:/etc/resolv.conf` and `--dns=resolv-conf` on hosts
# with a plain /etc/resolv.conf (skip when /etc/resolv.conf is a symlink to
# systemd-resolved).
~~~

With Docker Compose:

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
      # Optional on hosts with a plain /etc/resolv.conf (not systemd-resolved):
      # - /etc/resolv.conf:/etc/resolv.conf
      # and change command to: ["up", "--tun", "--dns=resolv-conf"]
    restart: unless-stopped

volumes:
  latchet-tun-state:
~~~

#### Container-only access (`network_mode: service:latchet`)

Keeps the TUN device, routes, and DNS strictly inside the `latchet` container's
own network namespace without changing the host's routing table or DNS. Other
containers attach to `latchet`'s network namespace and share `latchet0`,
`/etc/hosts`, and `/etc/resolv.conf`:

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

# Any app container sharing latchet-tun's network namespace reaches peers by name:
docker run --rm --network container:latchet-tun \
    curlimages/curl:latest http://db.latchet.internal:8080/
~~~

With Docker Compose:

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

Because Docker recreates a container's network namespace when that container
restarts, restart attached `service:latchet` containers after restarting
`latchet` (for example `docker compose restart latchet && docker compose restart app`).

## Kubernetes

See [Run a Latchet node in Kubernetes](kubernetes.md).

## Android

Download the [latest Android APK](https://get.latchet.dev/android/latchet.apk), get single-processor builds from [GitHub Releases](https://github.com/latchet-dev/latchet-android/releases), and see [Latchet for Android](android.md).

## Install only the command-line tool

To get the `latchet` program without a background service or a browser login,
for example to join a network on your own server, download the archive yourself:

~~~sh
curl -fsSLO https://get.latchet.dev/<version>/latchet-linux-amd64.tar.gz
tar -xzf latchet-linux-amd64.tar.gz latchet
sudo install -m 755 latchet /usr/local/bin/latchet
~~~

Archives are named `latchet-<system>-<architecture>.tar.gz`: `linux` or `darwin`,
then `amd64`, `arm64` or, on Linux only, `riscv64`. On Alpine, use the
`-musl` archives. [Verify a release package](../verify.md) shows how to check a
download before you unpack it.

## Verify the download

The installer checks the SHA-256 checksum before it unpacks anything. It also
checks the signature in `SHA256SUMS.sig` when `ssh-keygen` (OpenSSH 8.2 or
newer) is in `System32\OpenSSH` on Windows or on `PATH`. Without it, the
installer says so and checks the checksum only. The same happens when the
installed `ssh-keygen` cannot read the embedded release keys, as with the
OpenSSH 8.1 that Windows 10 ships until a recent update. Which check runs
depends only on your tools, never on the downloaded signature. If the
signature is checked and does not verify, the install stops. For manual
checks, see [Verify a release](../verify.md).

## Uninstall

Run `latchet uninstall`:

```sh
# System install on Linux or macOS (omit sudo if already root)
sudo latchet uninstall

# Per-user install (--user)
latchet uninstall
```

On Windows, run `latchet uninstall` in an elevated PowerShell for a system
install, or in a normal PowerShell for a `-User` install.

`latchet uninstall` automatically detects whether Latchet was installed
system-wide or for the current user (pass `--user` or `--system` to choose
explicitly). It stops and removes the background service (systemd unit,
launchd daemon or LaunchAgent, or Windows scheduled task), disconnects the node,
restores any system proxy setting Latchet changed, cleans up TUN DNS and routing
leftovers, and removes the `latchet` binary. When system uninstall needs root or
administrator privileges, the command says so instead of escalating privileges
itself.

Your state directory (node identity and settings) is kept by default, and the
command prints where it stays. Pass `--purge` to log out of the network and
delete the state directory and installer configuration (such as `/etc/latchet`)
as well:

```sh
sudo latchet uninstall --purge
```

In scripts or CI, pass `--yes` (and `--json` for structured output) to skip the
confirmation prompt:

```sh
latchet uninstall --purge --yes --json
```

### What is deleted and what is kept

* **Deleted by default:** the `latchet` binary and its background service
  (systemd unit and drop-ins, launchd plist, or Windows scheduled task and
  launcher). Modified system proxy settings are restored, and TUN DNS/routing
  leftovers are cleaned up. Symlinks and files not installed by Latchet are left
  untouched.
* **Kept by default (deleted only with `--purge`):** the state directory
  (`/var/lib/latchet`, `~/.latchet`, `%ProgramData%\Latchet\state`, or
  `%LOCALAPPDATA%\Latchet\state`) and `/etc/latchet`.
* **Always kept:** application code and data, other services, any non-Latchet
  files, and the node's entry on the server (remove it on the **Nodes** tab of
  the panel at <https://app.latchet.dev>, or on a self-hosted server with
  `latchet-server --data /var/lib/latchet admin node remove <node-name>`).

### Manual uninstall (fallback)

If the `latchet` binary is missing or damaged and cannot run `latchet uninstall`,
remove the installed files by hand:

* **Linux (system):** `sudo systemctl disable --now latchet.service 2>/dev/null || true`, then remove `/etc/systemd/system/latchet.service`, `/etc/systemd/system/latchet.service.d`, `/usr/local/bin/latchet`, and (if purging) `/var/lib/latchet` and `/etc/latchet`, followed by `sudo systemctl daemon-reload`.
* **Linux (`--user`):** `systemctl --user disable --now latchet.service 2>/dev/null || true`, then remove `~/.config/systemd/user/latchet.service`, `~/.local/bin/latchet`, and (if purging) `~/.latchet`.
* **macOS (system):** `sudo launchctl bootout system/com.latchet.daemon 2>/dev/null || true`, then remove `/Library/LaunchDaemons/com.latchet.daemon.plist`, `/Library/Latchet`, `/usr/local/bin/latchet`, and (if purging) `/var/lib/latchet`, `/etc/latchet`, and `/var/log/latchet.log`.
* **macOS (`--user`):** `launchctl bootout "gui/$(id -u)/com.latchet.agent" 2>/dev/null || true`, then remove `~/Library/LaunchAgents/com.latchet.agent.plist`, `~/.local/bin/latchet`, and (if purging) `~/.latchet`.
* **Windows (system, elevated PowerShell):** `Stop-ScheduledTask -TaskName Latchet -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName Latchet -Confirm:$false -ErrorAction SilentlyContinue`, stop any running `latchet` process, remove any NRPT rules matching `latchet*: managed rule*` and the `# latchet*: managed host names` block from `%SystemRoot%\System32\drivers\etc\hosts`, and remove `%ProgramFiles%\Latchet` and (if purging) `%ProgramData%\Latchet`.
* **Windows (`-User`):** stop any running `%LOCALAPPDATA%\Latchet\latchet.exe` process, restore your browser proxy settings if they still point to `http://127.0.0.1:7378/latchet/proxy.pac`, and remove `%LOCALAPPDATA%\Latchet` (keep its `state` subfolder if you want to preserve node identity).
