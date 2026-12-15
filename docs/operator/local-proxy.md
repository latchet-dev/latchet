# Use private DNS names from a browser, curl and git

The node runs a small proxy on this machine. In user mode (a non-root,
non-ephemeral node), when you turn it on, Latchet points the system's automatic
proxy setting (PAC) at `http://127.0.0.1:7378/latchet/proxy.pac`, so browsers
open private services by their own names right away, with the service's own
certificate. There is no virtual network card and no change to the system's DNS.
Private DNS names go through Latchet; everything else is connected directly, so
the setting can stay on for all your traffic. When the daemon stops, browsers
fall back to direct connections.

```sh
latchet set local-proxy on
```

If you already have a system proxy or PAC configured, Latchet leaves it
unchanged and tells you how to add Latchet to it. Stopping the node, turning
`local-proxy` off (`latchet set local-proxy off`), or uninstalling restores
your previous setting. For proxy apps such as Clash or Surge, you or your
coding agent can add the rule list instead (see the
[agent guide](../reference/browser-access.md)).

## Start the proxy

On a running node, turn it on with `latchet set local-proxy on`. The setting is saved
and kept at the next start. Setting it restarts the node inside the daemon, which takes a
few seconds and keeps its identity. To start with it instead, use the flag, the
environment variable or the config file; a start option wins over `latchet set`. The
default address is `127.0.0.1:7378`.

```sh
latchet set local-proxy on                   # 127.0.0.1:7378 (shorthand: latchet local-proxy on)
latchet set local-proxy 127.0.0.1:9000       # another port
latchet set local-proxy off                  # stop it (shorthand: latchet local-proxy off)
latchet up --local-proxy                     # 127.0.0.1:7378
latchet up --local-proxy=127.0.0.1:9000      # another port
LATCHET_LOCAL_PROXY=on latchet up            # the same, from the environment
```

In a config file (see [declarative config](node-networking.md)) write
`local-proxy` or `local-proxy 127.0.0.1:9000`, or `"local_proxy": true` in JSON.
The file's address is read when the daemon starts; a later change to it applies at
the next start.

Only a loopback address is accepted, because the proxy asks for no password.

**Every program on this machine can use it.** Any local program can reach whatever
this node can reach, the same as with TUN mode. Use it on a machine you trust, and
give the node a policy that allows only what this machine needs.

## Command line programs (optional)

Browsers read the system's automatic proxy setting, whereas command line
programs such as `curl`, `git`, `npm` and `pip` read proxy environment
variables. Latchet does not edit your shell profile. To point the current
terminal at the local proxy, run `latchet local-proxy --env`, which uses the
address the proxy really listens on.

```sh
eval "$(latchet local-proxy --env)"
```

To keep it in your shell's startup file (`~/.zshrc`, `~/.bashrc`) without printing an error when Latchet is stopped, use:

```sh
eval "$(latchet local-proxy --env 2>/dev/null || true)"
```

It sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (SOCKS5, with the name looked up
by the proxy), `NO_PROXY=localhost,127.0.0.1` and the same names in lower case,
because some programs read only one spelling. `latchet local-proxy --env --json`
gives the values for a script.

On Windows, `--env` prints PowerShell lines:

```powershell
latchet local-proxy --env | Invoke-Expression
```

In a PowerShell profile, silence the error when the daemon is stopped:

```powershell
if ($lines = latchet local-proxy --env 2>$null) { $lines | Invoke-Expression }
```

Check it with a private DNS name and a public address:

```sh
curl https://wiki.example.com/
curl https://example.org/
git clone https://git.example.org/team/project.git
```

## Browsers and the system

When `local-proxy` starts in user mode (a non-root, non-ephemeral node, such as
`--user` / `-User` or running `latchet up` as your own account), Latchet
automatically sets the automatic proxy URL to
`http://127.0.0.1:7378/latchet/proxy.pac` (or the custom port you chose) if no
other system proxy, PAC, or WPAD setting is active:

- **Windows and Linux (GNOME or KDE)**: sets only the current user's automatic
  proxy setting, without needing administrator rights.
- **macOS**: uses `networksetup` on enabled network services (works without
  `sudo` for standard macOS administrator accounts; on a restricted account,
  Latchet keeps the proxy running and prints manual setup instructions). Because
  macOS stores network service proxy settings machine-wide, the setting applies
  to **all local users** on that Mac while active.

Latchet records the previous setting in `<state-dir>/system-proxy.json` before
changing anything and restores it when `local-proxy` turns off, the daemon
stops, or you uninstall. If automatic restoration fails, the backup is preserved
and Latchet prints a one-line recovery command; while the daemon is stopped,
browsers fall back to direct connections. If another system proxy, PAC, or WPAD
is already set, Latchet leaves it alone and prints a one-line note.

System services (Linux `systemd`, macOS `launchd`, Windows `SYSTEM` task),
`root`/`sudo` runs, and `--ephemeral` nodes **never** modify system proxy
settings; they print a one-line instruction with the PAC URL so you can set it
manually if needed.

On a headless Linux machine, an unsupported desktop, or a browser that keeps
its own proxy settings (such as Firefox), you can still configure the PAC URL
or manual proxy yourself. The simplest manual setting is HTTP and HTTPS proxy
`127.0.0.1`, port `7378`. Public sites then pass through the proxy and are
connected from this machine, with this machine's DNS.

To point the automatic proxy setting at the script manually (only private DNS
names go to the proxy; everything else goes direct):

macOS (use the name `networksetup -listallnetworkservices` prints):

```sh
networksetup -setautoproxyurl "Wi-Fi" http://127.0.0.1:7378/latchet/proxy.pac
```

To turn it off: `networksetup -setautoproxystate "Wi-Fi" off`.

Linux with GNOME:

```sh
gsettings set org.gnome.system.proxy mode 'auto'
gsettings set org.gnome.system.proxy autoconfig-url 'http://127.0.0.1:7378/latchet/proxy.pac'
```

To turn it off: `gsettings set org.gnome.system.proxy mode 'none'`.

Windows (PowerShell):

```powershell
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL -Value 'http://127.0.0.1:7378/latchet/proxy.pac'
```

To turn it off: `Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name AutoConfigURL`.

Firefox keeps its own setting: Settings, Network Settings, "Automatic proxy
configuration URL", then the same address. In SwitchyOmega (or a similar
extension) add a profile of type "PAC Profile" with that address and select it, or
use it in the auto switch rules for the private DNS names.

## What goes where

Private destinations go through Latchet:

- the nodes you can see, by short name (`db`) or full domain name (`db.<network suffix>`);
- every other name under the network's suffix (the network refuses names that are no node);
- custom names the network gives you (`wiki.example.com`);
- host names and networks of the routes you may use.

Everything else is connected directly from this machine, by its own DNS and its own
network, as if there were no proxy. A private DNS name is never looked up in the
public DNS. If your company requires a proxy for public traffic, send only the
private DNS names to Latchet (the script above, or the rules of a proxy app below),
because the Latchet proxy connects public destinations directly and skips the
company proxy.

The proxy speaks HTTP (`CONNECT` and plain requests) and SOCKS5 on the same port.
For HTTPS it only copies bytes, so the program talks TLS to the service directly
and sees the service's certificate under the name it typed. Each connection has
the same limits whether it is private or public, and the port accepts connections
from this machine only.

## What the port serves

Run `latchet local-proxy` for the addresses, or `latchet local-proxy --json` for
a script. Every rule file is built from the current network map, so a new node or a
new name shows up at the next fetch.

| Path | For |
|---|---|
| `/latchet/proxy.pac` | Browsers and the system: private DNS names to the proxy, the rest direct |
| `/latchet/rules/clash.yaml` | Clash and Mihomo `rule-providers` (`behavior: classical`) |
| `/latchet/rules/sing-box.json` | sing-box `rule_set` (source format) |
| `/latchet/rules/surge.list` | Surge and Shadowrocket rule lists |
| `/latchet/rules/domains.txt` | One name per line, for any other tool |
| `/latchet/providers/clash.yaml` | Clash and Mihomo `proxy-providers`: one proxy named Latchet |
| `/latchet/providers/surge.list` | Surge `policy-path`: one proxy named Latchet |
| `/latchet/dns/clash.yaml` | The names only, for Clash and Mihomo DNS rules |
| `/latchet/dns/sing-box.json` | The names only, for sing-box DNS rules |
| `/latchet/dns/surge.conf` | `[Host]` lines for Surge |

The rule files answer only when the `Host` header names the listener
(`127.0.0.1:7378` or `localhost:7378`), so a web page cannot read them through a
name that points at your machine.

The same address answers DNS over UDP for those names. With TUN mode and `--dns`
the answer is the local address TUN mode gave that name. Without TUN it is
`100.127.255.254`, an address nothing routes to: a program that connects to it by
address reaches nothing, and the private network is reached through the proxy, by
name.

## Reference: a proxy app with rules

If you already run Clash, Mihomo, sing-box or Surge, do not point the system proxy
at Latchet: the app owns it. Give the app three things instead: the Latchet proxy,
the list of private DNS names, and a DNS rule so those names are not sent to the public
DNS. The app fetches the lists itself and refreshes them.

### Clash and Mihomo

Add to the profile (in Clash Verge, put it in the profile's Merge file):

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
  # ... your other rules below
dns:
  fake-ip-filter:
    - "rule-set:latchet-names"
  nameserver-policy:
    "rule-set:latchet-names": "udp://127.0.0.1:7378"
```

The two `rules` lines must come before the rules that catch everything. Keep the
other keys of your `dns` section as they are. `fake-ip-filter` stops fake
addresses for private DNS names, and `nameserver-policy` asks Latchet, not the public
DNS, for them.

### sing-box

Add these members to the config. Merge `dns`, `outbounds` and `route` with the ones
you have.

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

sing-box has no way to import an outbound from a URL, so the `http` outbound is
written out. The two route rules go before any rule that catches everything.

### Surge and Shadowrocket

```ini
[Proxy Group]
Latchet = select, policy-path=http://127.0.0.1:7378/latchet/providers/surge.list, update-interval=3600

[Rule]
PROCESS-NAME,latchet,DIRECT
RULE-SET,http://127.0.0.1:7378/latchet/rules/surge.list,Latchet
```

For DNS, copy the lines of `http://127.0.0.1:7378/latchet/dns/surge.conf` into the
`[Host]` section.

### When the app runs its own TUN mode

A proxy app in TUN mode captures all traffic, including the UDP that Latchet uses to
reach other nodes. Direct paths then fail and only the relay is left. The first
rule in each snippet above (`PROCESS-NAME,latchet,DIRECT`, or `process_name` in
sing-box) sends the Latchet process around the app. On Windows the process is
`latchet.exe`. `latchet doctor` tells you when another program's tunnel carries the
default route.

If you also run Latchet's own TUN mode, keep the address block Latchet uses out of
the app's TUN routes. `latchet status` shows it as `tun.local_block` (for
example `100.127.0.0/16`). The rule sets above list names and routed networks, not
node addresses, so they do not cover it.

## See what this machine does

```sh
latchet local-proxy --json
```

It prints the proxy and file addresses and what the machine already has:
whether the system proxy is set and to what, whether another program's tunnel
carries the default route, and which proxy apps have a configuration here.
`latchet doctor` adds two checks, `local-proxy` and `proxy-app`, with the same
information and what to do about it.

## Limits

- IPv4 only.
- Only TCP is proxied. UDP applications need TUN mode or the SDK.
- The rule files list names and networks, never keys.
- The lists reach a proxy app only when it fetches them, so a new name can take
  the app's refresh interval to appear there.
