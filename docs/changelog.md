# Changelog

What changed for users, newest release first. [What is stable](stability.md) says what an upgrade may change.

## Unreleased

### Before you upgrade

- Go SDK: `node.HTTPClient()` and `node.HTTPTransport()` moved to package
  `latchet.dev/latchet/latchethttp` so programs that do not use `net/http` no
  longer link it. Import `latchet.dev/latchet/latchethttp` and replace
  `node.HTTPClient()` with `latchethttp.Client(node)` and
  `node.HTTPTransport()` with `latchethttp.Transport(node)`.

## 0.2.9 (2027-01-03)

Nodes, servers and relays of 0.2.8 and 0.2.9 work together. `latchet update`
installs 0.2.9; with Homebrew or WinGet, use the package manager. Read
[Before you upgrade to 0.2.9](#before-you-upgrade-to-029) first.

### New

- [Printers, cameras and other machines](operator/gateway.md) that cannot run
  Latchet can have a node of their own, with its own name and access rules,
  through `latchet-gateway` on their local network. They can also reach the ports
  of your nodes that you allow them.
- `latchet-gateway` is a download for Linux on x64 and ARM64. It no longer has to
  be built from source.
- The [MCU gateway](operator/gateway.md#microcontrollers) works on networks at
  <https://app.latchet.dev>. A join key can allow sub-nodes that stay in the
  network while they are offline.
- The [Kubernetes operator](operator/kubernetes-operator.md#with-an-operator-token)
  makes and renews the join keys of Connectors and Pod sidecars when you install
  it with an operator token.
- `latchet exit-node list` covers every network this machine is in.
- With an exit node on, the exit node looks up names, so the local network no
  longer sees which sites you open, and a network that answers with wrong
  addresses no longer breaks them. This works on Linux with systemd-resolved and
  in the apps for Android and iOS, once the exit node is updated too. `latchet
  status` says on the new `names` line who looks names up. See
  [names](reference/recipe-full-tunnel-linux.md#names-dns).

### Changed

- The program `latchet-mcu-gateway` is now `latchet-gateway`. It reads the same
  state directory, which `LATCHET_GATEWAY_STATE_DIR` can name instead of
  `--state-dir`.
- `latchet update --dry-run` now checks the release signature, fails where the
  update would, and says when the update needs root or, on Windows,
  administrator rights (`needs_elevation` with `--json`).
- Node.js: the addon for Windows x64 is now the package `latchet-windows-x64`,
  installed only there, so `latchet` is a smaller download everywhere.
- A node now leaves a slow or lossy direct route to another node for a third node
  of the network that relays clearly better, and returns when the direct route
  is the better one again. Before, it kept any direct route that worked.
- `latchet login --name` now fills in the name on the confirmation page, and the
  node gets the name confirmed there. Before, `--name` replaced it.
- When the Kubernetes operator cannot set up a Service, it writes an event on that
  Service with the reason and what to check: `kubectl describe service` shows it.
- `latchet status` says why a node may list no peers.
- Node.js and Python SDKs: a read on a broken connection now reports
  `peer_unreachable` or `policy_denied` instead of `io_error`.
- While a self-hosted network has many access requests waiting, each node can
  have only one of them.
- Limits that normal use could reach are higher. A proxy carries 1,024
  connections at once (it was 64 for the SDK's proxy and 256 for the local one),
  a forwarded port 1,024 (256 from one address of the local network), and a
  public web address 1,024 with 200 new ones a second (256 and 50). A node takes
  64 `latchet` commands at once (16).
- UDP: a forwarded or published port now keeps 1,024 senders (it was 128), and
  one connection between two nodes 1,024 UDP flows (256). When a port is full,
  the sender that has been quiet longest makes room, so a DNS client no longer
  stops getting answers. The higher flow limit needs both nodes updated.
- A node accepts 1,024 new connections a second from another node (256).
- A router or exit node now says in its log which device ran into which of its
  limits, and a full proxy or forward says so too.
- A self-hosted server refuses new access requests once its log of them reaches
  64 MiB, and says when it could not write to that log.

### Fixed

#### Connections between nodes

- A connection that breaks off now ends with an error on the other side too.
  Before, the other side saw a normal end and could take half a transfer for
  the whole. This covers published ports, forwards, the proxy, router and exit
  nodes, Latchet as a system network, and connections of the Go, Swift and
  Kotlin SDKs. A C program calls `latchet_stream_end()` after reading end of
  file.
- When a direct route breaks, traffic under load moves to a relay in about two
  seconds instead of five or more, and open connections go on at the speed of
  the new route. A peer that only answers slowly is not moved back and forth.
- Another network address on the same machine, such as a container network, no
  longer ends working direct connections. Nor does a router that uses another
  port for each destination. While such addresses come and go all the time, a
  node still notices a direct route that broke.
- A paused or cancelled download is less likely to hold up other transfers
  between the same two nodes.
- Short bursts of UDP, as in video calls and HTTP/3, are no longer dropped on a
  fast connection.
- On a network that blocks UDP, a node reconnects when its connection to the
  relay dies silently, and keeps that connection when its relay session
  is renewed.
- In a local network, calls and games no longer lose packets for a moment every
  ten seconds while much data is sent.
- With Latchet as a virtual network interface, a call, a game or an HTTP/3
  download that sends and receives a lot at once no longer stops for good.
- A node in a network with more than 1,024 others can reach all of them.
- On a machine in several networks, one network no longer learns the addresses
  the machine has in the others.

#### Joining and staying connected

- A node restarted with the join key it first used connects again after the
  server got a new key or address, also in a locked network.
- A Wi-Fi that inspects connections, or another server at the same address for a
  while, no longer stops a joined node for good.
- A key file left empty by an interrupted first start no longer blocks the next
  start.
- A node started right after Windows boots keeps its relay and direct routes
  working.
- A device that reconnects after an outage is less often reported as a duplicate
  node key.
- `latchet logout` of a stopped node works after the server got a new key, and
  goes through the outbound proxy set in the environment.

#### Exit node and the virtual network interface

- Internet access through an exit node no longer fails with "connection reset"
  when a device opens many connections at once. An exit node took 16 new and 64
  open connections from a device; it now takes 512 and 1,024. Finished name
  lookups and calls no longer count against new connections. The limit is in the
  exit node, so update that one.
- One address that does not answer no longer cuts all other traffic through the
  exit node after five seconds.
- The virtual network interface of a computer handles thousands of connections
  at a time, and a mobile device far more than before.
- Windows: with an exit node on, some computers had no network at all. This
  happened when the network card forwards packets or allows weak host sends, as
  virtual machine and internet sharing programs set it. Weak host sends are now
  off while the exit node is in use and come back after it. With forwarding on,
  the exit node is not used and `latchet status` says why. If forwarding is
  switched on while the exit node is in use, nothing gets out until it is off
  again. Network cards without a cable are no longer chosen either.
- `latchet set exit-node on` checks that Latchet still reaches its server. If it
  does not, the exit node is switched off again with an error.
- Linux: with DNS over TLS turned on for the whole machine in
  systemd-resolved (`DNSOverTLS=yes`), Latchet names now resolve.
- Connections that stay silent for more than 10 minutes, such as an idle SSH
  session, are no longer reset.
- A program that reads slowly no longer loses the end of a download.
- Name lookups no longer push other UDP traffic out when there are many, and a
  repeated lookup no longer returns an address that is about to expire.
- Connecting through the exit node keeps working after you pick another one on
  Windows.
- Another VPN or proxy that splits the default route no longer makes Latchet
  drop its subnet routes, and on macOS an exit route that it removed comes back.
- A subnet route that contains the address of your outbound proxy no longer
  takes the node offline.
- A full disk no longer empties the hosts file, and a hosts file in another text
  encoding keeps its contents.
- TUN mode starts also when the address of `--dns-listen` is not there yet, for
  example before a container network is up.

#### Command line

- A published port or forward that could not start is tried again, and
  `latchet status` says why it is down.
- `latchet status`, `latchet forward list` and `latchet expose list` show what is
  saved for a network that is not connected, and say when a network removed this
  device or sent a network map that this version refuses.
- `status` and `down` work while the node is still connecting. A signal stops the
  node cleanly at any time.
- A change that needs a restart of the node is refused while the server cannot be
  reached. Before, the node stopped.
- The system proxy is set after you log in to a Linux desktop. Proxy settings of
  your company or of another node are left alone, and the node no longer leaves
  the system proxy pointing at nothing.
- `latchet doctor` judges proxies, expired signatures, lost packets and join keys
  more accurately, and checks connections during a server outage too.
  `--report` also hides proxy passwords and Windows user names.
- Outbound proxies: user names and passwords with escaped characters work, and
  `NO_PROXY` takes IPv6 addresses.

#### Installing, updating and uninstalling

- A failed upgrade starts the node again. Running the installer again on macOS
  works, and a Windows node that keeps failing to start can be upgraded.
- `/usr/local/bin`, where the installer has to create it, can be used by all
  users. On Windows, other entries of `PATH` stay as they are.
- On a host with containers, updating or uninstalling leaves the nodes inside
  them alone.
- `latchet uninstall` finishes when you are connected through the node itself,
  and removes what a killed node left in the DNS settings and routes.
- On Windows, `latchet update` typed in PowerShell 7 works. An upgrade while the
  server is unreachable says whether the node is still running.
- On macOS, `latchet uninstall` also unloads the system service when its file
  was deleted by hand.

#### Self-hosted server

- An older policy proposal can no longer undo changes applied after it was made.
  Proposals that wait during this upgrade have to be made again.
- Reviewing a policy shows what it allows for the nodes you have now. It counts as
  widening when it opens a private address through an exit route, or names nodes
  that have not joined yet.
- Access rules that name a removed node no longer keep other rules from being
  changed. Before, such names had to go all at once. A rule for a node that was
  never there is still refused.
- Restarting the server keeps paused temporary nodes and does not cut routes
  through other nodes. Many nodes behind one address can reconnect at once.
- After a restore, running nodes accept new network maps, and a new server key
  that was announced is kept.
- Access requests can be approved after a temporary public address has expired.
- A full disk at start is no longer reported as damaged data, and a failed write
  to the approval log is repaired before the next entry.
- `init --lock` refuses public ports below 1,024, which a locked network cannot
  serve.

#### Relay, gateway and Kubernetes operator

- Relay: idle or flooding clients no longer keep others off, and a relay that
  runs out of file descriptors no longer uses a whole processor core. It stops
  promptly on `docker stop`.
- Gateway: uploads are no longer cut short when the device closes abruptly.
- Operator: one failed API call no longer cuts Services off, replicas restart one
  at a time, and a Service that cannot be removed says why in its events.
- Narrowing who may reach a public web address also closes connections that are
  already open.
- Connections to another organization: an early renewal no longer cuts access,
  and deleting a grant file ends the access within five seconds.

#### SDKs

- Go, Swift and Kotlin SDKs, and the C library: a program that closes a
  connection while the other side is still sending no longer loses the end of
  what it wrote.
- Node.js: exposed ports, forwards and the proxy keep running when the program
  keeps no reference to the node.
- Python: a read that times out no longer loses data, writes larger than 1 MiB
  work, and `httpx_client` applies your TLS and connection settings. Behind
  `PeerMiddleware`, run uvicorn with `--no-proxy-headers`.
- Kotlin and Swift: the node key is kept out of device backups. Swift does this by
  itself; an Android app keeps the state in `noBackupFilesDir`.
- Rust, C and Kotlin: an app can tell its node that the network changed
  (`networkChanged`), so it reconnects at once.
- Go: working direct connections are no longer dropped when the node learns a new
  address of its own.

### Before you upgrade to 0.2.9

- With a server of your own, update the server first, then the nodes. Nodes that
  use another node as a relay lose it for a moment at each reconnect to a 0.2.8
  server.
- Policy proposals that wait during the server update have to be made again.
- Update the exit node to get its higher limits. Devices that use it gain little
  from updating alone.
- The program `latchet-mcu-gateway` is called `latchet-gateway` now. Change the
  name in your service files and scripts.
- Node.js on Windows x64: a lock file made with an older version has to be
  renewed with `npm install latchet@0.2.9`, which adds `latchet-windows-x64`.

## 0.2.8 (2026-12-31)

Nodes, servers and relays of 0.2.7 and 0.2.8 work together, so you can upgrade
them in any order. `latchet update` installs 0.2.8; with Homebrew or WinGet, use
the package manager. Read [Before you upgrade](#before-you-upgrade) first.

### New

- SDK: `whois` also takes the local address a service accepted the connection on
  (`whois_on` in Rust, `WhoisOn` in Go). With both addresses the answer is for exactly this
  connection. The Python `PeerMiddleware` does this by itself; if you pass it
  an object of your own, give its `whois` a second argument `local`.
- Machines that cannot run Latchet, such as printers, can use one service of the
  network through a node on their local network:
  `latchet forward add 10.0.1.10:5432 db:5432`. See
  [Forwards for other machines](reference/cli.md#forwards-for-other-machines-on-the-local-network).
- `latchet-mcu-gateway`, built from source, gives microcontrollers on your local
  network their own nodes, names and access rules. It needs a self-hosted
  server. See [the MCU gateway](operator/gateway.md#microcontrollers). After the first key with
  `--delegable-persistent`, the server cannot go back to 0.2.7, except from a
  backup made before. To check an approval log export that records one of these
  nodes, use `latchet audit verify` from this version.
- `latchet status`, `peers`, `doctor` and other commands use color in a terminal.
  Set `NO_COLOR=1` to turn it off.
- `latchet policy draft-check --offline` validates policy drafts without a
  running daemon, with optional `--nodes <file>` fixtures for self tests.
- One device can be in several networks at once: run `latchet login` again to
  add one. See [Several networks](reference/cli.md#several-networks).
- `latchet completion bash|zsh|fish|powershell` prints a completion script for
  your shell.
- `--join -` reads a join key from standard input, so it is not on the command
  line.
- `latchet cross-org draft`, `inspect` and `revoke` write, show and withdraw
  authorizations for cross-organization access.
- `latchet ping <node> -c N` repeats the ping `N` times, `--until-direct` stops
  once the connection is direct, and `--timeout` limits each ping.
- `latchet doctor` lists every relay with its reachability and round trip.
- The installer shows download progress and says when the node starts.
- Commands that only read, such as `latchet status`, run again through `sudo`
  when a system install needs it.
- SDKs: Node.js adds `node.socks5Proxy()`, sharing one cached loopback proxy
  listener with `node.proxy()` until `shutdown()`.
- SDKs: path events report why traffic goes through a relay (`fallbackReason` in
  Node.js, Swift, and Kotlin; `fallback_reason` in Python; `FallbackReason` in
  Go).
- SDKs: Python and Node.js can now serve as a subnet router and toggle the
  router role while running (`set_router` / `setRouter`).
- Go SDK without cgo: a node can join a network that uses network lock.
- SDKs: a node can revoke a join key it made for a child node. This needs a
  server of the same version.
- All SDKs and the C ABI can ping another node and list the ports each peer
  published.
- Packet mode: IPv6 between nodes, a choice of exit node, and several networks on
  one interface.
- `latchet exit-node list` shows the exit nodes you may use, and
  `latchet set exit-node <name>` keeps to one of them. While that one is offline,
  internet traffic is blocked instead of leaving directly.
- Windows devices can use an exit node too. IPv6 traffic to the internet is
  blocked while it is on, now also on macOS.
- `latchet nc <node> <port>` connects standard input and output to a port of a
  node, for example as the `ProxyCommand` of SSH.
- `latchet up` starts the installed service again after `latchet down`.
- `latchet update` on an installation made by Homebrew or WinGet shows the command
  of that package manager.
- `latchet update --dry-run` says which release would be installed and changes
  nothing.

### Changed

- Once a signed policy has expired, new streams on an open connection are refused
  too.
- On macOS with an exit node on, traffic of other programs to the addresses of
  the server, the relays and other nodes goes through the exit node too.
- A node publishes at most 64 ports, TCP and UDP together. Before, saved TCP
  ports did not count the UDP ports from start options or a config file.
- The daemon asks the system for room for more open files. The nodes of one
  network can hold at most a quarter of it, and 16,384 connections, to the ports a
  device publishes and through its routes together.
- Networks share the memory and the processor time of the daemon more evenly:
  connections that are in use divide a fixed amount of buffer memory, a daemon
  keeps at most 4,096 connections with nodes of one network, fewer on a machine
  with less than 2 GB of memory, and updates of a very large network are taken in
  with pauses.
- Revoking a join key that may make keys for child nodes also ends the unused keys
  made with it. Children that already joined stay.
- A node whose server has another key than before keeps trying and says so in
  `latchet status`.
- `latchet-relay` ignores `--hellos-per-sec` and `--hellos-burst`. They never had
  an effect.

### Fixed

- `whois()` in the SDKs names the right node when several published services
  have many connections at the same time.
- `whois()` also finds the node when your service listens on IPv6 and IPv4 with one
  socket, as Node.js does by default.
- A program that stops a node and goes on running no longer keeps the node's UDP
  socket and memory.
- A self-hosted server whose disk fails in the middle of a save no longer answers
  from older data than it has on disk.
- A connection through a subnet route no longer stalls for a few seconds right
  after it starts, or again later. This happened when the router's own address
  was inside the subnet it routes.
- A device that its network removed and that joins another network no longer
  brings its saved ports, forwards, router role and exit node setting along.
- With the TUN device, TCP connections to a private network behind a router node
  end before the route to it is removed, also when the other side has already
  closed or the router node has just left.
- When a name or a route is served by several nodes and the signed membership of
  one of them has expired, a connection now goes to one of the others.
- When the way to a node is lost, a program's connection through the TUN device or
  the packet interface is reset. Before, it ended like a finished one, so half a
  download could look complete.
- `latchet peers | head -1` and similar pipes no longer end with a panic message.
- The review of a policy change also lists a new route that no node matches yet, and
  marks it as widening.

### Before you upgrade

- A custom name or a route for exactly the host of the control server is no longer
  used: a node has to find its server without the network. A wildcard around that
  host still covers it.
- On Windows, commands only talk to a node that runs as the system service, as
  an administrator or as the same user.
- `latchet login` on a device that is already joined now adds a network. With
  `LATCHET_JOIN` still set from an earlier setup, it uses that key.
- An older version runs only the first network, and starts as not joined if you
  left that one. Before uninstalling with an older version, leave the further
  networks, or their keys stay in the `networks` folder of the state directory.
  It also leaves `claims.json` behind, which lists names and routes but no keys.
- A node that was joined to one network stops with `netmap_invalid` when its
  server says it is in another one.
- An older version does not use an exit node of a further network. That choice
  comes back with the next upgrade; switch it off first if you do not want it.
- Building the Rust crates from source needs Rust 1.91.
- A router no longer passes on what it reaches through Latchet itself: other
  subnet routes, an exit node, or a port it forwards for its own user. If nodes
  reached a network through two routers in a row, give them the second route
  directly.
- A published port no longer leads to a target that this device itself reaches
  through Latchet. Publish the port on the node that has the service.
- `latchet set exit-node on` now also works on a node started with
  `--exit-node`, and saves the setting: the exit node stays on when you remove
  the flag.
- After replacing only the program file, restart the daemon: until then,
  commands other than `latchet down` report that its version differs.
- On macOS, while an exit node is on, nodes behind another interface or another
  VPN are reached through a relay instead of directly.
- With the TUN device, a node only carries traffic of the machine it runs on. If
  another machine sent its traffic through it, install Latchet there too.
  Containers that the host masquerades, the default of Docker, keep working.
- `latchet doctor --report` no longer prints the report as well as writing the
  file. Use `latchet doctor --report -` to print it.
- The `packet-extension` build takes a network map of up to 1 MiB, about 2,000
  devices. Several networks share that room equally. A node with a larger map
  fails with `netmap_too_large`.

## 0.2.7 (2026-12-26)

### Fixed

- Switching an exit node on or off on macOS no longer interrupts relay connections.
- A node that a busy server turned away on its first attempt joins again with the
  same key, instead of saying it was removed.
- The control server uses less memory on hosts with many cores.

### Upgrading

Nodes, servers and relays of 0.2.6 and 0.2.7 work together, so you can upgrade
them in any order. Install 0.2.7 with the installer once more; after that,
`latchet update` does it.

- **`latchet update`.** It checks the signature of the new release before it
  changes anything. `latchet status` says when a newer release is available. See
  [Update](reference/cli.md#update).
- **Windows system install.** The node's state moves from
  `%ProgramFiles%\Latchet\state` to `%ProgramData%\Latchet\state` during the
  upgrade. Change scripts and backups that use the old path.
- **Exit node on Linux.** While a machine uses an exit node, its public IPv6
  traffic is refused instead of leaving past the exit node. Latchet addresses
  and incoming connections still work. See
  [Recipe: send all of a machine's traffic through an exit node](reference/recipe-full-tunnel-linux.md).
- **Go, Kotlin and Swift SDKs.** They now offer the node's events and routes. In
  Kotlin and Swift, `status.code` says why a node failed, for example because an
  administrator removed it.

## 0.2.6 (2026-12-25)

### New

- `latchet expose add all` publishes every TCP port of this machine, to the nodes
  the policy allows.
- A node can be shared into another network.
- The network's name can differ from its DNS suffix, and nodes show both.

### Upgrading

Nodes, servers and relays of 0.2.5 and 0.2.6 work together, so you can upgrade
them in any order. Nothing has to change in your setup.

- **Exit node.** `latchet set exit-node on` and `off` switch it while the node
  runs. A node started with `--exit-node` keeps the option on and refuses the
  command; remove the option from the start command to switch it this way. See
  [Recipe: send all of a machine's traffic through an exit node](reference/recipe-full-tunnel-linux.md).
- **Stalled transfers in TUN mode.** A connection no longer stops when both
  sides send at once and one of them is slow to read. Upgrade the machines that
  run TUN mode.
- **Self-hosted server.** The embedded relay now keeps its key in the data
  directory. Before, it made a new one at every start.

## 0.2.5 (2026-12-23)

### Upgrading

0.2.5 fixes security problems in the node, the server, the relay, the installers
and the Kubernetes operator. Upgrade all of them. Nodes, servers and relays of
0.2.4 and 0.2.5 work together, so you can upgrade them in any order.

- **Kubernetes operator.** A Service of type `ExternalName` can no longer be
  published. If you published one, the operator removes its proxy. Publish the
  Service that selects the Pods instead.
- **Routed host names.** An address that a name resolves to now has to pass the
  same checks as that address itself. A private address needs a route that covers
  it, even when another route opens the same port next to an exit route.
- **macOS system service.** It runs from `/Library/Latchet`. Run the install
  command again to move an existing service.

## 0.2.4 (2026-12-23)

### New

- The Go SDK also works without cgo.
- A route can name standby routers, which take over when the first is offline.
- A Terraform module and a guide for [connecting an AWS VPC](operator/aws-vpc.md).

### Fixed

- Two nodes that dial each other at the same moment both get their connection.
- A node reconnects to a relay that came back with a new key.
- C library: data that arrives for a closed stream no longer ends the program.

### Upgrading

Nodes, servers and relays of 0.2.3 and 0.2.4 work together, so you can upgrade
them in any order.

- **Docker Compose files have project names.** `compose-node.yml` and
  `compose-sidecar.yml` start a new node with an empty volume if you started them
  before with an older copy of the file. To keep the node, add `-p docker` to
  every command (or the name of the directory that held the file).
- **Kubernetes operator.** Helm does not update CRDs. Run
  `kubectl apply -f crds/connectors.yaml` from the new chart before
  `helm upgrade`.
- **The Go SDK needs Go 1.24**, with cgo as well.
- **`latchet set tun on` fails when the device cannot start**, and the node keeps
  its old settings. Before, it went on without TUN mode.

## 0.2.3 (2026-12-22)

### Fixed

- The Windows installer puts `latchet` on `PATH`.

## 0.2.2 (2026-12-21)

### Upgrading

Give each persistent SDK node its own state directory. Stop the daemon
before starting an SDK node with the same directory.

Check the return value of `latchet_stream_wait_closed`. It now reports
send failures instead of returning success.

## 0.2.0 (2026-12-16)

### Upgrading from 0.1

Version 0.2.0 changes stable interfaces. Read this list before you upgrade.

- **Nodes have no IPv4 address from the network.** Reach a node by its name or its node ID. Every node
  still has an `ip6` address, but you can dial it only in TUN mode; the SDKs, the
  local proxy and `forward` accept names and node IDs, not IP addresses. In TUN
  mode each machine picks its own local addresses for names. They differ from
  host to host, so never copy one to another machine. If a script or a
  configuration file holds a node's old IPv4 address, replace it with the node's
  name.
- **These fields and options are gone.** Use `ip6`, or the name, instead.
  - The `ip` field of the protocol, and the network range that came with it.
  - SDK status and peers: `status.ip` and `peer.ip` in the Rust, Python, Node.js, Go, Kotlin and Swift SDKs. The peer identity that the SDKs report for an incoming connection carries `ip6` instead of `ip`.
  - The dial target that was a node IPv4 address (`Target::Ip` in Rust).
  - CLI `--json` output: `ip` in `status` and in each entry of `peers`, and `tun.overlay` and `tun.overlay6` in the `tun` object (the IPv6 prefix is `tun.ip6_prefix`).
  - C ABI JSON: the `ip` member of the status, the peers and the peer identity.
  - `latchet-server init --overlay`.
- **The protocol is version 2.** A 0.2.0 node refuses a 0.1 server and the
  other way round. Upgrade the server, the relays and every node together.
  Stop each old daemon first, then start the new one; run the install script
  again on each machine to do both.
- **A network at its node limit refuses further nodes with `node_limit`.**
  Version 0.1 could tell such a node it was removed (`node_removed`). Handle the
  code in programs that join nodes, and see the [error code table](spec/errors.md)
  for the hint.
- **The C ABI version is 2.** Rebuild programs that use the C ABI, the Go SDK,
  the Swift package or the Kotlin library against the new `latchet.h`. The
  official bindings compare the version for you. A plain C program does not:
  call `latchet_abi_version()` yourself and compare it with
  `LATCHET_ABI_VERSION` before any other call. A program built against version 1
  that skips this check can misread the new JSON.
