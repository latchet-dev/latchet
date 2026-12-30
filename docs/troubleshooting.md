# Troubleshooting

Every failure returns a stable `code`, a one-line message, and a hint. The same
codes apply across the CLI, SDKs, and server.

## Read an error

Pass `--json` for a structured error:

~~~json
{
  "code": "<code>",
  "message": "<what happened>",
  "hint": "<what to do>",
  "docs_url": "<this page>#<code>"
}
~~~

The CLI adds `docs_url`, the section of this page for the code, and prints it as
a `docs:` line without `--json`. Branch on `code`; messages and hints may
change.

Two commands answer most questions:

* `latchet doctor --json`: runs the self-checks at the end of this page and names
  the failing check.
* `latchet status --json`: shows node state (`control.state` is `connecting`,
  `registered`, `reconnecting`, `paused`, `failed`, or `stopped`).

On the hosted service, <https://status.latchet.dev> shows whether something is down
on our side.

See [Error codes](spec/errors.md) for the normative code table.

## Common problems

### Cannot connect to the network or a peer

Run `latchet doctor` (with `sudo` for a system install) or
`latchet doctor --connect <peer>:<port>` to test a service:

* **`control`**: reached the control server and registered. Failures
  (`control_unavailable`, `timeout`, `proxy`) mean outbound TCP/TLS is blocked or
  intercepted (see [Firewall ports and NAT traversal](reference/firewall-ports.md)).
* **`relay`**: reached a relay over UDP or TCP/TLS fallback (`relay_unavailable`).
* **`path`**: direct or relayed peer path.
* **`connect:<peer>:<port>`**: dials the target service on another peer and reports the error code
  (`peer_unreachable`, `policy_denied`, `port_not_published`, or
  `service_unavailable`). If no policy rule covers both nodes, the peer is absent
  from the list of peers, so `connect:<peer>:<port>` reports `not_found` while **`policy`**
  warns that no peers are visible. Passing this node's own name reports `invalid_argument`:
  run `--connect` from another node instead.

### Stuck on relay instead of a direct connection

Run `latchet doctor` and check **`path`** and **`relay`**, or run `latchet peers`
and check the `path` column (`relay:...` or `relay-tcp:...` instead of `direct`).
`path` emits a `warn` whenever an established peer remains on a managed relay
past `initial_probing` (nodes using an outbound proxy stay `ok` as long as the
relay answers).

To see why direct UDP failed, inspect `fallback_reasons` on the `path` check in
`latchet doctor --json` or `paths[*].fallback_reason` in
`latchet doctor --report`. Relayed traffic is still end-to-end encrypted.
Staying on a relay usually means a firewall or symmetric NAT blocks UDP hole
punching (`udp_blocked`, `hole_punch_timeout`, `direct_blackhole`, or
`direct_send_error`); allowing outbound UDP and avoiding double NAT lets
Latchet upgrade to `direct` (see [Firewall ports and NAT traversal](reference/firewall-ports.md)). If the reason is `no_direct_candidates`, the peer
has not published a direct address: run `latchet doctor` on that peer to check
its network.

### A name does not resolve

Check these in order, on the machine that cannot resolve the name:

1. `latchet status`. A line that starts with `tun` and says `TUN is off` means
   no TUN device exists; the node uses the local proxy and system programs do
   not see names. See [TUN is off](#tun-is-off-and-the-node-uses-the-local-proxy).
2. `latchet peers`. The peer must be listed and `online`. A peer that policy does
   not allow you to reach is not in the list.
3. `latchet doctor`. Read the `tun-names` and `tun-dns` lines (`warn` is a hint,
   `fail` means a name goes to the wrong place now). Each says which
   file or setting it found, what Latchet did and what you can do. Typical
   cases: a line in `/etc/hosts` that someone else wrote and that names the same
   host (the doctor gives the file and the line number; delete the line or use
   the full domain name), a per-domain resolver rule owned by another program, or a
   hosts file the daemon may not write.
4. Use the full domain name, `db.<suffix>`. A short name works only where the machine
   completes it with the network suffix.
5. Test with a program that uses the system resolver, such as
   `getent hosts db.<suffix>` or `ping db.<suffix>`, not with `dig`
   (next section).

The daemon first tries to fix conflicts itself: it keeps going when the resolver
cannot be configured, writes the hosts file when the resolver is not available,
and never changes lines it did not write. It reports only what it could not solve.

### `dig` or `nslookup` finds nothing

This is normal. `dig`, `nslookup`, `host` and Node.js `dns.resolve4` send DNS
packets themselves. They do not read the hosts file and may not use the
per-domain resolver Latchet configured, so they can say `NXDOMAIN` for a name that
works in every other program. Check with a program that uses the system
resolver (`getent hosts db.<suffix>`, `ping`, `curl`). To ask Latchet's answerer
directly, use the address from `latchet status --json` (`tun.dns_address`):

```sh
dig @100.127.255.53 db.<suffix> +short
```

### Every lookup waits about 5 seconds after the daemon was killed

This happens with `--dns=resolv-conf` when the daemon ended without cleaning up
(`kill -9`, a crash, a power cut). `/etc/resolv.conf` still starts with the
address of the answerer, and nothing answers there any more, so every name lookup on
the machine waits about 5 seconds for it before it tries the next server. It lasts
until the next start of the daemon, which restores the file first. A daemon
installed as a service restarts by itself and fixes this.

To fix it by hand, start `latchet up` again (or run `latchet down`), or put the
saved copy back: `sudo cp /etc/resolv.conf.latchet*.bak /etc/resolv.conf` (the
backup sits next to the file and is named `resolv.conf.latchet.bak` or
`resolv.conf.latchet-<instance>.bak`). Plain `--dns` leaves this file alone and is not
affected.

### TUN is off and the node uses the local proxy

`latchet status` shows a line such as:

```text
tun      TUN is off: this process may not create a TUN device. Apps reach the network through the local proxy at 127.0.0.1:7378.
```

The node is online. Programs on this machine reach the network through the local
proxy, by name, and policy applies as usual; programs that do not support a proxy
do not reach it. `latchet status --json` has the same in `access`:
`reason_code` is one of (`latchet doctor` shows the same as a `tun-access` line):

* `no_permission`: the daemon was not started as root, without
  `CAP_NET_ADMIN`, or not as an administrator. Start it with the permission
  (`sudo latchet up --tun`).
  If the node runs as the service the install script set up on Linux, run the
  script again with `--tun`; the hint in `status` and `doctor` has the command.
  In Docker, the default image user is non-root (`latchet`, uid 10001), so
  `--cap-add NET_ADMIN` alone does not take effect; run with
  `--user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun`
  and `-e LATCHET_STATE_DIR=/var/lib/latchet-tun` (see
  [TUN mode in Docker](operator/install.md#tun-mode-in-docker)).
* `no_free_block`: all four blocks of local addresses are in use by other
  software on this host. `access.blocked` lists each block and what holds it. Stop
  that program, or remove its route or interface.
* `device_failed`: the TUN device could not be created or configured. On Linux
  check that `/dev/net/tun` exists and `ip` (`iproute2`) is installed; in Docker
  pass `--device /dev/net/tun` (or `devices: ["/dev/net/tun"]` in Compose); on
  Windows run the installer with `-Tun` again.

The next start tries TUN mode again; the node does not switch back by itself in
the same run. When something cannot be changed, use the proxy on purpose: see
[Local proxy](operator/local-proxy.md).

### Docker, WSL and Clash

* **Docker.** When the daemon runs on the host, containers do not use the host's
  resolver rules. Start the daemon with `--dns --dns-listen <bridge address>:53`
  and give the containers that address as their only DNS server (see
  [Containers on the same host](operator/node-networking.md#containers-on-the-same-host));
  public names are passed on to the host's own name servers. The address of the
  DNS answerer inside the block can change; the `--dns-listen` address does not.
  A Docker network that covers one of the four blocks makes Latchet take the
  next block, and your containers keep their routes.
  To run TUN mode inside the `latchet` container itself (either for the host via
  `network_mode: host` or for app containers via `network_mode: service:latchet`),
  use `--user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun`
  with `LATCHET_STATE_DIR=/var/lib/latchet-tun`; see
  [TUN mode in Docker](operator/install.md#tun-mode-in-docker). In
  `network_mode: host`, bind-mount `/etc/hosts:/etc/hosts` for node names, and
  only bind-mount `/etc/resolv.conf:/etc/resolv.conf` with `--dns=resolv-conf`
  when the host's `/etc/resolv.conf` is a regular file (not a `systemd-resolved`
  symlink).
* **WSL.** The daemon runs inside the Linux distribution and changes only that
  distribution. Windows programs do not see the names. To use names from Windows
  programs, run Latchet on Windows.
* **Clash, mihomo, Surge, sing-box.** These apps send their fake-ip range
  `198.18.0.0/15` into their own device, and Latchet skips the two blocks inside
  it (`198.19.0.0/16`, `198.18.0.0/16`). If the app runs its own TUN
  mode, make it send Latchet's own process direct and keep the local block out of
  its routes; see [Local proxy](operator/local-proxy.md#when-the-app-runs-its-own-tun-mode).
  If the app answers DNS with fake addresses, let the network suffix go to the
  system resolver or use the local proxy. When the app runs on the router
  instead, no route on this machine shows the range; Latchet sees the fake
  addresses in the DNS answers and skips the same two blocks.

### Permission denied

Connections require both an allow rule and a published port on the target node.
Run `latchet doctor --connect <peer>:<port>` and check:

* **`policy`**: rules active on this node.
* **`connect:<peer>:<port>`**: separates `policy_denied` (no allow rule) from
  `port_not_published` (target has not published the port). A peer that no
  rule connects to this node is not listed, and reports `not_found`.
  **`services`** counts
  the ports the policy denies and fails only for the other errors.
* Run `latchet policy explain <src> <dst> tcp:<port>` (add `--json` for structured output) to inspect the allow verdict, port publication status, route details, and reason from this node's network map. This check is advisory and covers only peers and routes visible to this node.
* Check the active policy rules on the **Access** tab of the panel at
  <https://app.latchet.dev> (or, on a self-hosted control host, run
  `latchet-server --data <dir> admin policy explain <src> <dst> tcp:<port>`). To validate a policy draft locally before proposing it, run `latchet policy draft-check <file> --json` (advisory local-netmap scope).

### Join key expired, invalid, or already used

Run `latchet doctor` and check **`token`**:

* `join_secret_expired`, `join_secret_revoked`, or `join_secret_exhausted`:
  create a new join key on the **Join keys** tab of the panel at
  <https://app.latchet.dev> (or on your self-hosted control server).
* `join_secret_invalid` or `invalid_join_token`: re-copy the full key including
  its `latchet1.` or `latchet1_` prefix, without extra whitespace.
* To rejoin an already registered host with a new key, run `latchet logout`
  first (with `sudo` for a system install). To add another network and stay in
  this one, see [Several networks](reference/cli.md#several-networks).

### How to uninstall Latchet

See [Uninstall](operator/install.md#uninstall) for Linux, macOS, and Windows
commands and what is removed or kept.

## Send a diagnostic report

Generate a redacted diagnostic report:

```sh
latchet doctor --report
```

Pass a path to override the default `latchet-doctor-report.json` (for example
`latchet doctor --report /tmp/latchet-diag.json`), or `-` to print the report
JSON to stdout without writing a file (for a system install,
`sudo latchet doctor --report - > latchet-doctor-report.json`).

* **Includes:** CLI and daemon versions, OS and architecture, control and peer
  path state (node and peer names, peer IPv6 addresses, and RTT), doctor check
  verdicts/codes/hints, and recent non-allowed error codes.
* **Excludes:** private keys, join keys (`latchet1.` / `latchet1_`), API tokens
  (`lct_`), PEM blocks, URL passwords, and home directory usernames.
* **Local only:** prints the human summary and writes the report with mode `0600` (owner-readable only), never sent over the network,
  and capped at 256 KiB.

## Protocol and request errors

### `invalid_request`

**When it appears.** The client and the server do not agree on the request
format, usually because they are different versions.

**How to confirm.** Run `latchet --version` and `latchet doctor --json`. The
control check reports the version the server accepted.

**What to do.** Upgrade the older side so both support the same protocol
version, then retry once.

### `invalid_params`

**When it appears.** A request field is missing or outside its documented range.
An SDK call with a bad argument or a hand-written control request produces it.

**How to confirm.** Run the same command with `--json` and read the message it
prints; it names the field. Check the field against
[the control channel specification](spec/control.md).

**What to do.** Correct the field and retry. If a generator or an SDK produced
the request, upgrade it rather than patching the bytes by hand.

### `unknown_method`

**When it appears.** The client calls a control method the server does not
implement, so one side is older.

**How to confirm.** Compare `latchet --version` with the server version and run
`latchet doctor --json`; the control check shows what registered.

**What to do.** Update the older side so both sides support the method.

### `unauthorized`

**When it appears.** A key tries an operation it may not perform, or a node-side
command tries an administration action that is only allowed through the control
plane's administration interface.

**How to confirm.** Run `latchet status --json`; if `control.state` is
`registered` the key is admitted. Administration actions run in the panel or
hosted REST API (or on a self-hosted control host with `--data` pointing at the
server directory).

**What to do.** Join again with `latchet login` or the join key for this
network, or perform the administration action in the panel or hosted REST API
(on a self-hosted server, on the control host). Administration is never
available from a node or an SDK.

### `forbidden`

**When it appears.** The network refuses the operation for this node as a whole,
not one access path. This is a network-side decision that no local setting
changes.

**How to confirm.** Run `latchet doctor --json`, `latchet events --json`, and
`latchet policy explain <src> <dst> tcp:<port> --json` (advisory for this node's
local network map). For the authoritative network-wide view, check the network's
rules on the **Access** tab of the panel (or, on a self-hosted server, ask the
operator to run `latchet-server --data <dir> admin policy explain <src> <dst> tcp:<port>`
for the access you meant).

**What to do.** Ask an administrator whether the network allows that operation
for this node. Do not work around a denial by opening a local port or a tunnel.

### `not_found`

**When it appears.** A name or id does not exist, or no rule connects this node
and that peer in either direction, so the peer is not visible to it. A proxy or
routed dial also uses it when the target is not a member and no route covers it.

**How to confirm.** Run `latchet peers --json`, `latchet routes --json` and
ask the operator to list policy proposals or join keys for the object you meant.

**What to do.** Correct the name or the id, or ask an administrator to allow the
access. For a routed target, ask for a route
that names it; never fall back to the host's own network.

### `name_taken`

**When it appears.** A node joined a locked network with a name another node
already holds, or joined an unlocked network where the requested name and every
numbered suffix (`<name>-2` through `<name>-99`) are already taken. In an
unlocked network (the default), a name collision does not fail with
`name_taken`: the control plane assigns the first free numbered suffix (for
example `web-2`), logs a warning, and returns the assigned name on `node.name`
(or `latchet status`).

**How to confirm.** Check the **Nodes** tab of the panel (or, on a self-hosted
server, run `latchet-server --data <dir> admin node list`) and look for the name
and its numbered variants. In a locked network, the join log shows the rejected
registration.

**What to do.** Start the node with another `--name`, or remove old offline
nodes that still hold the name. In a locked network, ask the operator for a join
key whose grant carries another name. In an unlocked network, read `node.name`
(or `latchet status --json`) after startup to see the name the network actually
assigned.

### `node_key_in_use`

**When it appears.** A node joined a hosted network while its saved node key is
still registered in a different network. A self-hosted server holds one network
and never sends this code.

**How to confirm.** The node has a `node.key` in its state directory from an
earlier join. The error from the failed start carries the code.

**What to do.** Remove the node from the other network, or delete `state.json`
and `node.key` from the state directory and join again with a new join key.

### `version_unsupported`

**When it appears.** The node and the control plane run different protocol
versions. The control plane rejects the node at registration; the message names
both releases and the hint says which side to upgrade to which release. A `latchet` command also
reports it when the daemon it talks to comes from another release: the daemon
keeps running while the binary is upgraded, and the two then speak different
versions of their local protocol.

**How to confirm.** Run `latchet --version`, then `latchet doctor --json` and read
the control check message. When the message names the local protocol, it is the
command and the daemon that differ.

**What to do.** Follow the hint: upgrade the control plane to the release the
node runs, or upgrade the node to the release the control plane runs. For
a command and a daemon from different releases, restart the daemon with the
installed binary: restart its service (for example `systemctl restart latchet`), or end the old
`latchet` process and start it again with `latchet up`. Running the installer
again does this too. `latchet down` also stops a daemon of 0.2.7.

### `frame_too_large`

**When it appears.** A control frame exceeded 1 MiB or a UDP datagram exceeded
65,507 bytes.

**How to confirm.** The message names the limit. Run `latchet doctor --json` to
rule out a network that is too large for one message, and check the size of what you send.

**What to do.** Send less: split a batch, shorten a policy document or keep a
datagram inside the limit.

### `rate_limited`

**When it appears.** One source address tried to join too many new nodes, or a
node sent too many requests, in a short time. Nodes that are already in the
network reconnect without counting toward the address.

**How to confirm.** For a registration, the node's log says the control plane
refused it because too many came from this address. Otherwise run
`latchet doctor --json` and check the control check.

**What to do.** Wait a moment and retry; the client backs off automatically. Do
not restart in a loop, which only extends the wait.

### `resource_limit`

**When it appears.** A configured limit is reached: join key uses, child nodes of
a delegable key, registered nodes or connections.

**How to confirm.** Check the **Join keys** and **Nodes** tabs of the panel (or,
on a self-hosted server, run `latchet-server --data <dir> admin key list` and
`latchet-server --data <dir> admin node list`, and read the server log).

**What to do.** Free the resource, send smaller batches, or ask the operator to
raise the limit for this network.

### `internal`

**When it appears.** The control plane hit an unexpected error while handling an
otherwise valid request.

**How to confirm.** Read the server log; it carries the same code. Run
`latchet doctor --json` to confirm the node side is otherwise healthy.

**What to do.** Retry once. If it repeats, report the code and the server log
lines; nothing on the node side fixes it.

## Identity and registration errors

### `join_secret_required`

**When it appears.** A node has no saved identity and no join key was given,
or the server expects the join key that this attempt did not send.

**How to confirm.** Run `latchet doctor --json`; the token check fails with this
code when no join key is available.

**What to do.** On the hosted service, run `latchet login` and confirm in the
browser. Otherwise put the join key in `LATCHET_JOIN` (or pass `--join`) and
start the node again.

### `join_secret_invalid`, `invalid_join_token`

**When it appears.** The join key is malformed, mistyped, or truncated and
cannot be parsed or accepted.

**How to confirm.** Run `latchet doctor --json` and read the token check. Do not
print the token itself: it is a credential.

**What to do.** Copy the whole join key again, including its `latchet1.` or
`latchet1_` prefix, and keep it in `LATCHET_JOIN` without editing.

### `join_secret_expired`, `join_secret_revoked`, `join_secret_exhausted`

**When it appears.** The join key reached its lifetime, was revoked on the
control plane, or reached its maximum number of admitted nodes.

**How to confirm.** Check the key's status, lifetime, and remaining uses on the
**Join keys** tab of the panel (or, on a self-hosted server, run
`latchet-server --data <dir> admin key list`); `latchet doctor --json` reports the
same code on the token check.

**What to do.** Create a new join key in the panel or ask an administrator for one.

### `node_expired`

**When it appears.** This node reached the lifetime its admission granted, for
example an ephemeral node in CI.

**How to confirm.** Look for `node_expired` in the service logs or the
foreground daemon's output. A running daemon clears its saved identity and
exits when it receives this notice. After exit, `latchet status --json` reports
`not_running`.

**What to do.** On a hosted network, run `latchet login` to join again.
On a self-hosted network, create a new join key on the control server.

### `node_removed`

**When it appears.** An administrator removed this node from the network.

**How to confirm.** Look for `node_removed` in the service logs or the
foreground daemon's output. A running daemon clears its saved identity and
exits when it receives this notice. After exit, `latchet status --json` reports
`not_running`.

**What to do.** On a hosted network, run `latchet login` to join again.
On a self-hosted network, create a new join key on the control server.

### `node_limit`

**When it appears.** The network already holds as many nodes as its plan or
operator allows, so a new node cannot register.

**How to confirm.** `latchet status --json` shows this code in `control`. Check
the **Nodes** tab in the panel (or, on a self-hosted server,
`latchet-server --data <dir> admin node list`) to see the nodes that are counted.

**What to do.** Remove nodes you no longer use, or upgrade your plan (on a
self-hosted server, raise the configured limit).

### `server_key_changed`

**When it appears.** The control plane rotated its server key and this node pins
only the old key, so it cannot authenticate. Retrying does not help.

**How to confirm.** `latchet doctor --json` reports this code on the control
check. On a self-hosted server, `latchet-server --data <dir> admin key list` marks
keys issued before the rotation with this code and the switch time.

**What to do.** Sign in again with `latchet login`, or create a new join key in
the panel, put it in `LATCHET_JOIN`, and start the same node again. The join key
carries the current server key.

### `discovery_unreachable`

**When it appears.** The node was given a short join key (`latchet1_...`) and
could not download the discovery document from the domain at the end of the
key: the name does not resolve, nothing answers HTTPS on port 443, the answer is
not status 200 (a redirect counts), or the download took longer than 10 seconds.

**How to confirm.** Run `curl -k https://<domain>/.well-known/latchet-join` from
the same host, with `<domain>` taken from the end of the key.

**What to do.** Publish the document the server printed with the key at that
URL, or start the node with the full join key instead.

### `discovery_too_large`

**When it appears.** The answer at the discovery URL has more than 16 KiB of
headers or more than 64 KiB of body.

**How to confirm.** Fetch the URL with `curl -k -i` and look at its size.

**What to do.** Serve the document file the server printed, unchanged, as the
only content at that path.

### `discovery_invalid`

**When it appears.** The answer at the discovery URL is not a plain HTTP/1.1
response with the document as its body, or the document is not the format the
server prints. Chunked transfer encoding is refused.

**How to confirm.** Fetch the URL with `curl -k -i`; the body must be one JSON
object with `payload` and `signature`.

**What to do.** Publish the document exactly as the server printed it, as a
static file. Configure the web server to send a `Content-Length` for it.

### `discovery_key_mismatch`

**When it appears.** The document at the discovery URL names a server key whose
fingerprint is not the one in the short key: the domain serves another network's
document, or the server key was rotated after the key was printed.

**How to confirm.** Compare the URL the key points at with the network the key
was created for; on a self-hosted server, `latchet-server --data <dir> admin key list`
marks keys created before a rotation.

**What to do.** Fix the domain's document, or ask the administrator for a new
join key.

### `discovery_signature_invalid`

**When it appears.** The document's signature does not verify under the server
key it names, so something in the document was changed after the server signed
it.

**How to confirm.** Compare the published file with the one the server printed;
any difference, including in the endpoints, makes the signature fail.

**What to do.** Publish the printed document unchanged. If the published copy is
identical, something between the host and the node altered it; use the full join
key until that is found.

### `invalid_name`

**When it appears.** The requested node name is not a DNS label: it has uppercase
letters, a space, a leading or trailing hyphen, or more than 63 characters.

**How to confirm.** Run `latchet up --name <node-name>` again with a corrected value;
the message names the value it rejected.

**What to do.** Use lowercase letters, digits and hyphens, at most 63 characters,
without a leading or trailing hyphen.

### `permission_denied`

**When it appears.** The process cannot read or write the state directory,
daemon socket, or key file, usually because root or another user owns them (for
example `/var/lib/latchet` on a system install).

**How to confirm.** Check ownership of the state directory named in the error
message. The node key and daemon socket are owner-only.

**What to do.** For a system install, run with `sudo` (or an Administrator
PowerShell on Windows). Otherwise run as the directory owner, or start a user
daemon with `latchet up`.

### `state_corrupt`

**When it appears.** A saved state file is unreadable or inconsistent, for
example after a crash or a hand edit.

**How to confirm.** Run `latchet status --json`; the daemon fails with this code.
`latchet doctor --json` reports the same on the token check.

**What to do.** Restore the state directory from a backup, or join again with a
fresh join key. Do not edit the files by hand.

### `state_old`

**When it appears.** The state directory was written by an older release of
Latchet, for example after an upgrade from an earlier build, and this release
does not read that format. The file is not damaged. The daemon stops at start
with this code, and the installer repeats the message when an upgrade ends this
way.

**How to confirm.** Run `latchet up --state-dir <dir>`; the message names the
state file that this release cannot read.

**What to do.** The old node cannot be carried over. Remove it on the **Nodes**
tab of the panel (or, on a self-hosted server, with
`latchet-server admin node remove <node-name>`), so its name is free. Move the state
directory away (the default is `/var/lib/latchet` for a system install and
`~/.latchet` with `--user`), then join again with `latchet login` or a new join
key. A state file that is broken rather than old reports `state_corrupt`.

### `delegation_denied`

**When it appears.** This node tried to mint a join key, but its own join key
has no delegation scope.

**How to confirm.** Check the key's delegation setting on the **Join keys** tab
of the panel (or, on a self-hosted server, run
`latchet-server --data <dir> admin key list`; `delegable` is `null` for a key that
may not mint tokens).

**What to do.** Create a delegable join key in the panel (or ask an
administrator for one), or create the child join key directly in the panel.

### `delegation_tag_denied`

**When it appears.** A minted token asks for tags outside the delegation scope.
An empty tag list fails earlier with `invalid_argument` in SDK clients or
`invalid_params` on direct control requests.

**How to confirm.** Check the parent join key's allowed tags on the **Join keys**
tab of the panel (or, on a self-hosted server, run
`latchet-server --data <dir> admin key list` and check `delegable.tags`).

**What to do.** Have the orchestrator request a non-empty subset of the tags the parent key allows.

### `delegation_ttl_denied`

**When it appears.** A minted token asks for a lifetime longer than the
delegation scope allows.

**How to confirm.** Check the parent join key's maximum lifetime on the
**Join keys** tab of the panel (or, on a self-hosted server, run
`latchet-server --data <dir> admin key list` and check `delegable.max_ttl`).

**What to do.** Ask for a shorter lifetime, no longer than the scope maximum.

### `delegation_limit`

**When it appears.** This node already holds the maximum number of live child
nodes its delegable key allows.

**How to confirm.** Check the live child nodes on the **Nodes** tab of the panel
(or, on a self-hosted server, run `latchet-server --data <dir> admin node list`).
The key's scope shows the maximum.

**What to do.** Wait for a child to expire, or ask an administrator to raise the
limit of the delegable key.

## Access, path and relay errors

### `policy_denied`

**When it appears.** The policy does not allow this source, destination and port,
and another rule or route makes the destination visible to the source (otherwise
the dial reports [`not_found`](#not_found)). A routed dial also reports it when no route of this node covers the target and
port. A cross-organization connector also returns `policy_denied` when its gate
refuses a routed request: no valid doubly signed authorization covers the source
node's key, target and port (including when the file has not been delivered or
was ignored because of an invalid structure, signature, network id or version),
the authorization's `not_after` has passed (enforced on the connector's own
clock with no grace window), one side published a revocation covering the
authorization or vendor node key, the authorization's concurrent stream limit
(`max_streams`) or new-stream rate limit (`max_new_streams_per_sec`) is
exhausted, or the request is UDP to a routed address.

**How to confirm.** Run `latchet events --json`; denied accesses appear with
result `denied`. Check the active rules on the **Access** tab of the panel (or,
on a self-hosted server, run
`latchet-server --data <dir> admin policy explain <src> <dst> tcp:<port>`).
`latchet doctor --json` reports a policy that relates this node to no peer. For
a cross-organization connector, run it with `RUST_LOG=debug` to log gate
refusals: the debug line reports the reason as `Subject` or `Limit` with no
authorization id, and does not distinguish missing, expired or revoked. Check
the authorization files in the connector's directory, compare each `not_after`
with the connector's current time, and inspect the revocation lists in the
connector's `customer/` and `vendor/` subdirectories and their `list_version`
against `cross-org-state.json`.

**What to do.** A standalone `doctor` check stops its node when it finishes.
Ask an administrator for access. If the node that needs access runs a daemon,
you can request access there with
`latchet request <node>:<port> --reason "<why>" --json` (add `--udp` for UDP).
Check the outcome with `latchet request --list --json`. Never widen the bind,
open a port or add a tunnel to get around it. For a cross-organization
connector denial, have both sides sign an authorization that lists the target,
the port and the source node's public key, then place it in the connector's
authorization directory. An expired authorization cannot be renewed in place, so
issue a new one with a valid time window before it is needed. If a revocation
caused the denial, find out which side revoked and why; restoring access needs
both sides to sign a new authorization. If `Limit` caused the denial, reduce
concurrent streams or the connection rate (or issue a new authorization with
higher limits); for UDP, use TCP because cross-organization authorizations cover
only TCP services.

### `ambiguous_route`

**When it appears.** An IP-only dial matched routes through two different
connectors, so sending it to either one could reach the wrong private service.

**How to confirm.** The error is returned before a connection is opened. Run
`latchet routes --json` and look for the destination address under more than one
`via`; a router that overlaps only with itself is not ambiguous.

**What to do.** Dial through a named route with the SDK's routed dial, or ask an
administrator to narrow the overlapping route targets so only one connector
covers the address.

### `port_not_published`

**When it appears.** The destination does not publish that port. A router whose
router role is off also answers every routed request with it.

**How to confirm.** Run `latchet peers --json` and check the peer's `services`.
`latchet events --json` shows result `not_published`. `latchet doctor --json`
warns in the router check when the policy routes through this node but its router
role is off; `latchet routes` and `latchet status` on a source say "router not
enabled on the node" for the route.

**What to do.** Publish the port on the destination node with `latchet expose add`,
use a port it does publish, or run `latchet set router on` on the connector.

### `service_unavailable`

**When it appears.** A dial reaches the destination node, but that node has
probed its local published service and found nothing accepting connections, so
the destination is marked as having the service unavailable.

**How to confirm.** Run `latchet doctor --json --connect <node>:<port>`; the check reports
`service_unavailable` when the destination's published port has no working
local listener.

**What to do.** Start the local service on the destination node (or point the
published port at the right process), wait one probe interval (10 seconds) and
retry. A service that recovers is published as available again automatically.

### `peer_unreachable`

**When it appears.** No path to the peer worked: no direct path and no relay.

**How to confirm.** Run `latchet peers --json` and look at `online` and `path`,
then `latchet ping <node> --json` and `latchet doctor --json`; the path and relay
checks name the failing part.

**What to do.** Check that the peer is running and that the network has a relay
this host can reach, then retry. Do not retry forever: report the path and relay
results.

### `peer_paused`

**When it appears.** The destination node intentionally entered silent power
mode, sent `pause` to the control plane, and closed its connections so it emits
no network traffic until the host app wakes it.

**How to confirm.** Run `latchet peers --json`; the destination's entry carries
`"online": false` and `"paused": true`.

**What to do.** Wait until the peer app returns to the foreground, or wake that
device through your application's push notification (APNs or FCM) so it calls
`set_power_mode` back to foreground before dialling again.

### `unsupported`

**When it appears.** The requested operation is not supported. Read the message.

**How to confirm.** Read the message; it names the operation. `latchet doctor
--json` confirms the versions in use.

**What to do.** Use a supported operation, or upgrade both sides.

### `relay_unavailable`

**When it appears.** No relay is reachable, so a peer behind NAT cannot be
reached through one.

**How to confirm.** Run `latchet doctor --json`; the relay check probes the relays
in the network over UDP and the TCP fallback. `latchet peers --json` shows
which paths are missing.

**What to do.** Check that the relay runs and that this host may send UDP (or
TCP fallback) to it, then retry (see
[Firewall ports and NAT traversal](reference/firewall-ports.md)). A network
without a relay still works over direct paths only.

### `relay_auth_failed`

**When it appears.** A relay refused this node's authentication: a stale cookie,
a ticket it cannot verify or a failed node signature.

**How to confirm.** Run `latchet doctor --json` and check the relay check, then
restart the node so it fetches fresh peer data and relay tickets.

**What to do.** Restart the node so it refreshes its peer data and reconnects to the relay. If the code
keeps appearing, report the relay id and the time.

### `ticket_invalid`

**When it appears.** The relay cannot verify the ticket this node presented,
usually because the ticket was issued by a different server key or was altered.

**How to confirm.** Run `latchet doctor --json` and check the relay check, then
restart the node to fetch a current ticket.

**What to do.** Restart the node to refresh its tickets. If it persists, check that the server
keys of the node and the relay belong to the same network.

### `ticket_expired`

**When it appears.** The relay ticket passed its lifetime before the connection
was established.

**How to confirm.** Run `latchet doctor --json` and check the relay check and
`latchet status --json`; a node that has not refreshed its peer data holds old
tickets.

**What to do.** Let the node refresh its peer data and reconnect to the relay,
or restart it once.

### `control_unavailable`

**When it appears.** The control plane address in the join key or the saved
state does not accept a TCP connection.

**How to confirm.** Run `latchet doctor --json`; the control check reports
`control_unavailable` and the attempt count. `latchet status --json` shows
`control.state` as `reconnecting`.

**What to do.** Check the control address in the join key and that outbound TCP
to it is allowed, then retry (see
[Firewall ports and NAT traversal](reference/firewall-ports.md)). The node keeps
retrying with backoff.

### `tls_invalid`

**When it appears.** The certificate a peer presents does not match the ed25519
key the node expects.

**How to confirm.** Run `latchet doctor --json`; the control check shows the
failure and, with a proxy configured, the proxy check reports an intercepting
proxy.

**What to do.** Use the join key of this network; a join key from another network
carries another server key. If a proxy is configured, add the control endpoint to
`NO_PROXY` or use a proxy that only tunnels TCP.

### `address_invalid`

**When it appears.** A node reported an address that cannot be used, for example
an unspecified address (`0.0.0.0`, `::`), a multicast or broadcast address, or
port 0. Reports come from an SDK call, the registration request or a manual
address setting.

**How to confirm.** Run `latchet status --json` and `latchet doctor --json`; the
message names the rejected address. Check the value passed to the SDK or the CLI.

**What to do.** Use a unicast IPv4 (`<ipv4>:<port>`) or bracketed IPv6
(`[<ipv6>]:<port>`) address of a local interface and a port between 1 and 65535.

### `service_invalid`

**When it appears.** A published service is malformed or listed twice: a port
outside 1-65535, or the same protocol and port twice.

**How to confirm.** Run `latchet services --json` and check the published list.

**What to do.** Publish distinct TCP or UDP ports between 1 and 65535.

### `timeout`

**When it appears.** An operation passed its deadline before it finished. The
network is slow, a peer is unreachable or a dial waited on a path that did not
come up.

**How to confirm.** Run `latchet doctor --json`, `latchet ping <node> --json` and
`latchet events --json` for the same target around the same time.

**What to do.** Check connectivity and retry once. Increase a deadline only when
the network is slow, not to hide an unreachable peer.

### `cancelled`

**When it appears.** The operation was cancelled: an interrupt, a dropped call
or a stopping node.

**How to confirm.** Run it again; a repeat means something else is stopping it.

**What to do.** Run the operation again.

## Policy, ingress and administration errors

### `invalid_policy`

**When it appears.** The control plane rejects a policy document: a rule, a
selector, a port or a route is invalid.

**How to confirm.** Read the validation error on the **Access** tab of the panel
or in the hosted API response (on a self-hosted server, run
`latchet-server --data <dir> admin policy check latchet-policy.json`; it names the
invalid part without creating a proposal).

**What to do.** Fix the named rule, selector or port and submit the proposal
again.

### `policy_test_failed`

**When it appears.** A policy self test does not match what the rules do. The
message names the test index.

**How to confirm.** Read the failing test index on the **Access** tab of the
panel or in the hosted API response (on a self-hosted server, run
`latchet-server --data <dir> admin policy check latchet-policy.json`).

**What to do.** Correct the draft rules to meet the test expectation, then submit
the proposal again.

### `invalid_endpoint`

**When it appears.** A public ingress declaration is invalid: a gateway, target,
protocol, port or CIDR is wrong.

**How to confirm.** Check the **Public ingress** tab of the panel (on a
self-hosted server, run
`latchet-server --data <dir> admin policy check latchet-policy.json` and
`latchet-server --data <dir> admin endpoint list`).

**What to do.** Fix the name, gateway, target, protocol, port or CIDR list and
submit the proposal again. Only a human decides on public ingress.

### `endpoint_conflict`

**When it appears.** Two public ingress entries clash on a gateway or on a
listen port.

**How to confirm.** Check existing entries on the **Public ingress** tab of the
panel (or, on a self-hosted server, run
`latchet-server --data <dir> admin endpoint list`) and compare them with the
proposed endpoints.

**What to do.** Pick a different name, listen port or gateway, or remove the
conflicting entry.

### `policy_modified`

**When it appears.** On a self-hosted server, the `policy.json` file changed
outside the proposal and approval flow. The server refuses to load it.

**How to confirm.** Run `latchet-server --data <dir> admin policy show` and compare
its version with the last proposal you approved. The server log names the file.

**What to do.** Restore the policy file from a proposal and apply it again. Only
the server writes the policy file.

### `confirmation_required`

**When it appears.** Applying a proposal needs a human confirmation and the
request ran without one.

**How to confirm.** Review the proposal's reachability difference in the panel
(or in the self-hosted CLI diff) before applying it.

**What to do.** Approve the proposal in the panel (or, on a self-hosted server,
run the apply interactively or pass `--yes-i-reviewed <proposal-id>` with the same proposal
id after reviewing the difference).

### `audit_log_invalid`

**When it appears.** A self-hosted approval log export, an entry or the
checkpoint is not valid, or the checkpoint was signed by a different key.

**How to confirm.** Run
`latchet audit verify <dir> --log-key <hex-key>` with the key that
`latchet-server --data <dir> admin audit key` prints. This command checks
self-hosted transparency log exports only.

**What to do.** Check that the directory is the export the control plane wrote
and that the key belongs to the same log. If both are right, the export cannot be
trusted.

### `audit_inconsistent`

**When it appears.** The earlier checkpoint is not a prefix of this log: entries
were rewritten, or the checkpoint belongs to another log or network.

**How to confirm.** Run
`latchet audit verify <new-export> --log-key <hex-key> --previous <old-export>/checkpoint.txt`.

**What to do.** Use the previous checkpoint of the same log and network, and keep
verified checkpoints between reviews.

### `netmap_invalid`

**When it appears.** The peer and policy data the control plane sent failed
validation on the node. The node refuses to apply data it cannot trust.

**How to confirm.** Run `latchet doctor --json`; the control check reports the
code, and the node log names the rejected version.

**What to do.** Report it to the network operator. A node cannot repair data the
control plane produced. When the message says that the server put this node in
another network, leave with `latchet logout` and join again with a new key.

### `netmap_too_large`

**When it appears.** The peer and policy data for the network is larger than
32 MiB. Data above 1 MiB is delivered in parts, up to that limit.

**How to confirm.** Run `latchet doctor --json` and read the control check; the
server log names the size and the limits.

**What to do.** Ask the operator to reduce the number of nodes, services or public
ingress entries in this network.

### `invalid_argument`

**When it appears.** A command line or SDK argument was rejected: an unknown
value, an out-of-range number or a flag that does not apply. For
cross-organization access, `invalid_argument` comes only from signing or
recording an invalid object, and from loading the connector at startup (missing
or malformed pinned public keys, unreadable directory, corrupt state file, or
more persisted revocation entries than the connector allows). The connector
silently ignores authorization and revocation files with an invalid structure,
signature, network id or version, and discards reload errors after startup.

**How to confirm.** Run the command with `--help` and compare the accepted
values with what you passed. The message names the argument or failure. When
signing, recording, or starting a cross-organization connector fails, check the
pinned public key files, the connector directory and `cross-org-state.json`, and
verify that signed objects were not edited after signing.

**What to do.** Pass a documented value and retry. For a rejected
cross-organization object during signing or recording, have the sender re-sign
the object and deliver it again; never edit a signed object by hand. For a
connector startup failure, fix the pinned key files, directory or state file; if
the connector exceeded its persisted revocation limit, contact both
authorization publishers to provision a new connector and reissue the grants
that should stay active.

### `not_running`

**When it appears.** No CLI daemon is running in the selected state directory
(or in the default user and installed service directories when `--state-dir` is
omitted), or `latchet up` was run with `--state-dir` omitted on a machine whose
installed system or per-user service is stopped. This also happens when you
point CLI commands (`status`, `down`, `doctor`) at the state directory of a
running embedded SDK node: SDK nodes run inside the application process and do
not open a CLI daemon socket (`daemon.sock`), so the CLI reports `not_running`
and names the running SDK process (`sdk.lock`) instead of trying to stop or
displace it. When an installed service is stopped and has no saved node
identity (for example after removing `/var/lib/latchet`), `latchet status`
reports that the service is stopped and not logged in rather than falling back
to the user state directory.

**How to confirm.** Run `latchet status --json`; the message names the directory
checked and says whether an embedded SDK process is holding that state
directory.

**What to do.** If the message says an SDK process is running with that state
directory, inspect the node through the SDK (`node.status()`, `node.peers()`)
and stop it from your application (`node.shutdown()`) or by stopping that
process; do not run `latchet up` on the same state directory. If the machine is
not logged in yet, run `latchet login` (when a system or per-user service is
installed, omitting `--state-dir` writes the node identity into that service's
state directory and starts the service when permitted). Otherwise start the
installed service using the command in the hint (for example
`systemctl start latchet`), or start a separate foreground daemon with
`latchet up --state-dir <dir>`.

### `already_running`

**When it appears.** A daemon or SDK process owns this state directory, or `latchet up`
was run with `--state-dir` omitted while an installed system or per-user service
is already present on the machine, so a second daemon is refused.

**How to confirm.** For an SDK node, check which application process uses the
directory. Inspect the node with `node.status()` in that process. For a daemon,
run `latchet status --json` (with `sudo` for a system service on Linux or macOS).

**What to do.** Give each SDK worker its own state directory and node name.
For a daemon, use the running instance. If its status is `waiting`, write the
join key to the file named by `--join-file`. To sign in with a browser instead,
run `latchet down` and then `latchet login` with the same `--state-dir`.
For a separate daemon, choose a different `--state-dir`.

### `io_error`

**When it appears.** A local file or socket operation failed: a missing path, a
permission problem, a full disk or a socket that went away.

**How to confirm.** The message names the path or socket. Check that it exists
and that the filesystem has free space.

**What to do.** Create the path, fix its permissions or free space, then retry.

### `unknown`

**When it appears.** The peer reported an unknown error code.
The peer's message and hint are kept as they are.

**How to confirm.** Read the message and hint; they come from the peer.
`latchet doctor --json` confirms the versions in use.

**What to do.** Update the client to a version that knows the code, and report
the code and message if it keeps appearing.

## The checks `latchet doctor --json` runs

`latchet doctor --json` prints one object with a `checks` array. Each entry has a
`name`, a `verdict` of `ok`, `warn` or `fail`, a `message` and, on a failure, a
`code` and a `hint`. The command exits with status 1 when any check fails.

The checks run against the running daemon when there is one and standalone
otherwise. `mode` in the output says which.

### token

**When it appears.** The first check. It reports whether a join key is present
and whether the control plane accepted it.

**How to confirm.** Run `latchet doctor --json`; the message says whether the node
is registered, whether the join key is valid, or which code the server answered.

**What to do.** On a `fail`, read the code in the check and follow that section of
this page. A missing join key means the node never joined.

### control

**When it appears.** Every run. It reports the control connection state.

**How to confirm.** Run `latchet doctor --json`; the message names the state
(`registered`, `connecting`, `reconnecting`, `failed`) and, on a failure, the
error code the control plane returned.

**What to do.** Fix the control connection first: the later checks are skipped or
misleading without it.

### proxy

**When it appears.** Only when an outbound proxy is configured through
`LATCHET_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`. It reports whether the proxy
tunnels TLS or terminates it.

**How to confirm.** Run `latchet doctor --json` and read the proxy check; it names
the proxy and the certificate it saw. The check also runs when the value itself
cannot be parsed.

**What to do.** Latchet pins the control plane key, so a proxy that decrypts TLS
cannot be used. Add the control endpoint to `NO_PROXY` or use a proxy that only
tunnels TCP.

### relay

**When it appears.** Every run once the node has joined. It probes each
relay of the network over UDP and over the TCP fallback.

**How to confirm.** Run `latchet doctor --json`; the message names the relay that
answered and the time it took, or lists the probes that failed.

**What to do.** Start the relay, or allow outbound UDP to it. A network without a
reachable relay still works for peers that have a direct path.

### relay-route

**When it appears.** Only as a `warn`, when the node uses TUN and the user
running doctor may not mark sockets. The relay probe then goes through the
tunnel, so its result may differ from what the daemon sees.

**How to confirm.** Run `sudo latchet doctor --json`; the check is gone.

**What to do.** Go by the result of the run with `sudo`.

### path

**When it appears.** Every run once the node has joined. It reports how
many visible peers have an established path.

**How to confirm.** Run `latchet doctor --json`; the message lists each peer with
its path, round-trip time, and plain-language fallback reason when applicable.
When any established peer has a fallback reason, the `path` check includes a
structured `fallback_reasons` array (`[{"peer", "reason"}]`), and
`latchet doctor --report` records per-peer `paths[*].fallback_reason`.

`path` returns `warn` in these peer path cases (as well as when the node has no
network map or no visible peers):

* **All visible peers are offline.** No peer is online to establish a path to.
* **No established connection yet.** Online peers are visible, but no traffic
  has opened a connection to them yet.
* **Relay failed while peers use a managed relay.** The `relay` check failed
  while one or more established peers are routed over a managed relay
  (`relay:...` or `relay-tcp:...`), so those paths may no longer work.
* **Managed relay use past `initial_probing`.** One or more established peers
  are using a managed relay and have moved past initial direct-path probing.

A relayed peer with `fallback_reason` equal to `initial_probing` stays `ok`
while Latchet is still trying a direct path. A node configured with an outbound
proxy also stays `ok` on relayed paths as long as the relay answers.

**What to do.**

* If all visible peers are offline, start Latchet on another node and run
  `latchet doctor` again.
* If no connection is established yet, open a connection to a peer and run
  `latchet doctor` again.
* If the `relay` or `control` check failed, fix that check first.
* If `path` warns about managed relay use past `initial_probing`, check
  `fallback_reasons` in `latchet doctor --json` or `paths[*].fallback_reason` in
  `latchet doctor --report`:
  * `no_direct_candidates`: the peer has not published a direct address. Run
    `latchet doctor` on that peer to check its network.
  * `udp_blocked`, `hole_punch_timeout`, `direct_blackhole`, or
    `direct_send_error`: outbound UDP is blocked, timed out, refused, or
    stopped passing traffic. Allow outbound UDP (the relay UDP ports and
    ephemeral UDP ports for direct peer-to-peer traffic) in your firewall or NAT,
    then run `latchet doctor` again (see
    [Firewall ports and NAT traversal](reference/firewall-ports.md)).

### policy

**When it appears.** Every run. It reports how many peers the policy relates this
node to.

**How to confirm.** Run `latchet doctor --json`; a `warn` means no other nodes
are visible to this node yet (either this is the first node in a new network, or
no policy rule allows it to reach any peer). The first node in an empty network
still reports `ok: true`.

**What to do.** If this is the first node in the network, add a second one.
Otherwise ask an administrator to add an allow rule for this node; access that
no rule allows is denied by default.

### services

**When it appears.** Every run. It dials up to eight published peer ports and
checks that each peer really publishes the ports it advertises.

**How to confirm.** Run `latchet doctor --json`; the message names the failing
peer and port and carries the code from the dial.

**What to do.** Follow the code: `port_not_published` means the peer stopped
publishing the port, `service_unavailable` means the peer publishes the port but
its local backend service is not reachable, and `peer_paused` means the peer is
paused in silent power mode. A port the policy does not allow this node to reach
is not an error: the message counts it as denied by default, and `latchet doctor
--connect <node>:<port>` still reports it as `policy_denied` when you ask for it.

### connect

**When it appears.** Once per `--connect <node>:<port>` (or `udp:<node>:<port>` /
`tcp:<node>:<port>`) you pass. The check name is `connect:<node>:<port>` (or
`connect:<proto>:<node>:<port>` when a protocol is specified explicitly), so a
script can tell several probes apart.

**How to confirm.** Run `latchet doctor --json --connect db:5432` from a peer
node; the check performs a real dial through the network and reports the outcome
and the elapsed time. When no protocol is written, `doctor` probes UDP
automatically if the peer publishes only UDP on that port, and TCP otherwise.
Passing this node's own name fails with `invalid_argument` because `--connect`
tests reaching another peer across the network (use `latchet services` on the
local node instead).

**What to do.** Follow the code the check carries. A successful check proves the
whole path, the policy and the published port.

### routes

**When it appears.** Every run. It reports the policy routes this node may use,
grouped by the router that serves them.

**How to confirm.** Run `latchet doctor --json`; the message names the routes and
their routers, or says that no route names this node.

**What to do.** Nothing when the list is empty and the node uses direct peers.
When a route has the wrong router, ask the administrator to correct the policy.

### router

**When it appears.** Every run. It reports whether this node serves the routes
the policy sends through it.

**How to confirm.** Run `latchet doctor --json`; a `warn` means the policy routes
traffic through this node but its router role is off.

**What to do.** Run `latchet set router on` on the node, with no restart, if it is
meant to be a connector, or ask the administrator to change the policy if it is not.

### exit-node

**When it appears.** While the `exit-node` setting is on. It carries the same
sentence `latchet status` shows on its `exit` line.

**How to confirm.** Run `latchet doctor --json`; `ok` names the router that carries
this machine's traffic. A `warn` says why the exit node carries none or only a part of it.

**What to do.** Follow the reason in the check:

- No approved exit route: ask the administrator to approve a route to `0.0.0.0/0`
  whose `src` names this node.
- The router is not reachable or does not forward: start it, or run
  `latchet set router on` on it.
- TUN mode is off: run `latchet set tun on`.
- Another VPN or proxy app takes the traffic: turn off its full tunnel or TUN mode.
  Latchet does not change routes of other programs.
- The daemon could not mark its own connections: it needs `CAP_NET_ADMIN`. For the
  service on Linux, run the install script again with `--tun`.

To use this machine's own connection instead, run `latchet set exit-node off`. See
[Send all of a machine's traffic through an exit node](reference/recipe-full-tunnel-linux.md).

### tun-access

**When it appears.** When the node was asked for TUN mode and could not start it. It
carries the same sentence `latchet status` shows on its `tun` line.

**How to confirm.** Run `latchet doctor --json`; the `warn` says why TUN mode is off
and whether the node reaches the network through the local proxy meanwhile. The next
start tries TUN mode again.

**What to do.** Follow the hint in the check. The usual causes are a missing
permission (root or `CAP_NET_ADMIN` on Linux, `sudo` on macOS, an administrator on
Windows), no TUN device on the machine, or every local address block taken by other
software. See [TUN is off](#tun-is-off-and-the-node-uses-the-local-proxy).

### tun-block

**When it appears.** While TUN mode runs, when the node did not use the first local
address block. A node that never ran before says which block it picked; a node that
had a block, or that had to leave one while running, says it moved to the next free one.

**How to confirm.** The message names what held the first block. A first start reads
"Local addresses use 198.19.0.0/16 because ..."; a real move names both blocks, for
example "Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because ...". The
check is `ok`: nothing is broken.

**What to do.** Nothing. Applications that cached an old address can fail to
connect for up to 60 seconds and then recover. The node keeps the block it moved
to, also after the other program stops; see [tun-addr](#tun-addr).

### tun-addr

**When it appears.** Every run. It compares the local
address blocks TUN mode can use with the interfaces and routes of this host, and
checks that at least one of them is free of the control plane, a relay, the
default gateway, a system name server and any other software's addresses.

**How to confirm.** Run `latchet doctor --json`. Without `--tun` a `warn` means
the node would fall back to the local proxy because every block is taken. With
`--tun` running, a `fail` means the block in use now overlaps an address on this
host.

**What to do.** Nothing in the usual case: when Tailscale, a proxy app's fake-ip
range, Docker or a VPN holds a block, Latchet takes the next one by itself and
`latchet doctor` reports it in a `tun-block` line ("Local addresses use
198.19.0.0/16 because ..." on a first start, "Local addresses moved from
100.127.0.0/16 to 198.19.0.0/16 because ..." when a block in use was left). Applications that cached an
old address can fail to connect for up to 60 seconds and then recover. The node
keeps the block it moved to. When all four are taken, the node uses the local proxy
(see [TUN is off](#tun-is-off-and-the-node-uses-the-local-proxy)); stop the program
that holds a block and start TUN mode again, or keep using the proxy.

### tun-routes

**When it appears.** When a route target of this node overlaps one of the host's
own interfaces or routes, or holds the address of the control plane, a relay, the
default gateway or a name server.

**How to confirm.** Run `latchet doctor --json` or `latchet status --json`; the
`tun.checks.skipped_routes` list names each skipped target and what it clashes
with. Only those are skipped; the rest keep working.

**What to do.** Ask the administrator to choose targets that do not overlap this
host's own networks, or reach those targets through the local proxy.

### tun-egress

**When it appears.** While TUN mode runs. After the routes are installed, and
again whenever the peers change, the daemon asks the kernel which
interface carries traffic to a sample of the local addresses of the block.

**How to confirm.** A `fail` lists the local addresses that leave through
another interface. This happens when another VPN or a policy routing rule
(`ip rule`) with a higher priority takes the block: that traffic would
leave this host without Latchet's encryption. The daemon also logs it, and moves
to another block when it can.

**What to do.** Remove the rule or stop the other VPN, then wait for the next update or restart the daemon.

### tun-dns

**When it appears.** While TUN mode runs. It says how the DNS answerer is
connected to the machine: to systemd-resolved, NetworkManager in its dnsmasq mode
or the dnsmasq of an OpenWrt router (`ok`), to openresolv or the resolver file
with `--dns=resolv-conf`, or not at all because the machine has none
of them or another program's entry keeps the network's domain
(a `warn`, "hosts"; `status` shows the same), or not connected to the system because `--dns` was not given (the answerer itself runs whenever TUN mode does).

**How to confirm.** Run `latchet doctor --json`. The message names the connection.
With a `warn` it also lists the names that cannot resolve on this machine: wildcard
names and the host names a route covers, because only the answerer can choose their
address when a connection is made. Names without a wildcard are in the hosts file.

**What to do.** Start the daemon with `--dns=resolv-conf` (restored on `down`).

### tun-dns-containers

**When it appears.** While TUN mode runs on a machine where Docker runs and the
daemon was not started with `--dns-listen`.

**How to confirm.** A container copies the DNS servers of the host's network, not the
resolver connection the daemon made, so it cannot resolve the network's names:
`getent hosts <name>` inside the container fails or returns the public answer.

**What to do.** Start the daemon with `--dns --dns-listen <bridge address>:53` and set
`"dns": ["<bridge address>"]` in Docker's `daemon.json`, then restart Docker. List
only that address: it answers the network's names itself and passes every other name
to the name servers in the host's `/etc/resolv.conf`, so the containers keep
resolving public names. For CoreDNS write `forward <domain> <bridge address>`. A
program in the container that uses the library or the local proxy needs none of this.

If public names fail in a container, check that `/etc/resolv.conf` on the host
lists a name server other than the bridge address and the answerer's own address;
with none, the address refuses them. Only containers and hosts in private address
ranges are served.

### tun-names

**When it appears.** While TUN mode runs, when Latchet could not make a name work on
this machine as it should: a line in the hosts file already claims one of the names,
the hosts file cannot be written, the system proxy sends the names elsewhere, or a
name lookup on this machine does not return the node's address. An `ok` means a
smaller note, for example that only the first names fit in the hosts file.

**How to confirm.** Run `latchet doctor --json`. The message names the file or
setting and what Latchet did about it; `latchet status` prints the same notes on
`tun` lines.

**What to do.** Follow the hint in the check: delete the conflicting line from the
hosts file, make the file writable for Latchet, or add the network suffix and the
local address block to the direct rules of the proxy. Then follow
[A name does not resolve](#a-name-does-not-resolve) to confirm.

### tun-ipv6

**When it appears.** While TUN mode runs, and also before it when the node would
start it. It reports whether this host has IPv6 enabled.

**How to confirm.** Run `latchet doctor --json`. A `warn` means IPv6 is disabled on
the host, so other nodes cannot be reached by their IPv6 address through the TUN
device; in that case Latchet omits IPv6 (`AAAA` and hosts) entries, so names
resolve to IPv4 only and are not affected. If the daemon turned IPv6 off for a
run because a route took the network's IPv6 addresses, `latchet status` shows a
note for it.

When IPv6 is enabled on the host, Latchet publishes both IPv4 and IPv6 addresses
for node names. If a local firewall (`ip6tables` or `nftables`) drops outbound
IPv6 packets on the TUN interface while IPv6 stays enabled, `tun-ipv6` still
reports `ok` (firewall rules are not inspected); dual-stack clients such as
`curl` fall back to IPv4 after a short delay, while single-family tools such as
`ping <name>` prefer IPv6 and time out.

**What to do.** Enable IPv6 (`net.ipv6.conf.all.disable_ipv6=0` and
`net.ipv6.conf.default.disable_ipv6=0`) if you need to reach nodes by IPv6 address,
or keep using their names when IPv6 is disabled. If a local firewall blocks IPv6
on the TUN interface, allow IPv6 on that interface, pass `-4` (for example
`ping -4 <name>`), or disable IPv6 on the host/interface and restart Latchet so
names resolve to IPv4 only.

### local-proxy

**When it appears.** Only when the local proxy is on (`latchet set local-proxy on`, or `--local-proxy` at start). It asks
the proxy's own address for its script, the way a browser would.

**How to confirm.** Run `latchet local-proxy --json` for the address, then
`curl http://127.0.0.1:7378/latchet/proxy.pac` with that address. A `warn` means
nothing answered; a `403` there means the request's `Host` header did not name the
listener.

**What to do.** Check that no firewall rule or other program blocks the loopback
port, then restart the daemon. If the port is taken, move it with
`latchet set local-proxy 127.0.0.1:<port>`.

### proxy-app

**When it appears.** Every run. It reads this machine's own settings: the system proxy
setting, the route to a public address, and whether another program's tunnel carries
it.

**How to confirm.** Run `latchet local-proxy --json` and read `detected`. A `warn`
names the case: either the system proxy is set to another proxy, so a browser sends
private DNS names there, or another program's tunnel (a proxy app's TUN mode, a VPN)
carries public addresses and so also Latchet's own UDP, which leaves only the relay
path.

**What to do.** For the first case, add Latchet's rules to that proxy app, or point
the system proxy at Latchet's script; see
[Use private DNS names from a browser, curl and git](operator/local-proxy.md). For the
second, send the Latchet process directly in the app: `PROCESS-NAME,latchet,DIRECT`
in Clash, Mihomo and Surge, `process_name` with the direct outbound in sing-box.
