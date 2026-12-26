# What is stable

## The promise

A **stable** interface keeps working when you upgrade within the same minor
version (for example from `X.Y.0` to `X.Y.4`). Before version 1.0, a new minor
version may change a stable interface; every such change is listed in the
release notes with migration steps. From 1.0 on, a stable interface only changes
in a new major version.

An **experimental** interface may change or disappear in any release.

Releases may add functions, options, error codes, events and JSON fields.
Ignore unknown fields and handle unknown events and error codes with a
default branch.

## Stable

| Interface | What is covered |
| --- | --- |
| Rust SDK | Everything the `latchet` crate exports and documents. Its structs and enums are `#[non_exhaustive]`, so match with a wildcard arm. |
| Python SDK | The `latchet` package: `up`, the node, connections, UDP, `latchet.sync`, `latchet.asgi`, `latchet.httpx`, `LatchetError`. |
| Node.js SDK | Everything `index.d.ts` declares. |
| Go SDK | The exported API of the package in its default build. |
| C ABI | The base symbols listed in [C ABI](c-abi.md), `latchet_options`, the status codes and the error object. `LATCHET_ABI_VERSION` changes when one of them does. |
| Node IPv6 address | `ip6` is derived from the network and the node's public key as [Identity and credentials](spec/identity.md) describes. The derivation does not change. |
| Error codes | The codes in the [error code table](spec/errors.md). A code is never renamed or reused. Messages and hints may be reworded. |
| CLI | Command names, flags and the fields of `--json` output. Human-readable text may be reworded. |
| Names and behaviour shared by the SDKs | What [SDK and CLI features](api-parity.md) describes: where the key lives, shutdown semantics, the dial timeout, and the UDP size limit. |

## Experimental

| Interface | Scope |
| --- | --- |
| Packet mode | The packet symbols of the C ABI and the Go API behind the `latchet_packet` build tag. |
| Network lock | Marked experimental in [Network lock (experimental)](spec/lock.md). |
| Local addresses of TUN mode | The list of address blocks a machine picks from, the block it picked, and the `tun_addr` and `tun.local_block` fields of `--json` output. Use names in programs and configuration; these addresses exist only on one machine. |
| Tuning switches | Environment variables such as `LATCHET_DATA_PLANE_THREAD` and `LATCHET_WORKER_THREADS`. |

## Not part of the public interface

- Internal library crates (`latchet-core`, `latchet-proto`, and other `latchet-*` crates) and items marked `#[doc(hidden)]`.
- The local CLI-to-daemon protocol.
- State directory file layouts.

## The network protocol

Wire protocol versioning and compatibility rules are in [Protocol version](spec/compat.md).

Protocol version 2 comes with 0.2.0. It has no older version to run next to it:
0.1 and 0.2.0 refuse each other, as the upgrade notes below say.

From the first release after 0.2.0 that moves the protocol past version 2, the
hosted service supports the current and the previous protocol version side by
side. Before it drops the older one, `latchet status` and the panel show a
notice for at least 6 months.

## Upgrading from 0.2.6 to 0.2.7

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

## Upgrading from 0.2.5 to 0.2.6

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

## Upgrading from 0.2.4 to 0.2.5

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

## Upgrading from 0.2.3 to 0.2.4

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

## Upgrading from 0.2.0 to 0.2.2

Give each persistent SDK node its own state directory. Stop the daemon
before starting an SDK node with the same directory.

Check the return value of `latchet_stream_wait_closed`. It now reports
send failures instead of returning success.

## Upgrading from 0.1 to 0.2.0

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
