# What is stable

This page says which parts of Latchet you can build on and which parts may
still change. It covers the interfaces a program or a script uses: the SDKs,
the C ABI, the CLI and the error codes.

## The promise

A **stable** interface keeps working when you upgrade within the same minor
version (for example from `X.Y.0` to `X.Y.4`). Before version 1.0, a new minor
version may change a stable interface; every such change is listed in the
release notes with migration steps. From 1.0 on, a stable interface only changes
in a new major version.

An **experimental** interface may change or disappear in any release.

Adding is not breaking. A later version may add a function, an option, an
error code, an event kind or a field in JSON output. Write programs so that an
addition does not break them: ignore fields you do not know, keep a default
branch when you switch on an event kind or an error code.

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

## Upgrading from 0.1 to 0.2.0

Version 0.2.0 changes stable interfaces. Read this list before you upgrade.

- **Nodes have no IPv4 address from the network.** The control plane no
  longer hands one out. Reach a node by its name or its node ID. Every node
  still has an `ip6` address, but you can dial it only in TUN mode; the SDKs, the
  local proxy and `forward` accept names and node IDs, not IP addresses. In TUN
  mode each machine picks its own local addresses for names. They differ from
  host to host, so never copy one to another machine. If a script or a
  configuration file holds a node's old IPv4 address, replace it with the node's
  name.
- **These fields and options are gone.** Use `ip6`, or the name, instead.
  - The `ip` field of the protocol, and the network range that came with it.
  - SDK status and peers: `status.ip` and `peer.ip` in the Rust, Python, Node.js, Go, Kotlin and Swift SDKs. The peer identity that the SDKs report for an incoming connection carries `ip6` instead of `ip`.
  - The dial target that was an overlay IPv4 address (`Target::Ip` in Rust).
  - CLI `--json` output: `ip` in `status` and in each entry of `peers`, and `tun.overlay` and `tun.overlay6` in the `tun` object (the IPv6 prefix is now `tun.ip6_prefix`).
  - C ABI JSON: the `ip` member of the status, the peers and the peer identity.
  - `latchet-server init --overlay`.
- **The protocol is version 2.** A 0.2.0 node refuses a 0.1 control plane and
  the other way round. Upgrade the server, the relays and every node together.
  Stop each old daemon first, then start the new one; run the install script
  again on each machine to do both.
- **A refused node gets the new error code `node_limit`.** A network that has
  reached its node limit refuses further nodes with `node_limit`. Before, such a
  node could be told it was removed (`node_removed`). Handle the code in programs
  that join nodes, and see the [error code table](spec/errors.md) for the hint.
- **The C ABI version is 2.** Rebuild programs that use the C ABI, the Go SDK,
  the Swift package or the Kotlin library against the new `latchet.h`. The
  official bindings compare the version for you. A plain C program does not:
  call `latchet_abi_version()` yourself and compare it with
  `LATCHET_ABI_VERSION` before any other call. A program built against version 1
  that skips this check can misread the new JSON.
