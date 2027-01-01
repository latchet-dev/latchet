# What is stable

## The promise

A **stable** interface keeps working when you upgrade within the same minor
version (for example from `X.Y.0` to `X.Y.4`). Before version 1.0, a new minor
version may change a stable interface; every such change is listed in the
[changelog](changelog.md) with migration steps. From 1.0 on, a stable interface only changes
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
| Go SDK | The exported API of `latchet.dev/latchet` and `latchet.dev/latchet/latchethttp` in the default build. |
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
0.1 and 0.2.0 refuse each other, as the [changelog](changelog.md) says.

From the first release after 0.2.0 that moves the protocol past version 2, the
hosted service supports the current and the previous protocol version side by
side. Before it drops the older one, `latchet status` and the panel show a
notice for at least 6 months.
