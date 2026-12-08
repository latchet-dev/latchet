# Latchet

English | [Simplified Chinese](README.zh.md)

Latchet gives applications and AI agents a private network. A process joins
through an SDK or the local daemon; traffic is encrypted end to end, with a
post-quantum hybrid key exchange (X25519 plus ML-KEM-768). A port is
reachable only when the destination publishes it and policy allows it. Neither
the SDK nor loopback mode needs root, a virtual network adapter, or a public
port.

SDKs are available for Rust, Python, Node.js, Go, Kotlin, and Swift. The CLI
publishes existing services without code changes. The control server and relay
live in [`latchet-dev/latchet-server`](https://github.com/latchet-dev/latchet-server).

## Install

Run the [node installer](docs/operator/install.md) with a join key to add a
Linux, macOS, or Windows host.

From a release archive, [verify the download](docs/verify.md) before unpacking,
then put `latchet` (or `latchet.exe` on Windows) on `PATH`. Service units for
systemd and launchd are included in the archive.

## Documentation

- [Quick start](docs/quickstart.md): run a local two-node network and reach a published service.
- [SDK install](docs/reference/install-sdk.md) and [CLI reference](docs/reference/cli.md).
- [Agent guide](docs/AGENT.md): integrate an app and draft a policy for review.
- [Verify a release](docs/verify.md), [Troubleshooting](docs/troubleshooting.md), and [Threat model](docs/threat-model.md).
- [SDK memory use](docs/resource-usage.md): measured footprint across network sizes.

## License

SDK, CLI, protocol, and language bindings: Apache-2.0. Control server and relay:
AGPL-3.0. See [NOTICE](NOTICE).
