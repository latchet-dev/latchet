# Latchet

English | [Simplified Chinese](README.zh.md)

Latchet gives applications and AI agents a private network. A process joins
through an SDK or the local daemon; traffic is encrypted end to end. A port
that is not published is unreachable. Who can reach a published port is set by
the access rules. The first network the hosted panel creates starts with a rule
that lets every node reach every other node (a self-hosted network from
`latchet-server init` starts the same way). A network created through the hosted
API starts with no rule.
Neither the SDK nor loopback mode needs root, a virtual network adapter, or a
public port.

SDKs are available for Rust, Python, Node.js, and Go from their package
managers. For Android and iOS there are Kotlin and Swift bindings, which you
build from source. The CLI publishes existing services without code changes.
The control server and relay, which you run to have a network of your own, are
in this repository too.

The SDK and CLI use Apache-2.0. The server and relay use AGPL-3.0.

## Install

[Install the Android app](docs/operator/android.md) to reach private services through the system VPN.

Add a Linux, macOS, or Windows host to the hosted service at
[app.latchet.dev](https://app.latchet.dev) with one command:

```sh
curl -fsSL https://get.latchet.dev | sh
```

Windows (PowerShell):

```powershell
& ([scriptblock]::Create((irm https://get.latchet.dev/windows)))
```

The installer prints a link; confirm in the browser that this machine may join.
A join key is only for unattended installs (CI, containers, Kubernetes, bulk
rollouts); see the [node installer](docs/operator/install.md).

For an application, install the SDK from its package manager: `pip install
latchet`, `npm install latchet`, `cargo add latchet`, or `go get
latchet.dev/latchet` (see [SDK install](docs/reference/install-sdk.md)).

From a release archive, [verify the download](docs/verify.md) before unpacking,
then put `latchet` (or `latchet.exe` on Windows) on `PATH`. Service units for
systemd and launchd are included in the archive.

## Run your own server

```sh
cargo build --release -p latchet-server -p latchet-relay
latchet-server --data /var/lib/latchet init --advertise net.example.com
latchet-server --data /var/lib/latchet run
```

The container images are `ghcr.io/latchet-dev/latchet-server` and
`ghcr.io/latchet-dev/latchet-relay`, for amd64, arm64 and riscv64;
`packaging/docker/compose.yml` runs both. The ports to open and the
administration commands are in [Operating the control server](docs/operator/server.md)
and [Operating a relay](docs/operator/relay.md).

## Documentation

- [Quick start](docs/quickstart.md): join two Python processes to a hosted network and reach an HTTP service from one to the other.
- [SDK install](docs/reference/install-sdk.md) and [CLI reference](docs/reference/cli.md).
- [Agent guide](docs/AGENT.md): integrate an app and draft a policy for review.
- [Changelog](docs/changelog.md), [Verify a release](docs/verify.md), [Troubleshooting](docs/troubleshooting.md), and [Threat model](docs/threat-model.md).
- [SDK memory use](docs/resource-usage.md): measured footprint across network sizes.

## What is where

| Path | What it holds | License |
|---|---|---|
| `crates/` | The Rust crates: protocol, node runtime, SDK, C ABI, CLI and daemon | Apache-2.0 |
| `crates/latchet-server/`, `crates/latchet-relay/` | The control server and the relay | AGPL-3.0-only |
| `bindings/` | The Python and Node.js SDKs (native extensions on the Rust SDK) and the Go, Kotlin and Swift SDKs (on the C ABI) | Apache-2.0 |
| `docs/`, `site/` | Guides, references, the protocol spec and the documentation site | Apache-2.0 |
| `agent-kit/` | The guide and skill for agents | Apache-2.0 |
| `lab/` | Container network lab with real nodes, relays and servers, plus benchmarks | Apache-2.0; `lab/evil-server/` AGPL-3.0-only |
| `fuzz/` | Fuzz targets for every parser of network input | Apache-2.0 |
| `examples/` | Small programs that use the SDK | Apache-2.0 |
| `packaging/` | Docker, Helm, Kubernetes, Terraform, systemd and launchd files | Apache-2.0 |
| `scripts/` | Build, release, check and mirror scripts | Apache-2.0 |
| `third_party/` | `quinn-proto` from crates.io with our patches | MIT or Apache-2.0 |

The Apache-2.0 crates never depend on the AGPL-3.0 ones; `make check` checks
that. The license texts are [LICENSE-APACHE](LICENSE-APACHE) and
[LICENSE-AGPL](LICENSE-AGPL); see also [NOTICE](NOTICE).

[`latchet-go`](https://github.com/latchet-dev/latchet-go) (the Go module
`latchet.dev/latchet`), [`latchet-docs`](https://github.com/latchet-dev/latchet-docs)
and [`latchet-skills`](https://github.com/latchet-dev/latchet-skills) are mirrors
generated from this repository by `scripts/sync-mirrors.sh`.

## Contributing

Run `make check` before you send a change. [CONTRIBUTING.md](CONTRIBUTING.md)
explains the process, and [AGENTS.md](AGENTS.md) the rules for people and
agents.
