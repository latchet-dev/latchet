<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Installing an SDK

Install the Python, Node.js, Rust and Go SDKs from their package managers.
Kotlin and Swift are built from source (see
[Building from source](#building-from-source)). The download site
`https://get.latchet.dev/sdk/` also has the packages and source archives for
offline or mirrored environments (see [Offline and mirrored installs](#offline-and-mirrored-installs)).
For binary size and memory, see [SDK size and memory](../resource-usage.md).

## Python

```sh
pip install latchet
```

Python 3.9 or newer. Prebuilt `cp39-abi3` wheels cover:

| OS | Architecture | libc / wheel tag |
|---|---|---|
| Linux (glibc 2.31+) | `x86_64`, `aarch64`, `riscv64` | `manylinux_2_31` |
| Linux (musl 1.2+, Alpine) | `x86_64`, `aarch64` | `musllinux_1_2` |
| macOS | `x86_64`, `arm64` | `macosx` |
| Windows | `x64`, `arm64` | `win_amd64`, `win_arm64` |

Other platforms (for example Alpine on `riscv64`) build from the source
distribution and need a C compiler, libc headers and Rust 1.91 or newer (on
Alpine: `apk add gcc musl-dev libgcc rust cargo`).

## Node.js

```sh
npm install latchet
```

Node.js 22 or newer. npm picks the native addon for your platform: macOS x64
and arm64, Linux x64 (glibc and musl), Linux arm64 and riscv64 (glibc) and Windows arm64
come as separate platform packages, and the Windows x64 addon is in the main
package. Other platforms build from source.

## Rust

```sh
cargo add latchet
cargo add tokio --features macros,rt-multi-thread,io-util
```

Requires Rust 1.91 or newer. The API is async and runs on Tokio; a complete
program is in the [crate README](https://github.com/latchet-dev/latchet/blob/main/crates/latchet/README.md).

<!-- sdk-footprint:rust -->
Measured footprint on Linux x86_64 (`v0.2.0` sizes, `v0.2.7` memory): **6.7 MiB** binary size increment by default (**3.7 MiB** after adding the settings below to `Cargo.toml`) and **4.4 MiB** idle memory increment ([size and memory table](../resource-usage.md)).

Cargo does not inherit `[profile.release]` from dependencies. Adding this block to your application's `Cargo.toml` brings the Linux x86_64 increment down to **3.7 MiB**:

```toml
[profile.release]
opt-level = "s"
lto = "fat"
codegen-units = 1
strip = true

[profile.release.package.ring]
opt-level = 3

[profile.release.package.quinn-proto]
opt-level = 3

[profile.release.package.quinn]
opt-level = 3

[profile.release.package.quinn-udp]
opt-level = 3
```
<!-- /sdk-footprint:rust -->

## Go

```sh
go get latchet.dev/latchet@v0.2.7
```

Up to `v0.2.3` the module requires Go 1.21 or newer and cgo. Later releases
require Go 1.24 and build two ways with the same API:

- With cgo (`CGO_ENABLED=1` and a C compiler), on Linux (amd64, arm64, riscv64)
  and macOS (amd64, arm64), `go build` links the prebuilt static library that the
  module carries. No Rust toolchain is needed. Check the library against
  `lib/SHA256SUMS` in the module; `lib/SOURCE` names the commit it was built from.
  On Linux that library needs glibc, so Alpine, musl and `scratch` images do not
  work with it (see the [Dockerfile](recipe-go.md#4-build-the-image)).
- With `CGO_ENABLED=0`, on Linux, macOS, Windows and FreeBSD, `go build` compiles
  a node written in Go. It needs no C compiler and no library, so
  cross-compiling works as for any Go program. Windows and FreeBSD always use it.

[What the build without cgo leaves out](api-go.md#builds) is short. The
`latchet_packet` build tag needs cgo and the packet library, which the module does
not carry: build it with `bindings/go/build.sh --packet` from a checkout.

## Kotlin

Build the Android AAR or the JVM JAR from source with `bindings/kotlin/build.sh` (see
[Building from source](#building-from-source) and the
[Kotlin SDK quick reference](api-kotlin.md)), then reference it alongside
`kotlinx-coroutines-core` in `app/build.gradle.kts`:

```kotlin
dependencies {
    implementation(files("libs/latchet-<version>.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
}
```

## Swift

Build the native library (`Latchet.xcframework` for iOS, iOS Simulator and macOS,
or `liblatchet_ffi.a` on Linux x86_64) from a clone of
[`latchet-dev/latchet`](https://github.com/latchet-dev/latchet), then add
`bindings/swift` as a local SwiftPM dependency in `Package.swift` or Xcode (see
[Swift SDK quick reference](api-swift.md)):

```sh
# macOS (builds Latchet.xcframework for iOS, iOS Simulator and macOS)
bindings/swift/build-xcframework.sh

# Linux x86_64
bindings/swift/build.sh
```

## Building from source

To build any SDK from a clone of
[`latchet-dev/latchet`](https://github.com/latchet-dev/latchet):

| SDK | Command |
|---|---|
| Python | `bindings/python/build.sh` then `pip install bindings/python/dist/latchet-*.whl` |
| Node.js | `bindings/node/build.sh` then `npm install ./bindings/node` |
| Rust | Point `Cargo.toml` at `crates/latchet` |
| Go | `bindings/go/build.sh` then point `go.mod` `replace` at `bindings/go` |
| Kotlin (JVM / Android) | `bindings/kotlin/build.sh --jvm` (or `--android` with `ANDROID_NDK_HOME`), then Gradle `:jvm:jar` or `:android:assembleRelease` |
| Swift | `bindings/swift/build.sh` (or `bindings/swift/build-xcframework.sh` on macOS) |

From another project, run `npm install` with the relative or absolute path to
`bindings/node` in your Latchet checkout.

## Offline and mirrored installs

For a machine that cannot reach PyPI, npm, crates.io or the Go proxy, take the
files from `https://get.latchet.dev/sdk/` and check them against
`https://get.latchet.dev/sdk/SHA256SUMS` before installing. The site has the
Python wheel and the Node.js package for Linux x86_64, and source archives for
Rust, Go and Swift:

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${VERSION}-cp39-abi3-manylinux_2_31_x86_64.whl"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${VERSION}.tgz"
pip install "./latchet-${VERSION}-cp39-abi3-manylinux_2_31_x86_64.whl"
npm install "./latchet-${VERSION}.tgz"
```

The Rust archive (`latchet-rust-${VERSION}.tar.gz`) is used with a `path`
dependency on `crates/latchet` inside it; the Go archive
(`latchet-go-${VERSION}.tar.gz`) is built with `make build` inside it and used
through a `replace` line in `go.mod`. For offline Alpine Linux (musl) hosts,
download the `musllinux_1_2` wheel from PyPI on a connected machine with
`pip download --only-binary=:all: --platform musllinux_1_2_x86_64 --python-version 39 --implementation cp --abi abi3 latchet`
(or `musllinux_1_2_aarch64`) and copy the `.whl` file over.
