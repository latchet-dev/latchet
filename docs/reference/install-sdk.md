<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Installing an SDK

Install the Python, Node.js, Rust and Go SDKs from their package managers.
Kotlin and Swift are built from source (see
[Building from source](#building-from-source)). The download site
`https://get.latchet.dev/sdk/` also has the packages and source archives for
offline or mirrored environments (see [Offline and mirrored installs](#offline-and-mirrored-installs)).

## Python

<!-- sdk-footprint:python -->
Measured footprint on Linux x86_64 (`v0.2.0` sizes, `v0.1.0` memory): **5.4 MiB** native extension (**2.5 MiB** `.whl` archive) and **11.6 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:python -->

```sh
pip install latchet
```

Python 3.9 or newer. The wheels cover Linux x86_64, aarch64 and riscv64 (glibc
2.31 or newer; riscv64 from 0.2.0), macOS x86_64 and arm64, and Windows x64 and arm64. Other platforms
build from the source package.

## Node.js

<!-- sdk-footprint:node -->
Measured footprint on Linux x64 (`v0.2.0` sizes, `v0.1.0` memory): **5.3 MiB** native `.node` addon (**2.5 MiB** `.tgz` tarball; 4.6 MiB addon on macOS arm64) and **16.9 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:node -->

```sh
npm install latchet
```

Node.js 22 or newer. npm picks the native addon for your platform: macOS x64
and arm64, Linux x64 (glibc and musl), Linux arm64 and riscv64 (glibc; riscv64 from 0.2.0) and Windows arm64
come as separate platform packages, and the Windows x64 addon is in the main
package. Other platforms build from source.

## Rust

<!-- sdk-footprint:rust -->
Measured footprint on Linux x86_64 (`v0.2.0` sizes, `v0.1.0` memory): **7.0 MiB** binary size increment by default (**3.9 MiB** after adding the settings below to `Cargo.toml`) and **6.7 MiB** idle memory increment ([size and memory table](../resource-usage.md)).

Cargo does not inherit `[profile.release]` from dependencies. Adding this block to your application's `Cargo.toml` brings the Linux x86_64 increment down to **3.9 MiB**:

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

```sh
cargo add latchet
```

## Go

<!-- sdk-footprint:go -->
Measured footprint on Linux amd64 (`v0.2.0` sizes, `v0.1.0` memory): **6.9 MiB** binary increment by default (**6.3 MiB** with `go build -ldflags="-s -w"`; 8.1 MiB / 5.6 MiB stripped on macOS arm64) and **7.7 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:go -->

```sh
go get latchet.dev/latchet@v0.2.0
```

From 0.2.0 this is all: the module carries the prebuilt static library for
Linux (amd64, arm64, riscv64) and macOS (amd64, arm64), so `go build` needs only
cgo (`CGO_ENABLED=1` and a C compiler) and no Rust toolchain. Check the library
against `lib/SHA256SUMS` in the module; `lib/SOURCE` names the commit it was
built from. Windows is not supported. The `latchet_packet` build tag needs the
packet library, which the module does not carry: build it with
`bindings/go/build.sh --packet` from a checkout.

With 0.1.1 the library is not in the module: clone
[`latchet-dev/latchet-go`](https://github.com/latchet-dev/latchet-go) at `v0.1.1`,
run `make -C latchet-go build`, and add `replace latchet.dev/latchet => ./latchet-go`
to `go.mod`.

## Kotlin

<!-- sdk-footprint:kotlin -->
Measured footprint on Android arm64-v8a (`v0.2.0` sizes, `v0.1.0` memory): **4.2 MiB** APK increment (code and resource shrinking enabled; **4.4 MiB** multi-ABI AAR) and **5.3 MiB** idle PSS increment (13.6 MiB `VmRSS` on Linux JVM; [size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:kotlin -->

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

<!-- sdk-footprint:swift -->
Measured footprint (`v0.2.0` sizes, `v0.1.0` memory): **3.7 MiB** static app increment on `ios-arm64` (4.2 MiB on `macos-arm64`, 5.0 MiB on Linux x86_64) and **1.2 MiB** idle `phys_footprint` increment in iOS simulator (6.9 MiB `VmRSS` on Linux; [size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:swift -->

The Swift source archive from the download site holds `Package.swift` and the Swift sources. The native
library it links (`Latchet.xcframework` for iOS, iOS Simulator and macOS) is built
from a clone with `bindings/swift/build-xcframework.sh` on macOS and placed next to
`Package.swift`; then add the
package as a local SwiftPM dependency in `Package.swift` or Xcode (see
[Swift SDK quick reference](api-swift.md)):

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-swift-${VERSION}-src.tar.gz"
tar -xzf "latchet-swift-${VERSION}-src.tar.gz"
```

## Building from source

To build any SDK from a clone of
[`latchet-dev/latchet`](https://github.com/latchet-dev/latchet):

| SDK | Command |
|---|---|
| Python | `bindings/python/build.sh` then `pip install bindings/python/dist/latchet-*.whl` |
| Node.js | `bindings/node/build.sh` then `npm install bindings/node` |
| Rust | Point `Cargo.toml` at `crates/latchet` |
| Go | `bindings/go/build.sh` then point `go.mod` `replace` at `bindings/go` |
| Kotlin (JVM / Android) | `bindings/kotlin/build.sh --jvm` (or `--android` with `ANDROID_NDK_HOME`), then Gradle `:jvm:jar` or `:android:assembleRelease` |
| Swift | `bindings/swift/build.sh` (or `bindings/swift/build-xcframework.sh` on macOS) |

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
through a `replace` line in `go.mod`.
