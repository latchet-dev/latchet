<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Installing an SDK

Download language SDK packages from `https://get.latchet.dev/sdk/` and verify
files against `https://get.latchet.dev/sdk/SHA256SUMS` before installing. The
download site has the Python wheel and the Node.js package for Linux x86_64, and
source archives for Rust, Go and Swift. On Linux riscv64, `pip install latchet` and
`npm install latchet` fetch the prebuilt packages from PyPI and npm. On other
platforms, and for Kotlin, build the SDK from source (see
[Building from source](#building-from-source)).

Fetch the current release version once for the commands below:

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
```

## Python

<!-- sdk-footprint:python -->
Measured footprint on Linux x86_64 (`v0.1.0`): **5.0 MiB** native extension (**2.4 MiB** `.whl` archive) and **11.6 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:python -->

Install the wheel (Linux x86_64 with glibc 2.31 or newer, Python 3.9 or newer):

```sh
pip install "https://get.latchet.dev/sdk/latchet-${VERSION}-cp39-abi3-manylinux_2_31_x86_64.whl"
```

## Node.js

<!-- sdk-footprint:node -->
Measured footprint on Linux x64 (`v0.1.0`): **5.0 MiB** native `.node` addon (**2.3 MiB** `.tgz` tarball; 4.2 MiB addon on macOS arm64) and **16.9 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:node -->

Install the npm tarball (Linux x64, Node.js 22 or newer):

```sh
npm install "https://get.latchet.dev/sdk/latchet-${VERSION}.tgz"
```

## Rust

<!-- sdk-footprint:rust -->
Measured footprint on Linux x86_64 (`v0.1.0`): **6.4 MiB** binary size increment by default (**3.6 MiB** after adding the settings below to `Cargo.toml`) and **6.7 MiB** idle memory increment ([size and memory table](../resource-usage.md)).

Cargo does not inherit `[profile.release]` from dependencies. Adding this block to your application's `Cargo.toml` brings the Linux x86_64 increment down to **3.6 MiB**:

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

Download and extract the Rust SDK archive, then reference it in `Cargo.toml`:

```sh
curl -fsSLO "https://get.latchet.dev/sdk/latchet-rust-${VERSION}.tar.gz"
tar -xzf "latchet-rust-${VERSION}.tar.gz"
```

```toml
[dependencies]
latchet = { path = "./latchet-rust-<version>/crates/latchet" }
```

## Go

<!-- sdk-footprint:go -->
Measured footprint on Linux amd64 (`v0.1.0`): **6.6 MiB** binary increment by default (**6.0 MiB** with `go build -ldflags="-s -w"`; 7.4 MiB / 4.9 MiB stripped on macOS arm64) and **7.7 MiB** idle memory increment ([size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:go -->

Download the Go SDK archive, build the static C archive, and add a `replace`
directive in `go.mod` (see [Go SDK quick reference](api-go.md)):

```sh
curl -fsSLO "https://get.latchet.dev/sdk/latchet-go-${VERSION}.tar.gz"
tar -xzf "latchet-go-${VERSION}.tar.gz"
make -C "latchet-go-${VERSION}" build
```

```go
require latchet.dev/latchet v0.0.0
replace latchet.dev/latchet => ./latchet-go-<version>
```

## Kotlin

<!-- sdk-footprint:kotlin -->
Measured footprint on Android arm64-v8a (`v0.1.0`): **3.9 MiB** APK increment (code and resource shrinking enabled; **4.1 MiB** multi-ABI AAR) and **5.3 MiB** idle PSS increment (13.6 MiB `VmRSS` on Linux JVM; [size and memory table](../resource-usage.md)).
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
Measured footprint (`v0.1.0`): **3.4 MiB** static app increment on `ios-arm64` (3.9 MiB on `macos-arm64`, 4.6 MiB on Linux x86_64) and **1.2 MiB** idle `phys_footprint` increment in iOS simulator (6.9 MiB `VmRSS` on Linux; [size and memory table](../resource-usage.md)).
<!-- /sdk-footprint:swift -->

The Swift source archive holds `Package.swift` and the Swift sources. The native
library it links (`Latchet.xcframework` for iOS, iOS Simulator and macOS) is built
from a clone with `bindings/swift/build-xcframework.sh` on macOS and placed next to
`Package.swift`; then add the
package as a local SwiftPM dependency in `Package.swift` or Xcode (see
[Swift SDK quick reference](api-swift.md)):

```sh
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
