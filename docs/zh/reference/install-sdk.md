<!-- source-sha256: fdb223ad987565db8d77ccb39100de40f97fd47cb92440b5156c7481498a159d -->
# 安装 SDK

Python、Node.js、Rust 和 Go 的 SDK 直接用各自的包管理器安装。Kotlin 和 Swift 从源码构建（见[从源码构建](#从源码构建)）。下载站 `https://get.latchet.dev/sdk/` 也放着这些安装包和源码包，给离线或有镜像的环境用（见[离线和镜像环境](#离线和镜像环境)）。

## Python

<!-- sdk-footprint:python -->
在 Linux x86_64 上实测（体积 `v0.2.0`，内存 `v0.1.0`）：原生扩展 **5.4 MiB**（`.whl` 包 **2.5 MiB**），空闲时多占 **11.6 MiB** 内存（[体积与内存表](../resource-usage.md)）。
<!-- /sdk-footprint:python -->

```sh
pip install latchet
```

需要 Python 3.9 或更新。预编译的 wheel 覆盖 Linux x86_64、aarch64 和 riscv64（glibc 2.31 或更新；riscv64 从 0.2.0 起有）、macOS x86_64 和 arm64、Windows x64 和 arm64。其他平台用源码包自行编译。

## Node.js

<!-- sdk-footprint:node -->
在 Linux x64 上实测（体积 `v0.2.0`，内存 `v0.1.0`）：原生 `.node` 扩展 **5.3 MiB**（`.tgz` 包 **2.5 MiB**；macOS arm64 上扩展为 4.6 MiB），空闲时多占 **16.9 MiB** 内存（[体积与内存表](../resource-usage.md)）。
<!-- /sdk-footprint:node -->

```sh
npm install latchet
```

需要 Node.js 22 或更新。npm 会按你的平台选对应的原生扩展：macOS x64 和 arm64、Linux x64（glibc 和 musl）、Linux arm64 和 riscv64（glibc；riscv64 从 0.2.0 起有）、Windows arm64 各是一个独立的平台包，Windows x64 的扩展直接在主包里。其他平台从源码构建。

## Rust

<!-- sdk-footprint:rust -->
在 Linux x86_64 上实测（体积 `v0.2.0`，内存 `v0.1.0`）：默认多出 **7.0 MiB** 二进制体积（把下面的设置加进 `Cargo.toml` 后是 **3.9 MiB**），空闲时多占 **6.7 MiB** 内存（[体积与内存表](../resource-usage.md)）。

Cargo 不会继承依赖库里的 `[profile.release]`。把下面这段加进你应用的 `Cargo.toml`，Linux x86_64 上多出的体积可以降到 **3.9 MiB**：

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
在 Linux amd64 上实测（体积 `v0.2.0`，内存 `v0.1.0`）：默认多出 **6.9 MiB** 二进制体积（用 `go build -ldflags="-s -w"` 是 **6.3 MiB**；macOS arm64 上去符号后是 8.1 MiB / 5.6 MiB），空闲时多占 **7.7 MiB** 内存（[体积与内存表](../resource-usage.md)）。
<!-- /sdk-footprint:go -->

```sh
go get latchet.dev/latchet@v0.2.0
```

从 0.2.0 起，这一条命令就够了：模块里自带 Linux（amd64、arm64、riscv64）和 macOS（amd64、arm64）的预编译静态库，所以 `go build` 有 cgo（`CGO_ENABLED=1` 和 C 编译器）就行，不用 Rust 工具链。库的校验和在模块的 `lib/SHA256SUMS` 里，`lib/SOURCE` 写着它是从哪个提交编译的。不支持 Windows。`latchet_packet` 构建标签要用 packet 版的库，模块里没有，需要在源码检出里运行 `bindings/go/build.sh --packet` 自己编译。

0.1.1 的模块里没有这个库：克隆 [`latchet-dev/latchet-go`](https://github.com/latchet-dev/latchet-go) 的 `v0.1.1`，运行 `make -C latchet-go build`，再在 `go.mod` 里加上 `replace latchet.dev/latchet => ./latchet-go`。

## Kotlin

<!-- sdk-footprint:kotlin -->
在 Android arm64-v8a 上实测（体积 `v0.2.0`，内存 `v0.1.0`）：APK 多出 **4.2 MiB**（开启代码和资源压缩；多 ABI 的 AAR 为 **4.4 MiB**），空闲时多占 **5.3 MiB** PSS（Linux JVM 上 `VmRSS` 为 13.6 MiB；[体积与内存表](../resource-usage.md)）。
<!-- /sdk-footprint:kotlin -->

用 `bindings/kotlin/build.sh` 从源码构建 Android 的 AAR 或 JVM 的 JAR（见[从源码构建](#从源码构建)和 [Kotlin SDK 速查](api-kotlin.md)），然后在 `app/build.gradle.kts` 里连同 `kotlinx-coroutines-core` 一起引用：

```kotlin
dependencies {
    implementation(files("libs/latchet-<version>.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
}
```

## Swift

<!-- sdk-footprint:swift -->
实测（体积 `v0.2.0`，内存 `v0.1.0`）：`ios-arm64` 上静态链接的应用多出 **3.7 MiB**（`macos-arm64` 上 4.2 MiB，Linux x86_64 上 5.0 MiB），iOS 模拟器里空闲时 `phys_footprint` 多出 **1.2 MiB**（Linux 上 `VmRSS` 为 6.9 MiB；[体积与内存表](../resource-usage.md)）。
<!-- /sdk-footprint:swift -->

下载站上的 Swift 源码包里有 `Package.swift` 和 Swift 源码。它链接的原生库（给 iOS、iOS 模拟器和 macOS 用的 `Latchet.xcframework`）要在 macOS 上，从仓库克隆里运行 `bindings/swift/build-xcframework.sh` 生成，放在 `Package.swift` 旁边；然后在 `Package.swift` 或 Xcode 里把这个包加成本地 SwiftPM 依赖（见 [Swift SDK 速查](api-swift.md)）：

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-swift-${VERSION}-src.tar.gz"
tar -xzf "latchet-swift-${VERSION}-src.tar.gz"
```

## 从源码构建

在 [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) 的克隆里构建任一 SDK：

| SDK | 命令 |
|---|---|
| Python | `bindings/python/build.sh` 再 `pip install bindings/python/dist/latchet-*.whl` |
| Node.js | `bindings/node/build.sh` 再 `npm install bindings/node` |
| Rust | 让 `Cargo.toml` 指向 `crates/latchet` |
| Go | `bindings/go/build.sh` 再让 `go.mod` 的 `replace` 指向 `bindings/go` |
| Kotlin（JVM / Android） | `bindings/kotlin/build.sh --jvm` （构建 Android 用 `--android`，并设置 `ANDROID_NDK_HOME`），然后用 Gradle 执行 `:jvm:jar` 或 `:android:assembleRelease` |
| Swift | `bindings/swift/build.sh` （macOS 上也可以用 `bindings/swift/build-xcframework.sh`） |

## 离线和镜像环境

机器连不上 PyPI、npm、crates.io 或 Go 代理的话，到 `https://get.latchet.dev/sdk/` 取文件，安装前先用 `https://get.latchet.dev/sdk/SHA256SUMS` 校验。下载站有 Linux x86_64 的 Python wheel 和 Node.js 包，以及 Rust、Go、Swift 的源码包：

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${{VERSION}}-cp39-abi3-manylinux_2_31_x86_64.whl"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${{VERSION}}.tgz"
pip install "./latchet-${{VERSION}}-cp39-abi3-manylinux_2_31_x86_64.whl"
npm install "./latchet-${{VERSION}}.tgz"
```

Rust 源码包（`latchet-rust-${{VERSION}}.tar.gz`）解压后，在 `Cargo.toml` 里用 `path` 依赖指向里面的 `crates/latchet`；Go 源码包（`latchet-go-${{VERSION}}.tar.gz`）解压后在里面运行 `make build`，再用 `go.mod` 里的 `replace` 指向它。
