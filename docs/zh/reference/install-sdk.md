<!-- source-sha256: ec1e9faa048cfc609c193516b05c1b7590dd4f139e7928d8e484b716ccf8d0aa -->
# 安装 SDK

Python、Node.js、Rust 和 Go 的 SDK 直接用各自的包管理器安装。Kotlin 和 Swift 从源码构建（见[从源码构建](#从源码构建)）。下载站 `https://get.latchet.dev/sdk/` 也放着这些安装包和源码包，给离线或有镜像的环境用（见[离线和镜像环境](#离线和镜像环境)）。体积和内存见 [SDK 体积与内存](../resource-usage.md)。

## Python

```sh
pip install latchet
```

需要 Python 3.9 或更新版本。预编译的 `cp39-abi3` wheel 覆盖以下平台：

| 操作系统 | 架构 | libc / wheel 标签 |
|---|---|---|
| Linux（glibc 2.31+） | `x86_64`、`aarch64`、`riscv64` | `manylinux_2_31` |
| Linux（musl 1.2+，Alpine） | `x86_64`、`aarch64` | `musllinux_1_2` |
| macOS | `x86_64`、`arm64` | `macosx` |
| Windows | `x64`、`arm64` | `win_amd64`、`win_arm64` |

其他平台（例如 `riscv64` 上的 Alpine）会从源码包编译，需要 C 编译器、libc 头文件和 Rust 1.89 或更新版本（Alpine 上执行 `apk add gcc musl-dev libgcc rust cargo`）。

## Node.js

```sh
npm install latchet
```

需要 Node.js 22 或更新版本。npm 会按平台选用对应的原生扩展：macOS x64 和 arm64、Linux x64（glibc 和 musl）、Linux arm64 和 riscv64（glibc）、Windows arm64 各自作为独立平台包发布，Windows x64 的扩展包含在主包里。其他平台从源码构建。

## Rust

```sh
cargo add latchet
cargo add tokio --features macros,rt-multi-thread,io-util
```

需要 Rust 1.89 或更新版本。接口是异步的，运行在 Tokio 上；完整程序见 [crate README](https://github.com/latchet-dev/latchet/blob/main/crates/latchet/README.md)。

在 Linux x86_64 上实测（体积 `v0.2.0`，内存 `v0.2.7`）：默认多出 **6.7 MiB** 二进制体积（把下面的设置加进 `Cargo.toml` 后是 **3.7 MiB**），空闲时多占 **4.4 MiB** 内存（[体积与内存表](../resource-usage.md)）。

Cargo 不会继承依赖库里的 `[profile.release]`。把下面这段加进你应用的 `Cargo.toml`，Linux x86_64 上多出的体积可以降到 **3.7 MiB**：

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

## Go

```sh
go get latchet.dev/latchet@v0.2.7
```

`v0.2.3` 及更早版本需要 Go 1.21 和 cgo。之后的版本需要 Go 1.24，有两种构建方式，API 相同：

- 用 cgo（`CGO_ENABLED=1` 和 C 编译器）：支持 Linux（amd64、arm64、riscv64）和 macOS（amd64、arm64），链接模块自带的预编译静态库，不需要 Rust 工具链。库的校验和在模块的 `lib/SHA256SUMS` 里，`lib/SOURCE` 写明编译来源提交。Linux 上这个库依赖 glibc，Alpine、musl 和 `scratch` 镜像都用不了（可用的 Dockerfile 见 [Go 示例](recipe-go.md#4-build-the-image)）。
- 用 `CGO_ENABLED=0`：支持 Linux、macOS、Windows 和 FreeBSD，编译的是用 Go 写的节点，不需要 C 编译器，也不需要库，可以像普通 Go 程序一样交叉编译。Windows 和 FreeBSD 只有这一种方式。

不用 cgo 的构建[缺少的功能](api-go.md#builds)很少。`latchet_packet` 构建标签需要 cgo 和 packet 版的库，模块里不包含，需要在源码检出里运行 `bindings/go/build.sh --packet` 构建。

## Kotlin

用 `bindings/kotlin/build.sh` 从源码构建 Android 的 AAR 或 JVM 的 JAR（见[从源码构建](#从源码构建)和 [Kotlin SDK 速查](api-kotlin.md)），然后在 `app/build.gradle.kts` 里连同 `kotlinx-coroutines-core` 一起引用：

```kotlin
dependencies {
    implementation(files("libs/latchet-<version>.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
}
```

## Swift

从 [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) 克隆仓库，构建原生库（iOS、iOS 模拟器和 macOS 用 `Latchet.xcframework`，Linux x86_64 用 `liblatchet_ffi.a`），再在 `Package.swift` 或 Xcode 里把 `bindings/swift` 加为本地 SwiftPM 依赖（见 [Swift SDK 速查](api-swift.md)）：

```sh
# macOS（构建适用于 iOS、iOS 模拟器和 macOS 的 Latchet.xcframework）
bindings/swift/build-xcframework.sh

# Linux x86_64
bindings/swift/build.sh
```

## 从源码构建

在 [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) 的克隆里构建任一 SDK：

| SDK | 命令 |
|---|---|
| Python | `bindings/python/build.sh` 再 `pip install bindings/python/dist/latchet-*.whl` |
| Node.js | `bindings/node/build.sh` 再 `npm install ./bindings/node` |
| Rust | 让 `Cargo.toml` 指向 `crates/latchet` |
| Go | `bindings/go/build.sh` 再让 `go.mod` 的 `replace` 指向 `bindings/go` |
| Kotlin（JVM / Android） | `bindings/kotlin/build.sh --jvm` （构建 Android 用 `--android`，并设置 `ANDROID_NDK_HOME`），然后用 Gradle 执行 `:jvm:jar` 或 `:android:assembleRelease` |
| Swift | `bindings/swift/build.sh` （macOS 上也可以用 `bindings/swift/build-xcframework.sh`） |

在其他项目里运行 `npm install` 时，填入 Latchet 源码中 `bindings/node` 的相对路径或绝对路径。

## 离线和镜像环境

机器连不上 PyPI、npm、crates.io 或 Go 代理的话，到 `https://get.latchet.dev/sdk/` 取文件，安装前先用 `https://get.latchet.dev/sdk/SHA256SUMS` 校验。下载站有 Linux x86_64 的 Python wheel 和 Node.js 包，以及 Rust、Go、Swift 的源码包：

```sh
VERSION="$(curl -fsSL https://get.latchet.dev/latest)"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${VERSION}-cp39-abi3-manylinux_2_31_x86_64.whl"
curl -fsSLO "https://get.latchet.dev/sdk/latchet-${VERSION}.tgz"
pip install "./latchet-${VERSION}-cp39-abi3-manylinux_2_31_x86_64.whl"
npm install "./latchet-${VERSION}.tgz"
```

Rust 源码包（`latchet-rust-${VERSION}.tar.gz`）解压后，在 `Cargo.toml` 里用 `path` 依赖指向里面的 `crates/latchet`；Go 源码包（`latchet-go-${VERSION}.tar.gz`）解压后在里面运行 `make build`，再用 `go.mod` 里的 `replace` 指向它。离线的 Alpine Linux（musl）主机可以在联网机器上先从 PyPI 拉取 `musllinux_1_2` wheel（`pip download --only-binary=:all: --platform musllinux_1_2_x86_64 --python-version 39 --implementation cp --abi abi3 latchet`，ARM64 换用 `musllinux_1_2_aarch64`），再把 `.whl` 文件拷过去安装。
