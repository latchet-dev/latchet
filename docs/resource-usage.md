<!-- Generated from measurements. Do not edit. -->
# SDK size and memory

Measured on v0.1.0 by adding each SDK to a minimal app. Each row lists the build settings; the first figure is what you get by default.

- **Size increment:** executable or APK increase (`with SDK - without SDK`) for Rust, Go, Android, and Swift; unpacked native extension size for Python and Node.js.
- **Memory increments:** idle and 100-connection deltas in a 10-node network (`VmRSS` minus same-runtime control on Linux, PSS delta on Android, `phys_footprint` delta on iOS, in MiB). Dashes mark targets without separate runtime sampling.

| SDK / language | Platform / ABI or slice | Size increment (`with - without`) | Build settings | Packaged artifact | Idle memory increment (MiB) | 100-connection memory increment (MiB) |
| --- | --- | --- | --- | --- | ---: | ---: |
| Rust | `x86_64-unknown-linux-gnu` | 6.4 MiB (3.6 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.6 MiB src tarball | 6.7 | 7.1 |
| Rust | `aarch64-unknown-linux-gnu` | 5.8 MiB (3.1 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.6 MiB src tarball | — | — |
| Rust | `aarch64-apple-darwin` | 5.5 MiB (3.0 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.6 MiB src tarball | — | — |
| Rust | `x86_64-pc-windows-msvc` | 7.0 MiB (4.2 MiB with `Cargo.toml` settings) | `cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.6 MiB src tarball | — | — |
| Rust | `aarch64-pc-windows-msvc` | 5.7 MiB (3.6 MiB with `Cargo.toml` settings) | `cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.6 MiB src tarball | — | — |
| Python | `manylinux_2_34_x86_64` | 5.0 MiB (`_latchet.abi3.so`) | Prebuilt wheel (`opt-level = "s"`, fat LTO, stripped) | 2.4 MiB `.whl` | 11.6 | 11.6 |
| Node.js | `linux-x64-gnu` | 5.0 MiB (`.node` addon) | Prebuilt tarball (`opt-level = "s"`, fat LTO, stripped) | 2.3 MiB `.tgz` | 16.9 | 22.8 |
| Node.js | `darwin-arm64` | 4.2 MiB (`.node` addon) | Prebuilt tarball (`opt-level = "s"`, fat LTO, stripped) | 2.0 MiB `.tgz` | — | — |
| Go | `linux-amd64` | 6.6 MiB (6.0 MiB stripped) | `go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags="-s -w"` | 10.4 MiB `liblatchet_ffi.a` (0.7 MiB src tarball) | 7.7 | 10.1 |
| Go | `darwin-arm64` | 7.4 MiB (4.9 MiB stripped) | `go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags="-s -w"` | 12.0 MiB `liblatchet_ffi.a` (0.7 MiB src tarball) | — | — |
| Kotlin (JVM) | `linux-x86_64` | — (`liblatchet_jni.so` in JAR) | Release JAR (`opt-level = "s"`, fat LTO, stripped `.so`) | — | 13.6 | 14.9 |
| Kotlin (Android) | `arm64-v8a` ABI | 3.9 MiB APK (3.9 MiB `.so`, 34 KiB DEX) | Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split) | 4.1 MiB multi-ABI `.aar` | 5.3 PSS | 9.7 PSS |
| Kotlin (Android) | `x86_64` ABI | 4.4 MiB APK (4.3 MiB `.so`, 34 KiB DEX) | Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split) | 4.1 MiB multi-ABI `.aar` | 6.3 PSS | 10.5 PSS |
| Swift (iOS) | `ios-arm64` slice | 3.4 MiB static-linked binary | Release build (`-dead_strip`, stripped) linking `liblatchet_ffi.a` | 6.3 MiB `liblatchet_ffi.a` | — | — |
| Swift (iOS) | `ios-arm64-simulator` slice | — | Simulator slice in `Latchet.xcframework` | 6.3 MiB `liblatchet_ffi.a` | 1.2 footprint | 5.2 footprint |
| Swift (iOS) | `x86_64-ios-simulator` slice | — | Simulator slice in `Latchet.xcframework` | 6.5 MiB `liblatchet_ffi.a` | — | — |
| Swift (macOS) | `macos-arm64` slice | 3.9 MiB stripped binary | `swift build -c release` (`-dead_strip`, stripped) linking `liblatchet_ffi.a` | 6.3 MiB `liblatchet_ffi.a` | — | — |
| Swift (Linux) | `linux-x86_64` | 4.6 MiB stripped binary | `swift build -c release` (`--gc-sections`, stripped) linking `liblatchet_ffi.a` | 11.8 MiB `liblatchet_ffi.a` (30 KiB src tarball) | 6.9 | 11.0 |

## Per peer and per stream

Rust SDK (`x86_64-unknown-linux-gnu` release):

| Peers in the map | 10 | 100 | 1000 |
| --- | ---: | ---: | ---: |
| Idle node, MiB | 10.1 | 10.5 | 16.5 |

Each peer in the map adds about **6.6 KiB**.

| One open stream, KiB | Opening side | Accepting side |
| --- | ---: | ---: |
| One byte each way | 2 | 3 |
| After 128 KiB each way, still open | 3 | 8 |

An open stream retains up to 64 KiB of buffer per direction until closed.
