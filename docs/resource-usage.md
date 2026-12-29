<!-- Generated from measurements. Do not edit. -->
# SDK size and memory

Measured by adding each SDK to a minimal app: sizes on v0.2.0, memory on v0.2.7 (Android `arm64-v8a` on v0.1.0, Android `x86_64` on v0.2.0, iOS simulator on v0.2.0). Each row lists the build settings; the first figure is what you get by default.

- **Size increment:** executable or APK increase (`with SDK - without SDK`) for Rust, Go, Android, and Swift; unpacked native extension size for Python and Node.js.
- **Memory increments:** idle and 100-connection deltas in a 10-node network (`VmRSS` minus same-runtime control on Linux, PSS delta on Android, `phys_footprint` delta on iOS, in MiB). Dashes mark targets without separate runtime sampling.

| SDK / language | Platform / ABI or slice | Size increment (`with - without`) | Build settings | Packaged artifact | Idle memory increment (MiB) | 100-connection memory increment (MiB) |
| --- | --- | --- | --- | --- | ---: | ---: |
| Rust | `x86_64-unknown-linux-gnu` | 6.7 MiB (3.7 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.9 MiB src tarball | 4.4 | 4.9 |
| Rust | `aarch64-unknown-linux-gnu` | 6.0 MiB (3.2 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.9 MiB src tarball | — | — |
| Rust | `aarch64-apple-darwin` | 6.1 MiB (3.3 MiB with `Cargo.toml` settings) | Stripped `cargo build --release`; second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.9 MiB src tarball | — | — |
| Rust | `x86_64-pc-windows-msvc` | 7.2 MiB (4.3 MiB with `Cargo.toml` settings) | `cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.9 MiB src tarball | — | — |
| Rust | `aarch64-pc-windows-msvc` | 5.9 MiB (3.7 MiB with `Cargo.toml` settings) | `cargo build --release` (`+crt-static`); second figure adds the `[profile.release]` block from [Rust SDK](reference/api-rust.md) | 0.9 MiB src tarball | — | — |
| Python | `manylinux_2_34_x86_64` | 5.2 MiB (`_latchet.abi3.so`) | Prebuilt wheel (`opt-level = "s"`, fat LTO, stripped) | 2.4 MiB `.whl` | 11.6 | 11.7 |
| Node.js | `linux-x64-gnu` | 5.1 MiB (`.node` addon) | Prebuilt tarball (`opt-level = "s"`, fat LTO, stripped) | 2.4 MiB `.tgz` | 17.0 | 23.5 |
| Node.js | `darwin-arm64` | 4.6 MiB (`.node` addon) | Prebuilt tarball (`opt-level = "s"`, fat LTO, stripped) | 2.3 MiB `.tgz` | — | — |
| Go | `linux-amd64` | 6.8 MiB (6.2 MiB stripped) | `go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags="-s -w"` | 10.8 MiB `liblatchet_ffi.a` (1.0 MiB src tarball) | 6.4 | 8.9 |
| Go | `darwin-arm64` | 8.1 MiB (5.6 MiB stripped) | `go build` linking `liblatchet_ffi.a`; stripped uses `-ldflags="-s -w"` | 11.7 MiB `liblatchet_ffi.a` (1.0 MiB src tarball) | — | — |
| Kotlin (JVM) | `linux-x86_64` | — (`liblatchet_jni.so` in JAR) | Release JAR (`opt-level = "s"`, fat LTO, stripped `.so`) | — | 12.7 | 15.1 |
| Kotlin (Android) | `arm64-v8a` ABI | 4.2 MiB APK (4.1 MiB `.so`, 34 KiB DEX) | Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split) | 4.4 MiB multi-ABI `.aar` | 5.3 PSS (v0.1.0) | 9.7 PSS (v0.1.0) |
| Kotlin (Android) | `x86_64` ABI | 4.7 MiB APK (4.7 MiB `.so`, 34 KiB DEX) | Release APK (`isMinifyEnabled`, `isShrinkResources`, per-ABI split) | 4.4 MiB multi-ABI `.aar` | 4.8 PSS | 6.5 PSS |
| Swift (iOS) | `ios-arm64` slice | 3.7 MiB static-linked binary | Release build (`-dead_strip`, stripped) linking `liblatchet_ffi.a` | 6.6 MiB `liblatchet_ffi.a` | — | — |
| Swift (iOS) | `ios-arm64-simulator` slice | — | Simulator slice in `Latchet.xcframework` | 6.5 MiB `liblatchet_ffi.a` | 0.3 footprint | 1.7 footprint |
| Swift (iOS) | `x86_64-ios-simulator` slice | — | Simulator slice in `Latchet.xcframework` | 6.8 MiB `liblatchet_ffi.a` | — | — |
| Swift (macOS) | `macos-arm64` slice | 4.2 MiB stripped binary | `swift build -c release` (`-dead_strip`, stripped) linking `liblatchet_ffi.a` | 6.5 MiB `liblatchet_ffi.a` | — | — |
| Swift (Linux) | `linux-x86_64` | 4.8 MiB stripped binary | `swift build -c release` (`--gc-sections`, stripped) linking `liblatchet_ffi.a` | 12.2 MiB `liblatchet_ffi.a` (30 KiB src tarball) | 6.8 | 10.8 |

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

## Size budgets in CI

SDK builds omit daemon-only functionality (local proxy, PROXY protocol v2, Unix socket forwarding, routed ICMP, firewall bypass marks, TUN state, and TLS 1.2 / non-Ed25519 signing code) through Cargo features and LTO dead-stripping. On every push and pull request, CI measures Linux x86_64 SDK size increments with `scripts/measure-sdk-impact.sh`, compares them against `main` with per-crate Rust symbol attribution, and fails the job if any measured target exceeds its ceiling in `scripts/size-budgets.json`.
