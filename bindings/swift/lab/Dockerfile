# Build and test environment for the Swift binding on Linux: the official Swift
# toolchain image (Swift 6.0, Ubuntu 22.04) plus the Rust toolchain for the
# native library, a C compiler for the Rust build scripts, and nftables for the
# network-loss test. The native library is built inside this image so it links
# against the same C library the tests run on.
#
# Licenses of what is installed: the Swift toolchain (Apache-2.0 with the
# runtime library exception), Rust (MIT or Apache-2.0), nftables (GPL-2.0).
#
# Built by the Swift SDK lab scenario; nothing is published.
FROM rust:1.89.0-bookworm AS rust
FROM swift:6.0-jammy

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates gcc libc6-dev make nftables iproute2 procps \
    && rm -rf /var/lib/apt/lists/*

COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

WORKDIR /work
