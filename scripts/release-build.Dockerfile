# Build image for the release binaries. Debian 11 ships glibc 2.31, the oldest C
# library the glibc builds then need at run time. Built locally by
# scripts/build-release.sh; nothing is published.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}rust:1.89.0-bullseye@sha256:8f72d971a31b278cebdb2eb64a44c3900ff27c716a4ef6f4db05946d10c9ae4e

# gcc-aarch64-linux-gnu links the ARM64 glibc build against Debian 11's own
# ARM64 C library, so the glibc floor is the same on both architectures. clang
# and lld compile and link the static ARM64 musl build, which carries its own C
# library.
# Debian 11 has left the main mirrors; its packages now live on the archive.
RUN printf '%s\n' \
        'deb http://archive.debian.org/debian bullseye main' \
        'deb http://archive.debian.org/debian-security bullseye-security main' \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/* \
    && echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/10archive
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-aarch64-linux-gnu libc6-dev-arm64-cross musl-tools clang lld python3 \
    && rm -rf /var/lib/apt/lists/*
# maturin builds the Python wheel here so that its glibc floor is this image's
# (manylinux_2_31), like the CLI's.
RUN apt-get update && apt-get install -y --no-install-recommends python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip3 install --no-cache-dir 'maturin>=1.16,<2'
RUN rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu \
        x86_64-unknown-linux-musl aarch64-unknown-linux-musl

ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=clang \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-arg=--target=aarch64-unknown-linux-musl -C link-arg=-fuse-ld=lld" \
    CC_aarch64_unknown_linux_musl=clang \
    CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-unknown-linux-musl"
