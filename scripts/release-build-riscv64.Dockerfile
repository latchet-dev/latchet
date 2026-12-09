# Build image for RISC-V (riscv64gc-unknown-linux-gnu) release binaries.
# Debian 11's binutils cannot link riscv64 binaries cleanly, so RISC-V builds
# run on Debian 12 (Bookworm), whose glibc is 2.36.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}rust:1.89.0-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-riscv64-linux-gnu libc6-dev-riscv64-cross python3 \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add riscv64gc-unknown-linux-gnu

ENV CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    CC_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-gcc
