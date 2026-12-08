# Build and test environment for the Go SDK.
#
# Both stages use Debian Bookworm so the Rust static library and Go link
# against the same C library. The cross compiler and QEMU let an amd64 host
# build and smoke test the Linux arm64 library.
#
# Built by the Go SDK lab scenario; nothing is published.
ARG GO_IMAGE=golang:1.25-bookworm
FROM rust:1.89.0-bookworm AS rust
FROM ${GO_IMAGE}

COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    CGO_ENABLED=1

# Git cannot stamp test binaries from a checkout mounted by a different user.
ENV GOFLAGS=-buildvcs=false

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc-aarch64-linux-gnu \
        libc6-dev-arm64-cross \
        qemu-user-static \
    && rm -rf /var/lib/apt/lists/*

# The arm64 standard library is part of the image so building the arm64 archive
# never needs the network.
RUN rustup target add aarch64-unknown-linux-gnu

# Install the Go linter so the scenario can run offline.
RUN go install honnef.co/go/tools/cmd/staticcheck@2025.1.1

WORKDIR /work
