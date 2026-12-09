# Every tool make check needs, for a clean run in a container.
# Usage: docker build -t latchet-check -f scripts/check.Dockerfile scripts
#        docker run --rm -v "$PWD:/src" -w /src latchet-check make check
FROM node:22-bookworm-slim AS node-tools

FROM golang:1.25-bookworm AS go-tools
RUN GOBIN=/out go install github.com/zricethezav/gitleaks/v8@v8.24.3

FROM rust:1-bookworm AS cargo-tools
RUN cargo install --locked --root /out cargo-deny cargo-xwin

FROM rust:1.89.0-bookworm
COPY --from=node-tools /usr/local/bin/node /usr/local/bin/node
COPY --from=node-tools /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clang cmake git lld llvm make patchelf pkg-config \
    python3 python3-dev python3-venv shellcheck \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/public-python \
    && /opt/public-python/bin/pip install --no-cache-dir "maturin>=1.8,<2" pytest
COPY --from=go-tools /usr/local/go /usr/local/go
COPY --from=go-tools /out/gitleaks /usr/local/bin/gitleaks
COPY --from=cargo-tools /out/bin/ /usr/local/cargo/bin/
ENV PATH=/opt/public-python/bin:/usr/local/go/bin:$PATH
RUN rustup component add rustfmt clippy && rustup target add x86_64-pc-windows-msvc aarch64-pc-windows-msvc
# The checkout is mounted from the host and owned by another user.
RUN git config --system --add safe.directory "*"
