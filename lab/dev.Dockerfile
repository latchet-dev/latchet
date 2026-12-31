# Rust and language tools for the lab binaries and SDK fixtures.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}node:22-bookworm-slim AS node
FROM ${REGISTRY_PREFIX}rust:1.91.0-bookworm AS dev
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang cmake curl lld llvm musl-tools patchelf pkg-config python3 python3-dev python3-venv \
        shellcheck zopfli \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    version=8.24.3; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${version}/gitleaks_${version}_linux_x64.tar.gz" \
        -o /tmp/gitleaks.tar.gz; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    rm /tmp/gitleaks.tar.gz
RUN rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-msvc aarch64-pc-windows-msvc \
    && rustup component add rustfmt clippy \
    && python3 -m venv /opt/lab-python \
    && /opt/lab-python/bin/pip install --no-cache-dir "maturin>=1.8,<2"
ENV PATH="/opt/lab-python/bin:${PATH}"

RUN cargo install cargo-deny --version 0.21.0 --locked \
    && cargo install cargo-xwin --version 0.17.0 --locked

FROM dev AS fuzz
RUN rustup toolchain install nightly --profile minimal \
    && cargo +nightly install cargo-fuzz --locked
