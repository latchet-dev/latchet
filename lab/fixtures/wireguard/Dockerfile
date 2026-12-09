# Build the pinned userspace WireGuard implementation for the tunnel scenario.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}golang:1.24.3-bookworm AS build
RUN CGO_ENABLED=0 go install golang.zx2c4.com/wireguard@v0.0.0-20250521234502-f333402bd9cb

FROM ${REGISTRY_PREFIX}debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /go/bin/wireguard /usr/local/bin/wireguard-go
CMD ["sleep", "infinity"]
