# Base image for the network lab containers. Built locally by lab/build-image.sh;
# nothing is published.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}debian:trixie-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 iptables nftables iputils-ping traceroute \
        curl openssl socat netcat-openbsd tcpdump dnsutils \
        python3 jq ca-certificates procps openssh-client openssh-server git \
        systemd systemd-resolved dbus passwd sudo zopfli \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    version=3.1.0; \
    url="https://github.com/prometheus/prometheus/releases/download/v${version}/prometheus-${version}.linux-amd64.tar.gz"; \
    curl -fsSL "$url" -o /tmp/prometheus.tgz; \
    tar -xzf /tmp/prometheus.tgz -C /tmp; \
    install -m 0755 "/tmp/prometheus-${version}.linux-amd64/promtool" /usr/local/bin/promtool; \
    rm -rf /tmp/prometheus.tgz "/tmp/prometheus-${version}.linux-amd64"

CMD ["sleep", "infinity"]
