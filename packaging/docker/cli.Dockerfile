# Latchet CLI and daemon image (glibc build) with iproute2 for TUN mode.
# Non-TUN mode runs unprivileged as `latchet` (uid 10001) with cap_drop: [ALL].
# TUN mode runs with `--user 0 --cap-drop ALL --cap-add NET_ADMIN
# --security-opt no-new-privileges:true --device /dev/net/tun` and
# `LATCHET_STATE_DIR=/var/lib/latchet-tun`, so `ip`, `/dev/net/tun`,
# `/etc/hosts`, and `/etc/resolv.conf` work with only CAP_NET_ADMIN.
# The file `packaged` tells `latchet update` that a new image is the update.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet \
    && install -d -m 0700 -o latchet -g latchet /var/lib/latchet \
    && install -d -m 0700 -o root -g root /var/lib/latchet-tun \
    && install -d /usr/local/share/latchet \
    && touch /usr/local/share/latchet/packaged

COPY latchet /usr/local/bin/latchet
ENV LATCHET_STATE_DIR=/var/lib/latchet
USER latchet
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/latchet", "status", "--ready"]
ENTRYPOINT ["/usr/local/bin/latchet"]
CMD ["up"]
