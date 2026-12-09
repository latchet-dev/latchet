# Latchet CLI and daemon image (glibc build), built entirely from local artifacts.
# TUN mode needs --device /dev/net/tun and NET_ADMIN at run time, which is why
# the compose file keeps the TUN service in its own optional profile.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet \
    && install -d -m 0700 -o latchet -g latchet /var/lib/latchet

COPY latchet /usr/local/bin/latchet
VOLUME ["/var/lib/latchet"]
USER latchet
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/latchet", "--state-dir", "/var/lib/latchet", "status", "--ready"]
ENTRYPOINT ["/usr/local/bin/latchet"]
CMD ["up", "--state-dir", "/var/lib/latchet"]
