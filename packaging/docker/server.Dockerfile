# Latchet control server image (glibc build), built entirely from local artifacts.
# Build with scripts/build-images.sh.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet \
    && mkdir -p /data \
    && chown latchet:latchet /data

COPY latchet-server /usr/local/bin/latchet-server
USER latchet
VOLUME ["/data"]
EXPOSE 7300
ENTRYPOINT ["/usr/local/bin/latchet-server"]
CMD ["--data", "/data", "run"]
