# Latchet relay image (glibc build), built entirely from local artifacts.
# Build with scripts/build-images.sh.
FROM debian:trixie-slim

RUN groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet

COPY latchet-relay /usr/local/bin/latchet-relay
USER latchet
EXPOSE 7301/udp
EXPOSE 7301/tcp
ENTRYPOINT ["/usr/local/bin/latchet-relay"]
CMD ["run"]
