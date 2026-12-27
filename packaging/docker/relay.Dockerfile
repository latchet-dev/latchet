# Latchet relay image (glibc build), built entirely from local artifacts.
# Build with scripts/build-images.sh.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet \
    && install -d -m 0700 -o latchet -g latchet /data

COPY latchet-relay /usr/local/bin/latchet-relay
# glibc keeps freed memory in up to eight arenas per core. Two are enough for
# a relay and keep its resident memory low on hosts with many cores.
ENV MALLOC_ARENA_MAX=2
USER latchet
EXPOSE 7301/udp
EXPOSE 7301/tcp
ENTRYPOINT ["/usr/local/bin/latchet-relay"]
CMD ["run"]
