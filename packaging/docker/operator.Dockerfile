# Latchet Kubernetes operator image (glibc build), built from local artifacts.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN groupadd --gid 10001 latchet \
    && useradd --uid 10001 --gid latchet --no-create-home --shell /usr/sbin/nologin latchet \
    && install -d -m 0700 -o latchet -g latchet /var/run/latchet-operator

COPY latchet-k8s-operator /usr/local/bin/latchet-k8s-operator
USER latchet
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/latchet-k8s-operator", "probe", "--ready-file", "/var/run/latchet-operator/ready"]
ENTRYPOINT ["/usr/local/bin/latchet-k8s-operator"]
