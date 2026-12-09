# Profiling tools for the lab containers.
ARG REGISTRY_PREFIX
FROM ${REGISTRY_PREFIX}debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends linux-perf procps \
    && rm -rf /var/lib/apt/lists/*

CMD ["perf", "--version"]
