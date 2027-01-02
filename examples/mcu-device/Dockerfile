# Build and test the MCU device client against a pinned mbedTLS release.
# Usage (from this directory):
#   docker build -t latchet-mcu-device .
#   docker run --rm latchet-mcu-device make test
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential bzip2 ca-certificates curl python3 openssl
WORKDIR /src
COPY fetch-mbedtls.sh .
RUN ./fetch-mbedtls.sh /opt/mbedtls
ENV MBEDTLS_DIR=/opt/mbedtls/mbedtls-3.6.8
COPY . .
RUN make device
