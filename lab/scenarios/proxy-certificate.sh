#!/usr/bin/env bash
# Confirm the lab proxy starts with a different TLS certificate on each launch.
# Usage: lab/scenarios/proxy-certificate.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

if [[ ${LAB_LOCK_HELD:-0} != 1 ]]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi
lab_build_image >&2
if docker run --rm -i --network none -v "$LAB_DIR/helpers:/lab:ro" \
        "$LATCHET_LAB_IMAGE" python3 - <<'PY'
import socket
import ssl
import subprocess
import time


def peer_certificate():
    proxy = subprocess.Popen(["python3", "/lab/proxy.py"])
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                connection = socket.create_connection(("127.0.0.1", 8118), timeout=1)
                break
            except ConnectionRefusedError:
                if proxy.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        with connection:
            connection.sendall(b"CONNECT peer.test:443 HTTP/1.1\r\nHost: peer.test:443\r\n\r\n")
            with connection.makefile("rb") as response:
                status = response.readline()
                if not status.startswith(b"HTTP/1.1 200 "):
                    raise RuntimeError(f"unexpected proxy response: {status!r}")
                while response.readline() not in (b"\r\n", b""):
                    pass
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(connection, server_hostname="peer.test") as tls:
                return tls.getpeercert(binary_form=True)
    finally:
        proxy.terminate()
        proxy.wait(timeout=5)


first, second = peer_certificate(), peer_certificate()
if not first or not second or first == second:
    raise RuntimeError("expected a fresh TLS certificate on each launch")
PY
then
    lab_result proxy-certificate true 'two launches completed TLS with different certificates'
else
    lab_result proxy-certificate false 'the TLS fixture did not produce two distinct certificates'
    exit 1
fi
