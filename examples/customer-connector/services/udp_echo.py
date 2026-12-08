#!/usr/bin/env python3
"""UDP echo service inside the customer network.

The example needs a service that speaks UDP so a routed association
(`UDP_ASSOC_VIA`) can be proven end to end: the service never installs
anything, and the only way in is the connector node. Stateless: every datagram
is sent back to the address it came from.
"""

import socket
import sys

PORT = 9300


def main() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", PORT))
    print(f"udp echo listening on {PORT}", flush=True)
    while True:
        data, address = sock.recvfrom(65535)
        sock.sendto(data, address)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
