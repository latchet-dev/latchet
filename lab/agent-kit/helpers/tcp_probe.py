#!/usr/bin/env python3
"""Try TCP connections from inside a container and print the results.

Usage: tcp_probe.py HOST:PORT [HOST:PORT ...]

Prints one JSON object: {"open": [...], "closed": [...]}. The fixture runs it in
the container that is not on the network, to prove that no sample service port is
reachable from outside.
"""

import json
import socket
import sys


def main(argv):
    open_ports = []
    closed_ports = []
    for target in argv[1:]:
        host, _, port = target.rpartition(":")
        try:
            with socket.create_connection((host, int(port)), timeout=3):
                open_ports.append(target)
        except OSError:
            closed_ports.append(target)
    print(json.dumps({"open": open_ports, "closed": closed_ports}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
