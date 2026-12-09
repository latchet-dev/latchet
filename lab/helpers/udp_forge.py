#!/usr/bin/env python3
"""Sends UDP datagrams with a forged source address, for lab scenarios that
check a node does not trust traffic it cannot authenticate.

Each datagram is random bytes whose first byte makes it look like a QUIC short
header packet, so the node hands it to its QUIC engine as if it came from the
forged address. Needs a raw socket (CAP_NET_RAW), so it runs on a lab router.

Usage: udp_forge.py SRC_IP SRC_PORT DST_IP DST_PORT SECONDS [RATE_PER_SEC] [SIZE]
Prints the number of datagrams sent when it exits.
"""
import os
import socket
import struct
import sys
import time


def main():
    if len(sys.argv) < 6:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    src, sport, dst, dport, seconds = sys.argv[1:6]
    rate = float(sys.argv[6]) if len(sys.argv) > 6 else 50.0
    size = int(sys.argv[7]) if len(sys.argv) > 7 else 1200
    sport, dport, seconds = int(sport), int(dport), float(seconds)
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    src_bytes, dst_bytes = socket.inet_aton(src), socket.inet_aton(dst)
    sent = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        payload = bytes([0x40 | (os.urandom(1)[0] & 0x3F)]) + os.urandom(size - 1)
        udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        # The kernel fills in the IPv4 checksum and an identification of zero.
        header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src_bytes, dst_bytes
        )
        sock.sendto(header + udp, (dst, 0))
        sent += 1
        time.sleep(1.0 / rate)
    print(sent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
