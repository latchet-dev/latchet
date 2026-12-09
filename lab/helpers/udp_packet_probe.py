#!/usr/bin/env python3
"""Count QUIC-looking UDP packets in a packet capture.

The path layer and the relay protocol both start every message with a byte below
0x40, and QUIC bit greasing is disabled, so the first byte of a QUIC packet is
always at least 0x40. A capture with zero such packets therefore shows that no
peer session was attempted.

Usage: udp_packet_probe.py CAPTURE
Prints one JSON object: {"packets":N,"udp":N,"quic":N,"other":M}.

Only Ethernet, Linux cooked (SLL) and SLL2 captures of IPv4/IPv6 are parsed;
anything else is counted as a packet but not as UDP.
"""

import json
import struct
import sys

ETHERNET = 1
LINUX_SLL = 113
LINUX_SLL2 = 276


def parse_packet(linktype, data):
    if linktype == ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack_from("!H", data, 12)[0]
        offset = 14
        while ethertype == 0x8100 and len(data) >= offset + 4:
            ethertype = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
        ip = data[offset:]
    elif linktype == LINUX_SLL:
        if len(data) < 16:
            return None
        ethertype = struct.unpack_from("!H", data, 14)[0]
        ip = data[16:]
    elif linktype == LINUX_SLL2:
        if len(data) < 20:
            return None
        ethertype = struct.unpack_from("!H", data, 0)[0]
        ip = data[20:]
    else:
        return None
    if ethertype == 0x0800:
        return ipv4_payload(ip)
    if ethertype == 0x86DD:
        return ipv6_payload(ip)
    return None


def ipv4_payload(data):
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    header = (data[0] & 0x0F) * 4
    if data[9] != 17 or len(data) < header + 8:
        return None
    return data[header + 8 :]


def ipv6_payload(data):
    if len(data) < 40 or (data[0] >> 4) != 6:
        return None
    # Only the plain next-header form is needed here: no extension headers are
    # involved in a QUIC handshake or a path probe.
    if data[6] != 17 or len(data) < 48:
        return None
    return data[48:]


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as handle:
        blob = handle.read()
    if len(blob) < 24:
        print(json.dumps({"packets": 0, "udp": 0, "quic": 0, "other": 0}, separators=(",", ":")))
        return 0
    magic = blob[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        print(f"not a pcap file: {magic!r}", file=sys.stderr)
        return 2
    linktype = struct.unpack_from(endian + "I", blob, 20)[0]
    packets = udp = quic = other = 0
    offset = 24
    while offset + 16 <= len(blob):
        _, _, captured, _ = struct.unpack_from(endian + "IIII", blob, offset)
        offset += 16
        if captured > len(blob) - offset:
            break
        payload = parse_packet(linktype, blob[offset : offset + captured])
        offset += captured
        packets += 1
        if payload is None or not payload:
            continue
        udp += 1
        if payload[0] >= 0x40:
            quic += 1
        else:
            other += 1
    print(
        json.dumps(
            {"packets": packets, "udp": udp, "quic": quic, "other": other},
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
