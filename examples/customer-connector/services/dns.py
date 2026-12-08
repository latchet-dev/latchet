#!/usr/bin/env python3
"""A minimal authoritative DNS server for the customer network.

It answers A queries under corp.internal with 10.20.0.6, the internal HTTP
service. The name rebind.corp.internal answers 10.20.0.6 on the first query and
127.0.0.1 on every later one, which is how the verification script proves that a
router resolves a name exactly once and refuses the loopback address a second
answer would point at. outside.corp.internal answers 10.21.0.9, an address the
customer network does not own, for the test that a name may not lead outside the
route's targets.

Only UDP, only A records: that is all getaddrinfo needs before it falls back to
TCP for a truncated answer, and this server never truncates.
"""

import socket
import struct
import sys

HTTP_ADDRESS = bytes([10, 20, 0, 6])
OUTSIDE_ADDRESS = bytes([10, 21, 0, 9])
LOOPBACK = bytes([127, 0, 0, 1])
REBIND = "rebind.corp.internal"
OUTSIDE = "outside.corp.internal"
SOA_TTL = 0

answers_for_rebind = 0


def parse_question(data):
    if len(data) < 12:
        return None
    qdcount = struct.unpack("!H", data[4:6])[0]
    if qdcount != 1:
        return None
    offset = 12
    labels = []
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(data):
            return None
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    if offset + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
    return ".".join(labels).lower(), qtype, qclass, data[12 : offset + 4]


def build_reply(query):
    global answers_for_rebind
    header = query[0:2] + b"\x81\x80" + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    question = parse_question(query)
    if question is None:
        # A malformed query is answered with FORMERR and no question section.
        return query[0:2] + b"\x81\x81" + b"\x00\x00\x00\x00\x00\x00\x00\x00"
    name, qtype, qclass, wire_question = question
    if not (name.endswith(".corp.internal") or name == "corp.internal"):
        # NXDOMAIN, with the question echoed like every other answer.
        return (
            query[0:2] + b"\x81\x83" + b"\x00\x01\x00\x00\x00\x00\x00\x00"
            + wire_question
        )
    if qtype != 1 or qclass != 1:
        # Only A/IN is served; everything else is answered empty so a resolver
        # moves on instead of retrying.
        return header + wire_question
    if name == REBIND:
        answers_for_rebind += 1
        address = HTTP_ADDRESS if answers_for_rebind == 1 else LOOPBACK
    elif name == OUTSIDE:
        # A name inside the customer's own domain that resolves to an address
        # the customer network does not own.
        address = OUTSIDE_ADDRESS
    else:
        address = HTTP_ADDRESS
    # The answer section is what the resolver reads: the header has to say one
    # answer follows the question.
    answer_header = query[0:2] + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00"
    answer = (
        b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, SOA_TTL, 4)
        + address
    )
    return answer_header + wire_question + answer


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 53
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    print(f"customer dns listening on {port}", flush=True)
    while True:
        query, peer = sock.recvfrom(512)
        try:
            sock.sendto(build_reply(query), peer)
        except Exception:  # noqa: BLE001 - one bad query must not stop the server
            continue


if __name__ == "__main__":
    main()
