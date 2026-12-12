#!/usr/bin/env python3
"""A DNS server that answers like a router running a proxy tool in fake-ip
mode: an A query for NAME gets ADDRESS, every other query goes to UPSTREAM.

Usage: fake_ip_dns.py LISTEN NAME ADDRESS UPSTREAM
"""
import socket
import sys

listen, name, address, upstream = sys.argv[1:5]
wanted = name.lower().rstrip(".")
answer_ip = socket.inet_aton(address)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((listen, 53))
forward = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
forward.settimeout(2)


def question(query):
    """The queried name, the question's end offset and its type."""
    labels, at = [], 12
    while at < len(query) and query[at] != 0:
        length = query[at]
        labels.append(query[at + 1 : at + 1 + length].decode("ascii", "replace"))
        at += length + 1
    return ".".join(labels).lower(), at + 5, query[at + 1 : at + 3]


while True:
    query, client = sock.recvfrom(512)
    if len(query) < 12:
        continue
    qname, end, qtype = question(query)
    if qname == wanted:
        is_a = qtype == b"\x00\x01"
        header = query[:2] + b"\x81\x80" + query[4:6] + (b"\x00\x01" if is_a else b"\x00\x00") + b"\x00\x00\x00\x00"
        record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + answer_ip if is_a else b""
        sock.sendto(header + query[12:end] + record, client)
        continue
    try:
        forward.sendto(query, (upstream, 53))
        reply, _ = forward.recvfrom(4096)
        sock.sendto(reply, client)
    except OSError:
        pass
