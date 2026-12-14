#!/usr/bin/env python3
"""A DNS server that knows one name: an A query for NAME gets ADDRESS, any
other type for NAME gets an empty answer, and every other name does not exist.

Usage: static_dns.py LISTEN NAME ADDRESS
"""
import socket
import sys

listen, name, address = sys.argv[1:4]
wanted = name.lower().rstrip(".")
answer_ip = socket.inet_aton(address)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((listen, 53))

while True:
    query, client = sock.recvfrom(512)
    if len(query) < 12:
        continue
    labels, at = [], 12
    while at < len(query) and query[at] != 0:
        length = query[at]
        labels.append(query[at + 1 : at + 1 + length].decode("ascii", "replace"))
        at += length + 1
    qname = ".".join(labels).lower()
    end = at + 5
    qtype = query[at + 1 : at + 3]
    known = qname == wanted
    is_a = known and qtype == b"\x00\x01"
    flags = b"\x81\x80" if known else b"\x81\x83"
    header = query[:2] + flags + query[4:6] + (b"\x00\x01" if is_a else b"\x00\x00") + b"\x00\x00\x00\x00"
    record = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + answer_ip if is_a else b""
    sock.sendto(header + query[12:end] + record, client)
