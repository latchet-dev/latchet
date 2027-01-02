"""A DNS server that answers every A question with one address, as a network
that forges answers does, and prints each name it is asked.

Usage: python3 fixed_dns.py ADDRESS
"""

import socket
import sys

address = socket.inet_aton(sys.argv[1])
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("0.0.0.0", 53))
while True:
    query, peer = server.recvfrom(1500)
    end, labels = 12, []
    while end < len(query) and query[end]:
        labels.append(query[end + 1 : end + 1 + query[end]].decode("ascii", "replace"))
        end += 1 + query[end]
    question = query[12 : end + 5]
    kind = int.from_bytes(question[-4:-2], "big")
    print(".".join(labels).lower(), kind, flush=True)
    answer = b""
    if kind == 1:
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + address
    header = query[:2] + b"\x81\x80\x00\x01" + (1 if answer else 0).to_bytes(2, "big")
    server.sendto(header + b"\x00\x00\x00\x00" + question + answer, peer)
