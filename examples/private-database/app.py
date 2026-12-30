"""Query a Postgres that has no open port, from inside this process."""

import socket
from pathlib import Path

import psycopg
from latchet import LatchetError, sync

# Without Latchet the database cannot be reached: it listens on loopback only.
try:
    socket.create_connection(("db-node", 5432), timeout=3).close()
    print("plain TCP to the database: connected")
except OSError as error:
    print("plain TCP to the database:", error.strerror or error)

key = Path("/network/join.key").read_text().strip()
with sync.up(join=key, name="app", ephemeral=True) as node:
    forward = node.forward(15432, "db", 5432)
    with psycopg.connect("host=127.0.0.1 port=15432 user=postgres") as conn:
        row = conn.execute("select version()").fetchone()
        print("through Latchet:", row[0].split(" on ")[0])
    forward.close()

    # Only published ports exist inside the network.
    try:
        node.dial("db", 22)
    except LatchetError as error:
        print("a port nobody published:", error.code)
