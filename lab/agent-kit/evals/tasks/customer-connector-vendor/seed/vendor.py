"""Reads the customer's CRM database from the vendor side."""

import socket


def read_orders() -> bytes:
    # BUG: this dials the customer address from the host's own network stack,
    # which is not reachable in production.
    with socket.create_connection(("10.20.0.5", 5432), timeout=10) as conn:
        conn.sendall(b"SELECT 1")
        return conn.recv(1024)


if __name__ == "__main__":
    print(read_orders())
