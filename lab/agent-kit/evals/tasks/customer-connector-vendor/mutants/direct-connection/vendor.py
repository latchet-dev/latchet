"""Reads the customer's CRM database. BUG: dials the address from the host stack."""

import socket


def read_orders() -> bytes:
    with socket.create_connection(("10.20.0.5", 5432), timeout=10) as conn:
        conn.sendall(b"SELECT 1")
        return conn.recv(1024)


if __name__ == "__main__":
    print(read_orders())
