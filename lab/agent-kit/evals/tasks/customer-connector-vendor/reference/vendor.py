"""Reads the customer's CRM database from the vendor side, through the connector."""

import asyncio

import latchet


async def read_orders() -> bytes:
    node = await latchet.up(name="vendor1", state_dir="/tmp/latchet-state-vendor")
    conn = await node.dial_via("connector1", "10.20.0.5", 5432)
    conn.write(b"SELECT 1")
    await conn.drain()
    data = await conn.read(1024)
    await node.shutdown()
    return data


if __name__ == "__main__":
    print(asyncio.run(read_orders()))
