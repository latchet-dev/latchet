"""Checks the API node's health endpoint through the private network."""

import asyncio

import latchet


async def check() -> str:
    node = await latchet.up(name="health-consumer", state_dir="/tmp/latchet-state-consumer")
    # The network resolves "api" and carries the connection; the bytes are an
    # ordinary HTTP request on top of the stream.
    conn = await node.dial("api", 8000)
    conn.write(b"GET /health HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
    await conn.drain()
    data = await conn.read(4096)
    await node.shutdown()
    return data.decode()
