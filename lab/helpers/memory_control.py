#!/usr/bin/env python3
# Control for the Python SDK memory probe: the same steps over plain asyncio
# sockets to an external echo server on loopback, with no Latchet. The scenario
# subtracts this process's readings from the SDK's, so memory the interpreter
# and asyncio hold after moving data is not charged to the SDK.
#
# Usage: memory_control.py CTL_DIR [CONNECTIONS] [BYTES] [PORT]
# Prints one JSON line per step: joined, connections-open, closed. Each step
# after the first starts when the matching file appears in CTL_DIR.
import asyncio
import json
import os
import sys

ctl = sys.argv[1]
connections = int(sys.argv[2]) if len(sys.argv) > 2 else 100
total = int(sys.argv[3]) if len(sys.argv) > 3 else 100 * 1024 * 1024
port = int(sys.argv[4]) if len(sys.argv) > 4 else 19400
CHUNK = 64 * 1024


def emit(row):
    print(json.dumps(row), flush=True)


async def wait_for(name):
    while not os.path.exists(os.path.join(ctl, name)):
        await asyncio.sleep(0.1)


async def open_echo(target_port):
    reader, writer = await asyncio.open_connection("127.0.0.1", target_port)
    writer.write(b"x")
    await writer.drain()
    if await reader.readexactly(1) != b"x":
        raise SystemExit("the echo server did not answer")
    return reader, writer


async def main():
    emit({"event": "joined"})

    await wait_for("conns")
    held = [await open_echo(port) for _ in range(connections)]
    emit({"event": "connections-open", "count": len(held)})

    await wait_for("transfer")
    reader, writer = await open_echo(port)
    chunk = bytes(CHUNK)

    async def send():
        sent = 0
        while sent < total:
            size = min(CHUNK, total - sent)
            writer.write(chunk[:size])
            await writer.drain()
            sent += size

    sender = asyncio.create_task(send())
    received = 0
    while received < total:
        data = await reader.read(CHUNK)
        if not data:
            break
        received += len(data)
    await sender
    writer.close()
    for _, other in held:
        other.close()
    emit({"event": "closed", "echoed_bytes": received})
    await wait_for("quit")
    return received == total


sys.exit(0 if asyncio.run(main()) else 1)
