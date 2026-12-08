#!/usr/bin/env python3
"""The smallest useful Latchet program: join the network and reach a peer.

Used by the lab scenario to prove that a freshly installed wheel works in a fresh
interpreter. It joins with the token in LATCHET_JOIN, publishes a port, and when
QUICKSTART_TARGET names a peer it dials that peer, sends a fixed payload and
checks the echo. One JSON object per line, exit code 0 only when everything
worked.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys

import latchet


def emit(row: dict) -> None:
    print(json.dumps(row), flush=True)


async def main() -> int:
    name = os.environ.get("QUICKSTART_NAME", "quickstart")
    port = int(os.environ.get("QUICKSTART_PORT", "9200"))
    target = os.environ.get("QUICKSTART_TARGET", "")
    target_port = int(os.environ.get("QUICKSTART_TARGET_PORT", str(port)))

    node = await latchet.up(name=name, ephemeral=True)
    try:
        emit(
            {
                "event": "joined",
                "name": node.name,
                "node_id": node.node_id,
                "version": latchet.__version__,
            }
        )
        listener = await node.listen(port)
        emit({"event": "listening", "port": listener.port})
        if not target:
            await asyncio.sleep(1)
            emit({"event": "done", "match": True, "dialed": False})
            return 0
        payload = b"latchet-quickstart-payload" * 1024
        conn = await node.dial(target, target_port)
        emit({"event": "connected", "target": target, "port": target_port})
        try:
            await conn.write(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = await conn.read(64 * 1024)
                if not chunk:
                    break
                received.extend(chunk)
        finally:
            await conn.close()
        match = bytes(received) == payload
        emit(
            {
                "event": "done",
                "match": match,
                "bytes": len(received),
                "sha256": hashlib.sha256(received).hexdigest(),
            }
        )
        return 0 if match else 1
    finally:
        await node.shutdown()


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except latchet.LatchetError as error:
        emit(
            {
                "event": "error",
                "code": error.code,
                "message": error.message,
                "hint": error.hint,
            }
        )
        sys.exit(1)
