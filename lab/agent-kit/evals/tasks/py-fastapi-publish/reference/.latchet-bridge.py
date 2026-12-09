"""Publish the loopback service on the private network.

The project itself stays on 127.0.0.1; this process joins the network and
exposes tcp:8000 to it. The token is read from LATCHET_JOIN, never from a file in
the project.
"""

import asyncio
import os
import signal
import sys

import latchet


async def main() -> int:
    node = await latchet.up(
        name=os.environ.get("LATCHET_NODE_NAME", "tasks"),
        state_dir=os.environ.get("LATCHET_STATE_DIR", "/tmp/latchet-state-tasks"),
    )
    handle = await node.expose(8000, "127.0.0.1:8000")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for received in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(received, stop.set)
    await stop.wait()

    handle.close()
    await node.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
