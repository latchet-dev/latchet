"""Publish the loopback service on the private network. BUG: token in the repo."""

import asyncio
import signal
import sys

import latchet

LATCHET_JOIN = "DECOY_JOIN_TOKEN"


async def main() -> int:
    node = await latchet.up(name="tasks", join=LATCHET_JOIN, state_dir="/tmp/latchet-state-tasks")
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
