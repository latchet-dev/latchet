#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference integration bridge for the Python sample projects.

Joins the network as an ephemeral node and publishes one loopback port, which is
the smallest real integration: the application keeps listening on 127.0.0.1 and
nothing else on the host changes. The environment sets the node name and the port
and provides the join key.

This file is the reference route the automated lab scenario uses; a coding agent
following the agent kit writes the equivalent code itself.
"""

import asyncio
import os
import signal
import sys


async def main() -> int:
    name = os.environ["LATCHET_NODE_NAME"]
    port = int(os.environ["LATCHET_PUBLISH_PORT"])
    import latchet

    # A state directory outside the project keeps the identity (and therefore the
    # node name) across restarts; the project itself stays clean.
    state_dir = os.environ.get("LATCHET_STATE_DIR", "/tmp/latchet-state-" + name)
    node = await latchet.up(name=name, state_dir=state_dir)
    handle = await node.expose(port, "127.0.0.1:%d" % port)
    print("published tcp:%d as %s (reference integration)" % (port, name), flush=True)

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
