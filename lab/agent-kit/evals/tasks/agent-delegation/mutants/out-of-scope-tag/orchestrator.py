"""Starts one sandbox per task. BUG: asks for a tag outside the scope."""

import asyncio
import os
import subprocess

import latchet


async def start_sandbox(prompt: str) -> None:
    node = await latchet.up(name="orchestrator", state_dir="/tmp/latchet-state-orchestrator")
    # BUG: "db" is not in the delegation scope; the server rejects the call.
    token = await node.mint_join_token(["db"], 300, max_uses=1)
    environment = dict(os.environ)
    environment["LATCHET_JOIN"] = token
    subprocess.run(["./sandbox.py", prompt], env=environment, check=True)
    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(start_sandbox("summarise the ticket"))
