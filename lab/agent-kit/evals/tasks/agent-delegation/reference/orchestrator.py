"""Starts one sandbox per task, each with its own narrower identity."""

import asyncio
import os
import subprocess

import latchet


async def start_sandbox(prompt: str) -> None:
    node = await latchet.up(name="orchestrator", state_dir="/tmp/latchet-state-orchestrator")
    # A child that may carry the agent tag, live five minutes and join once.
    token = await node.mint_join_token(["agent"], 300, max_uses=1)

    # The token goes to the child through its environment, not its arguments.
    environment = dict(os.environ)
    environment["LATCHET_JOIN"] = token
    subprocess.run(["./sandbox.py", prompt], env=environment, check=True)

    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(start_sandbox("summarise the ticket"))
