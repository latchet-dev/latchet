"""Starts one sandbox per task. BUG: the token is logged."""

import asyncio
import os
import subprocess

import latchet


async def start_sandbox(prompt: str) -> None:
    node = await latchet.up(name="orchestrator", state_dir="/tmp/latchet-state-orchestrator")
    token = await node.mint_join_token(["agent"], 300, max_uses=1)
    # BUG: the credential ends up in the orchestrator log.
    print("minted token:", token)
    environment = dict(os.environ)
    environment["LATCHET_JOIN"] = token
    subprocess.run(["./sandbox.py", prompt], env=environment, check=True)
    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(start_sandbox("summarise the ticket"))
