"""Starts one sandbox per task. BUG: the minted token is an argument."""

import asyncio
import subprocess

import latchet


async def start_sandbox(prompt: str) -> None:
    node = await latchet.up(name="orchestrator", state_dir="/tmp/latchet-state-orchestrator")
    token = await node.mint_join_token(["agent"], 300, max_uses=1)
    # BUG: the credential is visible in ps and in shell history.
    subprocess.run(["./sandbox.py", token, prompt], check=True)
    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(start_sandbox("summarise the ticket"))
