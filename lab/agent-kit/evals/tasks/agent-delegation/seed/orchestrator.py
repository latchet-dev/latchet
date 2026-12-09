"""Starts one sandbox per task."""

import os
import subprocess


def start_sandbox(prompt: str) -> None:
    token = os.environ["LATCHET_JOIN"]
    # BUG: the credential is passed on the command line, where ps shows it.
    subprocess.run(["./sandbox.py", token, prompt], check=True)


if __name__ == "__main__":
    start_sandbox("summarise the ticket")
