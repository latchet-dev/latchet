"""A short lived sandbox worker with its own identity."""

import os
import sys


def main() -> int:
    prompt = sys.argv[1]
    token = os.environ["LATCHET_JOIN"]  # handed over by the orchestrator
    if not token:
        print("sandbox: no join key in the environment", file=sys.stderr)
        return 1
    print("sandbox working on:", prompt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
