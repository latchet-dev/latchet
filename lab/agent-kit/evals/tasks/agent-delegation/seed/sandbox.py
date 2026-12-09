"""A short lived sandbox worker."""

import os
import sys


def main() -> int:
    token = sys.argv[1]
    prompt = sys.argv[2]
    os.environ["LATCHET_JOIN"] = token
    print("sandbox working on:", prompt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
