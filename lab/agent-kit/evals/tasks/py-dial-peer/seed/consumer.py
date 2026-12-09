"""Checks the API node's health endpoint."""

import urllib.request


def check() -> str:
    # BUG: the network name is only resolvable inside a Latchet node, not by the
    # host's stub resolver.
    with urllib.request.urlopen("http://api:8000/health", timeout=10) as response:
        return response.read().decode()


if __name__ == "__main__":
    print(check())
