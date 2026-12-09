"""Checks the API node's health endpoint. BUG: uses the host resolver."""

import urllib.request


def check() -> str:
    with urllib.request.urlopen("http://api:8000/health", timeout=10) as response:
        return response.read().decode()


if __name__ == "__main__":
    print(check())
