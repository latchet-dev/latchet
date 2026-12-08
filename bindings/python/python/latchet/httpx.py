"""httpx adapter: a client whose requests travel through the node.

The node already runs a loopback proxy with a random token, so the adapter only
chooses the right proxy for each scheme and hands back a normal
`httpx.AsyncClient`. Network names, ports and policy all work exactly as they do
for the Rust SDK; the client cannot reach anything the network does not publish.

Plain HTTP targets go through the SOCKS5 proxy because an HTTP proxy is only
asked for CONNECT tunnels, and HTTPS targets go through the HTTP CONNECT proxy.
Install the socks support with `pip install "httpx[socks]"`.
"""

from __future__ import annotations

from typing import Any

__all__ = ["httpx_client"]


async def _value(value: Any) -> Any:
    """Accepts both the asyncio node and the blocking node."""
    if hasattr(value, "__await__"):
        return await value
    return value


async def httpx_client(node: Any, **kwargs: Any) -> Any:
    """Returns an httpx.AsyncClient routed through `node`.

    Keyword arguments are passed to `httpx.AsyncClient`. Call `await client.aclose()`
    when done, and `await node.shutdown()` to stop the node and its proxy.
    """
    try:
        import httpx
    except ImportError as error:  # pragma: no cover - depends on the environment
        raise ImportError(
            'latchet.httpx_client needs httpx: install it with pip install "httpx[socks]"'
        ) from error

    if "mounts" in kwargs or "proxy" in kwargs:
        raise TypeError(
            "httpx_client chooses the proxies itself; do not pass proxy or mounts"
        )

    http_proxy = await _value(node.proxy())
    socks5_proxy = await _value(node.socks5_proxy())
    mounts = {
        "http://": httpx.AsyncHTTPTransport(proxy=socks5_proxy),
        "https://": httpx.AsyncHTTPTransport(proxy=http_proxy),
    }
    return httpx.AsyncClient(mounts=mounts, **kwargs)
