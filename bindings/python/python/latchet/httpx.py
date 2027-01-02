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

from ._latchet import LatchetError

__all__ = ["httpx_client"]


async def _value(value: Any) -> Any:
    """Accepts both the asyncio node and the blocking node."""
    if hasattr(value, "__await__"):
        return await value
    return value


# What the node's proxy answers when it cannot open a target: the SOCKS5 reply
# (plain HTTP) or the CONNECT status (HTTPS), as httpx words them.
_REFUSALS = (
    (
        ("not allowed by ruleset", "403 Forbidden"),
        "policy_denied",
        "the access rules do not allow it, or no node has that name",
        "Check the name, and that the access rules let this node reach that port.",
    ),
    (
        ("TTL expired", "504 Gateway Timeout"),
        "timeout",
        "the connection timed out",
        "Check that both machines have a working network, then retry.",
    ),
    (
        ("Host unreachable", "502 Peer Unreachable"),
        "peer_unreachable",
        "the node could not be reached",
        "Check that the node is running; node.status() shows which nodes are online.",
    ),
    (
        ("Connection refused", "502 Port Not Published"),
        "port_not_published",
        "the node does not publish that port",
        "Publish that port on the destination node and retry.",
    ),
    (
        ("404 Not Found",),
        "not_found",
        "no node this one can see has that name",
        "Check the name against node.status().",
    ),
)


def _network_error(httpx: Any, request: Any, reply: str) -> Exception:
    """The exception for a refusal by the node's proxy.

    A known refusal is both a `LatchetError`, with `code` and `hint`, and an
    `httpx.ProxyError`, so handlers written for either one still match.
    """
    port = request.url.port or (443 if request.url.scheme == "https" else 80)
    target = f"{request.url.host}:{port}"
    for replies, code, reason, hint in _REFUSALS:
        if any(text in reply for text in replies):
            break
    else:
        return httpx.ProxyError(
            f"Latchet could not open {target}: {reply}", request=request
        )

    class NetworkError(LatchetError, httpx.ProxyError):
        pass

    message = f"Latchet could not open {target}: {reason}."
    error = NetworkError(message)
    error.code, error.message, error.hint = code, message, hint
    error.request = request
    return error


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

    class Transport(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, request: Any) -> Any:
            try:
                return await super().handle_async_request(request)
            except httpx.ProxyError as error:
                raise _network_error(httpx, request, str(error)) from error

    # httpx applies these only to the transport it builds itself, never to a
    # mounted one, so a private CA or a client certificate would be dropped.
    options = {
        name: kwargs[name]
        for name in ("verify", "cert", "trust_env", "http1", "http2", "limits")
        if name in kwargs
    }
    mounts = {
        "http://": Transport(proxy=socks5_proxy, **options),
        "https://": Transport(proxy=http_proxy, **options),
    }
    return httpx.AsyncClient(mounts=mounts, **kwargs)
