"""ASGI middleware that tells a request which network peer sent it.

An exposed service sees a connection arrive from this node, not from the peer, so
the source address alone says nothing. The node keeps a short table from the local
source address back to the peer, and this middleware puts the answer where an
application can read it: `scope["state"]["latchet_peer"]`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from inspect import signature
from ipaddress import ip_address
from typing import Any, Optional

from ._latchet import LatchetError

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

__all__ = ["PeerMiddleware"]

# The key the peer (or None) is stored under in scope["state"].
DEFAULT_STATE_KEY = "latchet_peer"


class PeerMiddleware:
    """Puts the network peer into `scope["state"]["latchet_peer"]`.

    The value is a dictionary with the peer's `key`, `name`, `tags` and `ip6`,
    or None when the connection did not arrive through the node's exposed service
    (a health check from the local machine, for example). The request is never
    rejected because the identity is unknown. None means "unknown caller":
    never treat it as local or trusted.

    Turn off the server's proxy header handling (`uvicorn --no-proxy-headers`).
    Every connection from the exposed port comes from 127.0.0.1, which uvicorn
    trusts by default, so a peer sending X-Forwarded-For would replace the
    address the peer is looked up by.

    The node can be the asyncio node from `latchet.up()` or the blocking node from
    `latchet.sync.up()`; `whois` is a plain call in both.
    """

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        node: Any,
        state_key: str = DEFAULT_STATE_KEY,
    ) -> None:
        self.app = app
        self.node = node
        self.state_key = state_key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") in ("http", "websocket"):
            state = scope.setdefault("state", {})
            state[self.state_key] = self.peer(scope)
        await self.app(scope, receive, send)

    def peer(self, scope: Scope) -> Optional[dict[str, Any]]:
        """The peer behind this scope, or None when it cannot be identified."""
        client = scope.get("client")
        if not client:
            return None
        try:
            local = _local_address(scope)
            if local is None or not _takes_local(self.node.whois):
                info = self.node.whois(tuple(client))
            else:
                info = self.node.whois(tuple(client), local)
        except LatchetError:
            # A connection that did not come through the exposed service has no
            # network peer; that is not an error for the request itself.
            return None
        return info.as_dict()


def _takes_local(whois: Callable[..., Any]) -> bool:
    """False for an application's own object that only knows whois(address)."""
    try:
        return len(signature(whois).parameters) > 1
    except (TypeError, ValueError):
        return True


def _local_address(scope: Scope) -> Optional[tuple[str, int]]:
    """The address the server accepted on, when the scope names it as an IP."""
    server = scope.get("server")
    try:
        host, port = server  # type: ignore[misc]
        if ip_address(str(host)).is_unspecified:
            return None  # What the server listens on, not where this connection came in.
    except (TypeError, ValueError):
        return None
    if not isinstance(host, str) or not isinstance(port, int):
        return None
    return host, port
