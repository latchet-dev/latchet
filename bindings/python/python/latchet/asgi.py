"""ASGI middleware that tells a request which network peer sent it.

An exposed service sees a connection arrive from this node, not from the peer, so
the source address alone says nothing. The node keeps a short table from the local
source address back to the peer, and this middleware puts the answer where an
application can read it: `scope["state"]["latchet_peer"]`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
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
    rejected because the identity is unknown.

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
            info = self.node.whois(tuple(client))
        except LatchetError:
            # A connection that did not come through the exposed service has no
            # network peer; that is not an error for the request itself.
            return None
        return info.as_dict()
