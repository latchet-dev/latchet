"""Python SDK for Latchet.

Join a private network from Python: `node = await latchet.up(state_dir=...)` and the process
can publish the ports it listens on and reach the ports other nodes publish. The network is end to end encrypted and needs no root, virtual
network device, or public port. A port that is not published is unreachable. Who can reach
a published port is set by the access rules, and a new network starts with a rule that
lets every node reach every other node.

The API is asyncio first. `latchet.sync` offers the same calls as blocking
functions for scripts and frameworks that do not run an event loop, and
`latchet.asgi` and `latchet.httpx` adapt a node to a web framework and to httpx.
"""

from __future__ import annotations

from ._latchet import (
    ChildKey,
    Conn,
    ConnReader,
    ConnWriter,
    EventStream,
    ExposeHandle,
    ForwardHandle,
    Listener,
    Node,
    NodeStats,
    PeerInfo,
    PeerService,
    PeerStatus,
    Status,
    LatchetError,
    UDP_MAX_PAYLOAD,
    UdpDatagram,
    UdpListener,
    UdpSocket,
    __commit__,
    __version__,
    up as _up,
)
from . import sync
from .asgi import PeerMiddleware
from .httpx import httpx_client


async def up(
    join: str | None = None,
    name: str | None = None,
    ephemeral: bool | None = None,
    state_dir: str | None = None,
    shutdown_timeout: float | None = None,
    router: bool | None = None,
) -> Node:
    """Join the network and return a node.

    The join key is read from the `LATCHET_JOIN` environment variable when
    `join` is omitted. A node has to be told where its key lives: pass
    `state_dir` to keep the node key and the assigned name across runs, or
    `ephemeral=True` to keep the key in memory, which gives the node a new
    identity on every run and suits short lived processes. Passing neither
    raises `LatchetError` with the `invalid_argument` code.

    `shutdown_timeout` bounds how long `node.shutdown()` waits for the peers to
    acknowledge data that was already written (default 2 seconds).

    `router=True` opts this node into serving administrator-approved subnet
    routes (default False). With `state_dir`, turning it on persists across
    restarts even if a later start omits `router` or passes `router=False`;
    call `node.set_router(False)` to turn it off.

    This is a plain Python coroutine so the call can be made before the event
    loop exists, which asyncio.run(latchet.up(...)) depends on.
    """
    node = await _up(
        join=join,
        name=name,
        ephemeral=ephemeral,
        state_dir=state_dir,
        shutdown_timeout=shutdown_timeout,
        router=router,
    )
    node._claim()
    return node

def _error_text(error: LatchetError) -> str:
    """The message with the code and the hint, so a traceback shows all three."""
    code = getattr(error, "code", None)
    if code is None:
        return Exception.__str__(error)
    return f"{code}: {error.message} {error.hint}"


LatchetError.__str__ = _error_text


# The Rust SDK calls the error type `Error`; Python code that follows that
# documentation gets the same class under that name.
Error = LatchetError

__all__ = [
    "ChildKey",
    "Conn",
    "ConnReader",
    "ConnWriter",
    "Error",
    "EventStream",
    "ExposeHandle",
    "ForwardHandle",
    "Listener",
    "Node",
    "NodeStats",
    "PeerInfo",
    "PeerMiddleware",
    "PeerService",
    "PeerStatus",
    "Status",
    "LatchetError",
    "UDP_MAX_PAYLOAD",
    "UdpDatagram",
    "UdpListener",
    "UdpSocket",
    "__commit__",
    "__version__",
    "httpx_client",
    "sync",
    "up",
]
