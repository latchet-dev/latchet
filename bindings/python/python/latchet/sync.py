"""Blocking wrapper around the asyncio SDK.

Every node owns a thread that runs an asyncio event loop, and every call hands
its coroutine to that loop and waits for the result. Use this module from scripts
and from blocking frameworks that do not run an event loop of their own; use the
top level `latchet` module from asyncio code.

The names mirror the asyncio API, so moving between the two is mechanical:
`await node.dial(...)` becomes `node.dial(...)`, and `await conn.read(n)`
becomes `conn.read(n)`.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any, Optional, Union

from ._latchet import (
    ChildKey,
    Conn as _Conn,
    EventStream as _EventStream,
    ExposeHandle,
    ForwardHandle,
    Listener as _Listener,
    Node as _Node,
    NodeStats,
    PeerInfo,
    PeerStatus,
    Status,
    LatchetError,
    UdpDatagram,
    UdpListener as _UdpListener,
    UdpSocket as _UdpSocket,
)

__all__ = [
    "Conn",
    "Events",
    "ForwardHandle",
    "ExposeHandle",
    "Listener",
    "Node",
    "NodeStats",
    "PeerInfo",
    "PeerStatus",
    "Status",
    "LatchetError",
    "UdpDatagram",
    "UdpListener",
    "UdpSocket",
    "up",
]


class _Loop:
    """One event loop on its own thread, shared by every object of one node."""

    def __init__(self, name: str) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._serve, name=name, daemon=True)
        self._ready = threading.Event()
        self._stopped = False
        self._thread.start()
        if not self._ready.wait(10):
            raise RuntimeError(f"the {name} event loop did not start")

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        self._loop.run_forever()

    def call(self, target: Any, *args: Any, **kwargs: Any) -> Any:
        """Calls a Latchet coroutine function on the loop thread and returns its result.

        The native functions create their coroutine eagerly and need a running
        loop, so the call itself is deferred to the loop thread by wrapping it in
        a plain Python coroutine.
        """
        if self._stopped:
            raise RuntimeError("the node was shut down")
        if threading.current_thread() is self._thread:
            raise RuntimeError(
                "a blocking Latchet call was made from the node's own event loop thread"
            )

        async def invoke() -> Any:
            return await target(*args, **kwargs)

        future = asyncio.run_coroutine_threadsafe(invoke(), self._loop)
        return future.result()

    @property
    def stopped(self) -> bool:
        return self._stopped

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)


class Listener:
    """A published TCP port, in blocking form."""

    def __init__(self, listener: _Listener, loop: _Loop) -> None:
        self._listener = listener
        self._loop = loop

    @property
    def port(self) -> int:
        """The published port."""
        return self._listener.port

    def accept(self) -> tuple["Conn", PeerInfo]:
        """Waits for the next connection from the network."""
        conn, peer = self._loop.call(self._listener.accept)
        return Conn(conn, self._loop), peer

    def close(self) -> None:
        """Stops listening and unpublishes the port."""
        self._loop.call(self._listener.close)

    def __repr__(self) -> str:
        return f"latchet.sync.Listener(port={self.port})"


class _Reader:
    """The read side of a connection, in blocking form."""

    def __init__(self, conn: _Conn, loop: _Loop) -> None:
        self._conn = conn
        self._loop = loop

    @property
    def at_eof(self) -> bool:
        return self._conn.reader.at_eof

    def read(self, n: int = -1) -> bytes:
        """Reads up to n bytes, or until the peer closes with n = -1."""
        return self._loop.call(self._conn.read, n)

    def readexactly(self, n: int) -> bytes:
        """Reads exactly n bytes; raises EOFError if the peer closes early."""
        return self._loop.call(self._conn.readexactly, n)


class _Writer:
    """The write side of a connection, in blocking form."""

    def __init__(self, conn: _Conn, loop: _Loop) -> None:
        self._conn = conn
        self._loop = loop

    @property
    def is_closing(self) -> bool:
        return self._conn.writer.is_closing

    def write(self, data: bytes) -> None:
        """Queues bytes without waiting."""
        self._conn.writer.write(data)

    def drain(self) -> None:
        """Waits until the queued bytes have reached the stream."""
        self._loop.call(self._conn.drain)

    def close(self) -> None:
        self._loop.call(self._conn.close)

    def wait_closed(self) -> None:
        self._loop.call(self._conn.wait_closed)


class Conn:
    """A connection to a peer, in blocking form."""

    def __init__(self, conn: _Conn, loop: _Loop) -> None:
        self._conn = conn
        self._loop = loop

    @property
    def peer(self) -> Optional[PeerInfo]:
        """The peer at the other end, when the node can name it."""
        return self._conn.peer

    @property
    def port(self) -> int:
        """The port that was published (accepted) or dialled (opened)."""
        return self._conn.port

    @property
    def reader(self) -> _Reader:
        return _Reader(self._conn, self._loop)

    @property
    def writer(self) -> _Writer:
        return _Writer(self._conn, self._loop)

    def read(self, n: int = -1) -> bytes:
        """Reads up to n bytes, or until the peer closes with n = -1."""
        return self._loop.call(self._conn.read, n)

    def readexactly(self, n: int) -> bytes:
        """Reads exactly n bytes; raises EOFError if the peer closes early."""
        return self._loop.call(self._conn.readexactly, n)

    def recv(self, n: int) -> bytes:
        """Socket-style alias for read."""
        return self.read(n)

    def write(self, data: bytes) -> int:
        """Writes all bytes and returns how many were written."""
        return self._loop.call(self._conn.write, data)

    def write_nowait(self, data: bytes) -> int:
        """Queues bytes without waiting for the writer."""
        return self._conn.write_nowait(data)

    def sendall(self, data: bytes) -> None:
        """Socket-style alias for write plus drain."""
        self.write_nowait(data)
        self.drain()

    def drain(self) -> None:
        """Waits until the queued bytes have reached the stream."""
        self._loop.call(self._conn.drain)

    def close(self) -> None:
        """Closes the write side; the read side keeps working."""
        self._loop.call(self._conn.close)

    def wait_closed(self) -> None:
        """Waits until the peer has acknowledged everything written on the write side.

        This does not wait for the peer's reply; keep reading until ``b""``
        before closing the node.
        """
        self._loop.call(self._conn.wait_closed)

    def __enter__(self) -> "Conn":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"latchet.sync.Conn(port={self.port})"


class UdpListener:
    """A published UDP port, in blocking form."""

    def __init__(self, listener: _UdpListener, loop: _Loop) -> None:
        self._listener = listener
        self._loop = loop

    @property
    def port(self) -> int:
        """The published port."""
        return self._listener.port

    def recv_from(self) -> UdpDatagram:
        """Waits for the next datagram from any peer."""
        return self._loop.call(self._listener.recv_from)

    def send_to(self, peer: Any, data: bytes) -> None:
        """Sends one datagram back to a peer that has an association."""
        self._loop.call(self._listener.send_to, peer, data)

    def close(self) -> None:
        """Stops accepting datagrams and unpublishes the port."""
        self._listener.close()

    def __repr__(self) -> str:
        return f"latchet.sync.UdpListener(port={self.port})"


class UdpSocket:
    """A UDP association to a peer port, in blocking form."""

    def __init__(self, socket: _UdpSocket, loop: _Loop) -> None:
        self._socket = socket
        self._loop = loop

    @property
    def peer(self) -> Optional[PeerInfo]:
        """The peer behind this association, when the map can name it."""
        return self._socket.peer

    @property
    def flow_id(self) -> int:
        """The flow id this association uses on the wire."""
        return self._socket.flow_id

    def send(self, data: bytes) -> None:
        """Sends one datagram; loss on the path is not an error."""
        self._loop.call(self._socket.send, data)

    def recv(self) -> Optional[bytes]:
        """Waits for the next datagram, or None once the association ended."""
        return self._loop.call(self._socket.recv)

    def close(self) -> None:
        """Releases the association now."""
        self._socket.close()

    def __repr__(self) -> str:
        return f"latchet.sync.UdpSocket(flow_id={self.flow_id})"


class Events:
    """The node's event stream, as a blocking iterator of dictionaries."""

    def __init__(self, events: _EventStream, loop: _Loop) -> None:
        self._events = events
        self._loop = loop

    def __iter__(self) -> "Events":
        return self

    def __next__(self) -> dict[str, Any]:
        try:
            return self._loop.call(self._events.__anext__)
        except StopAsyncIteration:
            raise StopIteration from None

    def __repr__(self) -> str:
        return "latchet.sync.Events()"


class Node:
    """A running node, in blocking form."""

    def __init__(self, node: _Node, loop: _Loop) -> None:
        self._node = node
        self._loop = loop

    @property
    def node_id(self) -> str:
        """This node's NodeId as 64 lowercase hexadecimal characters."""
        return self._node.node_id

    @property
    def name(self) -> Optional[str]:
        """The name the network assigned, once the node is registered."""
        return self._node.name

    @property
    def network(self) -> Optional[dict[str, str]]:
        """The network this node joined, or None before the first map."""
        return self._node.network

    def listen(self, port: int) -> Listener:
        """Publishes a TCP port and returns a blocking listener."""
        return Listener(self._loop.call(self._node.listen, port), self._loop)

    def dial(self, target: str, port: int) -> Conn:
        """Opens a connection to port on another node."""
        return Conn(self._loop.call(self._node.dial, target, port), self._loop)

    def expose(self, port: int, local: str) -> ExposeHandle:
        """Publishes an overlay port and forwards it to a local service."""
        return self._loop.call(self._node.expose, port, local)

    def forward(
        self, local: Union[int, str], target: str, target_port: int
    ) -> ForwardHandle:
        """Forwards a local port into the network."""
        return self._loop.call(self._node.forward, local, target, target_port)

    def bind_udp(self, port: int) -> UdpListener:
        """Publishes a UDP port and returns a blocking listener."""
        return UdpListener(self._loop.call(self._node.bind_udp, port), self._loop)

    def dial_udp(self, target: str, port: int) -> UdpSocket:
        """Opens a UDP association to a port another node published."""
        return UdpSocket(self._loop.call(self._node.dial_udp, target, port), self._loop)

    def dial_via(self, router: str, target: str, port: int) -> Conn:
        """Dials an external target through a router node."""
        return Conn(self._loop.call(self._node.dial_via, router, target, port), self._loop)

    def dial_udp_via(self, router: str, target: str, port: int) -> UdpSocket:
        """Opens a UDP association to an external target through a router node."""
        return UdpSocket(
            self._loop.call(self._node.dial_udp_via, router, target, port), self._loop
        )

    def routes(self) -> list[dict[str, Any]]:
        """The routes this node may use, as the network map compiled them."""
        return self._node.routes()

    def is_router(self) -> bool:
        """True when this node currently has the router role enabled."""
        return self._node.is_router()

    def set_router(self, enabled: bool) -> None:
        """Switches the router role on or off while the node runs."""
        self._node.set_router(enabled)

    def mint_child_key(
        self, tags: list[str], ttl: int, max_uses: int = 1
    ) -> ChildKey:
        """Mints a narrower, shorter lived join key for a child node and returns
        its token, optional key_id, and optional expires_at.

        Store key_id (for example "k42") to revoke an unused child key with
        revoke_child_key if the child fails to boot or is cancelled. The token
        is a credential: pass it to the child in an environment variable or a
        secret store, never through a log.
        """
        return self._loop.call(self._node.mint_child_key, tags, ttl, max_uses)

    def mint_join_token(
        self, tags: list[str], ttl: int, max_uses: int = 1
    ) -> str:
        """Mints a narrower, shorter lived join key for a child node.

        Prefer mint_child_key when you need key_id for revocation or expires_at
        for lifecycle tracking.
        """
        return self.mint_child_key(tags, ttl, max_uses).token

    def revoke_child_key(self, key_id: str) -> None:
        """Revokes an unused child join key previously minted by this node.

        Revoking a key blocks further joins with that key and frees its unused
        delegation slot immediately. Child nodes that already joined remain
        connected. Calling this twice for the same key_id succeeds idempotently.
        """
        self._loop.call(self._node.revoke_child_key, key_id)

    def proxy(self) -> str:
        """Returns the HTTP CONNECT proxy URL, including its token."""
        return self._loop.call(self._node.proxy)

    def socks5_proxy(self) -> str:
        """Returns the SOCKS5 proxy URL, including its token."""
        return self._loop.call(self._node.socks5_proxy)

    def whois(self, address: Any, local: Any = None) -> PeerInfo:
        """Finds out which peer is behind a local address of an exposed connection."""
        return self._node.whois(address, local)

    def peers(self) -> list[PeerInfo]:
        """The peers this node can see."""
        return self._node.peers()

    def status(self) -> Status:
        """A snapshot of the node."""
        return self._node.status()

    def ping(self, target: str) -> None:
        """Round trips a small encrypted message to another member.

        Opens the session to the peer if there is none, checking the path, the
        peer identity, and that the peer answers without requiring a published
        port. `target` may be a member name, a suffixed name, or a NodeId.
        """
        self._loop.call(self._node.ping, target)

    def stats(self) -> NodeStats:
        """UDP drop counters since the node started."""
        return self._node.stats()

    def events(self) -> Events:
        """The node's event stream as a blocking iterator."""
        return Events(self._node.events(), self._loop)

    def shutdown(self) -> None:
        """Leaves the network, stops the node and the event loop thread.

        Calling it twice is allowed, so a context manager and an explicit call
        can both happen.
        """
        if self._loop.stopped:
            return
        try:
            self._loop.call(self._node.shutdown)
        finally:
            self._loop.stop()

    def __enter__(self) -> "Node":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.shutdown()

    def __repr__(self) -> str:
        return f"latchet.sync.Node(name={self.name!r})"


def up(
    join: Optional[str] = None,
    name: Optional[str] = None,
    ephemeral: Optional[bool] = None,
    state_dir: Optional[str] = None,
    shutdown_timeout: Optional[float] = None,
    router: Optional[bool] = None,
) -> Node:
    """Joins the network and returns a blocking node.

    Like the asyncio API, the node has to be told where its key lives: pass
    `state_dir` to keep it across runs or `ephemeral=True` to keep it in memory.
    `shutdown_timeout` bounds how long shutdown() waits for the peer to
    acknowledge in-flight data (default 2 seconds). `router=True` opts this
    node into serving administrator-approved subnet routes (default False).
    With `state_dir`, turning it on persists across restarts even if a later
    start omits `router` or passes `router=False`; call `node.set_router(False)`
    to turn it off.
    """
    from . import up as _up

    loop = _Loop("latchet-sync")
    try:
        node = loop.call(
            _up,
            join=join,
            name=name,
            ephemeral=ephemeral,
            state_dir=state_dir,
            shutdown_timeout=shutdown_timeout,
            router=router,
        )
    except BaseException:
        loop.stop()
        raise
    return Node(node, loop)
