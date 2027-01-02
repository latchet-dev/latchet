"""Type stubs for the native extension module.

Everything the package exposes is declared here and re-exported by
`latchet/__init__.py`. The two SDK flavours share these classes: the blocking
wrappers in `latchet.sync` are written in Python and carry their own inline types.
"""

from __future__ import annotations

import os
from collections.abc import Coroutine, Sequence
from typing import Any, Optional, Union

__version__: str
__commit__: str

# The largest UDP payload, in bytes.
UDP_MAX_PAYLOAD: int

class LatchetError(Exception):
    """A failure reported by the network, or by the SDK itself."""

    code: str
    message: str
    hint: str

class ChildKey:
    @property
    def token(self) -> str: ...
    @property
    def key_id(self) -> Optional[str]: ...
    @property
    def expires_at(self) -> Optional[int]: ...

class PeerInfo:
    """What the node knows about one peer."""

    key: str
    name: str
    tags: list[str]
    ip6: str
    shared: bool
    def as_dict(self) -> dict[str, Any]: ...

class PeerService:
    """A port a peer published to the network."""

    proto: str
    port: int
    available: Optional[bool]

class PeerStatus:
    """One peer in a status snapshot, with its path and round trip time."""

    peer: PeerInfo
    online: bool
    paused: bool
    path: Optional[str]
    rtt_ms: Optional[int]
    services: list[PeerService]

class NodeStats:
    """UDP drop counters since the node started."""

    @property
    def udp_reassembly_timeout(self) -> int: ...
    @property
    def udp_reassembly_limit(self) -> int: ...
    @property
    def udp_invalid_fragment(self) -> int: ...
    @property
    def udp_send_dropped(self) -> int: ...
    @property
    def udp_receive_dropped(self) -> int: ...

class Status:
    """A point-in-time snapshot of the node."""

    state: str
    node_id: str
    name: Optional[str]
    renamed_from: Optional[str]
    """The name asked for, when the network uses another one: the name was
    taken, or this node had already joined under another name. Peers reach this node under `name`."""
    ip6: Optional[str]
    network: Optional[dict[str, str]]
    map_version: int
    peers: list[PeerStatus]

class ConnReader:
    """The read side of a connection."""

    at_eof: bool
    async def read(self, n: int = -1) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...

class ConnWriter:
    """The write side of a connection, like asyncio's StreamWriter."""

    is_closing: bool
    def write(self, data: bytes) -> None: ...
    def writelines(self, lines: list[bytes]) -> None: ...
    async def drain(self) -> None: ...
    async def close(self) -> None: ...
    async def wait_closed(self) -> None: ...

class Conn:
    """A connection to a peer: an asyncio-style reader and writer pair."""

    peer: Optional[PeerInfo]
    port: int
    reader: ConnReader
    writer: ConnWriter
    async def read(self, n: int = -1) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...
    async def write(self, data: bytes) -> int: ...
    def write_nowait(self, data: bytes) -> int: ...
    async def drain(self) -> None: ...
    async def close(self) -> None: ...
    async def wait_closed(self) -> None: ...

class UdpDatagram:
    """One received datagram, with the peer that sent it.

    Unpacks like the `(data, peer)` pair a socket's recvfrom returns:
    `data, peer = await listener.recv_from()`.
    """

    data: bytes
    peer: PeerInfo
    def __len__(self) -> int: ...
    def __getitem__(self, index: int) -> Any: ...

class UdpListener:
    """A UDP port published to the network."""

    port: int
    async def recv_from(self) -> UdpDatagram: ...
    async def send_to(self, peer: Union[PeerInfo, str], data: bytes) -> None: ...
    def close(self) -> None: ...

class UdpSocket:
    """A UDP association to a port another node published."""

    peer: Optional[PeerInfo]
    flow_id: int
    async def send(self, data: bytes) -> None: ...
    async def recv(self) -> Optional[bytes]: ...
    def close(self) -> None: ...

class Listener:
    """A TCP port published to the network."""

    port: int
    async def accept(self) -> tuple[Conn, PeerInfo]: ...
    async def close(self) -> None: ...

class ExposeHandle:
    """An overlay port forwarded to a local service.

    The port stays published until `close()` or the node's `shutdown()`.
    """

    port: int
    local: str
    def close(self) -> None: ...

class ForwardHandle:
    """A local port forwarded into the network.

    The port stays open until `close()` or the node's `shutdown()`.
    """

    local_addr: str
    def close(self) -> None: ...

class EventStream:
    """The node's event stream, as an async iterator of dictionaries.

    Each event has a `kind`: "netmap", "netmap_rejected", "control", "path",
    "connection", "udp_drop", "ingress", "shutdown_incomplete" or "lagged". A UDP drop
    event adds the reason, peer, port and UNIX timestamp. The peer and port
    are None when unknown. A connection event adds the
    peer, the port and the result ("allowed", "denied" or "not_published"); an
    ingress event adds the public source address and the ingress name; a
    shutdown_incomplete event adds the bytes the peer never acknowledged and how
    many streams were still open when the shutdown deadline expired. The stream
    is bounded: a slow receiver loses the oldest events instead of growing the
    node's memory, and gets a lagged event with the number it `missed`.
    """

    def __aiter__(self) -> EventStream: ...
    def __anext__(self) -> Coroutine[Any, Any, dict[str, Any]]: ...

class Node:
    """A running node: the handle every SDK call goes through.

    The node keeps running until `shutdown()` is awaited, so a long-lived process
    should keep the handle and stop the node on exit.
    """

    node_id: str
    name: Optional[str]
    network: Optional[dict[str, str]]
    def _claim(self) -> None: ...
    async def listen(self, port: int) -> Listener: ...
    async def dial(self, target: str, port: int) -> Conn: ...
    async def expose(self, port: int, local: str) -> ExposeHandle: ...
    async def forward(
        self, local: Union[int, str], target: str, target_port: int
    ) -> ForwardHandle: ...
    async def bind_udp(self, port: int) -> UdpListener: ...
    async def dial_udp(self, target: str, port: int) -> UdpSocket: ...
    async def dial_via(self, router: str, target: str, port: int) -> Conn: ...
    async def dial_udp_via(self, router: str, target: str, port: int) -> UdpSocket: ...
    def routes(self) -> list[dict[str, Any]]:
        """The routes this node may use.

        Each entry has `name`, `via` (the router's name, or its hex NodeId when
        the router is not a visible peer), `targets` and `ports` as text forms.
        """
        ...
    def is_router(self) -> bool:
        """True when this node currently has the router role enabled."""
        ...
    def set_router(self, enabled: bool) -> None:
        """Switch the router role on or off while the node runs."""
        ...


    async def proxy(self) -> str: ...
    async def socks5_proxy(self) -> str: ...
    async def mint_child_key(self, tags: Sequence[str], ttl: int, max_uses: int = 1) -> ChildKey: ...
    async def mint_join_token(self, tags: Sequence[str], ttl: int, max_uses: int = 1) -> str: ...
    async def revoke_child_key(self, key_id: str) -> None: ...
    def whois(
        self,
        address: Union[str, tuple[Any, int]],
        local: Optional[Union[str, tuple[Any, int]]] = None,
    ) -> PeerInfo: ...
    def peers(self) -> list[PeerInfo]: ...
    def status(self) -> Status: ...
    async def ping(self, target: str) -> None: ...
    def stats(self) -> NodeStats: ...
    def events(self) -> EventStream: ...
    async def shutdown(self) -> None:
        """Stop the node.

        The node stops accepting new connections and streams, waits up to the
        shutdown timeout (2 seconds by default) for the peers to acknowledge the
        data already written, and then closes the connections. A node that never
        carried data returns immediately.
        """
        ...

async def up(
    join: Optional[str] = None,
    name: Optional[str] = None,
    ephemeral: Optional[bool] = None,
    state_dir: Optional[Union[str, os.PathLike[str]]] = None,
    shutdown_timeout: Optional[float] = None,
    router: Optional[bool] = None,
) -> Node: ...
