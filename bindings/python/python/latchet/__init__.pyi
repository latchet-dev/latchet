"""Type stubs for the public Latchet package."""

from . import sync as sync
from ._latchet import (
    Conn as Conn,
    ConnReader as ConnReader,
    ConnWriter as ConnWriter,
    EventStream as EventStream,
    ExposeHandle as ExposeHandle,
    ForwardHandle as ForwardHandle,
    Listener as Listener,
    Node as Node,
    NodeStats as NodeStats,
    PeerInfo as PeerInfo,
    PeerStatus as PeerStatus,
    Status as Status,
    LatchetError as LatchetError,
    UDP_MAX_PAYLOAD as UDP_MAX_PAYLOAD,
    UdpDatagram as UdpDatagram,
    UdpListener as UdpListener,
    UdpSocket as UdpSocket,
    __commit__ as __commit__,
    __version__ as __version__,
    up as up,
)
from .asgi import PeerMiddleware as PeerMiddleware
from .httpx import httpx_client as httpx_client

Error = LatchetError
