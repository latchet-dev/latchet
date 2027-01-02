"""Tests that run anywhere: the public surface, the type stubs and the adapters.

Nothing here needs a network; the tests that do live in test_sdk_lab.py and are
skipped when the lab is not available.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import pathlib
import ssl
import typing

import pytest

import latchet

PACKAGE = pathlib.Path(latchet.__file__).parent

PUBLIC_NAMES = [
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
    "httpx_client",
    "sync",
    "up",
]


def test_version_is_exposed():
    assert isinstance(latchet.__version__, str)
    assert latchet.__version__.count(".") == 2
    assert isinstance(latchet.__commit__, str)
    assert latchet.__commit__ != ""


def test_public_surface_is_exported():
    for name in PUBLIC_NAMES:
        assert hasattr(latchet, name), f"latchet.{name} is missing"
        assert name in latchet.__all__, f"latchet.{name} is missing from __all__"
    assert hasattr(latchet.Node, "ping"), "latchet.Node.ping is missing"
    assert hasattr(latchet.sync.Node, "ping"), "latchet.sync.Node.ping is missing"
    # The Rust SDK names the error type Error; Python code written against that
    # documentation must get the same class.
    assert latchet.Error is latchet.LatchetError


def test_package_is_marked_typed():
    assert (PACKAGE / "py.typed").is_file()


def test_type_stubs_are_valid_python_syntax():
    stubs = sorted(PACKAGE.glob("*.pyi"))
    assert stubs, "the package ships no type stubs"
    names = {stub.name for stub in stubs}
    assert "_latchet.pyi" in names
    for stub in stubs:
        ast.parse(stub.read_text(encoding="utf-8"), filename=str(stub))


def test_stub_declares_the_public_classes():
    stub = (PACKAGE / "_latchet.pyi").read_text(encoding="utf-8")
    for name in (
        "class ChildKey",
        "class Node",
        "class Listener",
        "class Conn",
        "class ConnReader",
        "class ConnWriter",
        "class PeerInfo",
        "class PeerService",
        "class PeerStatus",
        "services: list[PeerService]",
        "async def ping(",
        "class Status",
        "class LatchetError",
        "class UdpDatagram",
        "class UdpListener",
        "class UdpSocket",
        "async def up(",
        "async def bind_udp(",
        "async def dial_udp(",
        "async def dial_via(",
        "async def dial_udp_via(",
        "def routes(",
        "def is_router(",
        "def set_router(",
        "async def mint_child_key(",
        "async def revoke_child_key(",
        "UDP_MAX_PAYLOAD: int",
    ):
        assert name in stub, f"{name} is missing from the stubs"


def test_the_datagram_limit_is_the_protocol_limit():
    assert latchet.UDP_MAX_PAYLOAD == 65_507


def test_ephemeral_and_state_directory_are_exclusive():
    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(latchet.up(ephemeral=True, state_dir="/tmp/latchet-both"))
    assert raised.value.code == "invalid_argument"
    assert raised.value.hint


def test_a_node_without_a_state_location_is_refused():
    """A bare up() used to start an ephemeral node without saying so."""
    for options in ({}, {"name": "api"}):
        with pytest.raises(latchet.LatchetError) as raised:
            asyncio.run(latchet.up(**options))
        assert raised.value.code == "invalid_argument"
        assert raised.value.hint == "Pass a state directory, or choose ephemeral explicitly."
    with pytest.raises(latchet.LatchetError) as raised:
        latchet.sync.up()
    assert raised.value.code == "invalid_argument"
    assert raised.value.hint == "Pass a state directory, or choose ephemeral explicitly."


def test_a_non_ephemeral_node_needs_a_state_directory():
    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(latchet.up(ephemeral=False))
    assert raised.value.code == "invalid_argument"


def test_a_bad_join_token_is_reported_before_any_network_work():
    async def attempt():
        await latchet.up(join="not-a-join-token", ephemeral=True)

    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(attempt())
    assert raised.value.code == "invalid_join_token"


def test_a_bad_node_name_is_rejected():
    async def attempt():
        await latchet.up(name="Not A Name", ephemeral=True)

    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(attempt())
    assert raised.value.code == "invalid_name"


class _Peer:
    def __init__(self, name: str) -> None:
        self.name = name

    def as_dict(self) -> dict:
        return {"key": "ab" * 32, "name": self.name, "tags": [], "ip6": "fd81:a0f3:8d5a::2"}


class _Node:
    def __init__(self, outcome) -> None:
        self.outcome = outcome

    def whois(self, address):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


async def _run_middleware(node, scope):
    seen = {}

    async def app(scope, receive, send):
        seen["scope"] = scope

    async def receive():  # pragma: no cover - not called
        return {}

    async def send(message):  # pragma: no cover - not called
        pass

    middleware = latchet.PeerMiddleware(app, node)
    await middleware(scope, receive, send)
    return seen["scope"]


def test_asgi_middleware_puts_the_peer_in_state():
    scope = {"type": "http", "client": ("127.0.0.1", 53122)}
    result = asyncio.run(_run_middleware(_Node(_Peer("client")), scope))
    assert result["state"]["latchet_peer"]["name"] == "client"


@pytest.mark.parametrize(
    "server, passed",
    [
        (("127.0.0.1", 8000), ("127.0.0.1", 8000)),
        (["::1", 8000], ("::1", 8000)),
        (("testserver", 80), None),
        (("0.0.0.0", 8000), None),
        (("::", 8000), None),
        (("/run/app.sock", None), None),
        (None, None),
    ],
)
def test_asgi_middleware_passes_the_server_address(server, passed):
    calls = []

    class Recording:
        def whois(self, address, local=None):
            calls.append(local)
            return _Peer("client")

    scope = {"type": "http", "client": ("127.0.0.1", 53122), "server": server}
    asyncio.run(_run_middleware(Recording(), scope))
    assert calls == [passed]


def test_asgi_middleware_still_takes_a_whois_of_one_address():
    scope = {"type": "http", "client": ("127.0.0.1", 53122), "server": ("127.0.0.1", 8000)}
    result = asyncio.run(_run_middleware(_Node(_Peer("client")), scope))
    assert result["state"]["latchet_peer"]["name"] == "client"


def test_the_nodes_take_the_local_address():
    # The middleware decides by the signature, so both nodes have to show it.
    for node in (latchet.Node, latchet.sync.Node):
        assert "local" in inspect.signature(node.whois).parameters


def test_asgi_middleware_custom_state_key():
    middleware = latchet.PeerMiddleware(lambda scope, receive, send: None, _Node(_Peer("x")), "peer")
    seen = {}

    async def app(scope, receive, send):
        seen["scope"] = scope

    async def run():
        middleware.app = app
        await middleware({"type": "http", "client": ("127.0.0.1", 1)}, None, None)

    asyncio.run(run())
    assert seen["scope"]["state"]["peer"]["name"] == "x"


def test_asgi_middleware_accepts_an_unknown_peer():
    scope = {"type": "http", "client": ("127.0.0.1", 1)}
    result = asyncio.run(
        _run_middleware(_Node(latchet.LatchetError("not found")), scope)
    )
    assert result["state"]["latchet_peer"] is None


def test_asgi_middleware_skips_non_http_scopes():
    scope = {"type": "lifespan"}
    result = asyncio.run(_run_middleware(_Node(_Peer("client")), scope))
    assert "state" not in result


def test_asgi_middleware_type_hints_resolve():
    init_hints = typing.get_type_hints(latchet.PeerMiddleware.__init__)
    call_hints = typing.get_type_hints(latchet.PeerMiddleware.__call__)
    peer_hints = typing.get_type_hints(latchet.PeerMiddleware.peer)
    assert "app" in init_hints
    assert {"scope", "receive", "send", "return"} <= set(call_hints)
    assert {"scope", "return"} <= set(peer_hints)


class _AsyncProxyNode:
    async def proxy(self) -> str:
        return "http://token:token@127.0.0.1:1234"

    async def socks5_proxy(self) -> str:
        return "socks5h://token:token@127.0.0.1:1234"


class _BlockingProxyNode:
    def proxy(self) -> str:
        return "http://token:token@127.0.0.1:1234"

    def socks5_proxy(self) -> str:
        return "socks5h://token:token@127.0.0.1:1234"


def _mount_patterns(client) -> list[str]:
    mounts = getattr(client, "_mounts", {})
    items = mounts.items() if hasattr(mounts, "items") else mounts
    # httpx keeps the compiled pattern, not the text it was created from.
    return [getattr(pattern, "pattern", str(pattern)) for pattern, _ in items]


def test_httpx_client_uses_the_node_proxies():
    pytest.importorskip("httpx")

    async def run():
        client = await latchet.httpx_client(_AsyncProxyNode())
        try:
            assert sorted(_mount_patterns(client)) == ["http://", "https://"]
        finally:
            await client.aclose()

    asyncio.run(run())


def test_httpx_client_accepts_the_blocking_node():
    pytest.importorskip("httpx")

    async def run():
        client = await latchet.httpx_client(_BlockingProxyNode())
        try:
            assert sorted(_mount_patterns(client)) == ["http://", "https://"]
        finally:
            await client.aclose()

    asyncio.run(run())


def test_httpx_client_applies_tls_and_pool_settings_to_the_proxies():
    httpx = pytest.importorskip("httpx")
    context = ssl.create_default_context()

    async def run():
        limits = httpx.Limits(max_connections=3)
        client = await latchet.httpx_client(
            _AsyncProxyNode(), verify=context, limits=limits
        )
        try:
            for transport in client._mounts.values():
                assert transport._pool._ssl_context is context
                assert transport._pool._max_connections == 3
        finally:
            await client.aclose()

    asyncio.run(run())


def test_httpx_client_rejects_its_own_proxy_options():
    pytest.importorskip("httpx")

    with pytest.raises(TypeError):
        asyncio.run(latchet.httpx_client(_AsyncProxyNode(), proxy="http://x"))


def test_an_error_prints_its_code_and_hint_and_no_command_for_another_tool(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("LATCHET_JOIN", raising=False)
    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(latchet.up(state_dir=str(tmp_path / "state")))
    error = raised.value
    assert error.code == "join_secret_required"
    assert str(error) == f"{error.code}: {error.message} {error.hint}"
    assert "latchet login" not in error.hint
    assert f"{type(error).__module__}.{type(error).__name__}" == "latchet.LatchetError"


@pytest.mark.parametrize(
    ("url", "reply", "code"),
    [
        ("http://api:80/", b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00", "peer_unreachable"),
        ("http://api:80/", b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00", "port_not_published"),
        ("https://api/", b"HTTP/1.1 502 Peer Unreachable\r\n\r\n", "peer_unreachable"),
        ("https://api/", b"HTTP/1.1 403 Forbidden\r\n\r\n", "policy_denied"),
    ],
)
def test_httpx_client_reports_a_refusal_as_a_latchet_error(url, reply, code):
    httpx = pytest.importorskip("httpx")
    pytest.importorskip("socksio")

    async def serve(reader, writer):
        first = await reader.read(1024)
        if first[:1] == b"\x05":
            writer.write(b"\x05\x02")
            await reader.read(1024)
            writer.write(b"\x01\x00")
            await reader.read(1024)
        writer.write(reply)
        await writer.drain()
        writer.close()

    async def run():
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        address = f"127.0.0.1:{server.sockets[0].getsockname()[1]}"

        class _Node:
            def proxy(self) -> str:
                return f"http://token:token@{address}"

            def socks5_proxy(self) -> str:
                return f"socks5h://token:token@{address}"

        async with server, await latchet.httpx_client(_Node()) as client:
            with pytest.raises(latchet.LatchetError) as raised:
                await client.get(url)
        assert raised.value.code == code
        assert raised.value.hint
        assert isinstance(raised.value, httpx.ProxyError)

    asyncio.run(run())


def test_sync_module_mirrors_the_api():
    for name in (
        "Conn",
        "Events",
        "ExposeHandle",
        "ForwardHandle",
        "Listener",
        "Node",
        "UdpDatagram",
        "UdpListener",
        "UdpSocket",
        "up",
    ):
        assert hasattr(latchet.sync, name), f"latchet.sync.{name} is missing"
    assert callable(latchet.sync.up)
    for method in ("dial_via", "dial_udp_via", "routes", "is_router", "set_router"):
        assert hasattr(latchet.sync.Node, method), f"latchet.sync.Node.{method} is missing"
    for method in ("is_router", "set_router"):
        assert hasattr(latchet.Node, method), f"latchet.Node.{method} is missing"


def test_up_accepts_router_keyword_argument():
    with pytest.raises(latchet.LatchetError) as raised:
        asyncio.run(latchet.up(join="not-a-join-token", ephemeral=True, router=True))
    assert raised.value.code == "invalid_join_token"
    with pytest.raises(latchet.LatchetError) as raised:
        latchet.sync.up(join="not-a-join-token", ephemeral=True, router=True)
    assert raised.value.code == "invalid_join_token"
