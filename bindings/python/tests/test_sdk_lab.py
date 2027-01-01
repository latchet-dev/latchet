"""End-to-end tests against a real control plane and Rust SDK nodes.

The lab provides a control plane (and its relay) and the Rust harness binaries
built from the same public SDK a user would get. The tests join real ephemeral
nodes, so they cover the whole path: control plane, network map, session layer,
loopback proxy and the Python boundary.

They are skipped unless a join key and the harness binaries are present; the
lab scenario in the repository runs them inside the lab network.
"""

from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import textwrap
import time

import pytest

import latchet

from conftest import (
    HARNESS_DIR,
    _wait_for_file,
    PORT_CLI,
    PORT_CUT,
    PORT_EMITTER,
    PORT_EVENTS,
    PORT_EXPOSE,
    PORT_HTTPX,
    PORT_LISTEN,
    PORT_RESET,
    PORT_RUST,
    PORT_SYNC,
    PORT_TARGETS,
    PORT_UDP_A,
    PORT_UDP_B,
    PORT_UDP_CLOSE,
    PORT_UDP_PENDING,
    PORT_UDP_RUST_CLIENT,
    PORT_UDP_RUST_ECHO,
    pattern,
    requires_lab,
    unique,
)

# How long a control-plane operation may take on a busy CI machine. Joining a
# network and establishing a path is seconds of work even when it is fast.
TIMEOUT = 120

# How long a UDP dial may wait for the peer map/publication. A peer that never
# appears has to fail fast: the suite runs many dials in parallel containers,
# and a long bound per dial would look like a hang.
DIAL_TIMEOUT = 20.0


@contextlib.asynccontextmanager
async def joined(name: str, **options):
    """Creates an ephemeral node and always shuts it down again."""
    if "state_dir" not in options:
        options.setdefault("ephemeral", True)
    node = await latchet.up(name=name, **options)
    try:
        yield node
    finally:
        await node.shutdown()


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


async def echo(conn: latchet.Conn) -> int:
    """Echoes one connection until the peer closes its side; returns the bytes."""
    total = 0
    while True:
        chunk = await conn.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        await conn.write(chunk)
    await conn.close()
    return total


async def wait_for_peer(node: latchet.Node, name: str, timeout: float = TIMEOUT) -> latchet.PeerInfo:
    """Waits until the network map of this node lists the named peer."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for peer in node.peers():
            if peer.name == name:
                return peer
        await asyncio.sleep(0.1)
    raise AssertionError(f"peer {name!r} never appeared in the network map")


def peer_online(node: latchet.Node, name: str) -> bool:
    return any(p.peer.name == name and p.online for p in node.status().peers)


async def wait_until(condition, timeout: float = TIMEOUT) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "the condition never held"
        await asyncio.sleep(0.1)


async def dial_udp_published(
    node, name: str, port: int, timeout: float = DIAL_TIMEOUT
):
    """Dials a UDP port once the peer and its publication are visible.

    The network map is pushed asynchronously: right after a peer joins, this
    node's map can still be the previous version, so the dial fails locally with
    not_found (peer absent) or port_not_published (publication not yet in the
    map). Both are transient and retried inside one strictly bounded window;
    anything else is a real error and is raised at once. A peer that never
    appears fails fast with the attempt count, so a broken map cannot make the
    suite look hung.
    """
    deadline = time.monotonic() + timeout
    attempts = 0
    last = "the peer is not in this node's network map"
    while time.monotonic() < deadline:
        attempts += 1
        try:
            if any(peer.name == name for peer in node.peers()):
                return await node.dial_udp(name, port)
        except latchet.LatchetError as error:
            last = f"{error.code}: {error.message}"
            if error.code not in {"not_found", "port_not_published"}:
                raise
        await asyncio.sleep(0.5)
    raise AssertionError(
        f"dialling {name}:{port} did not succeed after {attempts} attempts "
        f"in {timeout:.0f}s ({last})"
    )


async def expect_refusal(make_call, codes, timeout: float = DIAL_TIMEOUT):
    """Runs a call that must be refused and returns the final error code.

    The SDK's dial-time peer lookup and peers() are not the same snapshot: right
    after a peer becomes visible a routed dial can still answer not_found. Only
    that code is retried, inside one strictly bounded window; the final error
    must be one of codes, any other code fails at once, and a call that is not
    refused fails too.
    """
    deadline = time.monotonic() + timeout
    attempts = 0
    last = "no attempt"
    while time.monotonic() < deadline:
        attempts += 1
        try:
            await make_call()
        except latchet.LatchetError as error:
            last = f"{error.code}: {error.message}"
            if error.code == "not_found":
                await asyncio.sleep(0.5)
                continue
            assert error.code in codes, f"expected one of {sorted(codes)}, got {last}"
            return error.code
        raise AssertionError(f"the call was not refused (attempt {attempts})")
    raise AssertionError(
        f"the call kept answering not_found after {attempts} attempts "
        f"in {timeout:.0f}s ({last})"
    )


def dial_udp_sync(node, name: str, port: int, timeout: float = DIAL_TIMEOUT):
    """The blocking API's dial, waiting for the peer and its publication.

    The map is pushed asynchronously, so a dial made right after the peer joins
    can fail locally with not_found or port_not_published; those are retried
    inside one strictly bounded window, anything else is a real error.
    """
    deadline = time.monotonic() + timeout
    attempts = 0
    last = "the peer is not in this node's network map"
    while time.monotonic() < deadline:
        attempts += 1
        try:
            return node.dial_udp(name, port)
        except latchet.LatchetError as error:
            last = f"{error.code}: {error.message}"
            if error.code not in {"not_found", "port_not_published"}:
                raise
        time.sleep(0.5)
    raise AssertionError(
        f"dialling {name}:{port} did not succeed after {attempts} attempts "
        f"in {timeout:.0f}s ({last})"
    )


async def read_request_head(reader: asyncio.StreamReader, limit: int = 16 * 1024) -> bytes:
    head = b""
    while b"\r\n\r\n" not in head and len(head) < limit:
        chunk = await reader.read(1024)
        if not chunk:
            break
        head += chunk
    return head


async def whois_with_retry(node: latchet.Node, address) -> dict:
    """The whois entry is written just after the local connection is made."""
    deadline = time.monotonic() + 2
    while True:
        try:
            return node.whois(address).as_dict()
        except latchet.LatchetError:
            if time.monotonic() >= deadline:
                return {"error": "unknown"}
            await asyncio.sleep(0.01)


async def identity_http_server(node: latchet.Node):
    """A local HTTP server that answers with the network peer behind a request."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await read_request_head(reader)
            peer = await whois_with_retry(node, writer.get_extra_info("peername"))
            body = json.dumps({"peer": peer}).encode()
            head = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
            )
            writer.write(head + body)
            await writer.drain()
        finally:
            writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


def server_port(server: asyncio.AbstractServer) -> int:
    return server.sockets[0].getsockname()[1]


async def http_get(host: str, port: int, path: str = "/") -> str:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()
        reply = await reader.read()
    finally:
        writer.close()
    head, _, body = reply.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200"), head[:200]
    return body.decode()


@requires_lab
def test_python_listener_serves_the_rust_sdk(lab):
    """A Rust node dials a port the Python node published and the data matches."""

    async def scenario():
        async with joined(unique("pysrv")) as node:
            assert node.name is not None
            listener = await node.listen(PORT_LISTEN)
            dialer = lab.start(
                "node-dial",
                "--target",
                node.name,
                "--port",
                str(PORT_LISTEN),
                "--bytes",
                "262144",
                "--name",
                unique("rustdial"),
            )
            try:
                conn, peer = await asyncio.wait_for(listener.accept(), TIMEOUT)
                assert peer.name.startswith("rustdial"), peer.name
                echoed = await echo(conn)
                assert echoed == 262144
                done = dialer.wait_for("done", TIMEOUT)
                assert done["match"] is True
                assert done["received_bytes"] == 262144
            finally:
                await listener.close()

    asyncio.run(scenario())


@requires_lab
def test_python_dials_the_rust_sdk_by_name_and_key(lab):
    """Every destination form the protocol allows resolves to the same peer."""

    async def scenario():
        name = unique("rustsrv")
        listener = lab.start(
            "node-listen",
            "--port",
            str(PORT_RUST),
            "--name",
            name,
            "--count",
            "2",
        )
        listener.wait_for("listening", TIMEOUT)
        try:
            async with joined(unique("pydial")) as node:
                peer = await wait_for_peer(node, name)
                suffix = (node.network or {}).get("suffix", "")
                targets = [peer.key]
                if suffix:
                    targets.insert(0, f"{peer.name}.{suffix}")
                for target in targets:
                    payload = pattern(b"latchet-python", 65536)
                    conn = await asyncio.wait_for(node.dial(target, PORT_RUST), TIMEOUT)
                    try:
                        await conn.write(payload)
                        echoed = await conn.readexactly(len(payload))
                    finally:
                        await conn.close()
                    assert echoed == payload, f"target {target!r} echoed different bytes"
        finally:
            assert listener.finish(TIMEOUT) == 0

    asyncio.run(scenario())


@requires_lab
def test_expose_forward_and_whois(lab):
    """A forwarded local port reaches an exposed service and whois names the peer."""

    async def scenario():
        async with joined(unique("pyexpose")) as server_node:
            assert server_node.name is not None
            server = await identity_http_server(server_node)
            try:
                exposed = await server_node.expose(
                    PORT_EXPOSE, f"127.0.0.1:{server_port(server)}"
                )
                try:
                    async with joined(unique("pyforward")) as client_node:
                        assert client_node.name is not None
                        forward = await client_node.forward(0, server_node.name, PORT_EXPOSE)
                        try:
                            host, _, port = forward.local_addr.rpartition(":")
                            body = await asyncio.wait_for(
                                http_get(host, int(port)), TIMEOUT
                            )
                            seen = json.loads(body)["peer"]
                            assert seen["name"] == client_node.name
                            assert seen["ip6"] == client_node.status().ip6
                            assert "ip" not in seen
                        finally:
                            forward.close()
                finally:
                    exposed.close()
            finally:
                server.close()
                await server.wait_closed()

    asyncio.run(scenario())


@requires_lab
def test_expose_and_forward_outlive_an_unused_handle(lab):
    """A program that ignores the returned handles still serves and forwards."""

    async def scenario():
        async with joined(unique("pykept")) as server_node:
            assert server_node.name is not None
            server = await identity_http_server(server_node)
            try:
                await server_node.expose(
                    PORT_EXPOSE, f"127.0.0.1:{server_port(server)}"
                )
                async with joined(unique("pyasks")) as client_node:
                    with socket.socket() as probe:
                        probe.bind(("127.0.0.1", 0))
                        local = probe.getsockname()[1]
                    await client_node.forward(local, server_node.name, PORT_EXPOSE)
                    gc.collect()
                    await asyncio.sleep(1)
                    body = await asyncio.wait_for(http_get("127.0.0.1", local), TIMEOUT)
                    assert json.loads(body)["peer"]["name"] == client_node.name
                # shutdown() ends the services the node kept.
                with pytest.raises(OSError):
                    await asyncio.open_connection("127.0.0.1", local)
            finally:
                server.close()
                await server.wait_closed()

    asyncio.run(scenario())


@requires_lab
def test_proxy_and_httpx_client(lab):
    """httpx reaches a network name through the node's loopback proxy."""

    pytest.importorskip("httpx")
    pytest.importorskip("socksio")

    async def scenario():
        async with joined(unique("pyapi")) as server_node:
            assert server_node.name is not None
            server = await identity_http_server(server_node)
            try:
                exposed = await server_node.expose(
                    PORT_HTTPX, f"127.0.0.1:{server_port(server)}"
                )
                try:
                    async with joined(unique("pyclient")) as client_node:
                        url = f"http://{server_node.name}:{PORT_HTTPX}/"
                        client = await latchet.httpx_client(client_node)
                        try:
                            response = await asyncio.wait_for(
                                client.get(url), TIMEOUT
                            )
                            assert response.status_code == 200
                            body = json.loads(response.text)
                            assert body["peer"]["name"] == client_node.name
                        finally:
                            await client.aclose()
                        # The HTTP CONNECT URL carries a token and stays on the
                        # loopback interface, which is what plain clients take.
                        http_url = await client_node.proxy()
                        assert http_url.startswith("http://")
                        assert "@127.0.0.1:" in http_url
                finally:
                    exposed.close()
            finally:
                server.close()
                await server.wait_closed()

    asyncio.run(scenario())


@requires_lab
def test_event_stream_reports_connection_events(lab):
    """A refused dial shows up on the dialling node's event stream."""

    async def scenario():
        name = unique("rustevt")
        listener = lab.start("node-listen", "--port", str(PORT_EVENTS), "--name", name)
        listener.wait_for("listening", TIMEOUT)
        try:
            async with joined(unique("pyevents")) as node:
                await wait_for_peer(node, name)
                events = node.events()
                code = await expect_refusal(
                    lambda: asyncio.wait_for(node.dial(name, 9999), TIMEOUT),
                    {"port_not_published"},
                )
                assert code == "port_not_published"

                async def next_connection():
                    # A retried dial can record an earlier transient attempt;
                    # the check is about the not_published decision itself.
                    async for event in events:
                        if (
                            event.get("kind") == "connection"
                            and event.get("result") == "not_published"
                        ):
                            return event
                    raise AssertionError("the event stream ended")

                event = await asyncio.wait_for(next_connection(), 30)
                assert event["result"] == "not_published"
                assert event["port"] == 9999
                assert event["proto"] == "tcp"
        finally:
            listener.stop()

    asyncio.run(scenario())


@requires_lab
def test_status_reports_the_rust_peer(lab):
    """peers() and status() describe the network from the Python side."""

    async def scenario():
        name = unique("rustpeer")
        listener = lab.start("node-listen", "--port", str(PORT_TARGETS), "--name", name)
        listener.wait_for("listening", TIMEOUT)
        try:
            async with joined(unique("pystatus")) as node:
                peer = await wait_for_peer(node, name)
                assert len(peer.key) == 64
                assert ipaddress.IPv6Address(peer.ip6).version == 6
                assert not hasattr(peer, "ip")
                status = node.status()
                assert status.state == "registered"
                assert status.node_id == node.node_id
                assert status.name == node.name
                matching = [entry for entry in status.peers if entry.peer.name == name]
                assert matching and matching[0].online is True
                assert any(
                    svc.proto == "tcp" and svc.port == PORT_TARGETS
                    for svc in matching[0].services
                ), matching[0].services
                await asyncio.wait_for(node.ping(name), TIMEOUT)
                with pytest.raises(latchet.LatchetError) as empty_err:
                    await node.ping("   ")
                assert empty_err.value.code == "invalid_argument"
                with pytest.raises(latchet.LatchetError) as missing_err:
                    await node.ping("does-not-exist")
                assert missing_err.value.code == "not_found"
                assert (node.network or {}).get("suffix")
        finally:
            listener.stop()

    asyncio.run(scenario())


@requires_lab
def test_state_directory_keeps_the_identity_and_ephemeral_does_not(tmp_path):
    """A state directory keeps the key and name; an ephemeral node does not."""

    async def scenario():
        directory = str(tmp_path / "state")
        first = await latchet.up(state_dir=directory, name=unique("pystate"))
        try:
            node_id = first.node_id
            first_name = first.name
            assert first_name is not None
        finally:
            await first.shutdown()

        second = await latchet.up(state_dir=directory)
        try:
            assert second.node_id == node_id
            assert second.name == first_name
        finally:
            await second.shutdown()

        third = await latchet.up(name=unique("pyephemeral"), ephemeral=True)
        try:
            assert third.node_id != node_id
        finally:
            await third.shutdown()

    asyncio.run(scenario())


@requires_lab
def test_python_dials_a_cli_daemon_node(lab, tmp_path):
    """A port published by the latchet CLI daemon is reachable from Python."""

    if not (HARNESS_DIR / "latchet").is_file():
        pytest.skip("the latchet CLI binary is not built")

    async def scenario():
        async def echo_handler(reader, writer):
            try:
                while True:
                    chunk = await reader.read(64 * 1024)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
            finally:
                writer.close()

        local = await asyncio.start_server(echo_handler, "127.0.0.1", 0)
        local_port = server_port(local)
        state = tmp_path / "cli-state"
        name = unique("clinode")
        daemon = lab.start("latchet", "up", "--state-dir", str(state), "--name", name)
        try:
            ready = await asyncio.to_thread(_wait_for_file, state / "daemon.sock", TIMEOUT)
            assert ready, f"the CLI daemon did not start: {daemon.tail()}"
            expose = lab.start(
                "latchet",
                "expose",
                "add",
                str(PORT_CLI),
                "--target",
                f"127.0.0.1:{local_port}",
                "--json",
                "--state-dir",
                str(state),
            )
            assert expose.finish(TIMEOUT) == 0, expose.tail()
            # The CLI prints one pretty-printed JSON object for a --json command.
            published = json.loads(expose.output.read_text(encoding="utf-8"))
            assert published.get("overlay_port") == PORT_CLI, published
            async with joined(unique("pycli")) as node:
                await wait_for_peer(node, name)
                conn = await asyncio.wait_for(node.dial(name, PORT_CLI), TIMEOUT)
                payload = pattern(b"latchet-cli", 32 * 1024)
                try:
                    await conn.write(payload)
                    echoed = await conn.readexactly(len(payload))
                finally:
                    await conn.close()
                assert echoed == payload
        finally:
            try:
                down = lab.start("latchet", "down", "--state-dir", str(state))
                down.finish(60)
            except Exception:
                # Stopping the daemon is cleanup; a failure here must not hide
                # the result the test is reporting.
                pass
            local.close()
            await local.wait_closed()

    asyncio.run(scenario())


@requires_lab
def test_sync_module_echoes_with_a_rust_node(lab):
    """The blocking wrapper drives a node the same way the asyncio API does."""

    name = unique("pysync")
    with latchet.sync.up(name=name, ephemeral=True) as node:
        listener = node.listen(PORT_SYNC)
        dialer = lab.start(
            "node-dial",
            "--target",
            name,
            "--port",
            str(PORT_SYNC),
            "--bytes",
            "131072",
            "--name",
            unique("rustsync"),
        )
        conn, peer = listener.accept()
        assert peer.name.startswith("rustsync")
        total = 0
        while True:
            chunk = conn.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            conn.write(chunk)
        conn.close()
        listener.close()
        assert total == 131072
    done = dialer.wait_for("done", TIMEOUT)
    assert done["match"] is True


@requires_lab
def test_closing_the_event_loop_does_not_hang_or_crash():
    """A closed event loop must not leave the process in a broken state."""

    loop = asyncio.new_event_loop()

    async def first():
        # The native methods build their coroutine eagerly, so they are called
        # from inside the loop rather than as an argument to run_until_complete.
        node = await latchet.up(name=unique("pyloop1"), ephemeral=True)
        await node.listen(PORT_EMITTER)

    try:
        loop.run_until_complete(first())
    finally:
        loop.close()

    async def second():
        node = await latchet.up(name=unique("pyloop2"), ephemeral=True)
        listener = await node.listen(PORT_EMITTER)
        await listener.close()
        await node.shutdown()

    asyncio.run(second())


UDP_PAYLOAD_SIZES = (64, 700, latchet.UDP_MAX_PAYLOAD)


def udp_payload(length: int, salt: int = 0) -> bytes:
    return pattern(b"latchet-udp-" + str(salt).encode(), length)


@requires_lab
def test_udp_echo_between_python_nodes():
    """Two Python nodes echo datagrams of every size up to the protocol limit."""

    async def scenario():
        async with joined(unique("pyudpsrv")) as server, joined(
            unique("pyudpcli")
        ) as client:
            listener = await server.bind_udp(PORT_UDP_A)
            seen = []

            async def serve():
                for _ in UDP_PAYLOAD_SIZES:
                    datagram = await asyncio.wait_for(listener.recv_from(), TIMEOUT)
                    seen.append((datagram.peer.name, len(datagram.data)))
                    await listener.send_to(datagram.peer, datagram.data)

            serving = asyncio.ensure_future(serve())
            socket = await dial_udp_published(client, server.name, PORT_UDP_A)
            try:
                for size in UDP_PAYLOAD_SIZES:
                    data = udp_payload(size)
                    await socket.send(data)
                    reply = await asyncio.wait_for(socket.recv(), TIMEOUT)
                    assert reply == data, f"{size} byte datagram came back changed"
                await asyncio.wait_for(serving, TIMEOUT)
            finally:
                socket.close()
                listener.close()
            assert [entry[1] for entry in seen] == list(UDP_PAYLOAD_SIZES)
            assert all(entry[0] == client.name for entry in seen)

    asyncio.run(scenario())


@requires_lab
def test_udp_echo_with_a_rust_node_both_directions(lab):
    """The Rust harness and the Python SDK echo each other's datagrams."""

    async def scenario():
        rust_name = unique("rustudp")
        async with joined(unique("pyudpsrv")) as server, joined(
            unique("pyudpcli")
        ) as client:
            # A Rust UDP client dials the Python server.
            listener = await server.bind_udp(PORT_UDP_RUST_CLIENT)

            async def serve():
                datagram = await asyncio.wait_for(listener.recv_from(), TIMEOUT)
                await listener.send_to(datagram.peer, datagram.data)

            serving = asyncio.ensure_future(serve())
            rust_client = lab.start(
                "node-sdk",
                "--mode",
                "udp-client",
                "--target",
                server.name,
                "--port",
                str(PORT_UDP_RUST_CLIENT),
                "--name",
                unique("rustudpcli"),
            )
            try:
                await asyncio.wait_for(serving, TIMEOUT)
                assert rust_client.finish(TIMEOUT) == 0, rust_client.tail()
                assert any(row.get("match") is True for row in rust_client.lines())
            finally:
                listener.close()

            # The Python client dials the Rust UDP echo server.
            rust_echo = lab.start(
                "node-sdk",
                "--mode",
                "udp-echo",
                "--port",
                str(PORT_UDP_RUST_ECHO),
                "--name",
                rust_name,
            )
            rust_echo.wait_for("udp-ready", TIMEOUT)
            socket = await dial_udp_published(client, rust_name, PORT_UDP_RUST_ECHO)
            try:
                for size in UDP_PAYLOAD_SIZES:
                    data = udp_payload(size, salt=1)
                    await socket.send(data)
                    reply = await asyncio.wait_for(socket.recv(), TIMEOUT)
                    assert reply == data, f"{size} byte datagram came back changed"
            finally:
                socket.close()
                rust_echo.stop()

    asyncio.run(scenario())


@requires_lab
def test_udp_oversized_datagram_is_rejected():
    """Over the protocol limit both a send and a reply raise a clear error."""

    async def scenario():
        async with joined(unique("pyudpbig")) as server, joined(
            unique("pyudpbigcli")
        ) as client:
            listener = await server.bind_udp(PORT_UDP_B)
            socket = await dial_udp_published(client, server.name, PORT_UDP_B)
            try:
                # The largest legal datagram round trips unchanged.
                data = udp_payload(latchet.UDP_MAX_PAYLOAD, salt=2)
                await socket.send(data)
                datagram = await asyncio.wait_for(listener.recv_from(), TIMEOUT)
                assert datagram.data == data
                await listener.send_to(datagram.peer, datagram.data)
                reply = await asyncio.wait_for(socket.recv(), TIMEOUT)
                assert reply == data

                oversized = bytes(latchet.UDP_MAX_PAYLOAD + 1)
                with pytest.raises(latchet.LatchetError) as raised:
                    await socket.send(oversized)
                assert raised.value.code == "frame_too_large"
                assert str(latchet.UDP_MAX_PAYLOAD) in raised.value.message
                with pytest.raises(latchet.LatchetError) as raised:
                    await listener.send_to(datagram.peer, oversized)
                assert raised.value.code == "frame_too_large"
            finally:
                socket.close()
                listener.close()

    asyncio.run(scenario())


@requires_lab
def test_udp_send_to_an_unknown_peer_is_a_clear_error():
    """Replying to a peer with no association is an error, not a silent drop."""

    async def scenario():
        async with joined(unique("pyudpnb")) as node, joined(
            unique("pyudpother")
        ) as other:
            listener = await node.bind_udp(PORT_UDP_B)
            try:
                with pytest.raises(latchet.LatchetError) as raised:
                    await listener.send_to(other.node_id, b"nobody is listening")
                assert raised.value.code == "not_found"
                with pytest.raises(latchet.LatchetError) as raised:
                    await listener.send_to("not-a-node-id", b"x")
                assert raised.value.code == "invalid_argument"
            finally:
                listener.close()

    asyncio.run(scenario())


@requires_lab
def test_udp_close_wakes_a_pending_receive():
    """Closing the listener makes a waiting receive fail instead of hanging."""

    async def scenario():
        async with joined(unique("pyudpclose")) as node:
            listener = await node.bind_udp(PORT_UDP_CLOSE)
            pending = asyncio.ensure_future(listener.recv_from())
            await asyncio.sleep(0.2)
            listener.close()
            with pytest.raises(latchet.LatchetError) as raised:
                await asyncio.wait_for(pending, TIMEOUT)
            assert raised.value.code == "cancelled"
            with pytest.raises(latchet.LatchetError) as raised:
                await listener.recv_from()
            assert raised.value.code == "cancelled"

    asyncio.run(scenario())


@requires_lab
def test_udp_send_while_a_receive_is_pending():
    """A send on an association does not wait for a receive that is waiting."""

    async def scenario():
        async with joined(unique("pyudpconc")) as server, joined(
            unique("pyudpconccli")
        ) as client:
            listener = await server.bind_udp(PORT_UDP_PENDING)

            async def serve():
                datagram = await asyncio.wait_for(listener.recv_from(), TIMEOUT)
                await listener.send_to(datagram.peer, datagram.data)

            serving = asyncio.ensure_future(serve())
            socket = await dial_udp_published(client, server.name, PORT_UDP_PENDING)
            try:
                receiving = asyncio.ensure_future(socket.recv())
                await asyncio.sleep(0.2)
                data = udp_payload(128, salt=3)
                # The receive above is pending; this send must still complete.
                await asyncio.wait_for(socket.send(data), 5)
                reply = await asyncio.wait_for(receiving, TIMEOUT)
                assert reply == data
                await asyncio.wait_for(serving, TIMEOUT)
            finally:
                socket.close()
                listener.close()

    asyncio.run(scenario())


@requires_lab
def test_sync_module_speaks_udp(lab):
    """The blocking wrapper echoes datagrams with a Rust node."""

    rust_name = unique("rustudpsync")
    rust_echo = lab.start(
        "node-sdk",
        "--mode",
        "udp-echo",
        "--port",
        str(PORT_UDP_RUST_ECHO),
        "--name",
        rust_name,
    )
    rust_echo.wait_for("udp-ready", TIMEOUT)
    try:
        with latchet.sync.up(name=unique("syncudp"), ephemeral=True) as node:
            socket = dial_udp_sync(node, rust_name, PORT_UDP_RUST_ECHO)
            try:
                data = udp_payload(700, salt=4)
                socket.send(data)
                reply = socket.recv()
                assert reply == data
            finally:
                socket.close()
    finally:
        rust_echo.stop()


@requires_lab
def test_via_routes_are_visible_and_routed_dials_fail_locally():
    """A node with no compiled route reports no routes and refuses routed dials."""

    async def scenario():
        async with joined(unique("pyvia")) as node, joined(unique("pyviapeer")) as peer:
            # The default network compiles no routes for a plain node.
            assert node.routes() == []
            await wait_for_peer(node, peer.name)
            # A routed dial resolves the router at dial time, which can still
            # lag the map by one update; only not_found is retried.
            await expect_refusal(
                lambda: node.dial_via(peer.name, "10.20.0.5", 5432),
                {"policy_denied"},
            )
            await expect_refusal(
                lambda: node.dial_udp_via(peer.name, "10.20.0.5", 5432),
                {"policy_denied"},
            )

    asyncio.run(scenario())


@requires_lab
def test_sigint_exits_cleanly():
    """Ctrl-C during a running node exits without a hang, crash or abort."""
    name = unique("pyctrl")
    script = textwrap.dedent(
        f"""
        import asyncio
        import latchet

        async def main():
            await latchet.up(name={name!r}, ephemeral=True)
            while True:
                await asyncio.sleep(0.2)

        asyncio.run(main())
        """
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ),
    )
    try:
        time.sleep(5)
        process.send_signal(signal.SIGINT)
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise AssertionError("the interpreter hung after SIGINT")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    stderr = process.stderr.read().decode(errors="replace") if process.stderr else ""
    assert process.returncode not in (-signal.SIGSEGV, -signal.SIGABRT), stderr
    assert "Fatal Python error" not in stderr, stderr


@requires_lab
def test_wait_closed_returns_promptly_after_close():
    """wait_closed() after close() returns promptly on both sides (async and sync)."""

    async def scenario():
        async with joined(unique("pywcsrv")) as srv, joined(unique("pywccli")) as cli:
            listener = await srv.listen(8210)
            await wait_for_peer(cli, srv.name)

            async def handle():
                conn, _ = await listener.accept()
                data = await conn.read(1024)
                assert data == b"hello"
                await conn.write(b"world")
                await conn.close()
                await asyncio.wait_for(conn.wait_closed(), 5)

            server_task = asyncio.create_task(handle())
            conn = await cli.dial(srv.name, 8210)
            await conn.write(b"hello")
            await conn.close()
            await asyncio.wait_for(conn.wait_closed(), 5)
            reply = await asyncio.wait_for(conn.read(-1), 5)
            assert reply == b"world"
            await server_task
            await listener.close()

    asyncio.run(scenario())


@requires_lab
def test_listener_close_and_drop_with_queued_connection():
    """Closing or dropping a listener with a queued un-accepted stream never panics."""

    async def scenario():
        async with joined(unique("pyqclsrv")) as srv, joined(unique("pyqclcli")) as cli:
            listener = await srv.listen(8211)
            await wait_for_peer(cli, srv.name)
            conn = await cli.dial(srv.name, 8211)
            await asyncio.sleep(0.2)
            # Drop without calling accept() or close() to exercise non-Tokio drop too.
            del listener
            import gc

            gc.collect()
            await conn.close()

    asyncio.run(scenario())


@requires_lab
def test_duplicate_name_assigns_numbered_suffix():
    """In an unlocked network, a duplicate requested name receives a -2 suffix."""

    async def scenario():
        base = unique("pydup")
        async with joined(base) as first, joined(base) as second:
            assert first.name == base
            assert second.name == f"{base}-2"

    asyncio.run(scenario())


@requires_lab
def test_dialing_an_offline_node_says_so_and_names_its_replacement(tmp_path):
    """A node left offline is named as such, with the node that took its name."""

    async def scenario():
        base = unique("pygone")
        async with joined(unique("pycaller")) as caller:
            old = await latchet.up(name=base, state_dir=str(tmp_path / "old"))
            await wait_for_peer(caller, base)
            await old.shutdown()
            await wait_until(lambda: not peer_online(caller, base))

            with pytest.raises(latchet.LatchetError) as raised:
                await asyncio.wait_for(caller.dial(base, 80), TIMEOUT)
            assert raised.value.code == "peer_unreachable"
            assert f"{base} is offline" in raised.value.message

            new = await latchet.up(name=base, state_dir=str(tmp_path / "new"))
            try:
                assert new.name == f"{base}-2"
                assert new.status().renamed_from == base
                assert new.status().name == f"{base}-2"
                await wait_until(lambda: peer_online(caller, f"{base}-2"))
                with pytest.raises(latchet.LatchetError) as raised:
                    await asyncio.wait_for(caller.dial(base, 80), TIMEOUT)
                assert f"{base}-2 is online" in raised.value.message

                client = await latchet.httpx_client(caller, timeout=60)
                try:
                    for url in (f"http://{base}:80/", f"https://{base}:443/"):
                        with pytest.raises(latchet.LatchetError) as raised:
                            await client.get(url)
                        assert raised.value.code == "peer_unreachable", url
                        assert isinstance(raised.value, httpx.ProxyError)
                finally:
                    await client.aclose()
            finally:
                await new.shutdown()

    httpx = pytest.importorskip("httpx")
    asyncio.run(scenario())


@requires_lab
def test_dial_after_shutdown_says_the_node_is_shut_down():
    async def scenario():
        name = unique("pyclosedpeer")
        async with joined(name), joined(unique("pyclosed")) as node:
            await wait_for_peer(node, name)
            await node.shutdown()
            for target in (name, "no-such-node"):
                with pytest.raises(latchet.LatchetError) as raised:
                    await node.dial(target, 80)
                assert raised.value.code == "cancelled"
                assert "shut down" in raised.value.message
                assert "Run the operation again" not in raised.value.hint

    asyncio.run(scenario())


async def dial_tcp_published(
    node: latchet.Node, name: str, port: int, timeout: float = DIAL_TIMEOUT
) -> latchet.Conn:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return await node.dial(name, port)
        except latchet.LatchetError as error:
            if error.code not in {"not_found", "port_not_published"}:
                raise
        await asyncio.sleep(0.25)
    raise AssertionError(f"dialling {name}:{port} did not succeed in {timeout:.0f}s")


@requires_lab
def test_broken_connection_is_not_an_end():
    """A published service that resets mid-stream raises peer_unreachable instead of EOF."""

    async def handle_local(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # The node probes a published service without sending a byte.
            how = await reader.read(1)
            if not how:
                return
            writer.write(b"part")
            await writer.drain()
            # Break off only when the reader has the bytes.
            await reader.read(1)
            if how == b"b":
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
        finally:
            writer.close()

    async def scenario():
        local = await asyncio.start_server(handle_local, "127.0.0.1", 0)
        try:
            local_port = server_port(local)
            async with joined(unique("pycutsrv")) as srv, joined(unique("pycutcli")) as cli:
                exposed = await srv.expose(PORT_CUT, f"127.0.0.1:{local_port}")
                try:
                    await wait_for_peer(cli, srv.name)
                    for how in (b"e", b"b"):
                        conn = await dial_tcp_published(cli, srv.name, PORT_CUT)
                        await conn.write(how)
                        assert await asyncio.wait_for(conn.readexactly(4), 10) == b"part"
                        await conn.write(b"k")
                        if how == b"e":
                            assert await asyncio.wait_for(conn.read(-1), 10) == b""
                            with pytest.raises(EOFError):
                                await asyncio.wait_for(conn.readexactly(1), 10)
                        else:
                            with pytest.raises(latchet.LatchetError) as raised:
                                await asyncio.wait_for(conn.read(-1), 10)
                            assert raised.value.code == "peer_unreachable"
                            assert raised.value.hint
                            with pytest.raises(latchet.LatchetError) as again:
                                await asyncio.wait_for(conn.readexactly(1), 10)
                            assert again.value.code == "peer_unreachable"
                        await conn.close()
                finally:
                    exposed.close()
        finally:
            local.close()
            await local.wait_closed()

    asyncio.run(scenario())


@requires_lab
def test_unclosed_drop_resets_stream_instead_of_eof():
    """Dropping a Python stream without close() resets it instead of sending clean EOF."""

    async def scenario():
        async with joined(unique("pyrstsrv")) as srv, joined(unique("pyrstcli")) as cli:
            listener = await srv.listen(PORT_RESET)
            await wait_for_peer(cli, srv.name)

            async def serve():
                for _ in range(2):
                    conn, _ = await listener.accept()
                    how = await asyncio.wait_for(conn.readexactly(1), 10)
                    await conn.write(b"part")
                    await asyncio.wait_for(conn.readexactly(1), 10)
                    if how == b"e":
                        await conn.close()
                        await asyncio.wait_for(conn.wait_closed(), 10)
                    else:
                        del conn
                        gc.collect()

            server_task = asyncio.create_task(serve())
            try:
                for how in (b"e", b"b"):
                    conn = await dial_tcp_published(cli, srv.name, PORT_RESET)
                    await conn.write(how)
                    assert await asyncio.wait_for(conn.readexactly(4), 10) == b"part"
                    await conn.write(b"k")
                    if how == b"e":
                        assert await asyncio.wait_for(conn.read(-1), 10) == b""
                    else:
                        with pytest.raises(latchet.LatchetError) as raised:
                            await asyncio.wait_for(conn.read(-1), 10)
                        assert raised.value.code == "peer_unreachable"
                        assert raised.value.hint
                    await conn.close()
                await server_task
            finally:
                await listener.close()

    asyncio.run(scenario())
