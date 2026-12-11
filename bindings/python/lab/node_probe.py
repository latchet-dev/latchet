#!/usr/bin/env python3
"""Small node helper for the network lab, driven only through the Python SDK.

One JSON object is printed per line so a scenario script can wait for readiness
and compare results without parsing prose. The join key is read from the shared
lab secrets file (or LATCHET_JOIN); it never appears on a command line or in the
output.

Usage:
  python3 node_probe.py --mode echo-server --port 9100 --name pyecho [--connections 1] [--seconds 60]
  python3 node_probe.py --mode dial --target pyecho --port 9100 [--bytes 1048576] [--pattern seed]
  python3 node_probe.py --mode wait --name pywatch [--seconds 30] [--interval-ms 500]
  python3 node_probe.py --mode udp-echo --port 9201 --name pyudp [--seconds 120]
  python3 node_probe.py --mode udp-client --target rustudp --port 9202 [--sizes 64,700,1200] [--oversize]
  python3 node_probe.py --mode memory --target echo --port 9400 --ctl-dir DIR [--connections 100] [--bytes N] [--transfers 1]

The script needs the built wheel. It first tries to import the installed
package, then unpacks the wheel named by LATCHET_PYTHON_WHEEL, then looks for a
wheel next to this script. No pip and no network access are needed.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import time
import zipfile

JOIN_TOKEN_FILE = pathlib.Path(os.environ.get("LATCHET_LAB_TOKEN_FILE", "/lab-secrets/join.token"))
DEFAULT_PATTERN = b"latchet-lab-pattern"
CHUNK = 64 * 1024


def emit(row: dict) -> None:
    print(json.dumps(row), flush=True)


def fail(code: str, message: str, hint: str = "") -> int:
    emit({"event": "error", "code": code, "message": message, "hint": hint})
    return 1


def wheel_path() -> pathlib.Path | None:
    """The wheel to import, from the environment or next to this script."""
    named = os.environ.get("LATCHET_PYTHON_WHEEL", "").strip()
    if named:
        return pathlib.Path(named)
    candidates: list[pathlib.Path] = []
    here = pathlib.Path(__file__).resolve().parent
    candidates.extend(sorted(here.glob("latchet-*abi3*.whl")))
    candidates.extend(sorted(here.glob("*.whl")))
    for parent in here.parents:
        candidates.extend(sorted((parent / "dist").glob("latchet-*abi3*.whl")))
    return candidates[0] if candidates else None


def prepare_package() -> object:
    """Imports the SDK, unpacking the wheel when it is not installed."""
    try:
        import latchet  # type: ignore[import-not-found]

        return latchet
    except ImportError:
        pass
    wheel = wheel_path()
    if wheel is None or not wheel.is_file():
        raise SystemExit(
            "the latchet wheel was not found; set LATCHET_PYTHON_WHEEL to its path"
        )
    destination = tempfile.mkdtemp(prefix="latchet-wheel-")
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(destination)
    sys.path.insert(0, destination)
    import latchet  # type: ignore[import-not-found]

    return latchet


def join_token() -> str:
    token = os.environ.get("LATCHET_JOIN", "").strip()
    if token:
        return token
    try:
        return JOIN_TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def node_name(requested: str) -> str | None:
    """The name to ask the network for; let the server choose when empty."""
    requested = requested.strip()
    return requested or None


def fill_pattern(seed: bytes, offset: int, length: int) -> bytes:
    if not seed:
        return bytes(length)
    start = offset % len(seed)
    repeated = (seed * (length // len(seed) + 2))[start : start + length]
    return repeated


async def echo_server(latchet, args) -> int:
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    listener = await node.listen(args.port)
    emit({"event": "joined", "name": node.name, "node_id": node.node_id})
    emit(
        {
            "event": "listening",
            "port": listener.port,
            "name": node.name,
            "node_id": node.node_id,
        }
    )
    deadline = time.monotonic() + args.seconds
    served = 0
    try:
        while served < args.connections:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                conn, peer = await asyncio.wait_for(listener.accept(), remaining)
            except asyncio.TimeoutError:
                break
            served += 1
            emit({"event": "accepted", "peer": peer.as_dict()})
            total = 0
            while True:
                chunk = await conn.read(CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                await conn.write(chunk)
            await conn.close()
            emit({"event": "echoed", "bytes": total, "peer": peer.name})
            # The "close the listener right after the reply" shape: the port
            # stops being published while the dialling side may still be
            # reading, and the node stays up for the configured linger.
            if getattr(args, "withdraw_linger_ms", 0) > 0:
                await listener.close()
                emit({"event": "withdrawn"})
                await asyncio.sleep(args.withdraw_linger_ms / 1000)
    finally:
        await listener.close()
        await node.shutdown()
    return 0


async def dial(latchet, args) -> int:
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    emit({"event": "joined", "name": node.name, "node_id": node.node_id})
    started = time.monotonic()
    try:
        conn = await asyncio.wait_for(node.dial(args.target, args.port), args.timeout)
    except asyncio.TimeoutError:
        return fail("timeout", f"dialling {args.target} port {args.port} timed out")
    emit({"event": "connected", "target": args.target, "port": args.port})
    seed = args.pattern.encode() or DEFAULT_PATTERN
    sent = hashlib.sha256()
    received = hashlib.sha256()
    received_bytes = 0

    async def send() -> None:
        remaining = args.bytes
        offset = 0
        while remaining > 0:
            length = min(CHUNK, remaining)
            chunk = fill_pattern(seed, offset, length)
            sent.update(chunk)
            await conn.write(chunk)
            offset += length
            remaining -= length
        await conn.close()

    sender = asyncio.ensure_future(send())
    try:
        while received_bytes < args.bytes:
            chunk = await asyncio.wait_for(conn.read(CHUNK), args.timeout)
            if not chunk:
                break
            received.update(chunk)
            received_bytes += len(chunk)
        await sender
    except asyncio.TimeoutError:
        sender.cancel()
        return fail("timeout", "the echo did not arrive in time")
    finally:
        await node.shutdown()
    match = received_bytes == args.bytes and sent.hexdigest() == received.hexdigest()
    emit(
        {
            "event": "done",
            "sent_bytes": args.bytes,
            "received_bytes": received_bytes,
            "sent_sha256": sent.hexdigest(),
            "received_sha256": received.hexdigest(),
            "match": match,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
        }
    )
    return 0 if match else 1


async def udp_echo(latchet, args) -> int:
    """Publishes a UDP port and echoes every datagram back to its sender."""
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    listener = await node.bind_udp(args.port)
    emit({"event": "joined", "name": node.name, "node_id": node.node_id})
    emit({"event": "udp-listening", "port": listener.port, "name": node.name})
    deadline = time.monotonic() + args.seconds
    echo_status = 0
    oversize_checked = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                datagram = await asyncio.wait_for(listener.recv_from(), remaining)
            except asyncio.TimeoutError:
                break
            emit(
                {
                    "event": "udp-received",
                    "peer": datagram.peer.name,
                    "bytes": len(datagram.data),
                }
            )
            if not oversize_checked:
                oversize_checked = True
                try:
                    await listener.send_to(datagram.peer, bytes(args.oversize_bytes))
                except latchet.LatchetError as error:
                    emit({"event": "udp-oversize-sendto", "code": error.code})
                    if error.code != "frame_too_large":
                        echo_status = 1
                else:
                    emit({"event": "udp-oversize-sendto", "code": "none"})
                    echo_status = 1
            try:
                await listener.send_to(datagram.peer, datagram.data)
            except latchet.LatchetError as error:
                emit(
                    {
                        "event": "udp-echo-error",
                        "code": error.code,
                        "message": error.message,
                    }
                )
                echo_status = 1
                continue
            emit(
                {
                    "event": "udp-echoed",
                    "peer": datagram.peer.name,
                    "bytes": len(datagram.data),
                }
            )
    finally:
        listener.close()
        await node.shutdown()
    return echo_status


async def udp_client(latchet, args) -> int:
    """Sends datagrams to a published UDP port and checks the echoes."""
    sizes = [int(part) for part in args.sizes.split(",") if part.strip()]
    if not sizes:
        return fail("invalid_argument", "--sizes must list at least one length")
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    emit({"event": "joined", "name": node.name, "node_id": node.node_id})
    try:
        socket = await asyncio.wait_for(
            node.dial_udp(args.target, args.port), args.timeout
        )
    except asyncio.TimeoutError:
        return fail("timeout", f"dialling UDP {args.target}:{args.port} timed out")
    emit({"event": "udp-associated", "target": args.target, "port": args.port})
    seed = args.pattern.encode() or DEFAULT_PATTERN
    sent = 0
    received = 0
    mismatched = 0
    offset = 0
    try:
        for size in sizes:
            payload = fill_pattern(seed, offset, size)
            offset += size
            try:
                await asyncio.wait_for(socket.send(payload), args.timeout)
            except asyncio.TimeoutError:
                emit({"event": "udp-send-timeout", "bytes": size})
                break
            sent += 1
            try:
                reply = await asyncio.wait_for(socket.recv(), args.timeout)
            except asyncio.TimeoutError:
                emit({"event": "udp-recv-timeout", "bytes": size})
                continue
            if reply is None:
                emit({"event": "udp-closed", "bytes": size})
                break
            received += 1
            if reply != payload:
                mismatched += 1
                emit(
                    {
                        "event": "udp-mismatch",
                        "sent_bytes": len(payload),
                        "received_bytes": len(reply),
                    }
                )
        oversize_ok = None
        if args.oversize:
            try:
                await asyncio.wait_for(
                    socket.send(bytes(args.oversize_bytes)), args.timeout
                )
            except latchet.LatchetError as error:
                emit({"event": "udp-oversize", "code": error.code})
                oversize_ok = error.code == "frame_too_large"
            else:
                emit({"event": "udp-oversize", "code": "none"})
                oversize_ok = False
    finally:
        socket.close()
        await node.shutdown()
    match = sent == len(sizes) and received == sent and mismatched == 0
    if args.oversize and oversize_ok is False:
        match = False
    emit(
        {
            "event": "udp-done",
            "sent": sent,
            "received": received,
            "mismatched": mismatched,
            "match": match,
            "sizes": sizes,
        }
    )
    return 0 if match else 1


async def wait_for_file(path: pathlib.Path) -> None:
    while not path.exists():
        await asyncio.sleep(0.1)


async def open_echo(node, args):
    """Dials the echo service and proves the stream carries a byte both ways.

    The first dial can run before the network map lists the service, so it is
    retried for a while.
    """
    deadline = time.monotonic() + args.timeout
    while True:
        try:
            conn = await node.dial(args.target, args.port)
            await conn.write(b"x")
            await conn.read(1)
            return conn
        except Exception:
            if time.monotonic() >= deadline:
                raise
            await asyncio.sleep(0.5)


async def memory(latchet, args) -> int:
    """Holds connections and moves bytes in steps the scenario releases.

    The scenario reads this process's memory between the steps; each step starts
    when it creates the matching file in --ctl-dir.
    """
    ctl = pathlib.Path(args.ctl_dir)
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    emit({"event": "joined"})
    await wait_for_file(ctl / "conns")
    held = [await open_echo(node, args) for _ in range(args.connections)]
    emit({"event": "connections-open", "count": len(held)})
    chunk = bytes(CHUNK)
    received = 0
    for round_number in range(1, args.transfers + 1):
        suffix = "" if round_number == 1 else str(round_number)
        await wait_for_file(ctl / ("transfer" + suffix))
        conn = await open_echo(node, args)

        async def send() -> None:
            remaining = args.bytes
            while remaining > 0:
                length = min(CHUNK, remaining)
                await conn.write(chunk[:length])
                remaining -= length

        sender = asyncio.ensure_future(send())
        received = 0
        while received < args.bytes:
            data = await asyncio.wait_for(conn.read(CHUNK), args.timeout)
            if not data:
                break
            received += len(data)
        await sender
        await conn.close()
        if round_number == 1:
            for other in held:
                await other.close()
            held.clear()
        del conn
        emit({"event": "closed" if round_number == 1 else "closed-" + str(round_number),
              "echoed_bytes": received})
    await wait_for_file(ctl / "quit")
    await node.shutdown()
    return 0 if received == args.bytes else 1


async def wait(latchet, args) -> int:
    node = await latchet.up(name=node_name(args.name), ephemeral=True)
    emit({"event": "joined", "name": node.name, "node_id": node.node_id})
    deadline = time.monotonic() + args.seconds
    try:
        while time.monotonic() < deadline:
            status = node.status()
            emit(
                {
                    "event": "status",
                    "state": status.state,
                    "map_version": status.map_version,
                    "peers": [
                        {
                            "name": entry.peer.name,
                            "key": entry.peer.key,
                            "ip6": entry.peer.ip6,
                            "online": entry.online,
                            "path": entry.path,
                            "rtt_ms": entry.rtt_ms,
                        }
                        for entry in status.peers
                    ],
                }
            )
            await asyncio.sleep(args.interval_ms / 1000)
    finally:
        await node.shutdown()
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Latchet Python lab node")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["echo-server", "dial", "wait", "udp-echo", "udp-client", "memory"],
    )
    parser.add_argument("--name", default="")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--target", default="")
    parser.add_argument("--bytes", type=int, default=1024 * 1024)
    parser.add_argument("--pattern", default=DEFAULT_PATTERN.decode())
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--connections", type=int, default=1)
    parser.add_argument("--ctl-dir", default="")
    parser.add_argument("--transfers", type=int, default=1)
    # Close the published port after the last connection was served, wait this
    # long so the dialling side can still read its reply, then stop the node.
    parser.add_argument("--withdraw-linger-ms", type=int, default=0)
    parser.add_argument("--interval-ms", type=int, default=500)
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--sizes", default="64,700,1200")
    parser.add_argument("--oversize", action="store_true")
    parser.add_argument("--oversize-bytes", type=int, default=65_508)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token = join_token()
    if not token:
        return fail(
            "missing_join_token",
            "no join key was found",
            "Put it in LATCHET_JOIN or in the lab secrets file the container mounts.",
        )
    os.environ["LATCHET_JOIN"] = token
    latchet = prepare_package()
    coroutine = {
        "echo-server": echo_server,
        "dial": dial,
        "wait": wait,
        "udp-echo": udp_echo,
        "udp-client": udp_client,
        "memory": memory,
    }[args.mode]
    try:
        return asyncio.run(coroutine(latchet, args))
    except latchet.LatchetError as error:
        return fail(error.code, error.message, error.hint)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())