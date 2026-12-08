#!/usr/bin/env python3
"""A one-shot sandbox workload: join as an ephemeral node, dial one published
service, check the reply and shut the node down before the process exits.

The sandbox is the shape an agent runtime should copy: it keeps no state on
disk, takes its join key from the LATCHET_JOIN environment variable (the same
channel the SDK documents for a container), does its one job and leaves. The
control plane reaps an ephemeral node whose process is gone, so nothing needs
to be removed by hand afterwards.

One JSON object per step goes to stdout; the exit code is 0 only when the
service answered with the expected reply. The timing rows carry
`first_byte_ms` (process start to the first reply byte) and the `path` the
node used for that byte, so a lab script can split the samples into direct and
relayed groups.

Environment:
    LATCHET_JOIN       join key (required; never printed or logged)
    SANDBOX_NAME      node name to request (default "sandbox")
    SANDBOX_TARGET    peer name to dial (default "echo")
    SANDBOX_PORT      published port to dial (default 9000)
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import sys
import time

import latchet


# The reply every sandbox expects from the echo service.
REPLY = b"pong"
# The request the echo service answers; node-listen echoes bytes back, so the
# sandbox sends the reply it expects and reads it back.
REQUEST = REPLY


def emit(row: dict) -> None:
    """Prints one JSON step line and flushes it, unbuffered even under a pipe."""
    print(json.dumps(row, separators=(",", ":")), flush=True)


def percentile(samples: list[int], fraction: float) -> int:
    """The nearest-rank percentile of a list of millisecond integers."""
    if not samples:
        return 0
    ordered = sorted(samples)
    rank = max(1, min(len(ordered), math.ceil(fraction * len(ordered))))
    return ordered[rank - 1]


def path_group(path: str | None) -> str:
    """Classifies the path at first byte as "direct" or "relay".

    The SDK reports "direct", "relay:<id>" or "relay-tcp:<id>"; a path it has
    not classified yet counts as relay, which is the conservative reading of a
    sample whose route is not proven.
    """
    if path == "direct":
        return "direct"
    return "relay"


async def run() -> int:
    name = os.environ.get("SANDBOX_NAME", "sandbox")
    port = int(os.environ.get("SANDBOX_PORT", "9000"))
    target = os.environ.get("SANDBOX_TARGET", "echo")

    started = time.monotonic()
    stage = "up"
    try:
        # Ephemeral: no state directory, no files on disk; the node exists for the
        # lifetime of this process and the control plane removes it after exit.
        node = await latchet.up(name=name, ephemeral=True)
    except (latchet.LatchetError, asyncio.TimeoutError, OSError) as error:
        return emit_stage_error(error, stage, started)
    try:
        emit(
            {
                "step": "joined",
                "ok": True,
                "name": node.name,
                "node_id": node.node_id,
                "up_ms": round((time.monotonic() - started) * 1000.0),
            }
        )
        stage = "dial"
        conn = await node.dial(target, port)
        try:
            stage = "write"
            await conn.write(REQUEST)
            stage = "read"
            reply = await asyncio.wait_for(conn.readexactly(len(REPLY)), timeout=30.0)
        finally:
            await conn.close()
        # The peer entry of the dialled target carries the path that actually
        # carried the traffic, which is how a caller splits the samples into a
        # direct and a relayed group.
        stage = "status"
        path = None
        for peer in node.status().peers:
            if peer.peer.name == target:
                path = peer.path
                break
        first_byte_ms = round((time.monotonic() - started) * 1000.0)
        ok = reply == REPLY
        emit(
            {
                "step": "dialed",
                "ok": ok,
                "target": target,
                "port": port,
                "reply_ok": reply == REPLY,
                "bytes": len(reply),
                "first_byte_ms": first_byte_ms,
                "path": path,
                "group": path_group(path),
            }
        )
        return 0 if ok else 1
    except (latchet.LatchetError, asyncio.TimeoutError, OSError) as error:
        return emit_stage_error(error, stage, started)
    finally:
        # The shutdown the example exists to show: stop the node, give the
        # peers up to the SDK's default timeout to acknowledge what was
        # written, then the process exits and the control plane reaps the
        # ephemeral registration.
        await node.shutdown()


def emit_stage_error(error: BaseException, stage: str, started: float) -> int:
    """Emits a machine-readable error row with the failing stage and elapsed time."""
    elapsed_ms = round((time.monotonic() - started) * 1000.0)
    if isinstance(error, latchet.LatchetError):
        emit(
            {
                "step": "error",
                "ok": False,
                "code": error.code,
                "message": error.message,
                "hint": error.hint,
                "stage": stage,
                "elapsed_ms": elapsed_ms,
            }
        )
    elif isinstance(error, asyncio.TimeoutError):
        emit(
            {
                "step": "error",
                "ok": False,
                "code": "timeout",
                "message": "timed out waiting for echo reply",
                "stage": stage,
                "elapsed_ms": elapsed_ms,
            }
        )
    else:
        emit(
            {
                "step": "error",
                "ok": False,
                "code": "io_error",
                "message": str(error),
                "stage": stage,
                "elapsed_ms": elapsed_ms,
            }
        )
    return 1


def main() -> int:
    started = time.monotonic()
    try:
        return asyncio.run(run())
    except (latchet.LatchetError, asyncio.TimeoutError, OSError) as error:
        return emit_stage_error(error, "shutdown", started)


if __name__ == "__main__":
    sys.exit(main())
