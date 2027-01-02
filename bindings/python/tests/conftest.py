"""Shared helpers for the Latchet test suite.

The suite runs in two settings. Anywhere: the pure Python parts and the type
stubs. Inside the network lab: everything that needs a real control plane, where
the lab also provides the Rust harness binaries. A test that needs the lab is
skipped unless a join key and the harness binaries are present.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import pytest

TOKEN_FILE = pathlib.Path(os.environ.get("LATCHET_LAB_TOKEN_FILE", "/lab-secrets/join.token"))
HARNESS_DIR = pathlib.Path(
    os.environ.get("LATCHET_LAB_BIN", "/latchet-target/x86_64-unknown-linux-gnu/release")
)

# Overlay ports the tests publish. Each test owns one so a failing test cannot
# collide with the next one even when its node is still shutting down.
PORT_LISTEN = 9101
PORT_RUST = 9102
PORT_EXPOSE = 9103
PORT_HTTPX = 9104
PORT_EVENTS = 9105
PORT_SYNC = 9106
PORT_TARGETS = 9107
PORT_EMITTER = 9108
PORT_CLI = 9109
PORT_UDP_A = 9110
PORT_UDP_B = 9111
PORT_UDP_RUST_CLIENT = 9112
PORT_UDP_RUST_ECHO = 9113
PORT_UDP_CLOSE = 9114
PORT_UDP_PENDING = 9115
PORT_CUT = 9116
PORT_DROP = 9117
PORT_KEPT = 9118


def _wait_for_file(path: pathlib.Path, timeout: float) -> bool:
    """Waits for a file the SDK or the CLI creates, without blocking the loop."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.1)
    return False


def _read_token() -> str:
    token = os.environ.get("LATCHET_JOIN", "").strip()
    if token:
        return token
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


LAB_TOKEN = _read_token()
LAB_AVAILABLE = bool(LAB_TOKEN) and (HARNESS_DIR / "node-listen").is_file()
if LAB_TOKEN:
    # The SDK reads this variable when up() is called without a token, which is
    # also the documented way to pass it.
    os.environ.setdefault("LATCHET_JOIN", LAB_TOKEN)


def unique(prefix: str) -> str:
    """A network name that is a valid DNS label and unique to this test."""
    return f"{prefix}-{uuid.uuid4().hex[:6]}"


def requires_lab(test):
    return pytest.mark.skipif(
        not LAB_AVAILABLE,
        reason="needs the network lab: a control plane token and the Rust harness binaries",
    )(test)


def pattern(seed: bytes, length: int) -> bytes:
    """The deterministic payload the Rust harness also generates."""
    if not seed:
        return bytes(length)
    return (seed * (length // len(seed) + 1))[:length]


@dataclass
class Started:
    """A harness process the test started, plus its captured output file."""

    proc: subprocess.Popen[bytes]
    output: pathlib.Path
    _handle: Any = field(repr=False)

    def lines(self) -> list[dict[str, Any]]:
        try:
            text = self.output.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows

    def wait_for(self, event: str, timeout: float = 60.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for row in self.lines():
                if row.get("event") == event:
                    return row
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        detail = self.output.read_text(encoding="utf-8", errors="replace")[-2000:]
        raise AssertionError(
            f"the harness process never reported {event!r}; exit={self.proc.poll()}; output:\n{detail}"
        )

    def finish(self, timeout: float = 60.0) -> int:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise AssertionError("the harness process did not finish in time")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        try:
            self._handle.close()
        except OSError:
            pass

    def tail(self) -> str:
        return self.output.read_text(encoding="utf-8", errors="replace")[-2000:]


class Lab:
    """Starts Rust harness nodes and cleans them up after the test."""

    def __init__(self, directory: pathlib.Path) -> None:
        self.directory = directory
        self.started: list[Started] = []

    def start(self, binary: str, *arguments: str) -> Started:
        path = HARNESS_DIR / binary
        output = self.directory / f"{binary}-{uuid.uuid4().hex[:6]}.out"
        handle = open(output, "wb")
        environment = dict(os.environ)
        process = subprocess.Popen(
            [str(path), *arguments],
            stdout=handle,
            stderr=subprocess.STDOUT,
            env=environment,
        )
        started = Started(proc=process, output=output, _handle=handle)
        self.started.append(started)
        return started

    def close(self) -> None:
        for started in self.started:
            started.stop()
        self.started.clear()


@pytest.fixture
def lab(tmp_path: pathlib.Path) -> Lab:
    helper = Lab(tmp_path)
    try:
        yield helper
    finally:
        helper.close()


@pytest.fixture
def token() -> str:
    if not LAB_TOKEN:
        pytest.skip("needs the network lab")
    return LAB_TOKEN
