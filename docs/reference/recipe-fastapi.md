<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a FastAPI or ASGI service on the network

Goal: an ASGI service keeps listening on loopback, and one node publishes it
inside the network. Nothing is bound to a public interface.

## 1. Install the SDK

```sh
pip install latchet
```

Python 3.9 or newer is required; see [Installing an SDK](install-sdk.md) for
offline archives or building from source. The join key stays out of the project:
the SDK reads it from `LATCHET_JOIN` in the environment.

## 2. Start the node with the application

```python
# app/main.py
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
import latchet
from latchet.asgi import PeerMiddleware

class NodeHolder:
    """Stands in for the node until the lifespan has joined the network."""

    node = None

    def whois(self, address, local=None):
        return self.node.whois(address, local)


holder = NodeHolder()


@asynccontextmanager
async def lifespan(app: FastAPI):
    holder.node = await latchet.up(name="api", state_dir="./latchet-state")            # reads LATCHET_JOIN
    handle = await holder.node.expose(8000, "127.0.0.1:8000")  # publish tcp:8000
    try:
        yield
    finally:
        handle.close()
        await holder.node.shutdown()


app = FastAPI(lifespan=lifespan)

@app.get("/")
async def index(request: Request):
    peer = request.state.latchet_peer    # {"name": ...} or None
    return {"ok": True, "caller": (peer or {}).get("name")}

app = PeerMiddleware(app, holder)       # puts the caller in scope["state"]
```

The middleware is built before the lifespan runs, so it goes through a small
holder that returns the node once it exists. Skip the middleware entirely when
the service does not need the caller's identity. Add `latchet-state/` to
`.gitignore` so the node key is never committed.

Keep uvicorn bound to `127.0.0.1:8000` (not `0.0.0.0`) and omit `--reload` in
production so the reloader does not create a second node.

Keep `--no-proxy-headers` in the command. Every request from the network reaches
uvicorn from `127.0.0.1`, which it trusts by default, so a peer sending
`X-Forwarded-For` would replace the address the caller is identified by. A
caller of `None` means unknown: never treat it as local or trusted.

## 3. Run it

Create a join key under **Join keys** in the panel (https://app.latchet.dev),
set it as `LATCHET_JOIN` for the service process, and start uvicorn from the
project root:

```sh
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Run this example with one worker. For multiple workers, give each its own
state directory and node name.

## 4. Prove it without a browser

From a peer node that the policy allows to reach `api:8000` (approve the rule
under **Access** in the panel):

```sh
latchet doctor --json --connect api:8000     # real dial through the network
```

Send an HTTP request from the peer and check the response. Confirm the
ASGI listener uses only `127.0.0.1:8000`.

A peer reaches the service by dialling `api:8000`, by forwarding a local port, or
through the loopback proxy with `http://api.<suffix>:8000/`.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `policy_denied` or `not_found` on the peer | the policy does not allow peer → this node on `tcp:8000` | ask for a rule, do not bind wider |
| `port_not_published` | `expose` was not reached, or its handle was dropped | keep the handle alive for the whole lifespan |
| the service is reachable from the host's LAN | uvicorn was started with `--host 0.0.0.0` | bind `127.0.0.1` |
| `already_running` | another worker holds the state directory | stop that worker or choose a different directory |
