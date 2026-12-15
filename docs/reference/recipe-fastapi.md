<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a FastAPI or ASGI service on the network

Goal: an existing ASGI service keeps listening on loopback, and one node publishes
it inside the network. Nothing is bound to a public interface, so the service is
reachable only through the network.

## 1. Install the SDK

```sh
pip install latchet
```

Python 3.9 or newer is required; see [Installing an SDK](install-sdk.md) for
offline archives or building from source. The join key is **not** part of the
project: the SDK reads `LATCHET_JOIN` from the environment.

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

    def whois(self, address):
        return self.node.whois(address)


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

## 3. Run it

Create a join key under **Join keys** in the panel (`https://app.latchet.dev`),
inject it into the service process as `LATCHET_JOIN`, and start uvicorn from the
project root:

```sh
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Run one worker per node. For several workers, give each its own node name.

## 4. Prove it without a browser

From a peer node that policy (approved under **Access** in the panel) allows to
reach `api:8000`:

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
| `policy_denied` on the peer | the policy does not allow peer → this node on `tcp:8000` | ask for a rule, do not bind wider |
| `port_not_published` | `expose` was not reached, or its handle was dropped | keep the handle alive for the whole lifespan |
| the service is reachable from the host's LAN | uvicorn was started with `--host 0.0.0.0` | bind `127.0.0.1` |
| two nodes appear with the same name | a reloader or a second worker joined | one node per process, no reloader |
