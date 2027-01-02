# Quick start

Join two Python processes to your network and reach an HTTP service from one
to the other. You need Python 3.9 or newer and an email address.

## 1. Open your network

1. Open <https://app.latchet.dev> and sign in with your email address.
2. Open the network the panel created for you. Nodes in it cannot reach each
   other until a rule allows it.

## 2. Connect two nodes

The empty network shows **Connect two nodes**. It makes a join key for each
process and one rule that lets the first reach the second on one port.

1. Select **An agent to an internal service**.
2. Set **Connects from** to `client`, **Connects to** to `web` and **Port** to
   `8000`, then select **Get the commands**.
3. Select **Python** in both steps. The line `export LATCHET_JOIN="..."` holds
   the key. The panel shows each key once.

In each of two terminals, paste one key (the text between the quotes) when
prompted: the key for `web` in the first, the key for `client` in the second.
It stays out of files and shell history.

```sh
read -rs LATCHET_JOIN && export LATCHET_JOIN
```

## 3. Install the SDK

```sh
pip install latchet
```

## 4. Serve a service

`server.py` starts an HTTP server on `127.0.0.1:8080` and publishes it on the
network as port 8000 of the node `web`.

```python
import asyncio, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import latchet

class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello\n")

threading.Thread(target=HTTPServer(("127.0.0.1", 8080), Hello).serve_forever, daemon=True).start()

async def main():
    node = await latchet.up(name="web", state_dir="./web-state")  # reads LATCHET_JOIN
    handle = await node.expose(8000, "127.0.0.1:8080")
    print("web is up", flush=True)
    await asyncio.sleep(3600)

try:
    asyncio.run(main())
except KeyboardInterrupt:
    pass
```

The directory `./web-state` keeps the node's key and name. Keep it out of
version control. A single-use key works once, so run `server.py` from the same
folder every time. The node then reconnects from this directory.

Run it in the first terminal:

```sh
python server.py
```

```text
web is up
```

## 5. Reach it from another process

`client.py` joins as `client` and requests `web:8000`.

```python
import asyncio
import latchet

async def main():
    node = await latchet.up(name="client", state_dir="./client-state")  # reads LATCHET_JOIN
    conn = await node.dial("web", 8000)
    await conn.write(b"GET / HTTP/1.0\r\n\r\n")
    print((await conn.read(200)).decode().splitlines()[0])
    await conn.close()
    await node.shutdown()

asyncio.run(main())
```

Run it in the second terminal, with the second key in `LATCHET_JOIN`, and from
the same folder every time:

```sh
python client.py
```

```text
HTTP/1.0 200 OK
```

The first terminal logs the request. Stop `server.py` with Ctrl+C. The next
time you start it, the node comes back as `web`.

The SDK calls are in the [Python reference](reference/api-python.md). Other
languages are in [Installing an SDK](reference/install-sdk.md). To put real
hosts on the network, see [Install a Latchet node](operator/install.md).

## Next steps

- Connect real Linux, macOS, or Windows hosts with
  [Install a Latchet node](operator/install.md) (including uninstall commands).
- Allow more access with [policy rules](reference/policy-guide.md) as you add
  hosts.
- For connection problems, see [Troubleshooting](troubleshooting.md) or run
  `latchet doctor --report`.
