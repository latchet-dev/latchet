<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: call an OpenAI-compatible endpoint through the network

The model endpoint runs on another node, usually published on `tcp:8000` or
`tcp:8080`. Pick the shape the client supports: a forwarded local port or the
loopback proxy.

## Forward a local port (works for every HTTP client)

```python
import asyncio
import latchet
from openai import AsyncOpenAI

async def main() -> None:
    node = await latchet.up(name="app", state_dir="./latchet-state")
    # 127.0.0.1:18080 reaches llm:8080 inside the network while `forward` lives.
    forward = await node.forward(18080, "llm", 8080)

    client = AsyncOpenAI(base_url="http://127.0.0.1:18080/v1", api_key="local")
    reply = await client.chat.completions.create(
        model="local",
        messages=[{"role": "user", "content": "hello"}],
    )
    print(reply.choices[0].message.content)

    forward.close()
    await node.shutdown()

asyncio.run(main())
```

Synchronous code uses `latchet.sync.up()` and `sync_node.forward(...)` with a
blocking `OpenAI(base_url="http://127.0.0.1:18080/v1", api_key="local")`.

The forward listens on `127.0.0.1` only, so only local processes can use it. For multi-framework setups
and off-network routed targets, see
[Recipe: agent frameworks behind the loopback proxy](recipe-agent-framework.md).

## Use the loopback proxy (works for clients that take a proxy URL)

Use `node.socks5_proxy()` for plain `http://` targets and `node.proxy()` (HTTP
CONNECT) for `https://` targets. A SOCKS5 proxy in `httpx` needs an extra package:

```sh
pip install "httpx[socks]"
```

```python
import asyncio
import httpx
import latchet

async def main() -> None:
    node = await latchet.up(name="app", state_dir="./latchet-state")
    socks = await node.socks5_proxy()               # SOCKS5 URL for plain http://

    # Plain HTTP endpoint inside a private network: the SOCKS5 proxy.
    async with httpx.AsyncClient(proxy=socks) as client:
        reply = await client.post("http://llm:8080/v1/chat/completions", json={"model": "local", "messages": [{"role": "user", "content": "hello"}]})
        print(reply.status_code)

    await node.shutdown()

asyncio.run(main())
```

With the OpenAI SDK, pass the same proxy to its HTTP client:

```python
import httpx
from openai import AsyncOpenAI

http_client = httpx.AsyncClient(proxy=socks)
client = AsyncOpenAI(base_url="http://llm:8080/v1", api_key="local",
                     http_client=http_client)
```

The proxy URL contains a random token. Treat it as a credential: do not log it,
and do not pass it to a process that should not use the network.

## Rust and Node.js

Rust: `node.forward("127.0.0.1:18080", "llm", 8080)` then point the client at
`http://127.0.0.1:18080/v1`. Node.js: `node.forward(18080, 'llm', 8080)`, same
base URL. For clients with a proxy setting, `node.proxy()` returns the HTTP
CONNECT URL; the Node.js SDK does not print the SOCKS5 form, so prefer
`forward()` there.

## Policy

The client node needs a rule for client → llm on the endpoint port. Put it in the
draft with a deny test for a port the endpoint does not serve:

```json
{
  "rules": [
    {"src": ["node:app"], "dst": ["node:llm"], "ports": ["tcp:8080"]}
  ],
  "tests": [
    {"src": "node:app", "dst": "node:llm", "port": "tcp:8080", "expect": "allow"},
    {"src": "node:app", "dst": "node:llm", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Submit the draft as a proposal under **Access** in the panel
(https://app.latchet.dev) or through the API so a person can approve it.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `connect error` to `127.0.0.1:18080` | the forward was dropped, or the node shut down | keep the handle alive for the client's lifetime |
| `policy_denied` or `not_found` | the policy does not allow app → llm on the port | ask for a rule |
| TLS errors | the client insists on `https://` for a plain in-network endpoint | the endpoint is plain HTTP inside the network; do not terminate TLS in Latchet |
| proxy 407 / auth error | the proxy token was dropped from the URL | pass the URL exactly as the SDK printed it |
