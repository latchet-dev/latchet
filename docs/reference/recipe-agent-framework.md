<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: agent frameworks behind the loopback proxy

This page connects an agent framework (an OpenAI-compatible client, LangChain,
LlamaIndex, the Vercel AI SDK, or a retrieval tool) to HTTP endpoints in the
private network. Most frameworks accept only a base URL or an HTTP client, so
use the node's loopback proxy or a forwarded local port.

Two shapes:

| Shape | Best for | Target the framework sees |
|---|---|---|
| `proxy()` | clients that accept an HTTP proxy, and off-network targets reached through a route | the in-network name, e.g. `http://llm.latchet.internal:8080` |
| `forward()` | clients that take only a base URL, or libraries that cannot be configured with a proxy | `http://127.0.0.1:<local port>` |

The proxy is a loopback HTTP CONNECT and SOCKS5 listener. Use SOCKS5 for
plain HTTP targets and HTTP CONNECT for HTTPS targets. It refuses targets that
are neither network members nor covered by a route.

## Python: OpenAI SDK and anything built on it

LangChain, LlamaIndex, CrewAI and most tool-calling frameworks build on the
`openai` package, so configuring that package is enough. A SOCKS5 proxy in `httpx` needs an extra package:

```sh
pip install "httpx[socks]"
```

```python
import asyncio

import httpx
import latchet
from openai import AsyncOpenAI

async def main() -> None:
    node = await latchet.up(name="agent", state_dir="./latchet-state")
    socks = await node.socks5_proxy()          # plain http:// target

    # The framework's own HTTP client, routed through the node's proxy.
    http_client = httpx.AsyncClient(proxy=socks, timeout=60)
    client = AsyncOpenAI(base_url="http://llm.latchet.internal:8080/v1",
                         api_key="in-network",    # the endpoint's own key, if any
                         http_client=http_client)

    reply = await client.chat.completions.create(
        model="local",
        messages=[{"role": "user", "content": "hello"}],
    )
    print(reply.choices[0].message.content)

    await http_client.aclose()
    await node.shutdown()

asyncio.run(main())
```

LangChain takes the same objects:

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(base_url="http://llm.latchet.internal:8080/v1",
                 api_key="in-network",
                 http_client=httpx.Client(proxy=socks, timeout=60),   # invoke()
                 http_async_client=http_client)                      # ainvoke()
```

Set `HTTPS_PROXY` only on a child process you launch for this purpose; the URL
holds a token.

## Node.js: the Vercel AI SDK and fetch

`@ai-sdk/openai` and plain `fetch` take a base URL. With `forward` the
framework needs no proxy support at all:

```js
import { up } from 'latchet'
import { createOpenAI } from '@ai-sdk/openai'

const node = await up({ name: 'agent', stateDir: './latchet-state' })
// 127.0.0.1:18080 reaches llm:8080 inside the network; keep `forwarded` while it is used.
const forwarded = await node.forward(18080, 'llm', 8080)

const openai = createOpenAI({
  baseURL: 'http://127.0.0.1:18080/v1',
  apiKey: 'in-network',
})
```

A client that needs the proxy (for example, to reach multiple services or an
off-network route by name) can pass a per-request `undici` `ProxyAgent` to
`undici`'s own `fetch`. Import both `fetch` and `ProxyAgent` from your own
`undici` dependency rather than calling `setGlobalDispatcher`, so global
`fetch` keeps reaching public APIs unchanged. The proxy carries up to 1,024
tunnels at once:

```js
import { up } from 'latchet'
import { createOpenAI } from '@ai-sdk/openai'
import { ProxyAgent, fetch as undiciFetch } from 'undici'

const node = await up({ name: 'agent', stateDir: './latchet-state' })
const proxyUrl = await node.proxy()

// proxyTunnel: the proxy takes CONNECT, not a forwarded plain request.
// connections: a pool this size is plenty for one agent.
const dispatcher = new ProxyAgent({
  uri: proxyUrl,
  proxyTunnel: true,
  connections: 16,
})
const nodeFetch = (url, init) => undiciFetch(url, { ...init, dispatcher })

const openai = createOpenAI({
  baseURL: 'http://llm.latchet.internal:8080/v1',
  apiKey: 'in-network',
  fetch: nodeFetch,
})

// Or call an in-network or routed endpoint directly:
const res = await nodeFetch('http://llm.latchet.internal:8080/v1/models')

await dispatcher.close()
await node.shutdown()
```

For SOCKS5-aware libraries, `await node.socks5Proxy()` returns the SOCKS5 URL
on the same loopback listener as `node.proxy()`.

## Rust

```rust
let node = latchet::Node::builder().join_from_env().state_dir("./latchet-state").build().await?;
let forward = node.forward("127.0.0.1:18080", "llm", 8080).await?;
let base = format!("http://{}", forward.local_addr());
```

## Targets outside the network: let the proxy use the route

When the model endpoint is inside a customer's network and reached through a
connector node, write the route in the policy, have a person
approve it under **Access**, and keep
the framework pointed at the endpoint's host name:

```python
node = await latchet.up(name="agent", state_dir="./latchet-state")
# The route "llm-api" admits tag:agent to *.corp.internal through connector1.
socks = await node.socks5_proxy()
# The framework's base URL is the customer-internal name:
#   http://llm.corp.internal:8080/v1
```

The proxy matches `llm.corp.internal` against the node's routes and dials it
through the named router.

## Guardrails

- The proxy URL and the forwarded port are loopback-only. Do not bind them
  anywhere else, and do not put the proxy URL in a shared configuration file.
- The proxy URL carries a random token: treat it as a credential and keep it out
  of logs, commits, and services outside the machine.
- Do not set `HTTP_PROXY`/`HTTPS_PROXY` globally for the host or the container
  to "make the framework work": it reroutes everything the process does, including
  calls that should not go through the network. Pass a client or a proxy into the
  framework instead.
- Do not add a direct `http://<public address>` fallback when the in-network call
  fails. A failure is a policy, route or publication problem; report it.
- Add a public ingress only when the service is meant to be reachable from
  outside the network, not to get a framework working.

## Policy

Add one rule for the caller and the endpoint port, and a deny test:

```json
{
  "rules": [
    {"src": ["tag:agent"], "dst": ["node:llm"], "ports": ["tcp:8080"]}
  ],
  "tests": [
    {"src": "node:agent", "dst": "node:llm", "port": "tcp:8080", "expect": "allow"},
    {"src": "node:agent", "dst": "node:llm", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Submit the draft as a proposal under **Access** in the panel
(https://app.latchet.dev) or through the API so a person can approve it. For
an off-network endpoint, the access is a route instead of a rule; see
[Recipe: deploy a router node](recipe-router.md).

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `connect error` from the framework | the framework did not receive the proxy or the forward stopped | pass the proxy object or keep the forward handle alive for the client's lifetime |
| a 403, `policy_denied` or `not_found` | no rule for caller → endpoint on the port | add a rule for the caller and port; a person approves it |
| `not_found` or a refused request through the proxy | the target is neither a member nor covered by a route | use a member name, or ask for a route; do not point the framework at the host network |
| TLS errors on a plain in-network endpoint | the client forces `https://` | the endpoint is plain HTTP inside the network; use `http://` |
| proxy 407 | the proxy token was dropped from the URL | pass the URL exactly as the SDK printed it |
| the endpoint's own API key leaked into a log | the framework logs the request | configure the framework's redaction; the key is the endpoint's, not the network's |
