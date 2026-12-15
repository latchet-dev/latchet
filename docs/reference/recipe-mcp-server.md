<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: publish an MCP server inside the network

Stdio MCP servers cannot cross a machine boundary: they speak on the standard
input and output of one process. To let another node use an MCP server, run the
same tools behind an HTTP transport and publish that port inside the network.
The network then carries the HTTP, and the policy decides which nodes may use
the tools.

## 1. Choose the transport

- `streamable-http`: POST JSON-RPC to `/mcp`, one endpoint, easiest to publish.
- `sse`: older clients; publish the same way.

Keep the MCP server bound to `127.0.0.1`. It is the network, not a public
endpoint, that makes it reachable.

## 2. Add the node

Install the SDK (`pip install latchet` for Python or `npm install latchet` for
Node.js; see [Installing an SDK](install-sdk.md)). Create a join key under
**Join keys** in the panel (`https://app.latchet.dev`), pass it as
`LATCHET_JOIN`, and add `latchet-state/` to `.gitignore`.

Python, with the official `mcp` package:

```python
from mcp.server.fastmcp import FastMCP
from latchet import sync

mcp = FastMCP("db-tools", host="127.0.0.1", port=8080)

@mcp.tool()
def schema(table: str) -> str:
    """Return the columns of one table."""
    return "id integer, name text"

node = sync.up(name="db-tools", state_dir="./latchet-state")
handle = node.expose(8080, "127.0.0.1:8080")   # tcp:8080 inside the network
mcp.run(transport="streamable-http")
```

`mcp.run()` blocks, so join and `expose()` first, as shown.

Node.js:

```js
import { up } from 'latchet'
const node = await up({ name: 'db-tools', stateDir: './latchet-state' })
const exposed = await node.expose(8080, '127.0.0.1:8080')   // keep it while serving
// start the MCP HTTP server on 127.0.0.1:8080 here
```

## 3. Publish only the tools needed

Publish only the tools the calling node needs, and follow
[Guardrails](guardrails.md) (never expose administrative actions through a
tool wrapper).

## 4. Prove it from a client node

Approve a policy rule under **Access** in the panel allowing the client node to
reach `db-tools` on `tcp:8080`. Then on the client node (see
[Recipe: reach an in-network MCP server from an MCP client](recipe-mcp-client.md)):

```sh
latchet forward add 18080 db-tools:8080
# then point the MCP client at http://127.0.0.1:18080/mcp
latchet doctor --json --connect db-tools:8080
```

`latchet events --json` on the server node shows the access with its result.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| the client gets a connection reset | the MCP server binds only stdio | add the HTTP transport and publish that port |
| `port_not_published` | the MCP HTTP server bound another port than the exposed one | expose the port the transport uses |
| `policy_denied` | no rule for client → server on `tcp:8080` | ask for a rule; do not publish a second copy elsewhere |
