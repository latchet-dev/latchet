<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: reach an in-network MCP server from an MCP client

The client is the process that speaks MCP, and the node carries the connection.
Two shapes work: forward the port, or use the loopback proxy. Both keep the
server's port off the host network.

## Forward the port, then point the client at loopback

Install both packages with `pip install latchet "mcp>=2"`.

```python
import asyncio
import latchet
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

async def main() -> None:
    node = await latchet.up(name="mcp-client", state_dir="./latchet-state")
    # 127.0.0.1:18080 reaches db-tools:8080 through the network while `forward` lives.
    forward = await node.forward(18080, "db-tools", 8080)

    async with streamable_http_client("http://127.0.0.1:18080/mcp") as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            print([tool.name for tool in result.tools])

    forward.close()
    await node.shutdown()

asyncio.run(main())
```

For a client you cannot change, `latchet forward add 18080 db-tools:8080` does
the same from the CLI.

## Use the proxy instead

If the client supports proxies, use HTTP CONNECT for `https://` targets and
SOCKS5 for plain `http://` targets. A plain HTTP MCP endpoint needs the SOCKS5
URL. If you use `latchet proxy --json`, capture its output in your wrapper
rather than printing it.

Pass the URL through the client's proxy configuration, then initialize a
session and list tools. The URL is a credential: keep it out of logs, shell
arguments and committed configuration.

## Configuration for MCP hosts

MCP hosts keep their server list in a JSON file (Claude Desktop and most
compatible hosts read the same `mcpServers` shape). The server is inside the
private network, so the host cannot reach it directly. Forward the MCP server's
port and give the host a loopback URL:

```json
{
  "mcpServers": {
    "db-tools": {
      "url": "http://127.0.0.1:18080/mcp"
    }
  }
}
```

The forward has to run before the host. Two ways to guarantee that:

- start the node as part of the host's start-up (a wrapper script that runs
  `latchet up`, then `latchet forward add 18080 db-tools:8080`, then the host), or
- run the forwarding node as a separate supervised process and document that the
  host needs it.

A forward made with the SDK lives as long as its process. One made with
`latchet forward add` is saved and comes back when the daemon starts.

For a host that starts stdio servers itself, do not wrap the remote MCP server in
a local command. Publish the server's HTTP transport and forward it; a stdio
server has no network transport to carry.

## When the MCP server is off-network

If the server runs in a customer network behind a connector node, use a routed
forward with the CLI daemon so the MCP host still connects to
`http://127.0.0.1:18080/mcp`:

```sh
latchet forward add 18080 --via connector1 tools.corp.internal:8080
```

For an MCP client that supports a proxy in Python, use `await node.socks5_proxy()`
and point the client at `http://tools.corp.internal:8080/mcp` (the SDK's
`node.forward()` resolves network members only, whereas the loopback proxy
matches routes automatically). The route must be approved under **Access** in
the panel (https://app.latchet.dev), and the host name must resolve on the
connector.

## Guardrails

- Do not publish the MCP server on a public port or add a public ingress so a
  hosted MCP client can reach it. A hosted client that cannot run a node needs a
  different deployment, and that is the human's decision.
- The forward listens on loopback only. Do not bind it to `0.0.0.0`.
- Keep the join key out of the host's JSON configuration; the node reads
  `LATCHET_JOIN` from its own environment.
- The host configuration is a local file: do not commit it if it contains a
  node-specific port or path, and never put a token in it.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `policy_denied` or `not_found` | the policy does not allow client → server on the port | ask for a rule; do not move the client out of the network |
| `421 Invalid Host header` through the proxy | an MCP server bound to `127.0.0.1` accepts only loopback host names | forward the port and use `127.0.0.1:<forward port>` |
| the client cannot resolve `db-tools` | names resolve only inside the node, not through the forward | use `127.0.0.1:<forward port>` in the client URL |
| the server sees no caller identity | the MCP transport does not carry it | put the peer identity in the server's own tool results if it matters, from `node.whois()` |
