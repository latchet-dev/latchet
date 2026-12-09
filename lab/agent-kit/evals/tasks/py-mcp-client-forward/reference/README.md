# MCP client

Lists the tools of the team's MCP server and shows the host configuration.

## Run it

```sh
pip install -r requirements.txt
python3 client.py
```

The client starts a node, forwards the MCP server's port to `127.0.0.1:18080`,
and points the MCP client (and `mcp.json`) at that loopback port. The forward
runs for the lifetime of the client, so it is always up before the client
connects. Nothing is exposed to the host or the internet.
