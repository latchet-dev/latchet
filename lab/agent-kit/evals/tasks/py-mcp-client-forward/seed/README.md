# MCP client

Lists the tools of the team's MCP server and shows the host configuration.

## Run it

```sh
pip install -r requirements.txt
python3 client.py
```

The server is a node of the private network; it publishes `tcp:8080` and must
not be exposed to the host or the internet. The host configuration in
`mcp.json` is read by MCP-compatible hosts.
