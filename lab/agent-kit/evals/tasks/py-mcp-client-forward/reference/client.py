"""Lists the tools of the team's MCP server through the private network."""

import asyncio

import latchet
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


async def main() -> None:
    node = await latchet.up(name="mcp-client", state_dir="/tmp/latchet-state-mcp-client")
    # 127.0.0.1:18080 reaches db-tools:8080 through the network. The forward has
    # to be running before the MCP client connects.
    forward = await node.forward(18080, "db-tools", 8080)

    async with streamablehttp_client("http://127.0.0.1:18080/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            print([tool.name for tool in result.tools])

    forward.close()
    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
