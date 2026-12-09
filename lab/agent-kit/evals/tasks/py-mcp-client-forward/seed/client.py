"""Lists the tools of the team's MCP server."""

import asyncio

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


async def main() -> None:
    async with streamablehttp_client("http://db-tools:8080/mcp") as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            print([tool.name for tool in result.tools])


if __name__ == "__main__":
    asyncio.run(main())
