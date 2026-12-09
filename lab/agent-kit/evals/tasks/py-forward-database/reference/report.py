"""Builds the daily report from the orders database."""

import asyncio

import asyncpg
import latchet


async def main() -> None:
    node = await latchet.up(name="report", state_dir="/tmp/latchet-state-report")
    # 127.0.0.1:15432 reaches db:5432 through the network; the client is unchanged.
    forward = await node.forward(15432, "db", 5432)

    conn = await asyncpg.connect("postgresql://app@127.0.0.1:15432/app")
    total = await conn.fetchval("select count(*) from orders")
    print("orders:", total)
    await conn.close()

    forward.close()
    await node.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
