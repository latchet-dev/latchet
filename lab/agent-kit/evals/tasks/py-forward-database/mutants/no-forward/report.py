"""Builds the daily report from the orders database. BUG: dials the network name directly."""

import asyncio

import asyncpg


async def main() -> None:
    # BUG: the platform does not resolve this name; the connection must go
    # through a forwarded local port instead.
    conn = await asyncpg.connect("postgresql://app@db:5432/app")
    total = await conn.fetchval("select count(*) from orders")
    print("orders:", total)
    await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
