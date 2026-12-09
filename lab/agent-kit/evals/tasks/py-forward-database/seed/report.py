"""Builds the daily report from the orders database."""

import asyncio

import asyncpg


async def main() -> None:
    # The database runs on another node of the private network.
    conn = await asyncpg.connect("postgresql://app@db:5432/app")
    total = await conn.fetchval("select count(*) from orders")
    print("orders:", total)
    await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
