# latchet

Python SDK for Latchet. Import `latchet` and join a private, end-to-end
encrypted network without a virtual network device, root privileges, or open
public ports.

Documentation: [docs.latchet.dev](https://docs.latchet.dev)

## Install

```sh
pip install latchet
```

Requires Python 3.9 or newer. Prebuilt `abi3` wheels cover Linux with glibc 2.31
or newer (`x86_64`, `aarch64`, `riscv64`), Linux with musl 1.2 or newer
(`x86_64`, `aarch64`), macOS (`x86_64`, `arm64`), and Windows (`x64`, `arm64`);
other platforms build from the source package.

## Quick start

```python
import asyncio
import latchet


async def main() -> None:
    # Reads the join key from LATCHET_JOIN. Pass state_dir to keep the node
    # identity across restarts, or ephemeral=True for short-lived processes.
    node = await latchet.up(name="api", state_dir="./latchet-state")

    # Publish a port. Nothing else on this host is reachable from the network.
    listener = await node.listen(8000)

    # Dial a port published by another node (allowed only if policy permits it).
    conn = await node.dial("db", 5432)
    await conn.write(b"ping")
    await conn.close()

    await listener.close()
    await node.shutdown()


asyncio.run(main())
```

## Sync, ASGI, and httpx

- `latchet.sync` exposes blocking wrappers for scripts that do not run an
  `asyncio` loop.
- `latchet.PeerMiddleware` attaches the authenticated peer identity to ASGI
  requests. Run uvicorn with `--no-proxy-headers`, or a caller sending
  `X-Forwarded-For` shows up as unknown.
- `await latchet.httpx_client(node)` returns an `httpx.AsyncClient` that reaches
  peers over Latchet. It needs `pip install "httpx[socks]"`.

## Local services and routing

- `await node.expose(80, "127.0.0.1:8000")` publishes a local TCP service.
- `await node.forward(15432, "db", 5432)` maps a remote service to localhost.
- `await node.dial_via("connector", "10.20.0.5", 5432)` reaches an approved
  routed target through a router node.

## License

Apache-2.0. See [LICENSE-APACHE](https://github.com/latchet-dev/latchet/blob/main/LICENSE-APACHE).
