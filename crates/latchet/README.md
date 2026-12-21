# latchet

Rust SDK for Latchet. Add the crate and your process joins a private,
end-to-end encrypted network without a virtual network device, root privileges,
or open public ports.

Documentation: [docs.latchet.dev](https://docs.latchet.dev)

## Quick start

```sh
cargo add latchet
cargo add tokio --features macros,rt-multi-thread,io-util
```

This program joins as `api`, publishes port 8000 and sends `ping` to port 5432
of the node `db`:

```rust,no_run
use latchet::Node;
use tokio::io::AsyncWriteExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Reads the join key from LATCHET_JOIN. Use .state_dir(...) for a persistent
    // node identity or .ephemeral() for short-lived processes.
    let node = Node::builder()
        .join_from_env()
        .name("api")
        .ephemeral()
        .build()
        .await?;

    // Publish a port. Nothing else on this host is reachable from the network.
    let listener = node.listen(8000).await?;

    // Dial a port published by another node (allowed only if policy permits it).
    let mut stream = node.dial("db", 5432).await?;
    stream.write_all(b"ping").await?;
    stream.shutdown().await?;
    println!("sent ping to db:5432");

    drop(listener);
    node.shutdown().await?;
    Ok(())
}
```

## Capabilities

- End-to-end encrypted QUIC streams and datagrams (`listen`, `dial`, `bind_udp`, `dial_udp`).
- Default-deny policy enforced on every connection and routed target (`dial_via`, `dial_udp_via`).
- Local TCP forwarding (`expose`, `forward`) and peer identity lookup (`whois`).
- Scoped join-key delegation (`mint_join_token`) for child processes and sandboxes.

## License

Apache-2.0. See [LICENSE-APACHE](https://github.com/latchet-dev/latchet/blob/main/LICENSE-APACHE).
