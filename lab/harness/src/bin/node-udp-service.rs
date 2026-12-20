//! Exercise service-name UDP sends on one runtime thread.
//! Run from lab/scenarios/sdk-services.sh with LATCHET_JOIN set.

use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), latchet::Error> {
    let node = latchet::Node::builder()
        .join_from_env()
        .ephemeral()
        .name("oneshot")
        .build()
        .await?;
    let socket = node.dial_udp("echo", 9000).await?;
    socket.send(b"one-shot")?;
    socket.close();
    assert!(socket.recv().await.is_none());
    // Leave the node running while the receiver records the packet.
    tokio::time::sleep(Duration::from_secs(1)).await;

    node.shutdown().await
}
