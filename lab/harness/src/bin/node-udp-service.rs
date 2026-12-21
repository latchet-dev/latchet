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
    let burst = node.dial_udp("echo", 9000).await?;
    let before = node.stats().udp_send_dropped;
    for _ in 0..65 {
        burst.send(b"x")?;
    }
    let sent = node.stats().udp_send_dropped - before;
    let before = node.stats().udp_receive_dropped;
    // A slow consumer leaves replies queued while the echo service keeps up.
    for _ in 0..96 {
        burst.send(b"x")?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Replies can still be in flight when the last send completes.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while node.stats().udp_receive_dropped == before && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let received = node.stats().udp_receive_dropped - before;

    let socket = node.dial_udp("echo", 9000).await?;
    socket.send(b"one-shot")?;
    socket.close();
    assert!(socket.recv().await.is_none());
    // Leave the node running while the receiver records the packet.
    tokio::time::sleep(Duration::from_secs(1)).await;

    burst.close();
    println!("UDP drops: send={sent} receive={received}");
    assert!(sent > 0 && received > 0);
    node.shutdown().await
}
