//! Logging out a saved membership behind an outbound proxy.
//!
//! Alone in this file: it sets the proxy variable of the whole process.

use latchet_core::control::logout_saved;
use latchet_core::state::{save, NodeState, StateLocation};
use latchet_proto::identity::NodeId;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[tokio::test]
async fn logging_out_a_saved_node_goes_through_the_proxy() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("a proxy");
    let address = proxy.local_addr().expect("the proxy address");
    std::env::set_var("LATCHET_PROXY", format!("http://{address}"));
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");

    let dir = std::env::temp_dir().join(format!("latchet-logout-proxy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a state directory");
    let location = StateLocation::directory(dir.clone());
    let server_key = NodeId::from_bytes([0x11; 32]).to_hex();
    let node = NodeId::from_bytes([0x22; 32]).to_hex();
    // Only the proxy can resolve the name, as behind a corporate proxy.
    let state: NodeState = serde_json::from_value(serde_json::json!({
        "version": 1,
        "node_id": node,
        "name": "laptop",
        "control": "control.invalid:443",
        "server_key": server_key,
        "network": { "id": "AAAAAAAAAAAAAAAAAAAAAA", "suffix": "a.latchet" },
    }))
    .expect("a state");
    save(&location, &state).expect("saved");

    let logout = tokio::spawn(async move { logout_saved(&location).await });
    let (mut stream, _) = tokio::time::timeout(std::time::Duration::from_secs(10), proxy.accept())
        .await
        .expect("the logout reaches the proxy")
        .expect("accepted");
    let mut request = [0; 64];
    let len = stream.read(&mut request).await.expect("a request");
    assert!(request[..len].starts_with(b"CONNECT control.invalid:443 "));
    logout.abort();
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
