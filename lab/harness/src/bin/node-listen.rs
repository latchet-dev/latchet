//! Echo server for the lab scenarios.
//!
//! Joins the network from LATCHET_JOIN, publishes one TCP port and echoes every
//! byte it receives back to the sender, printing one JSON line per step so a
//! scenario can wait for "listening" and later read the byte count.
//!
//! Options: --port (required), --name, --pattern, --count, --state-dir.
//! With --sink the node only reads and discards what it receives, so the
//! sender gets nothing back but acknowledgements.
//! With no --state-dir the node is ephemeral and writes nothing to disk.

use std::process::ExitCode;

use latchet_lab_harness::{emit, fail, misuse, peer_json, up, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

const OPTIONS: &[&str] = &[
    "port",
    "name",
    "count",
    "linger-ms",
    "withdraw-linger-ms",
    "state-dir",
];
/// Default delay between the last echoed byte and the shutdown.
///
/// The dialling side is a separate process, so the node must stay up long enough
/// for it to finish reading; closing the QUIC connection drops whatever is still
/// in flight.
const DEFAULT_LINGER_MS: u64 = 3000;

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &["control-events", "sink"]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let count = match args.number("count", u64::MAX) {
        Ok(count) => count,
        Err(message) => return misuse(&message),
    };
    let linger = match args.number("linger-ms", DEFAULT_LINGER_MS) {
        Ok(millis) => std::time::Duration::from_millis(millis),
        Err(message) => return misuse(&message),
    };
    // With a non-zero withdraw-linger the listener is closed (the port stops
    // being published) after the connections were served, the node stays up for
    // that long so the dialling side can read the reply, and only then does the
    // node shut down. This is the "close the listener right after the reply"
    // shape that must not cut data in flight.
    let withdraw_linger = match args.number("withdraw-linger-ms", 0) {
        Ok(millis) => std::time::Duration::from_millis(millis),
        Err(message) => return misuse(&message),
    };
    let sink = args.has("sink");
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };

    let node = match up(&args, name.as_deref()).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    if args.has("control-events") {
        let mut events = node.events();
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    latchet::NodeEvent::Control(latchet::ConnectionState::Failed(error)) => {
                        emit(json!({"event": "control_failed", "code": error.code.as_str()}));
                    }
                    latchet::NodeEvent::Control(
                        latchet::ConnectionState::Connecting
                        | latchet::ConnectionState::Reconnecting { .. },
                    ) => {
                        emit(json!({"event": "control_connecting"}));
                    }
                    _ => {}
                }
            }
        });
    }
    let mut listener = match node.listen(port).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "listening",
        "port": listener.port(),
        "name": node.name().map(|name| name.as_str().to_owned()),
        "node_id": node.node_id().to_hex(),
    }));

    // Accepted connections keep running after the listen loop reaches its count
    // and are drained before the node shuts down, so a scenario that sends data
    // over the last connection is never cut off by the harness itself.
    let mut connections = JoinSet::new();
    let mut served = 0u64;
    while served < count {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                emit(json!({
                    "event": "accept_error",
                    "code": error.code.as_str(),
                    "message": error.message,
                }));
                continue;
            }
        };
        served += 1;
        let status = node.status();
        let kx = status
            .peers
            .iter()
            .find(|entry| entry.peer.key == peer.key)
            .and_then(|entry| entry.kx.clone());
        emit(json!({
            "event": "accepted",
            "peer": peer_json(&peer),
            "kx": kx,
            "control_kx": status.control_kx,
        }));
        let peer_text = peer.name.as_str().to_owned();
        // Each connection gets its own task so a slow peer cannot stop the
        // listener from accepting the next one.
        connections.spawn(async move {
            let mut stream = stream;
            let mut buffer = vec![0u8; BUFFER];
            let mut bytes = 0u64;
            // True when the stream failed instead of ending.
            let mut failed = false;
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(read) => {
                        if !sink && stream.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                        bytes += read as u64;
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            let _ = stream.shutdown().await;
            emit(json!({
                "event": "echoed",
                "peer": peer_text,
                "bytes": bytes,
                "failed": failed,
            }));
        });
        // Reap finished connection tasks as the loop goes. A `JoinSet` keeps a
        // slot (and its task allocation) for every completed task until it is
        // joined, so a listener that serves many short connections and only
        // drains the set at the end grows without bound: 100 000 connections
        // kept about 33 MB of finished-task slots.
        while connections.try_join_next().is_some() {}
    }

    while connections.join_next().await.is_some() {}
    if !withdraw_linger.is_zero() {
        drop(listener);
        emit(json!({"event": "withdrawn"}));
        tokio::time::sleep(withdraw_linger).await;
    }
    tokio::time::sleep(linger).await;
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}
