//! Service helpers for the lab scenarios.
//!
//! One binary that covers the SDK surface the scenarios need beyond simple
//! listen and dial: expose a local HTTP service to the network, forward a local
//! port into the network, start the loopback proxy, run a UDP echo server or
//! client, and watch the connection event stream. Every step prints one JSON
//! object per line so a scenario can wait for readiness and check results.
//!
//! Usage: node-sdk --mode <expose|forward|proxy|udp-echo|udp-client|events> ...
//! Options: --port, --local, --listen, --target, --name, --seconds, --state-dir.

use std::process::ExitCode;
use std::time::Duration;

use latchet::{Node, NodeEvent, Target};
use latchet_lab_harness::{emit, fail, misuse, up, up_with, Args};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &[
    "mode",
    "port",
    "local",
    "listen",
    "target",
    "name",
    "seconds",
    "state-dir",
];

/// The overlay port an exposed HTTP service answers on by default.
const DEFAULT_EXPOSE_PORT: u16 = 80;
/// The local HTTP port the exposed service forwards to by default.
const DEFAULT_LOCAL_PORT: u16 = 8000;
/// Longest request head the local HTTP server reads.
const MAX_REQUEST_HEAD: usize = 16 * 1024;
/// Payload of the endless stream the enforcement check reads.
const STREAM_CHUNK: usize = 1024;

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let mode = args.value("mode", "");
    if mode.is_empty() {
        return misuse("--mode is required");
    }
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };

    match mode.as_str() {
        "expose" => run_expose(args, name.as_deref()).await,
        "forward" => run_forward(args, name.as_deref()).await,
        "proxy" => run_proxy(args, name.as_deref()).await,
        "udp-echo" => run_udp_echo(args, name.as_deref()).await,
        "udp-client" => run_udp_client(args, name.as_deref()).await,
        "events" => run_events(args, name.as_deref()).await,
        "gateway" => run_gateway(args, name.as_deref()).await,
        other => misuse(&format!("unknown mode {other}")),
    }
}

async fn run_expose(args: Args, name: Option<&str>) -> ExitCode {
    let overlay = match args.port("port", Some(DEFAULT_EXPOSE_PORT)) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let local_port = match args.port("local", Some(DEFAULT_LOCAL_PORT)) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let local = match tokio::net::TcpListener::bind(("127.0.0.1", local_port)).await {
        Ok(listener) => listener,
        Err(error) => {
            emit(json!({
                "event": "error",
                "code": "io_error",
                "message": format!("the local HTTP server could not bind: {error}"),
            }));
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(serve_local(node.clone(), local));
    let handle = match node
        .expose(overlay, format!("127.0.0.1:{local_port}"))
        .await
    {
        Ok(handle) => handle,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "expose-ready",
        "port": handle.port(),
        "local": handle.local().to_string(),
        "name": node.name().map(|name| name.as_str().to_owned()),
        "node_id": node.node_id().to_hex(),
    }));
    // The handle must stay alive for the whole run: dropping it would unpublish
    // the port again.
    std::future::pending::<()>().await;
    drop(handle);
    ExitCode::SUCCESS
}

async fn run_forward(args: Args, name: Option<&str>) -> ExitCode {
    let listen = match args.required("listen") {
        Ok(value) => value,
        Err(message) => return misuse(&message),
    };
    let target: Target = match args.required("target") {
        Ok(value) => Target::from(value),
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let handle = match node.forward(listen, target, port).await {
        Ok(handle) => handle,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "forward-ready",
        "listen": handle.local_addr().to_string(),
    }));
    std::future::pending::<()>().await;
    drop(handle);
    ExitCode::SUCCESS
}

async fn run_proxy(args: Args, name: Option<&str>) -> ExitCode {
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let proxy = match node.proxy().await {
        Ok(proxy) => proxy,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "proxy-ready",
        "http": proxy.http_url(),
        "socks5": proxy.socks5_url(),
        "port": proxy.port(),
    }));
    std::future::pending::<()>().await;
    drop(proxy);
    ExitCode::SUCCESS
}

async fn run_udp_echo(args: Args, name: Option<&str>) -> ExitCode {
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let listener = match node.bind_udp(port).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "udp-ready",
        "port": listener.port(),
        "name": node.name().map(|name| name.as_str().to_owned()),
    }));
    loop {
        let datagram = match listener.recv_from().await {
            Ok(datagram) => datagram,
            Err(_) => break,
        };
        emit(json!({
            "event": "udp-received",
            "peer": datagram.peer.name.as_str(),
            "bytes": datagram.data.len(),
        }));
        if listener.send_to(datagram.peer.key, &datagram.data).is_err() {
            break;
        }
    }
    ExitCode::SUCCESS
}

async fn run_udp_client(args: Args, name: Option<&str>) -> ExitCode {
    let target: Target = match args.required("target") {
        Ok(value) => Target::from(value),
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let payload = b"latchet-udp-ping";
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let socket = match node.dial_udp(target.clone(), port).await {
        Ok(socket) => socket,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "udp-association", "peer": socket.peer().short()}));
    if let Err(error) = socket.send(payload) {
        return fail(&error);
    }
    let reply = tokio::time::timeout(Duration::from_secs(10), socket.recv()).await;
    let matched = matches!(&reply, Ok(Some(data)) if data.as_slice() == payload);
    emit(json!({
        "event": "udp-done",
        "sent_bytes": payload.len(),
        "match": matched,
    }));
    let _ = node.shutdown().await;
    if matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn run_events(args: Args, name: Option<&str>) -> ExitCode {
    let seconds = match args.number("seconds", 30) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let target_text = args.value("target", "");
    let port_text = args.value("port", "");
    let node = match up(&args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "events-ready"}));
    let mut events = node.events();
    // An optional dial gives the scenario an access decision to observe on this
    // node's own event stream.
    if !target_text.is_empty() && !port_text.is_empty() {
        let port: u16 = match port_text.parse() {
            Ok(port) => port,
            Err(_) => return misuse("--port must be a port"),
        };
        let target: Target = Target::from(target_text);
        let dial_node = node.clone();
        tokio::spawn(async move {
            match dial_node.dial(target, port).await {
                Ok(_) => emit(json!({"event": "dial-result", "ok": true})),
                Err(error) => emit(json!({
                    "event": "dial-result",
                    "ok": false,
                    "code": error.code.as_str(),
                })),
            }
        });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    loop {
        let next = tokio::time::timeout_at(deadline, events.recv()).await;
        match next {
            Ok(Some(NodeEvent::Connection(connection))) => emit(json!({
                "event": "connection",
                "peer": connection.peer.short(),
                "proto": connection.proto.as_str(),
                "port": connection.port,
                "result": connection.result.as_str(),
            })),
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// Runs as a public ingress gateway and prints every connection it serves.
///
/// The network map decides which public ports open and close; this mode only
/// turns the option on and reports the events, so a scenario can check the
/// listener timing, the source filter and the recorded result.
async fn run_gateway(args: Args, name: Option<&str>) -> ExitCode {
    let node = match up_with(&args, name, true).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "gateway-ready",
        "name": node.name().map(|name| name.as_str().to_owned()),
        "node_id": node.node_id().to_hex(),
    }));
    let mut events = node.events();
    while let Some(event) = events.recv().await {
        if let NodeEvent::Ingress(connection) = event {
            emit(json!({
                "event": "ingress",
                "ingress": connection.ingress,
                "source": connection.source.to_string(),
                "target": connection.target.short(),
                "port": connection.port,
                "result": connection.result.as_str(),
                "ts": connection.ts,
            }));
        }
    }
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// A tiny HTTP server on the loopback interface that answers with the identity of
/// the peer behind the connection.
async fn serve_local(node: Node, listener: tokio::net::TcpListener) {
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            return;
        };
        let node = node.clone();
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                if head.len() > MAX_REQUEST_HEAD {
                    return;
                }
                match stream.read(&mut buffer).await {
                    Ok(0) => return,
                    Ok(read) => head.extend_from_slice(&buffer[..read]),
                    Err(_) => return,
                }
            }
            let text = String::from_utf8_lossy(&head);
            let path = text
                .lines()
                .next()
                .and_then(|line| line.split(' ').nth(1))
                .unwrap_or("/")
                .to_owned();
            if path.starts_with("/stream") {
                let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\n";
                if stream.write_all(header).await.is_err() {
                    return;
                }
                let chunk = vec![b'x'; STREAM_CHUNK];
                loop {
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                return;
            }
            let peer = whois_with_retry(&node, peer).await;
            let body = json!({
                "path": path,
                "peer": peer,
            })
            .to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// The whois entry is written right after the local connection is made, so a
/// server that answers the first request immediately may race it; retry briefly
/// instead of reporting an identity of null.
async fn whois_with_retry(node: &Node, address: std::net::SocketAddr) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        match node.whois(address) {
            Ok(peer) => {
                return json!({
                    "name": peer.name.as_str(),
                    "key": peer.key.to_hex(),
                    "ip6": peer.ip6.to_string(),
                })
            }
            Err(error) => {
                if tokio::time::Instant::now() >= deadline {
                    return json!({"error": error.code.as_str(), "message": error.message});
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
