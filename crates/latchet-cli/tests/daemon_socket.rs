//! The daemon socket: framing, permissions and the refused administration.
//!
//! The server runs with a fake handler, so the test covers the transport and
//! the method surface without a control plane. The method surface is the
//! security property under test: the daemon socket must not grow a way to apply
//! a policy, create a public ingress, create a join key or remove a node.

mod support;

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::watch;

use latchet_cli::daemon::protocol::{
    read_frame, write_frame, Client, Method, LOCAL_PROTOCOL_VERSION, MAX_FRAME,
};
use latchet_cli::daemon::server::{serve, Handler, HandlerFuture};
use latchet_cli::sys::socket::Listener;
use latchet_proto::errors::{ErrorCode, ErrorObject};

/// Answers like the daemon but records that it was reached.
struct FakeHandler;

impl Handler for FakeHandler {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        Box::pin(async move {
            match method {
                Method::Status => Ok(json!({ "node": "fake" })),
                Method::Down => Ok(json!({ "stopped": true })),
                Method::DnsStatus => Ok(json!({
                    "mode": "tun",
                    "dns": "systemd-resolved",
                    "dns_address": "100.127.255.1",
                    "hosts_file": "/etc/hosts",
                    "local_block": "100.127.0.0/16",
                    "search_domains": ["net.internal"],
                    "routed_domains": ["net.internal"]
                })),
                Method::DnsQuery => Ok(json!({
                    "name": params["name"].as_str().unwrap_or(""),
                    "qtype": params["type"].as_str().unwrap_or("A"),
                    "rcode": "NOERROR",
                    "ttl": 60,
                    "answers": ["100.127.0.2"],
                    "source": "node"
                })),
                Method::Whois => Ok(json!({
                    "query": params["address"].as_str().unwrap_or(""),
                    "ip": "100.127.0.2",
                    "matched_by": "tun_pinned",
                    "is_self": false,
                    "key": "02020202",
                    "name": "db",
                    "fqdn": "db.net.internal",
                    "online": true,
                    "tags": ["database"],
                    "services": [{ "proto": "tcp", "port": 5432 }]
                })),
                other => Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    format!("the fake handler has no {other:?}"),
                )),
            }
        })
    }
}

async fn start_server(
    directory: &std::path::Path,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = Listener::bind(directory).expect("bind the daemon socket");
    let (shutdown, receiver) = watch::channel(false);
    let serve = tokio::spawn(serve(listener, Arc::new(FakeHandler), receiver));
    (shutdown, serve)
}

async fn call_raw(directory: &std::path::Path, method: &str) -> Result<Value, ErrorObject> {
    let request = json!({ "v": LOCAL_PROTOCOL_VERSION, "id": 7, "method": method, "params": {} });
    send_raw(directory, &request).await
}

/// Sends one request object as it is and returns the daemon's answer.
async fn send_raw(directory: &std::path::Path, request: &Value) -> Result<Value, ErrorObject> {
    let payload = serde_json::to_vec(&request).expect("encode the request");
    let mut stream = latchet_cli::sys::socket::connect(directory)
        .await
        .expect("connect to the daemon");
    write_frame(&mut stream, &payload)
        .await
        .expect("write the frame");
    let body = read_frame(&mut stream).await.expect("read the frame");
    let response: Value = serde_json::from_slice(&body).expect("decode the response");
    if let Some(error) = response.get("error") {
        return Err(serde_json::from_value(error.clone()).expect("decode the error"));
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_socket_answers_a_known_method() {
    let directory = support::TempDir::new("known");
    let (_shutdown, serve) = start_server(directory.path()).await;
    let mut client = Client::connect(directory.path())
        .await
        .expect("connect to the daemon");
    let value = client
        .call(Method::Status, json!({}))
        .await
        .expect("status succeeds");
    assert_eq!(value["node"], "fake");
    serve.abort();
}

/// A command from another release reaches a running daemon over the real
/// socket and is told what is wrong and what to do, and its method does not
/// run: the "down" below must leave the daemon serving.
#[tokio::test]
async fn a_command_from_another_release_gets_a_clear_error() {
    let directory = support::TempDir::new("version");
    let (_shutdown, serve) = start_server(directory.path()).await;
    for request in [
        json!({ "v": LOCAL_PROTOCOL_VERSION + 1, "id": 1, "method": "down", "params": {} }),
        json!({ "v": 1, "id": 1, "method": "status", "params": {} }),
        json!({ "id": 1, "method": "down", "params": {} }),
    ] {
        let error = send_raw(directory.path(), &request)
            .await
            .expect_err("another version must be refused");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(
            error.message.contains("local protocol"),
            "{}",
            error.message
        );
        assert!(error.hint.contains("latchet up"), "{}", error.hint);
    }
    // The daemon is still there and serves this version.
    let mut client = Client::connect(directory.path())
        .await
        .expect("connect to the daemon");
    let value = client
        .call(Method::Status, json!({}))
        .await
        .expect("status succeeds");
    assert_eq!(value["node"], "fake");
    serve.abort();
}

#[tokio::test]
async fn administration_is_not_reachable_through_the_daemon_socket() {
    let directory = support::TempDir::new("admin");
    let (shutdown, serve) = start_server(directory.path()).await;
    // Names that exist on the server's admin socket, or that an obvious future
    // daemon socket could grow by mistake.
    let refused = [
        "policy.apply",
        "policy.apply_proposal",
        "policy.propose",
        "policy_apply",
        "ingress.create",
        "ingress_create",
        "endpoint.create",
        "key.create",
        "key_create",
        "join_key.create",
        "node.remove",
        "node_remove",
        "node.expire",
        "node.tags",
        "node_tags",
        "route.list",
        "admin.policy_apply",
    ];
    for method in refused {
        let error = call_raw(directory.path(), method)
            .await
            .expect_err("an administration method must be refused");
        assert_eq!(
            error.code,
            ErrorCode::UnknownMethod,
            "{method} was not refused as unknown"
        );
    }
    let _ = shutdown.send(true);
    let _ = serve.await;
}

#[tokio::test]
async fn a_malformed_request_gets_a_structured_error() {
    let directory = support::TempDir::new("malformed");
    let (_shutdown, serve) = start_server(directory.path()).await;
    let mut stream = latchet_cli::sys::socket::connect(directory.path())
        .await
        .expect("connect to the daemon");
    let payload = b"{ not json";
    write_frame(&mut stream, payload)
        .await
        .expect("write the frame");
    let body = read_frame(&mut stream).await.expect("read the answer");
    let response: Value = serde_json::from_slice(&body).expect("decode the answer");
    let error: ErrorObject =
        serde_json::from_value(response["error"].clone()).expect("the answer carries an error");
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    serve.abort();
}

#[tokio::test]
async fn an_oversized_frame_is_dropped_without_reading_it() {
    let directory = support::TempDir::new("oversized");
    let (_shutdown, serve) = start_server(directory.path()).await;
    let mut stream = latchet_cli::sys::socket::connect(directory.path())
        .await
        .expect("connect to the daemon");
    let header = (MAX_FRAME as u32 + 1).to_be_bytes();
    tokio::io::AsyncWriteExt::write_all(&mut stream, &header)
        .await
        .expect("write the length");
    let mut buffer = [0u8; 1];
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut stream, &mut buffer),
    )
    .await;
    match read {
        Ok(Ok(0)) | Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("the daemon answered an oversized frame"),
    }
    serve.abort();
}

#[tokio::test]
async fn down_stops_the_daemon_and_removes_the_socket() {
    let directory = support::TempDir::new("down");
    let listener = Listener::bind(directory.path()).expect("bind the daemon socket");
    let socket = listener.address();
    assert!(std::path::Path::new(&socket).exists());
    let (shutdown, receiver) = watch::channel(false);
    let shutdown_from_handler = shutdown.clone();
    let serve = tokio::spawn(serve(
        listener,
        Arc::new(StopHandler {
            shutdown: shutdown_from_handler,
        }),
        receiver,
    ));
    let mut client = Client::connect(directory.path())
        .await
        .expect("connect to the daemon");
    let value = client
        .call(Method::Down, json!({}))
        .await
        .expect("down succeeds");
    assert_eq!(value["stopped"], true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), serve)
        .await
        .expect("the server stops after down");
    assert!(
        !std::path::Path::new(&socket).exists(),
        "the socket file must be removed on a clean stop"
    );
    assert!(Client::connect(directory.path()).await.is_err());
    let _ = shutdown.send(true);
}

/// A handler that stops the server like the daemon does on `down`.
struct StopHandler {
    shutdown: watch::Sender<bool>,
}

impl Handler for StopHandler {
    fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
        let shutdown = self.shutdown.clone();
        Box::pin(async move {
            match method {
                Method::Down => {
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        let _ = shutdown.send(true);
                    });
                    Ok(json!({ "stopped": true }))
                }
                other => Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    format!("the fake handler has no {other:?}"),
                )),
            }
        })
    }
}

#[cfg(unix)]
#[tokio::test]
async fn the_socket_file_is_owner_only() {
    let directory = support::TempDir::new("mode");
    let (_shutdown, serve) = start_server(directory.path()).await;
    let socket = directory
        .path()
        .join(latchet_proto::naming::DAEMON_SOCKET_FILE);
    let metadata = std::fs::metadata(&socket).expect("the socket exists");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    serve.abort();
}

#[tokio::test]
async fn dns_and_whois_methods_decode_views_over_the_socket() {
    use latchet_cli::daemon::protocol::call_typed_once;
    use latchet_cli::daemon::view::{DnsQueryView, DnsStatusView, WhoisView};

    let directory = support::TempDir::new("dns-whois");
    let (_shutdown, serve) = start_server(directory.path()).await;

    let dns_status: DnsStatusView = call_typed_once(directory.path(), Method::DnsStatus, json!({}))
        .await
        .expect("dns_status succeeds");
    assert_eq!(dns_status.dns, "systemd-resolved");
    assert_eq!(dns_status.dns_address.as_deref(), Some("100.127.255.1"));
    assert_eq!(dns_status.routed_domains, vec!["net.internal"]);

    let dns_query: DnsQueryView = call_typed_once(
        directory.path(),
        Method::DnsQuery,
        json!({ "name": "db.net.internal", "type": "A" }),
    )
    .await
    .expect("dns_query succeeds");
    assert_eq!(dns_query.name, "db.net.internal");
    assert_eq!(dns_query.qtype, "A");
    assert_eq!(dns_query.rcode, "NOERROR");
    assert_eq!(dns_query.answers, vec!["100.127.0.2"]);

    let whois: WhoisView = call_typed_once(
        directory.path(),
        Method::Whois,
        json!({ "address": "100.127.0.2" }),
    )
    .await
    .expect("whois succeeds");
    assert_eq!(whois.matched_by, "tun_pinned");
    assert_eq!(whois.name.as_deref(), Some("db"));
    assert_eq!(whois.tags, vec!["database"]);

    // Previous protocol version is refused with a clear restart hint.
    let old_version = send_raw(
        directory.path(),
        &json!({
            "v": LOCAL_PROTOCOL_VERSION - 1,
            "id": 1,
            "method": "dns_status",
            "params": {}
        }),
    )
    .await
    .expect_err("previous protocol version must be refused");
    assert_eq!(old_version.code, ErrorCode::VersionUnsupported);
    assert!(old_version.hint.contains("systemctl restart latchet"));

    serve.abort();
}
