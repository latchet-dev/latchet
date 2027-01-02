//! The daemon side of the local control socket.
//!
//! The server owns no node knowledge: it decodes one request per connection,
//! hands the method to the handler and writes one frame back. Keeping it this
//! small is what makes the method surface auditable: the only ways to reach the
//! node are the variants of [Method].

use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tracing::debug;

use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::daemon::protocol::{
    self, frame_version, read_frame, read_stream_chunk, version_mismatch, write_frame,
    write_stream_chunk, write_stream_eof, Method, Request, Response, LOCAL_PROTOCOL_VERSION,
    MAX_FRAME, MAX_STREAM_CHUNK,
};
use crate::sys::socket;

/// Most control RPC connections served at the same time.
const MAX_CONNECTIONS: usize = 64;

/// Most upgraded raw streams (`latchet nc`) active at the same time.
pub const MAX_STREAMS: usize = 256;

/// A bidirectional byte stream bridged after a daemon IPC stream upgrade.
pub trait StreamIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> StreamIo for T {}

/// Boxed remote stream returned by [Handler::handle_stream].
pub type BoxedStream = Box<dyn StreamIo>;

/// A boxed future returned by a handler.
pub type HandlerFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, ErrorObject>> + Send>>;

/// A boxed future returned by a streaming handler.
pub type StreamHandlerFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(Value, BoxedStream), ErrorObject>> + Send>,
>;

/// What the socket server can ask of the daemon.
pub trait Handler: Send + Sync + 'static {
    /// Executes one method call.
    fn handle(&self, method: Method, params: Value) -> HandlerFuture;

    /// Executes a streaming method call, returning the JSON result frame and
    /// the remote stream to bridge once the frame is sent.
    fn handle_stream(&self, method: Method, _params: Value) -> StreamHandlerFuture {
        Box::pin(async move {
            Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!(
                    "The daemon does not support streaming for {}.",
                    method.as_str()
                ),
            ))
        })
    }
}

/// Serves requests until the shutdown flag is set.
///
/// On a clean return the socket file is removed, so the next start of the
/// daemon finds no stale endpoint and a client sees "no daemon is running".
pub async fn serve(
    mut listener: socket::Listener,
    handler: Arc<dyn Handler>,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let stream_slots = Arc::new(Semaphore::new(MAX_STREAMS));
    loop {
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            permit = Arc::clone(&slots).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok(stream) => {
                let handler = Arc::clone(&handler);
                let stream_slots = Arc::clone(&stream_slots);
                tokio::spawn(async move {
                    if let Err(error) =
                        handle_connection(handler, stream, permit, stream_slots).await
                    {
                        debug!(%error, "daemon connection ended");
                    }
                });
            }
            Err(error) => {
                drop(permit);
                debug!(%error, "daemon accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    listener.close();
}

async fn handle_connection(
    handler: Arc<dyn Handler>,
    mut stream: socket::Stream,
    rpc_permit: OwnedSemaphorePermit,
    stream_slots: Arc<Semaphore>,
) -> std::io::Result<()> {
    let body = match tokio::time::timeout(protocol::READ_TIMEOUT, read_frame(&mut stream)).await {
        Ok(framed) => match framed {
            Ok(body) => body,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        },
        Err(_) => return Ok(()),
    };
    if body.len() > MAX_FRAME {
        return Ok(());
    }
    let (request, method) = match decode_and_authorize(&body, || stream.may_add_networks()) {
        Ok(parsed) => parsed,
        Err(response) => return write_response(&mut stream, &response).await,
    };
    let id = request.id;
    if method == Method::Dial {
        let Ok(stream_permit) = stream_slots.try_acquire_owned() else {
            let response = error_response(
                id,
                ErrorObject::new(
                    ErrorCode::RateLimited,
                    format!(
                        "Too many active streams are open through this daemon (limit {MAX_STREAMS})."
                    ),
                )
                .with_hint("Close an active latchet nc session and try again."),
            );
            return write_response(&mut stream, &response).await;
        };
        // Release the control RPC permit before dialing and streaming so
        // concurrent `latchet nc` sessions never block `latchet status` or
        // other control requests.
        drop(rpc_permit);
        match handler.handle_stream(method, request.params).await {
            Ok((result, remote)) => {
                let response = Response {
                    v: LOCAL_PROTOCOL_VERSION,
                    id,
                    result: Some(result),
                    error: None,
                };
                write_response(&mut stream, &response).await?;
                let result = bridge_upgraded_stream(stream, remote).await;
                drop(stream_permit);
                return result;
            }
            Err(error) => {
                let response = error_response(id, error);
                let result = write_response(&mut stream, &response).await;
                drop(stream_permit);
                return result;
            }
        }
    }
    let response = execute_rpc(handler, id, method, request.params).await;
    let result = write_response(&mut stream, &response).await;
    drop(rpc_permit);
    result
}

async fn write_response(stream: &mut socket::Stream, response: &Response) -> std::io::Result<()> {
    write_frame(stream, &encode_response(response)).await
}

/// The frame of an answer. One over the limit becomes an error that says so:
/// closing the connection would tell the caller nothing.
fn encode_response(response: &Response) -> Vec<u8> {
    let payload = serde_json::to_vec(response).unwrap_or_else(|_| b"{}".to_vec());
    if payload.len() <= MAX_FRAME {
        return payload;
    }
    let error = ErrorObject::new(
        ErrorCode::ResourceLimit,
        "The answer is too large to return: this network has too many entries for one reply.",
    )
    .with_hint("Traffic is not affected. Name one node instead, for example latchet ping NODE.");
    serde_json::to_vec(&error_response(response.id, error)).unwrap_or_else(|_| b"{}".to_vec())
}

fn error_response(id: u64, error: ErrorObject) -> Response {
    Response {
        v: LOCAL_PROTOCOL_VERSION,
        id,
        result: None,
        error: Some(error.normalised()),
    }
}

fn unknown_method_response(id: u64, method: &str) -> Response {
    Response {
        v: LOCAL_PROTOCOL_VERSION,
        id,
        result: None,
        error: Some(
            ErrorObject::new(
                ErrorCode::UnknownMethod,
                format!("The daemon has no method named {method}."),
            )
            .with_hint(
                "Administration commands are only available on the control server's local admin socket.",
            ),
        ),
    }
}

/// Validates version, decodes one request frame, and checks method authorization.
///
/// The version is checked before the request is decoded: a command from
/// another release may send a shape this daemon cannot read, and "you are
/// talking to a daemon of another release" is the useful answer to that, not
/// "invalid request". No method runs for such a frame.
fn decode_and_authorize(
    body: &[u8],
    may_add_networks: impl FnOnce() -> bool,
) -> Result<(Request, Method), Response> {
    let refuse = |error| Response {
        v: LOCAL_PROTOCOL_VERSION,
        id: 0,
        result: None,
        error: Some(error),
    };
    match frame_version(body) {
        Ok(Some(LOCAL_PROTOCOL_VERSION)) => {}
        Ok(theirs) => return Err(refuse(version_mismatch("The latchet command", theirs))),
        // Not a JSON object at all: no release of the command sends that.
        Err(_) => return Err(refuse(ErrorObject::from_code(ErrorCode::InvalidRequest))),
    }
    let request = serde_json::from_slice::<Request>(body)
        .map_err(|_| refuse(ErrorObject::from_code(ErrorCode::InvalidRequest)))?;
    let Some(method) = Method::parse(&request.method) else {
        return Err(unknown_method_response(request.id, &request.method));
    };
    if method == Method::Join && !may_add_networks() {
        return Err(error_response(
            request.id,
            ErrorObject::new(
                ErrorCode::PermissionDenied,
                "Only an administrator can add a network to this computer.",
            )
            .with_hint("Run latchet login in a PowerShell opened as an administrator."),
        ));
    }
    Ok((request, method))
}

async fn execute_rpc(
    handler: Arc<dyn Handler>,
    id: u64,
    method: Method,
    params: Value,
) -> Response {
    match handler.handle(method, params).await {
        Ok(result) => Response {
            v: LOCAL_PROTOCOL_VERSION,
            id,
            result: Some(result),
            error: None,
        },
        Err(error) => error_response(id, error),
    }
}

/// Bridges an upgraded IPC connection (length-and-EOF framed) with a raw peer
/// TCP stream, preserving independent write-half EOF propagation in both
/// directions on Unix and Windows alike.
///
/// The IPC read side stays monitored both while a write to the peer is stalled
/// and after the client sends its EOF frame, so an abruptly killed client never
/// leaks the bridge task, peer connection, or stream slot.
async fn bridge_upgraded_stream(ipc: socket::Stream, remote: BoxedStream) -> std::io::Result<()> {
    let (mut ipc_read, mut ipc_write) = ipc.into_split();
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    let mut ipc_to_remote = Box::pin(async move {
        let mut buf = Vec::new();
        loop {
            match read_stream_chunk(&mut ipc_read, &mut buf).await? {
                Some(n) => {
                    tokio::select! {
                        res = remote_write.write_all(&buf[..n]) => res?,
                        () = ipc_read.wait_closed() => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "IPC client closed while peer write was stalled",
                            ));
                        }
                    }
                }
                None => {
                    tokio::select! {
                        _ = remote_write.shutdown() => {}
                        () = ipc_read.wait_closed() => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "IPC client closed while shutting down peer write half",
                            ));
                        }
                    }
                    return Ok::<socket::ReadHalf, std::io::Error>(ipc_read);
                }
            }
        }
    });

    let mut remote_to_ipc = Box::pin(async move {
        let mut buf = vec![0u8; MAX_STREAM_CHUNK];
        loop {
            let n = remote_read.read(&mut buf).await?;
            if n == 0 {
                write_stream_eof(&mut ipc_write).await?;
                return Ok::<socket::WriteHalf, std::io::Error>(ipc_write);
            }
            write_stream_chunk(&mut ipc_write, &buf[..n]).await?;
        }
    });

    tokio::select! {
        res = &mut ipc_to_remote => {
            match res {
                // Clean client write-half EOF: keep forwarding remote -> client
                // until the peer finishes, while still watching IPC for client
                // death so a silent peer cannot hold the stream slot forever.
                Ok(mut ipc_read) => {
                    let mut probe = [0u8; 1];
                    tokio::select! {
                        res = &mut remote_to_ipc => res.map(|_| ()),
                        closed = ipc_read.read(&mut probe) => match closed {
                            Ok(0) => Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "IPC client closed after half-close",
                            )),
                            Ok(_) => Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "unexpected bytes after IPC stream EOF",
                            )),
                            Err(error) => Err(error),
                        },
                    }
                }
                // Abrupt IPC disconnect or protocol error: tear down immediately.
                Err(error) => Err(error),
            }
        }
        res = &mut remote_to_ipc => {
            match res {
                // Clean peer write-half EOF: keep `ipc_write` alive (so Unix
                // OwnedWriteHalf::drop does not send SHUT_WR prematurely) while
                // accepting client -> remote until the client sends EOF or closes IPC.
                Ok(_ipc_write) => ipc_to_remote.await.map(|_| ()),
                Err(error) => Err(error),
            }
        }
    }
}

/// Decodes method parameters, reporting a stable invalid_params error.
pub fn decode<T: DeserializeOwned>(params: Value) -> Result<T, ErrorObject> {
    serde_json::from_value(params).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidParams,
            format!("The request parameters are not valid: {error}."),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    fn test_dir() -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Short name: macOS caps Unix socket paths at 104 bytes and its temp
        // directory is already ~50 bytes.
        let dir = std::env::temp_dir().join(format!("ls{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    async fn raw_roundtrip(dir: &std::path::Path, body: &[u8]) -> Response {
        let mut client = socket::connect(dir).await.expect("connect");
        write_frame(&mut client, body).await.expect("write frame");
        let reply = read_frame(&mut client).await.expect("read frame");
        serde_json::from_slice(&reply).expect("decode response")
    }

    #[test]
    fn an_answer_over_the_frame_limit_says_so() {
        let response = Response {
            v: LOCAL_PROTOCOL_VERSION,
            id: 7,
            result: Some(Value::String("x".repeat(MAX_FRAME))),
            error: None,
        };
        let sent: Response = serde_json::from_slice(&encode_response(&response)).expect("frame");
        assert_eq!(sent.id, 7);
        assert_eq!(sent.error.expect("error").code, ErrorCode::ResourceLimit);
    }

    /// A handler that counts how often a method ran.
    struct Counting(AtomicUsize);

    impl Handler for Counting {
        fn handle(&self, _method: Method, _params: Value) -> HandlerFuture {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(serde_json::json!({"ran": true})) })
        }
    }

    /// A command from another release is told so, and nothing runs for it. It
    /// used to get "invalid request", or worse, a method ran with parameters
    /// read in the wrong shape.
    #[tokio::test]
    async fn a_request_in_another_version_is_refused_before_any_method_runs() {
        let dir = test_dir();
        let listener = socket::Listener::bind(&dir).expect("bind");
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve(listener, handler.clone(), shutdown_rx));

        let next = LOCAL_PROTOCOL_VERSION + 1;
        let newer_extra =
            format!(r#"{{"v":{next},"id":5,"method":"status","params":{{}},"deadline_ms":100}}"#);
        let newer_known = format!(r#"{{"v":{next},"id":5,"method":"down","params":{{}}}}"#);
        for body in [
            // A newer command, with a member this daemon does not know.
            newer_extra.as_bytes(),
            // A newer command whose request this daemon could read.
            newer_known.as_bytes(),
            // A command from before the version was stated.
            br#"{"id":5,"method":"down","params":{}}"#.as_slice(),
        ] {
            let response = raw_roundtrip(&dir, body).await;
            let error = response.error.expect("the request is refused");
            assert_eq!(error.code, ErrorCode::VersionUnsupported);
            assert!(error.message.starts_with("The latchet command"));
            assert!(error.hint.contains("systemctl restart latchet"));
            assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
            assert!(response.result.is_none());
        }
        assert_eq!(handler.0.load(Ordering::SeqCst), 0, "no method ran");

        let _ = shutdown_tx.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The account the Windows installer recorded has the control pipe, but the
    /// networks of the computer are for an administrator to choose.
    #[tokio::test]
    async fn only_an_administrator_adds_a_network() {
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let ask = |method: &str| {
            format!(r#"{{"v":{LOCAL_PROTOCOL_VERSION},"id":1,"method":"{method}","params":{{}}}}"#)
        };
        let refused = decode_and_authorize(ask("join").as_bytes(), || false)
            .expect_err("non-admin join must be refused");
        let error = refused.error.expect("refused");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(handler.0.load(Ordering::SeqCst), 0, "no method ran");
        for (method, administrator) in [("join", true), ("expose", false), ("leave", false)] {
            let (request, parsed) =
                decode_and_authorize(ask(method).as_bytes(), || administrator).expect(method);
            let served = execute_rpc(handler.clone(), request.id, parsed, request.params).await;
            assert!(served.error.is_none(), "{method}");
        }
        assert_eq!(handler.0.load(Ordering::SeqCst), 3);
    }

    /// The same version is served as before.
    #[tokio::test]
    async fn a_request_in_this_version_is_served() {
        let dir = test_dir();
        let listener = socket::Listener::bind(&dir).expect("bind");
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(serve(listener, handler.clone(), shutdown_rx));

        let request = Request {
            v: LOCAL_PROTOCOL_VERSION,
            id: 9,
            method: "status".to_owned(),
            params: Value::Null,
        };
        let body = serde_json::to_vec(&request).expect("encode");
        let response = raw_roundtrip(&dir, &body).await;
        assert_eq!(response.id, 9);
        assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
        assert!(response.error.is_none());
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);

        // A frame that states this version but is not a request is still an
        // invalid request, not a version problem.
        let malformed = format!(r#"{{"v":{LOCAL_PROTOCOL_VERSION},"nonsense":true}}"#);
        let response = raw_roundtrip(&dir, malformed.as_bytes()).await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );
        // And so is a body that is not a JSON object.
        let response = raw_roundtrip(&dir, b"{ not json").await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );

        let _ = shutdown_tx.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Dropping the IPC client after it sends EOF while the peer stays silent
    /// must tear down the bridge and close the peer stream promptly.
    #[tokio::test]
    async fn client_disconnect_after_half_close_tears_down_silent_peer() {
        let dir = test_dir();
        let mut listener = socket::Listener::bind(&dir).expect("bind");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let mut client = socket::connect(&dir).await.expect("connect");
        let server_ipc = accept.await.expect("accepted");

        let (peer_end, remote_end) = tokio::io::duplex(1024);
        let bridge = tokio::spawn(bridge_upgraded_stream(server_ipc, Box::new(remote_end)));

        // Client sends clean EOF frame, then abruptly closes IPC without
        // waiting for the silent peer.
        write_stream_eof(&mut client).await.expect("eof");
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .expect("bridge must exit promptly after client disconnect")
            .expect("bridge task join");
        assert!(result.is_err(), "abrupt client close returns an error");

        // Keep peer_end alive until after the bridge exits so the peer really
        // was silent throughout.
        drop(peer_end);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Dropping the IPC client while a write to the peer is stalled (and unread
    /// bytes remain buffered on the IPC socket) must tear down the bridge promptly.
    #[tokio::test]
    async fn client_disconnect_during_stalled_peer_write_tears_down_bridge() {
        let dir = test_dir();
        let mut listener = socket::Listener::bind(&dir).expect("bind");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept") });
        let mut client = socket::connect(&dir).await.expect("connect");
        let server_ipc = accept.await.expect("accepted");

        // Tiny duplex buffer (64 bytes) with nobody reading `peer_end` forces
        // `remote_write.write_all` to stall on a 4 KiB chunk.
        let (peer_end, remote_end) = tokio::io::duplex(64);
        let bridge = tokio::spawn(bridge_upgraded_stream(server_ipc, Box::new(remote_end)));

        let chunk = vec![0xABu8; 4096];
        write_stream_chunk(&mut client, &chunk)
            .await
            .expect("chunk 1");
        // Write a second chunk so unread bytes sit in the IPC socket buffer
        // when the client dies.
        write_stream_chunk(&mut client, &chunk)
            .await
            .expect("chunk 2");
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(client);

        let result = tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .expect("bridge must exit promptly when client dies during stalled write")
            .expect("bridge task join");
        assert!(result.is_err(), "abrupt client close returns an error");

        drop(peer_end);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
