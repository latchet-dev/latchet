//! The daemon side of the local control socket.
//!
//! The server owns no node knowledge: it decodes one request per connection,
//! hands the method to the handler and writes one frame back. Keeping it this
//! small is what makes the method surface auditable: the only ways to reach the
//! node are the variants of [Method].

use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{watch, Semaphore};
use tracing::debug;

use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::daemon::protocol::{
    self, frame_version, read_frame, version_mismatch, write_frame, Method, Request, Response,
    LOCAL_PROTOCOL_VERSION, MAX_FRAME,
};
use crate::sys::socket;

/// Most client connections served at the same time.
const MAX_CONNECTIONS: usize = 16;

/// A boxed future returned by a handler.
pub type HandlerFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, ErrorObject>> + Send>>;

/// What the socket server can ask of the daemon.
pub trait Handler: Send + Sync + 'static {
    /// Executes one method call.
    fn handle(&self, method: Method, params: Value) -> HandlerFuture;
}

/// Wraps a daemon handler so only strictly read-only methods may execute.
///
/// Any mutating or active-probe method sent over the read-only socket is
/// rejected with `ErrorCode::PermissionDenied` before reaching the inner
/// handler.
pub struct ReadOnlyHandler {
    inner: Arc<dyn Handler>,
}

impl ReadOnlyHandler {
    /// Creates a read-only wrapper around `inner`.
    pub fn new(inner: Arc<dyn Handler>) -> Self {
        Self { inner }
    }
}

impl Handler for ReadOnlyHandler {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        if !method.is_read_only() {
            return Box::pin(async move {
                Err(ErrorObject::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Method {} is not permitted on the read-only daemon socket.",
                        method.as_str()
                    ),
                )
                .with_hint(crate::sys::state_dir::system_permission_hint()))
            });
        }
        self.inner.handle(method, params)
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
    loop {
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
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    debug!("refusing a daemon connection over the limit");
                    continue;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(handler, stream).await {
                        debug!(%error, "daemon connection ended");
                    }
                    drop(permit);
                });
            }
            Err(error) => {
                debug!(%error, "daemon accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    listener.close();
}

/// Serves read-only requests on the dedicated read-only socket until shutdown.
///
/// Uses its own `MAX_CONNECTIONS` semaphore completely isolated from the
/// primary `daemon.sock` listener so saturating read-only slots cannot block
/// administrative calls on `daemon.sock`. Removes `readonly.sock` on clean
/// shutdown.
pub async fn serve_readonly(
    mut listener: socket::ReadOnlyListener,
    handler: Arc<dyn Handler>,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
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
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    debug!("refusing a read-only daemon connection over the limit");
                    continue;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(handler, stream).await {
                        debug!(%error, "read-only daemon connection ended");
                    }
                    drop(permit);
                });
            }
            Err(error) => {
                debug!(%error, "read-only daemon accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    listener.close();
}

async fn handle_connection(
    handler: Arc<dyn Handler>,
    mut stream: socket::Stream,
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
    let response = respond(handler, &body).await;
    let payload = serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec());
    write_frame(&mut stream, &payload).await
}

/// Answers one request frame.
///
/// The version is checked before the request is decoded: a command from
/// another release may send a shape this daemon cannot read, and "you are
/// talking to a daemon of another release" is the useful answer to that, not
/// "invalid request". No method runs for such a frame.
async fn respond(handler: Arc<dyn Handler>, body: &[u8]) -> Response {
    let refuse = |error| Response {
        v: LOCAL_PROTOCOL_VERSION,
        id: 0,
        result: None,
        error: Some(error),
    };
    match frame_version(body) {
        Ok(Some(LOCAL_PROTOCOL_VERSION)) => {}
        Ok(theirs) => return refuse(version_mismatch("The latchet command", theirs)),
        // Not a JSON object at all: no release of the command sends that.
        Err(_) => return refuse(ErrorObject::from_code(ErrorCode::InvalidRequest)),
    }
    match serde_json::from_slice::<Request>(body) {
        Ok(request) => answer(handler, request).await,
        Err(_) => refuse(ErrorObject::from_code(ErrorCode::InvalidRequest)),
    }
}

async fn answer(handler: Arc<dyn Handler>, request: Request) -> Response {
    let id = request.id;
    let Some(method) = Method::parse(&request.method) else {
        return Response {
            v: LOCAL_PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(
                ErrorObject::new(
                    ErrorCode::UnknownMethod,
                    format!("The daemon has no method named {}.", request.method),
                )
                .with_hint(
                    "Administration commands are only available on the control server's local admin socket.",
                ),
            ),
        };
    };
    match handler.handle(method, request.params).await {
        Ok(result) => Response {
            v: LOCAL_PROTOCOL_VERSION,
            id,
            result: Some(result),
            error: None,
        },
        Err(error) => Response {
            v: LOCAL_PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(error.normalised()),
        },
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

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
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        for body in [
            // A newer command, with a member this daemon does not know.
            br#"{"v":3,"id":5,"method":"status","params":{},"deadline_ms":100}"#.as_slice(),
            // A newer command whose request this daemon could read.
            br#"{"v":3,"id":5,"method":"down","params":{}}"#.as_slice(),
            // A command from before the version was stated.
            br#"{"id":5,"method":"down","params":{}}"#.as_slice(),
        ] {
            let response = respond(handler.clone(), body).await;
            let error = response.error.expect("the request is refused");
            assert_eq!(error.code, ErrorCode::VersionUnsupported);
            assert!(error.message.starts_with("The latchet command"));
            assert!(error.hint.contains("systemctl restart latchet"));
            assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
            assert!(response.result.is_none());
        }
        assert_eq!(handler.0.load(Ordering::SeqCst), 0, "no method ran");
    }

    /// The same version is served as before.
    #[tokio::test]
    async fn a_request_in_this_version_is_served() {
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let request = Request {
            v: LOCAL_PROTOCOL_VERSION,
            id: 9,
            method: "status".to_owned(),
            params: Value::Null,
        };
        let body = serde_json::to_vec(&request).expect("encode");
        let response = respond(handler.clone(), &body).await;
        assert_eq!(response.id, 9);
        assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
        assert!(response.error.is_none());
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);

        // A frame that states this version but is not a request is still an
        // invalid request, not a version problem.
        let response = respond(handler.clone(), br#"{"v":2,"nonsense":true}"#).await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );
        // And so is a body that is not a JSON object.
        let response = respond(handler, b"{ not json").await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );
    }

    #[tokio::test]
    async fn readonly_handler_allows_read_only_and_rejects_mutating_methods() {
        let counting = Arc::new(Counting(AtomicUsize::new(0)));
        let ro: Arc<dyn Handler> = Arc::new(ReadOnlyHandler::new(counting.clone()));

        let read_only = [
            Method::Status,
            Method::Peers,
            Method::Services,
            Method::Stats,
            Method::Events,
            Method::Routes,
            Method::Settings,
            Method::LocalProxy,
            Method::Doctor,
            Method::PolicyExplain,
            Method::PolicyDraftCheck,
            Method::ListAccessRequests,
        ];
        for (i, method) in read_only.iter().enumerate() {
            let request = Request {
                v: LOCAL_PROTOCOL_VERSION,
                id: i as u64 + 1,
                method: method.as_str().to_owned(),
                params: serde_json::json!({}),
            };
            let body = serde_json::to_vec(&request).expect("encode");
            let response = respond(ro.clone(), &body).await;
            assert!(
                response.error.is_none(),
                "{} must be allowed on read-only socket: {:?}",
                method.as_str(),
                response.error
            );
        }
        assert_eq!(counting.0.load(Ordering::SeqCst), read_only.len());

        let mutating = [
            Method::Expose,
            Method::ExposePorts,
            Method::ExposeAll,
            Method::Unexpose,
            Method::Forward,
            Method::Unforward,
            Method::ForwardPorts,
            Method::ForwardVia,
            Method::Set,
            Method::Proxy,
            Method::Ping,
            Method::DialCheck,
            Method::Down,
            Method::RequestAccess,
        ];
        for (i, method) in mutating.iter().enumerate() {
            let request = Request {
                v: LOCAL_PROTOCOL_VERSION,
                id: 100 + i as u64,
                method: method.as_str().to_owned(),
                params: serde_json::json!({}),
            };
            let body = serde_json::to_vec(&request).expect("encode");
            let response = respond(ro.clone(), &body).await;
            let error = response
                .error
                .unwrap_or_else(|| panic!("{} must be rejected", method.as_str()));
            assert_eq!(
                error.code,
                ErrorCode::PermissionDenied,
                "{}",
                method.as_str()
            );
            assert!(response.result.is_none());
        }
        // None of the mutating methods may ever reach the inner handler.
        assert_eq!(counting.0.load(Ordering::SeqCst), read_only.len());
    }
}
