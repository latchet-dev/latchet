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
    let response = respond(handler, &body, || stream.may_add_networks()).await;
    let payload = serde_json::to_vec(&response).unwrap_or_else(|_| b"{}".to_vec());
    write_frame(&mut stream, &payload).await
}

/// Answers one request frame.
///
/// The version is checked before the request is decoded: a command from
/// another release may send a shape this daemon cannot read, and "you are
/// talking to a daemon of another release" is the useful answer to that, not
/// "invalid request". No method runs for such a frame.
async fn respond(
    handler: Arc<dyn Handler>,
    body: &[u8],
    may_add_networks: impl FnOnce() -> bool,
) -> Response {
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
        Ok(request)
            if Method::parse(&request.method) == Some(Method::Join) && !may_add_networks() =>
        {
            Response {
                v: LOCAL_PROTOCOL_VERSION,
                id: request.id,
                result: None,
                error: Some(
                    ErrorObject::new(
                        ErrorCode::PermissionDenied,
                        "Only an administrator can add a network to this computer.",
                    )
                    .with_hint("Run latchet login in a PowerShell opened as an administrator."),
                ),
            }
        }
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
            br#"{"v":4,"id":5,"method":"status","params":{},"deadline_ms":100}"#.as_slice(),
            // A newer command whose request this daemon could read.
            br#"{"v":4,"id":5,"method":"down","params":{}}"#.as_slice(),
            // A command from before the version was stated.
            br#"{"id":5,"method":"down","params":{}}"#.as_slice(),
        ] {
            let response = respond(handler.clone(), body, || true).await;
            let error = response.error.expect("the request is refused");
            assert_eq!(error.code, ErrorCode::VersionUnsupported);
            assert!(error.message.starts_with("The latchet command"));
            assert!(error.hint.contains("systemctl restart latchet"));
            assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
            assert!(response.result.is_none());
        }
        assert_eq!(handler.0.load(Ordering::SeqCst), 0, "no method ran");
    }

    /// The account the Windows installer recorded has the control pipe, but the
    /// networks of the computer are for an administrator to choose.
    #[tokio::test]
    async fn only_an_administrator_adds_a_network() {
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let ask = |method: &str| format!(r#"{{"v":3,"id":1,"method":"{method}","params":{{}}}}"#);
        let refused = respond(handler.clone(), ask("join").as_bytes(), || false).await;
        let error = refused.error.expect("refused");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(handler.0.load(Ordering::SeqCst), 0, "no method ran");
        for (method, administrator) in [("join", true), ("expose", false), ("leave", false)] {
            let served = respond(handler.clone(), ask(method).as_bytes(), || administrator).await;
            assert!(served.error.is_none(), "{method}");
        }
        assert_eq!(handler.0.load(Ordering::SeqCst), 3);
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
        let response = respond(handler.clone(), &body, || true).await;
        assert_eq!(response.id, 9);
        assert_eq!(response.v, LOCAL_PROTOCOL_VERSION);
        assert!(response.error.is_none());
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);

        // A frame that states this version but is not a request is still an
        // invalid request, not a version problem.
        let response = respond(handler.clone(), br#"{"v":3,"nonsense":true}"#, || true).await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );
        // And so is a body that is not a JSON object.
        let response = respond(handler, b"{ not json", || true).await;
        assert_eq!(
            response.error.expect("refused").code,
            ErrorCode::InvalidRequest
        );
    }
}
