//! Windows implementation: the platform has no Unix domain stream sockets.
//!
//! Nothing is created here; the caller gets the unsupported error a missing
//! platform capability always produces, and keeps the loopback TCP forward it
//! already has.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::session::SessionLayer;

/// Reports that connecting to a Unix stream forward is not available here.
pub async fn connect_local_forward(
    _path: &Path,
) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    Err::<tokio::io::DuplexStream, _>(io::ErrorKind::Unsupported.into())
}

/// Reports that forwarding a local Unix stream socket is not available here.
pub async fn forward_unix(
    _session: Arc<SessionLayer>,
    _path: PathBuf,
    _peer: NodeId,
    _port: u16,
    _shutdown: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, ErrorObject> {
    Err(ErrorObject::new(
        ErrorCode::Unsupported,
        "Forwarding a local Unix stream socket is not available on this platform.",
    )
    .with_hint("Forward a loopback TCP port instead, with the local port argument."))
}

/// Nothing was created, so there is nothing to remove.
pub fn remove_socket(_path: &Path) {}
