//! Unix implementation: a Unix domain stream socket with mode 0600.
//!
//! The socket file is the access control: every local user can connect to a
//! loopback TCP port, while only the user that owns this file can connect to the
//! Unix socket. It is created with the process umask, so the mode is set before
//! the listener accepts anything.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::node::Target;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::services::ServiceHost;
use crate::services::FORWARD_CONNECTIONS;

/// Longest local socket path accepted before binding.
///
/// The kernel limit is 108 bytes on Linux and 104 on the BSDs and macOS; 100
/// leaves room for the NUL the kernel appends, so a path this module accepts
/// never fails for a reason a reader cannot see in the error message.
const MAX_SOCKET_PATH: usize = 100;

/// Connects to the local stream socket of a forward.
pub async fn connect_local_forward(
    path: &Path,
) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    tokio::net::UnixStream::connect(path).await
}

/// Binds a Unix stream socket, makes it owner-only and forwards its connections.
pub async fn forward_unix(
    session: Arc<dyn ServiceHost>,
    path: PathBuf,
    peer: Target,
    port: u16,
    shutdown: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, ErrorObject> {
    let listener = bind_socket(&path)?;
    Ok(tokio::spawn(forward_loop(
        session, listener, peer, port, shutdown,
    )))
}

/// Creates the socket file with mode 0600.
fn bind_socket(path: &Path) -> Result<tokio::net::UnixListener, ErrorObject> {
    check_path(path)?;
    let listener =
        tokio::net::UnixListener::bind(path).map_err(|error| bind_error(path, &error))?;
    if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        // Nothing is listening yet, so the file is ours to remove.
        let _ = fs::remove_file(path);
        return Err(ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The Unix socket {} could not be made owner-only: {error}.",
                path.display()
            ),
        ));
    }
    Ok(listener)
}

fn check_path(path: &Path) -> Result<(), ErrorObject> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The Unix socket path is empty.",
        )
        .with_hint("Pass the path of the socket to create, for example --unix /run/user/1000/latchet-db.sock."));
    }
    if bytes.len() > MAX_SOCKET_PATH {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The Unix socket path is {} bytes long, longer than the {MAX_SOCKET_PATH} this platform accepts.",
                bytes.len()
            ),
        )
        .with_hint("Use a shorter path, for example inside the daemon state directory."));
    }
    Ok(())
}

fn bind_error(path: &Path, error: &io::Error) -> ErrorObject {
    if error.kind() == io::ErrorKind::AddrInUse {
        return ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "A file already exists at {}, so the Unix socket was not created.",
                path.display()
            ),
        )
        .with_hint(
            "Remove that file first. A daemon that was killed instead of stopped leaves its socket behind.",
        );
    }
    ErrorObject::new(
        ErrorCode::IoError,
        format!(
            "The Unix socket {} could not be created: {error}.",
            path.display()
        ),
    )
}

async fn forward_loop(
    session: Arc<dyn ServiceHost>,
    listener: tokio::net::UnixListener,
    peer: Target,
    port: u16,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(FORWARD_CONNECTIONS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let Ok((mut local, _address)) = accepted else { return };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    debug!("unix forward connection limit reached");
                    continue;
                };
                let session = session.clone();let peer=peer.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut remote = match crate::services::open_target(session.as_ref(),&peer,port).await {
                        Ok(stream) => stream,
                        Err(error) => {
                            debug!(%error, "unix forward: the dial failed");
                            return;
                        }
                    };
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                });
            }
        }
    }
}

/// Removes the socket file a stopped helper leaves behind.
pub fn remove_socket(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "latchet-forward-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        dir
    }

    #[test]
    fn an_empty_or_overlong_path_is_an_invalid_argument() {
        let empty = check_path(Path::new("")).expect_err("empty");
        assert_eq!(empty.code, ErrorCode::InvalidArgument);
        assert!(!empty.hint.is_empty());
        let long = check_path(Path::new(&"a".repeat(MAX_SOCKET_PATH + 1))).expect_err("long");
        assert_eq!(long.code, ErrorCode::InvalidArgument);
        assert!(!long.hint.is_empty());
    }

    #[tokio::test]
    async fn the_socket_file_is_owner_only() {
        let dir = scratch_dir("mode");
        let path = dir.join("f.sock");
        let listener = bind_socket(&path).expect("bound");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        remove_socket(&path);
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_existing_file_is_not_replaced() {
        let dir = scratch_dir("exists");
        let path = dir.join("f.sock");
        fs::write(&path, b"not a socket").expect("existing file");
        let error = bind_socket(&path).expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.hint.is_empty());
        assert_eq!(fs::read(&path).expect("file kept"), b"not a socket");
        let _ = fs::remove_dir_all(&dir);
    }
}
