//! Unix implementation: a Unix domain stream socket with mode 0600.
//!
//! The socket file is the access control: every local user can connect to a
//! loopback TCP port, while only the user that owns this file can connect to the
//! Unix socket. It is created with the process umask, so the mode is set before
//! the socket listens: until then the kernel refuses every connection.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cut::{carry, Carried};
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
    let bind = || {
        let socket = tokio::net::UnixSocket::new_stream()?;
        socket.bind(path).map(|()| socket)
    };
    let socket = match bind() {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse && is_left_behind(path) => {
            let _ = fs::remove_file(path);
            bind()
        }
        bound => bound,
    }
    .map_err(|error| bind_error(path, &error))?;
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
    socket.listen(1024).map_err(|error| {
        let _ = fs::remove_file(path);
        bind_error(path, &error)
    })
}

/// True for a socket of this user that nothing listens on: a killed daemon
/// does not remove its own.
fn is_left_behind(path: &Path) -> bool {
    let Ok(file) = fs::symlink_metadata(path) else {
        return false;
    };
    // The credentials of a socket pair are the ones of this process.
    let ours = tokio::net::UnixStream::pair()
        .and_then(|(one, _)| one.peer_cred())
        .is_ok_and(|own| own.uid() == file.uid());
    file.file_type().is_socket()
        && ours
        && std::os::unix::net::UnixStream::connect(path)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
}

fn check_path(path: &Path) -> Result<(), ErrorObject> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(
            ErrorObject::new(ErrorCode::InvalidArgument, "The Unix socket path is empty.")
                .with_hint(
                "Pass the path of the socket to create, for example --unix /run/latchet/db.sock.",
            ),
        );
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

/// What it holds outlives the socket.
impl Carried for tokio::net::UnixStream {}

async fn forward_loop(
    session: Arc<dyn ServiceHost>,
    listener: tokio::net::UnixListener,
    peer: Target,
    port: u16,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(FORWARD_CONNECTIONS));
    let mut warned = None;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let (mut local, _address) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => { crate::services::accept_failed(error).await; continue }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    if crate::services::limit_warning_due(&mut warned) {
                        tracing::warn!(limit = FORWARD_CONNECTIONS, "unix forward is full: new connections are closed");
                    }
                    continue;
                };
                let session = session.clone();let peer=peer.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut remote = match crate::services::open_target(session.as_ref(),&peer,port).await {
                        Ok(stream) => stream.reset_unless_finished(),
                        Err(error) => {
                            debug!(%error, "unix forward: the dial failed");
                            return;
                        }
                    };
                    // A Unix socket cannot be reset: when the peer breaks off,
                    // the application still sees an ordinary end.
                    let _ = carry(&mut remote, &mut local).await;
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

    #[tokio::test]
    async fn a_socket_a_killed_daemon_left_is_replaced() {
        let dir = scratch_dir("left");
        let path = dir.join("f.sock");
        let live = bind_socket(&path).expect("bound");
        bind_socket(&path).expect_err("one that is served stays");
        drop(live);
        bind_socket(&path).expect("nothing listens on it");
        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Debug)]
    struct NoNode;

    impl ServiceHost for NoNode {
        fn session(&self) -> Result<Arc<crate::session::SessionLayer>, ErrorObject> {
            Err(ErrorObject::from_code(ErrorCode::Internal))
        }
        fn resolve(&self, _: &Target) -> Result<latchet_proto::identity::NodeId, ErrorObject> {
            Err(ErrorObject::from_code(ErrorCode::Internal))
        }
        fn publish(&self, _: latchet_proto::policy::Proto, _: u16) {}
        fn withdraw(&self, _: latchet_proto::policy::Proto, _: u16) {}
        fn report_service_health(&self, _: latchet_proto::policy::Proto, _: u16, _: bool) {}
    }

    /// The test starts itself again with a low limit on open files, so that it
    /// can reach the limit without disturbing the tests beside it.
    #[test]
    fn a_forward_outlives_running_out_of_file_descriptors() {
        use tokio::io::AsyncReadExt;
        const CHILD: &str = "LATCHET_TEST_NOFILE_CHILD";
        const NAME: &str =
            "sys::forward::unix::tests::a_forward_outlives_running_out_of_file_descriptors";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("ulimit -n 64 && exec \"$0\" --exact \"$1\" --test-threads=1")
                .arg(std::env::current_exe().expect("test binary"))
                .arg(NAME)
                .env(CHILD, "1")
                .status()
                .expect("run the test with few file descriptors");
            assert!(
                status.success(),
                "the test failed with few file descriptors"
            );
            return;
        }
        let dir = scratch_dir("nofile");
        let path = dir.join("f.sock");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (_stop, shutdown) = watch::channel(false);
            let peer = Target::Key(latchet_proto::identity::NodeId::from_bytes([1; 32]));
            forward_unix(Arc::new(NoNode), path.clone(), peer, 80, shutdown)
                .await
                .expect("forward");
            let mut held = Vec::new();
            while let Ok(file) = fs::File::open("/dev/null") {
                held.push(file);
            }
            // The one left goes to this side of the connection.
            held.pop();
            let _unserved = connect_local_forward(&path).await.expect("queued");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(held);
            let mut served = connect_local_forward(&path)
                .await
                .expect("the forward still listens");
            let mut buffer = [0u8; 1];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), served.read(&mut buffer));
            // There is no node behind this forward, so being served is being
            // closed.
            assert_eq!(read.await.expect("served").expect("read"), 0);
        });
        let _ = fs::remove_dir_all(&dir);
    }
}
