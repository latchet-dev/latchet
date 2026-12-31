//! Unix domain socket transport.
//!
//! The socket file sits in the state directory and is created with mode 0600,
//! so only the user that owns the directory can talk to the daemon.

use std::io;
use std::path::{Path, PathBuf};

use latchet_core::sys::unix_socket::{
    bind_owner_only, verify_peer_uid, ExistingPolicy, PeerUidPolicy, SUN_PATH_LIMIT,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};

use super::DaemonProbe;
use latchet_proto::naming::DAEMON_SOCKET_FILE;

/// The socket file of a state directory.
pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DAEMON_SOCKET_FILE)
}

/// The path limit when the socket of `state_dir` would exceed it. Such a
/// daemon can never run there, and bind and connect would otherwise fail with
/// an opaque error.
pub fn path_over_limit(state_dir: &Path) -> Option<usize> {
    use std::os::unix::ffi::OsStrExt;
    (socket_path(state_dir).as_os_str().as_bytes().len() > SUN_PATH_LIMIT).then_some(SUN_PATH_LIMIT)
}

/// A listening socket bound by the daemon.
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
}

impl Listener {
    /// Binds the socket for a state directory.
    ///
    /// A leftover file from a daemon that died is replaced; the caller checks
    /// first whether a live daemon answers on it.
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        let path = socket_path(state_dir);
        let inner = bind_owner_only(&path, ExistingPolicy::ReplaceStaleSocket)?;
        Ok(Self { inner, path })
    }

    /// The socket file the daemon is reachable on.
    pub fn address(&self) -> String {
        self.path.display().to_string()
    }
}

impl Listener {
    /// Waits for the next authorized client.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            let (stream, _address) = self.inner.accept().await?;
            if let Err(error) = verify_peer_uid(&stream, PeerUidPolicy::OwnerOrRoot) {
                tracing::debug!(%error, "daemon socket rejected unauthorized peer");
                continue;
            }
            return Ok(Stream { inner: stream });
        }
    }

    /// Removes the socket file. Called on a clean shutdown only.
    pub fn close(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// An accepted or connected client stream.
pub struct Stream {
    inner: UnixStream,
}

impl Stream {
    /// Whether the client may choose the networks of this machine: verified
    /// from the kernel peer credentials of the Unix domain socket.
    pub fn may_add_networks(&self) -> bool {
        verify_peer_uid(&self.inner, PeerUidPolicy::OwnerOrRoot).is_ok()
    }

    /// Splits the stream into owned read and write halves.
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        let (read, write) = self.inner.into_split();
        (ReadHalf { inner: read }, WriteHalf { inner: write })
    }
}

/// Owned read half of a local control stream.
pub struct ReadHalf {
    inner: tokio::net::unix::OwnedReadHalf,
}

impl ReadHalf {
    /// Resolves once the peer closes the IPC connection, even if unread bytes
    /// remain in the kernel receive buffer.
    pub async fn wait_closed(&self) {
        loop {
            match self
                .inner
                .as_ref()
                .ready(tokio::io::Interest::WRITABLE)
                .await
            {
                Ok(ready) if ready.is_write_closed() => return,
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                Err(_) => return,
            }
        }
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// Owned write half of a local control stream.
pub struct WriteHalf {
    inner: tokio::net::unix::OwnedWriteHalf,
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Connects to the daemon of a state directory.
pub async fn connect(state_dir: &Path) -> io::Result<Stream> {
    let stream = UnixStream::connect(socket_path(state_dir)).await?;
    Ok(Stream { inner: stream })
}

/// Checks whether a live daemon is listening for `state_dir`.
///
/// Connecting directly instead of only checking file existence ignores stale
/// sockets left behind by a crashed daemon and detects permission failures on
/// both the state directory and the socket file.
pub fn probe(state_dir: &Path) -> DaemonProbe {
    match std::os::unix::net::UnixStream::connect(socket_path(state_dir)) {
        Ok(_) => DaemonProbe::Running,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            DaemonProbe::PermissionDenied
        }
        Err(_) => DaemonProbe::NotRunning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_directory(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("latchet-socket-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("temp dir");
        directory
    }

    #[tokio::test]
    async fn a_live_daemon_socket_is_never_replaced_and_a_stale_one_is() {
        let directory = test_directory("live");
        let path = socket_path(&directory);

        // A live listener stands in for a running daemon. Starting a second
        // daemon must fail rather than unlink the socket the first one serves.
        let live = std::os::unix::net::UnixListener::bind(&path).expect("live socket");
        let error = match Listener::bind(&directory) {
            Ok(_) => panic!("a second daemon must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        std::os::unix::net::UnixStream::connect(&path).expect("the live socket still accepts");
        drop(live);
        // A child process another test starts holds a copy until its exec.
        while std::os::unix::net::UnixStream::connect(&path).is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        // The file left by a stopped listener has no one behind it.
        assert!(path.exists(), "the test needs a leftover socket file");
        let _listener = Listener::bind(&directory).expect("a stale socket is replaced");
        std::os::unix::net::UnixStream::connect(&path).expect("the new socket accepts");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn binding_a_missing_socket_creates_it() {
        use std::os::unix::fs::PermissionsExt;

        let directory = test_directory("fresh");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
            .expect("shared mode");
        let mut listener = Listener::bind(&directory).expect("a fresh socket");
        let path = socket_path(&directory);
        assert!(listener.address().ends_with("daemon.sock"));
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let entries: Vec<_> = std::fs::read_dir(&directory)
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from(DAEMON_SOCKET_FILE)]);

        let (client, server) = tokio::join!(connect(&directory), listener.accept());
        let _client = client.expect("connect");
        let server_stream = server.expect("accept");
        assert!(server_stream.may_add_networks());

        let _ = std::fs::remove_dir_all(&directory);
    }
}
