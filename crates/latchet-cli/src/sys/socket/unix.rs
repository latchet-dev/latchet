//! Unix domain socket transport.
//!
//! The socket file sits in the state directory and is created with mode 0600,
//! so only the user that owns the directory can talk to the daemon.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};

use super::{DaemonProbe, OPERATOR_UID_FILE};
use latchet_proto::naming::DAEMON_SOCKET_FILE;

/// Runtime directory holding the Linux read-only daemon socket.
#[cfg(target_os = "linux")]
const READONLY_RUNTIME_DIR: &str = "/run/latchet";
/// Socket file name inside [`READONLY_RUNTIME_DIR`].
#[cfg(target_os = "linux")]
const READONLY_SOCKET_FILE: &str = "readonly.sock";
/// Longest operator UID record accepted from disk (decimal u32 + line ending).
const MAX_OPERATOR_RECORD: u64 = 64;

/// The socket file of a state directory.
pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DAEMON_SOCKET_FILE)
}

/// The read-only socket path for `state_dir`, when the platform and state
/// directory support one (the Linux system daemon at `/var/lib/latchet`).
pub fn readonly_socket_path(state_dir: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if crate::sys::state_dir::system_state_dir().as_deref() == Some(state_dir) {
            return Some(Path::new(READONLY_RUNTIME_DIR).join(READONLY_SOCKET_FILE));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = state_dir;
    None
}

/// Parses a single positive decimal UID from an operator record.
///
/// Rejects zero, negative values, signs, leading zeros, whitespace, and
/// multi-line content so malformed records always fail closed.
pub(crate) fn parse_operator_uid(raw: &str) -> Option<u32> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty()
        || trimmed.starts_with('0')
        || !trimmed.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let uid = trimmed.parse::<u32>().ok()?;
    (uid > 0).then_some(uid)
}

/// Reads the non-root numeric UID recorded by the Linux installer.
///
/// Missing, unreadable, or malformed records log a warning and return `None`
/// so the daemon skips binding the read-only socket and serves only
/// `daemon.sock`.
pub(crate) fn recorded_operator_uid(state_dir: &Path) -> Option<u32> {
    use std::io::Read;
    let path = state_dir.join(OPERATOR_UID_FILE);
    let mut text = String::new();
    match std::fs::File::open(&path) {
        Ok(file) => {
            if let Err(error) = file.take(MAX_OPERATOR_RECORD + 1).read_to_string(&mut text) {
                tracing::warn!(
                    %error,
                    file = %path.display(),
                    "could not read operator UID record; skipping read-only socket"
                );
                return None;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            tracing::warn!(
                file = %path.display(),
                "no operator UID recorded; skipping read-only socket"
            );
            return None;
        }
        Err(error) => {
            tracing::warn!(
                %error,
                file = %path.display(),
                "could not open operator UID record; skipping read-only socket"
            );
            return None;
        }
    }
    if text.len() as u64 > MAX_OPERATOR_RECORD {
        tracing::warn!(
            file = %path.display(),
            "operator UID record is too large; skipping read-only socket"
        );
        return None;
    }
    let parsed = parse_operator_uid(&text);
    if parsed.is_none() {
        tracing::warn!(
            file = %path.display(),
            "operator UID record is not a valid non-zero numeric UID; skipping read-only socket"
        );
    }
    parsed
}

/// Longest socket path the platform accepts, in bytes. `sun_path` is 104 bytes
/// on macOS and the BSDs and 108 on Linux, and the kernel needs one for the
/// terminating NUL.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const PATH_LIMIT: usize = 103;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
const PATH_LIMIT: usize = 107;

/// The path limit when the socket of `state_dir` would exceed it. Such a
/// daemon can never run there, and bind and connect would otherwise fail with
/// an opaque error.
pub fn path_over_limit(state_dir: &Path) -> Option<usize> {
    use std::os::unix::ffi::OsStrExt;
    (socket_path(state_dir).as_os_str().as_bytes().len() > PATH_LIMIT).then_some(PATH_LIMIT)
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
        if path.exists() {
            // A live daemon answers on the socket; a file it left behind does
            // not. Only the second may be replaced, so starting a second daemon
            // cannot unlink the socket the running one serves.
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another daemon is already listening in this state directory",
                ));
            }
            std::fs::remove_file(&path)?;
        }
        let inner = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { inner, path })
    }

    /// The socket file the daemon is reachable on.
    pub fn address(&self) -> String {
        self.path.display().to_string()
    }
}

impl Listener {
    /// Waits for the next client.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        let (stream, _address) = self.inner.accept().await?;
        Ok(Stream { inner: stream })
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

/// A read-only Unix domain socket listener gated by kernel `SO_PEERCRED`.
///
/// Only peers with UID 0 or the recorded operator UID are accepted; any other
/// peer is dropped immediately upon `accept()` before any handler task is
/// spawned or request bytes are read.
pub struct ReadOnlyListener {
    inner: UnixListener,
    path: PathBuf,
    allowed_uid: u32,
}

impl ReadOnlyListener {
    /// Binds `/run/latchet/readonly.sock` when `state_dir` is the Linux system
    /// state directory and `operator.uid` contains a valid non-zero UID.
    ///
    /// Returns `None` (logging a warning on missing/malformed `operator.uid`
    /// or bind errors) so the daemon continues serving `daemon.sock`.
    pub fn bind(state_dir: &Path) -> Option<Self> {
        let path = readonly_socket_path(state_dir)?;
        let allowed_uid = recorded_operator_uid(state_dir)?;
        match Self::bind_at(&path, allowed_uid) {
            Ok(listener) => Some(listener),
            Err(error) => {
                tracing::warn!(
                    %error,
                    path = %path.display(),
                    "could not bind read-only daemon socket; serving daemon.sock only"
                );
                None
            }
        }
    }

    /// Binds a read-only listener at an explicit `path` allowing `allowed_uid`
    /// and root (`0`).
    pub(crate) fn bind_at(path: &Path, allowed_uid: u32) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another daemon is already listening on the read-only socket",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let inner = UnixListener::bind(path)?;
        // Mode 0666 allows the non-root operator UID to connect without adding
        // CAP_CHOWN or a system group; access control is enforced by kernel
        // SO_PEERCRED in accept().
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(Self {
            inner,
            path: path.to_path_buf(),
            allowed_uid,
        })
    }

    /// Waits for the next authorized client connection.
    ///
    /// Peer credentials are checked immediately via `SO_PEERCRED` before
    /// returning, dropping unauthorized peers without allocating a handler task
    /// or reading any request bytes.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            let (stream, _address) = self.inner.accept().await?;
            match stream.peer_cred() {
                Ok(cred) => {
                    let uid = cred.uid();
                    if uid == 0 || uid == self.allowed_uid {
                        return Ok(Stream { inner: stream });
                    }
                    tracing::debug!(
                        peer_uid = uid,
                        allowed_uid = self.allowed_uid,
                        "rejected unauthorized peer on read-only socket"
                    );
                    drop(stream);
                }
                Err(error) => {
                    tracing::debug!(
                        %error,
                        "rejected peer on read-only socket: failed to read peer credentials"
                    );
                    drop(stream);
                }
            }
        }
    }

    /// Removes the read-only socket file. Called on clean shutdown.
    pub fn close(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Connects to the read-only daemon socket for `state_dir`, if applicable.
pub async fn connect_readonly(state_dir: &Path) -> io::Result<Stream> {
    let Some(path) = readonly_socket_path(state_dir) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no read-only socket for this state directory",
        ));
    };
    let stream = UnixStream::connect(path).await?;
    Ok(Stream { inner: stream })
}

/// Checks whether a live daemon is listening on the read-only socket for
/// `state_dir`.
pub fn probe_readonly(state_dir: &Path) -> DaemonProbe {
    let Some(path) = readonly_socket_path(state_dir) else {
        return DaemonProbe::NotRunning;
    };
    match std::os::unix::net::UnixStream::connect(path) {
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
        let directory = test_directory("fresh");
        let listener = Listener::bind(&directory).expect("a fresh socket");
        assert!(listener.address().ends_with("daemon.sock"));
        std::os::unix::net::UnixStream::connect(socket_path(&directory)).expect("it accepts");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn operator_uid_record_accepts_only_a_positive_decimal_uid() {
        let directory = test_directory("operator-uid");
        let record = directory.join(OPERATOR_UID_FILE);
        assert!(
            recorded_operator_uid(&directory).is_none(),
            "missing record"
        );

        for (good, expected) in [
            ("1000", 1000),
            ("1000\n", 1000),
            ("1001\r\n", 1001),
            ("65534\n", 65534),
        ] {
            std::fs::write(&record, good).expect("write record");
            assert_eq!(
                recorded_operator_uid(&directory),
                Some(expected),
                "{good:?}"
            );
        }

        for bad in [
            String::new(),
            String::from("\n"),
            String::from("0"),
            String::from("0\n"),
            String::from("01000"),
            String::from("-1"),
            String::from("+1000"),
            String::from(" 1000"),
            String::from("1000 "),
            String::from("1000\n1001"),
            String::from("root"),
            String::from("99999999999999999999"),
            format!("1000{}", " ".repeat(100)),
        ] {
            std::fs::write(&record, &bad).expect("write record");
            assert!(recorded_operator_uid(&directory).is_none(), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn readonly_listener_enforces_peer_cred_and_removes_socket_on_close() {
        use tokio::io::AsyncReadExt;

        let directory = test_directory("readonly-peercred");
        let ro_path = directory.join("readonly.sock");

        // Determine the current effective UID via a local socket pair's peer_cred.
        let (a, _b) = UnixStream::pair().expect("unix pair");
        let my_uid = a.peer_cred().expect("peer_cred").uid();

        // 1. Authorized UID (matching current process UID) is accepted.
        let mut allowed_listener =
            ReadOnlyListener::bind_at(&ro_path, my_uid).expect("bind allowed");
        let mode = std::fs::metadata(&ro_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o666);

        let connect_task = tokio::spawn({
            let path = ro_path.clone();
            async move { UnixStream::connect(&path).await.expect("connect") }
        });
        let accepted = allowed_listener.accept().await.expect("accept allowed");
        let _client = connect_task.await.expect("join");
        drop(accepted);
        allowed_listener.close();
        assert!(!ro_path.exists(), "close must remove readonly.sock");

        // 2. Unauthorized UID (if not running as root, which is always allowed)
        // is dropped immediately without any protocol response.
        if my_uid != 0 {
            let other_uid = if my_uid == 1 { 2 } else { my_uid - 1 };
            let mut denied_listener =
                ReadOnlyListener::bind_at(&ro_path, other_uid).expect("bind denied");
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server_task = tokio::spawn(async move {
                let mut rx = shutdown_rx;
                tokio::select! {
                    _ = rx.changed() => {}
                    res = denied_listener.accept() => {
                        panic!("unauthorized peer must never be returned by accept: {:?}", res.err());
                    }
                }
                denied_listener.close();
            });

            let mut client = UnixStream::connect(&ro_path).await.expect("connect");
            let mut buf = [0u8; 16];
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
                .await
                .expect("peer should be closed promptly")
                .expect("read");
            assert_eq!(n, 0, "unauthorized peer must receive EOF with zero bytes");

            let _ = shutdown_tx.send(true);
            server_task.await.expect("server shutdown");
            assert!(!ro_path.exists(), "close must remove readonly.sock");
        }

        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn saturating_readonly_socket_does_not_block_primary_daemon_socket() {
        use crate::daemon::protocol::{
            read_frame, write_frame, Method, Request, Response, LOCAL_PROTOCOL_VERSION,
        };
        use crate::daemon::server::{self, Handler, HandlerFuture, ReadOnlyHandler};
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;

        struct DummyHandler;
        impl Handler for DummyHandler {
            fn handle(&self, _method: Method, _params: serde_json::Value) -> HandlerFuture {
                Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
            }
        }

        let directory = test_directory("readonly-semaphore");
        let ro_path = directory.join("readonly.sock");
        let (a, _b) = UnixStream::pair().expect("unix pair");
        let my_uid = a.peer_cred().expect("peer_cred").uid();

        let primary_listener = Listener::bind(&directory).expect("bind primary");
        let ro_listener = ReadOnlyListener::bind_at(&ro_path, my_uid).expect("bind readonly");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let handler: Arc<dyn Handler> = Arc::new(DummyHandler);
        let ro_handler: Arc<dyn Handler> = Arc::new(ReadOnlyHandler::new(Arc::clone(&handler)));
        let primary_task = tokio::spawn(server::serve(
            primary_listener,
            handler,
            shutdown_rx.clone(),
        ));
        let ro_task = tokio::spawn(server::serve_readonly(ro_listener, ro_handler, shutdown_rx));

        // Hold 20 idle connections open on readonly.sock (> MAX_CONNECTIONS = 16).
        let mut held = Vec::new();
        for _ in 0..20 {
            let mut s = UnixStream::connect(&ro_path).await.expect("ro connect");
            // Write 1 byte of the 4-byte length header so the server task stays blocked in read_frame.
            let _ = s.write_all(&[0u8]).await;
            held.push(s);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Primary daemon.sock must still answer immediately.
        let mut admin = connect(&directory).await.expect("primary connect");
        let req = Request {
            v: LOCAL_PROTOCOL_VERSION,
            id: 42,
            method: Method::Down.as_str().to_owned(),
            params: serde_json::json!({}),
        };
        let payload = serde_json::to_vec(&req).expect("encode");
        write_frame(&mut admin, &payload).await.expect("write");
        let body = tokio::time::timeout(std::time::Duration::from_secs(2), read_frame(&mut admin))
            .await
            .expect("primary socket must not be blocked by readonly saturation")
            .expect("read");
        let resp: Response = serde_json::from_slice(&body).expect("decode");
        assert_eq!(resp.id, 42);
        assert!(resp.error.is_none());

        drop(held);
        let _ = shutdown_tx.send(true);
        primary_task.await.expect("primary shutdown");
        ro_task.await.expect("readonly shutdown");
        assert!(!ro_path.exists(), "readonly.sock removed on clean shutdown");
        assert!(
            !socket_path(&directory).exists(),
            "daemon.sock removed on clean shutdown"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}
