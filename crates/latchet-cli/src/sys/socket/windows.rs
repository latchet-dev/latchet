//! Windows named pipe transport.
//!
//! The pipe name is derived from the state directory so that the CLI finds the
//! daemon of exactly one directory. The pipe accepts local clients only and is
//! the first instance of its name, so another process cannot listen in its
//! place. Its protected access list grants access to the daemon user and SYSTEM.
//! A daemon running as SYSTEM grants Administrators, and the account the
//! installer recorded in the state directory may read and write the pipe.

use std::io;
use std::path::Path;
use std::time::Duration;

use super::{DaemonProbe, OPERATOR_SID_FILE};
use latchet_core::sys::{
    create_private_pipe, open_daemon_pipe, pipe_client_is_administrator, probe_daemon_pipe,
    OperatorSid,
};
use ring::digest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};

/// How long a client keeps trying to open the pipe while the daemon starts.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Pause between connect attempts.
const CONNECT_RETRY: Duration = Duration::from_millis(20);

/// The pipe name of a state directory.
///
/// The digest makes the name stable for one directory and different between
/// directories without embedding a path that could contain characters a pipe
/// name rejects.
pub fn pipe_name(state_dir: &Path) -> io::Result<String> {
    let absolute = std::path::absolute(state_dir)?;
    let mut text = absolute.to_string_lossy().to_lowercase();
    // Windows paths compare case insensitively; the canonical form above only
    // normalises the case, so two spellings of one directory share a pipe.
    text = text.replace('/', "\\");
    let digest = digest::digest(&digest::SHA256, text.as_bytes());
    let mut name = String::from("\\\\.\\pipe\\latchet-");
    for byte in &digest.as_ref()[..16] {
        name.push_str(&format!("{byte:02x}"));
    }
    Ok(name)
}

/// The longest record the installer writes: an account SID and a line end.
const MAX_OPERATOR_RECORD: u64 = 256;

/// Reads the account the installer recorded as allowed to control this
/// daemon. A missing record means administrators only; an unreadable or
/// malformed one is reported once and means the same.
fn recorded_operator(state_dir: &Path) -> Option<OperatorSid> {
    use std::io::Read;
    let path = state_dir.join(OPERATOR_SID_FILE);
    let mut text = String::new();
    match std::fs::File::open(&path) {
        Ok(file) => {
            if let Err(error) = file.take(MAX_OPERATOR_RECORD).read_to_string(&mut text) {
                tracing::warn!(%error, "the recorded operator account could not be read; only administrators can control this node");
                return None;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(%error, "the recorded operator account could not be read; only administrators can control this node");
            return None;
        }
    }
    let sid = text.trim_end_matches(['\r', '\n']);
    let parsed = OperatorSid::parse(sid);
    if parsed.is_none() {
        tracing::warn!(
            file = %path.display(),
            "the recorded operator account is not an account SID; only administrators can control this node"
        );
    }
    parsed
}

/// A listening pipe instance.
pub struct Listener {
    name: String,
    options: ServerOptions,
    operator: Option<OperatorSid>,
    current: Option<NamedPipeServer>,
}

impl Listener {
    /// Creates the first pipe instance for a state directory.
    ///
    /// Creating the first instance fails when another daemon already listens on
    /// the name, which is what makes a second daemon on one directory fail.
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        let name = pipe_name(state_dir)?;
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(true)
            .reject_remote_clients(true);
        let operator = recorded_operator(state_dir);
        let current = create_private_pipe(&options, &name, operator.as_ref())?;
        // Only the first instance may carry FILE_FLAG_FIRST_PIPE_INSTANCE; a
        // second create with the flag would be refused with ACCESS_DENIED and
        // would end the listener after one client.
        options.first_pipe_instance(false);
        Ok(Self {
            name,
            options,
            operator,
            current: Some(current),
        })
    }

    /// The pipe name the daemon is reachable on.
    pub fn address(&self) -> String {
        self.name.clone()
    }
}

impl Listener {
    /// Waits for the next client and prepares the following instance.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        // The previous accept may have failed to create the next instance. Try
        // again here instead of leaving the listener permanently dead.
        if self.current.is_none() {
            self.current = Some(create_private_pipe(
                &self.options,
                &self.name,
                self.operator.as_ref(),
            )?);
        }
        let current = self.current.take().expect("an instance was created above");
        current.connect().await?;
        // A fresh instance is created before the connection is handed out, so
        // the next client can connect while this one is being served.
        match create_private_pipe(&self.options, &self.name, self.operator.as_ref()) {
            Ok(next) => self.current = Some(next),
            Err(error) => {
                // Keep serving the accepted client; the next accept retries
                // creating the instance and can recover.
                self.current = None;
                tracing::warn!(%error, "the next named pipe instance could not be created");
            }
        }
        Ok(Stream {
            inner: Inner::Server(current),
            operator: self.operator.is_some(),
        })
    }

    /// The pipe needs no cleanup; closing the last handle removes it.
    pub fn close(&mut self) {
        self.current = None;
    }
}

/// An accepted or connected client stream.
pub struct Stream {
    inner: Inner,
    /// Whether an account without administrator rights can be on it.
    operator: bool,
}

impl Stream {
    /// Whether the client may choose the networks of this machine. The account
    /// the installer recorded controls the node an administrator set up, but a
    /// network it adds could take over the names and routes of every account.
    ///
    /// Ask after a request was read.
    pub fn may_add_networks(&self) -> bool {
        match &self.inner {
            Inner::Server(pipe) if self.operator => pipe_client_is_administrator(pipe)
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "the rights of a client could not be read");
                    false
                }),
            _ => true,
        }
    }
}

impl Stream {
    /// Splits the stream into owned read and write halves.
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        let shared = std::sync::Arc::new(std::sync::Mutex::new(self.inner));
        (
            ReadHalf {
                inner: std::sync::Arc::clone(&shared),
            },
            WriteHalf { inner: shared },
        )
    }
}

enum Inner {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
}

/// Owned read half of a local control stream.
pub struct ReadHalf {
    inner: std::sync::Arc<std::sync::Mutex<Inner>>,
}

impl ReadHalf {
    /// Resolves once the peer closes the named pipe, even if unread bytes
    /// remain in the pipe buffer.
    pub async fn wait_closed(&self) {
        loop {
            let closed = {
                let guard = self.inner.lock().expect("pipe lock");
                let res = match &*guard {
                    Inner::Server(pipe) => pipe.try_write(&[]),
                    Inner::Client(pipe) => pipe.try_write(&[]),
                };
                matches!(res, Err(error) if error.kind() != io::ErrorKind::WouldBlock)
            };
            if closed {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("pipe lock");
        match &mut *guard {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_read(cx, buf),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_read(cx, buf),
        }
    }
}

/// Owned write half of a local control stream.
pub struct WriteHalf {
    inner: std::sync::Arc<std::sync::Mutex<Inner>>,
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut guard = self.inner.lock().expect("pipe lock");
        match &mut *guard {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_write(cx, buf),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("pipe lock");
        match &mut *guard {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_flush(cx),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut guard = self.inner.lock().expect("pipe lock");
        match &mut *guard {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_shutdown(cx),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_read(cx, buf),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_write(cx, buf),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_flush(cx),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::Server(pipe) => std::pin::Pin::new(pipe).poll_shutdown(cx),
            Inner::Client(pipe) => std::pin::Pin::new(pipe).poll_shutdown(cx),
        }
    }
}

/// Opens the pipe of a state directory.
pub async fn connect(state_dir: &Path) -> io::Result<Stream> {
    let name = pipe_name(state_dir)?;
    let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
    loop {
        match open_daemon_pipe(&name) {
            Ok(pipe) => {
                return Ok(Stream {
                    inner: Inner::Client(pipe),
                    operator: false,
                })
            }
            Err(error) if std::time::Instant::now() >= deadline => return Err(error),
            Err(_) => tokio::time::sleep(CONNECT_RETRY).await,
        }
    }
}

/// Checks whether a live daemon is listening for `state_dir` without waiting.
pub fn probe(state_dir: &Path) -> DaemonProbe {
    let Ok(name) = pipe_name(state_dir) else {
        return DaemonProbe::NotRunning;
    };
    match probe_daemon_pipe(&name) {
        Ok(()) => DaemonProbe::Running,
        // ERROR_PIPE_BUSY (231) means the pipe exists and another client is on it.
        Err(error) if error.raw_os_error() == Some(231) => DaemonProbe::Running,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            DaemonProbe::PermissionDenied
        }
        Err(_) => DaemonProbe::NotRunning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pipe_name_has_the_windows_prefix_and_a_32_hex_digest() {
        let name = pipe_name(Path::new(r"C:\Users\test\latchet")).expect("name");
        let suffix = name
            .strip_prefix(r"\\.\pipe\latchet-")
            .expect("the Windows pipe prefix");
        assert_eq!(suffix.len(), 32, "16 digest bytes, two hex digits each");
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn only_a_well_formed_operator_record_is_used() {
        let dir =
            std::env::temp_dir().join(format!("latchet-operator-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test dir");
        let record = dir.join(OPERATOR_SID_FILE);
        assert!(recorded_operator(&dir).is_none(), "no record");
        for good in [
            "S-1-5-21-1004336348-1177238915-682003330-1001",
            "S-1-5-21-1004336348-1177238915-682003330-1001\r\n",
        ] {
            std::fs::write(&record, good).expect("write record");
            assert!(recorded_operator(&dir).is_some(), "{good:?}");
        }
        for bad in [
            String::new(),
            String::from("S-1-1-0"),
            String::from("S-1-5-32-545"),
            String::from("S-1-5-21-1004336348-1177238915-682003330-1001;(A;;GA;;;WD)"),
            String::from("S-1-5-21-1004336348-1177238915-682003330-1001\nS-1-1-0"),
            format!("S-1-5-21-1-2-3-1001{}", " ".repeat(300)),
        ] {
            std::fs::write(&record, &bad).expect("write record");
            assert!(recorded_operator(&dir).is_none(), "{bad:?}");
        }
        std::fs::remove_dir_all(&dir).expect("remove test dir");
    }

    #[cfg(windows)]
    fn test_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("latchet-pipe-test-{}-{label}", std::process::id()))
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_pipe_can_be_bound_and_connected() {
        let dir = test_dir("one");
        let mut listener = Listener::bind(&dir).expect("bind");
        let name = listener.address();
        let client = open_daemon_pipe(&name).expect("connect");
        let stream = listener.accept().await.expect("accept");
        drop(stream);
        drop(client);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn one_listener_serves_three_clients_in_a_row() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = test_dir("sequential");
        let mut listener = Listener::bind(&dir).expect("bind");
        for round in 0..3 {
            let name = listener.address();
            let mut client = open_daemon_pipe(&name).expect("connect");
            let mut stream = listener.accept().await.expect("accept");
            let payload = [round as u8; 4];
            stream.write_all(&payload).await.expect("write");
            let mut echoed = [0u8; 4];
            client.read_exact(&mut echoed).await.expect("read");
            assert_eq!(echoed, payload, "round {round}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn one_listener_serves_four_concurrent_clients() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = test_dir("concurrent");
        let mut listener = Listener::bind(&dir).expect("bind");
        let name = listener.address();
        let mut clients = Vec::new();
        for round in 0..4u8 {
            let name = name.clone();
            clients.push(tokio::spawn(async move {
                let mut client = match open_daemon_pipe(&name) {
                    Ok(client) => client,
                    Err(_) => {
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_secs(2);
                        loop {
                            match open_daemon_pipe(&name) {
                                Ok(client) => break client,
                                Err(error) if std::time::Instant::now() < deadline => {
                                    let _ = error;
                                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                                }
                                Err(error) => panic!("concurrent connect: {error}"),
                            }
                        }
                    }
                };
                let mut echoed = [0u8; 4];
                client.read_exact(&mut echoed).await.expect("read");
                echoed
            }));
            let mut stream = listener.accept().await.expect("accept");
            stream.write_all(&[round; 4]).await.expect("write");
        }
        for (round, client) in clients.into_iter().enumerate() {
            let echoed = client.await.expect("join");
            assert_eq!(echoed, [round as u8; 4], "concurrent round {round}");
        }
    }
}
