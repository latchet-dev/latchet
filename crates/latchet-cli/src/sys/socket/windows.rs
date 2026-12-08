//! Windows named pipe transport.
//!
//! The pipe name is derived from the state directory so that the CLI finds the
//! daemon of exactly one directory. The pipe accepts local clients only and is
//! the first instance of its name, so another process cannot listen in its
//! place. Its protected access list grants access to the daemon user and SYSTEM.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::time::Duration;

use super::DaemonProbe;
use latchet_core::sys::create_private_pipe;
use ring::digest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};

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

/// A listening pipe instance.
pub struct Listener {
    name: String,
    options: ServerOptions,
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
        let current = create_private_pipe(&options, &name)?;
        // Only the first instance may carry FILE_FLAG_FIRST_PIPE_INSTANCE; a
        // second create with the flag would be refused with ACCESS_DENIED and
        // would end the listener after one client.
        options.first_pipe_instance(false);
        Ok(Self {
            name,
            options,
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
            self.current = Some(create_private_pipe(&self.options, &self.name)?);
        }
        let current = self.current.take().expect("an instance was created above");
        current.connect().await?;
        // A fresh instance is created before the connection is handed out, so
        // the next client can connect while this one is being served.
        match create_private_pipe(&self.options, &self.name) {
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
}

enum Inner {
    Server(NamedPipeServer),
    Client(NamedPipeClient),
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
        match ClientOptions::new().open(OsStr::new(&name)) {
            Ok(pipe) => {
                return Ok(Stream {
                    inner: Inner::Client(pipe),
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
    match ClientOptions::new().open(OsStr::new(&name)) {
        Ok(_) => DaemonProbe::Running,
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
        let client = ClientOptions::new().open(&name).expect("connect");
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
            let mut client = ClientOptions::new().open(&name).expect("connect");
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
                let mut client = match ClientOptions::new().open(&name) {
                    Ok(client) => client,
                    Err(_) => {
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_secs(2);
                        loop {
                            match ClientOptions::new().open(&name) {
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
