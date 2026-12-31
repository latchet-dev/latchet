//! Private files, the local socket, keepalive and signals on Unix.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub use latchet_core::sys::{create_private_dir, sync_parent};
use socket2::{SockRef, TcpKeepalive};
pub use tokio::net::{UnixListener as LocalListener, UnixStream as LocalStream};

#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::limits::USER_TIMEOUT;
use crate::limits::{KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_PROBES};

/// Replaces an owner-only file atomically and durably.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    latchet_core::sys::write_atomic_private(path, bytes)
}

/// Reads a file of at most `limit` bytes; `None` when it does not exist.
pub fn read_bounded(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("the file is larger than its limit"));
    }
    Ok(Some(bytes))
}

/// Refuses a key file that other local users can read.
pub fn check_private(path: &Path) -> io::Result<()> {
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the key file is readable by other local users; run chmod 600 on it",
        ));
    }
    Ok(())
}

pub fn remove_file_durably(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => sync_parent(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    sync_parent(to)
}

/// Removes a directory with its content; a missing one is done already.
pub fn remove_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => sync_parent(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Held for as long as one gateway uses the state directory.
#[derive(Debug)]
pub struct StateLock(#[allow(dead_code)] File);

pub fn lock_state(state_dir: &Path) -> io::Result<StateLock> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state_dir.join("gateway.lock"))?;
    file.try_lock()?;
    Ok(StateLock(file))
}

/// Binds the local socket, readable and writable by the owner only. The caller
/// holds the state lock, so a socket file that exists is a leftover.
pub fn bind_local(path: &Path) -> io::Result<LocalListener> {
    latchet_core::sys::unix_socket::bind_owner_only(
        path,
        latchet_core::sys::unix_socket::ExistingPolicy::ReplaceStaleSocket,
    )
}

/// Verifies that a local control client belongs to the owning user or root.
pub fn verify_local_peer(stream: &LocalStream) -> io::Result<u32> {
    latchet_core::sys::unix_socket::verify_peer_uid(
        stream,
        latchet_core::sys::unix_socket::PeerUidPolicy::OwnerOrRoot,
    )
}

pub async fn connect_local(path: &Path) -> io::Result<LocalStream> {
    LocalStream::connect(path).await
}

/// Turns on the keepalive that notices a device that lost power or network.
pub fn keepalive(stream: &tokio::net::TcpStream) -> io::Result<()> {
    let settings = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_PROBES);
    let socket = SockRef::from(stream);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket.set_tcp_user_timeout(Some(USER_TIMEOUT))?;
    socket.set_tcp_keepalive(&settings)
}

/// A second handle on a socket, to ask for its error while TLS owns it.
pub fn watch_socket(stream: &tokio::net::TcpStream) -> io::Result<socket2::Socket> {
    SockRef::from(stream).try_clone()
}

/// Waits for SIGINT or SIGTERM.
pub async fn shutdown_signal() -> io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keepalive_carries_the_limits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        keepalive(&stream).unwrap();
        let socket = SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(USER_TIMEOUT));
    }

    #[test]
    fn private_files_are_owner_only_and_bounded() {
        let dir = std::env::temp_dir().join(format!("mcu-sys-{}", std::process::id()));
        create_private_dir(&dir).unwrap();
        let path = dir.join("key");
        write_private(&path, b"12345").unwrap();
        check_private(&path).unwrap();
        assert_eq!(read_bounded(&path, 5).unwrap().unwrap(), b"12345");
        assert!(read_bounded(&path, 4).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(check_private(&path).is_err());
        let lock = lock_state(&dir).unwrap();
        assert!(lock_state(&dir).is_err());
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn local_socket_binds_owner_only_replaces_stale_and_verifies_peer() {
        let dir = std::env::temp_dir().join(format!("mcu-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("control.sock");

        let listener = bind_local(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("control.sock")]);

        let (client, server) = tokio::join!(connect_local(&path), listener.accept());
        let _client = client.unwrap();
        let (server_stream, _) = server.unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            verify_local_peer(&server_stream).unwrap(),
            fs::metadata(&dir).unwrap().uid()
        );

        // Stale socket is replaced cleanly after the previous listener drops.
        drop(listener);
        assert!(path.exists());
        let replacement = bind_local(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(replacement);
        fs::remove_dir_all(dir).unwrap();
    }
}
