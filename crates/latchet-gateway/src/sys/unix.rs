//! Private files, the local socket, keepalive and signals on Unix.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::IpAddr;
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
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = LocalListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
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
    SockRef::from(stream).set_tcp_keepalive(&settings)
}

/// Ends a connection whose data is not taken for this long. That includes a peer
/// that is alive but does not read.
pub fn user_timeout(stream: &tokio::net::TcpStream) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    SockRef::from(stream).set_tcp_user_timeout(Some(USER_TIMEOUT))?;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
    Ok(())
}

/// The hardware address of a machine that this host has just talked to over one
/// of `interfaces`.
#[cfg(target_os = "linux")]
pub fn hardware_address(address: IpAddr, interfaces: &[&str]) -> io::Result<String> {
    let table = fs::read_to_string("/proc/self/net/arp")?;
    hardware_address_in(&table, address, interfaces)
}

#[cfg(not(target_os = "linux"))]
pub fn hardware_address(_: IpAddr, _: &[&str]) -> io::Result<String> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Reads the address from the kernel's table: IP address, type, flags, hardware
/// address, mask and device. Other interfaces are left out, as anyone there can
/// claim the address. Two of `interfaces` that disagree say nothing.
#[cfg(any(target_os = "linux", test))]
fn hardware_address_in(table: &str, address: IpAddr, interfaces: &[&str]) -> io::Result<String> {
    /// The kernel knows the hardware address.
    const COMPLETE: u32 = 0x2;
    let mut found = table.lines().skip(1).filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let ip: IpAddr = fields.next()?.parse().ok()?;
        let flags = fields.nth(1)?.strip_prefix("0x")?;
        let flags = u32::from_str_radix(flags, 16).ok()?;
        let hardware = fields.next()?;
        let here = interfaces.contains(&fields.nth(1)?);
        (ip == address && here && flags & COMPLETE != 0).then_some(hardware)
    });
    match found.next() {
        Some(first) if found.all(|other| other == first) => Ok(first.to_ascii_lowercase()),
        _ => Err(io::ErrorKind::NotFound.into()),
    }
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
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(SockRef::from(&stream).tcp_user_timeout().unwrap(), None);
        user_timeout(&stream).unwrap();
        let socket = SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(USER_TIMEOUT));
    }

    #[test]
    fn the_hardware_address_is_read_from_a_complete_entry() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device
10.0.1.23        0x1         0x2         02:42:AC:11:00:02     *        eth0
10.0.1.2         0x1         0x6         02:42:ac:11:00:09     *        eth0
10.0.1.24        0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.1.25        0x1         0x2         02:42:ac:11:00:03     *        eth0
10.0.1.25        0x1         0x2         02:42:ac:11:00:04     *        eth1
";
        let on = |address: &str, interfaces: &[&str]| {
            hardware_address_in(table, address.parse().unwrap(), interfaces).ok()
        };
        let read = |address: &str| on(address, &["eth0", "eth1"]);
        assert_eq!(
            on("10.0.1.25", &["eth0"]).as_deref(),
            Some("02:42:ac:11:00:03")
        );
        assert_eq!(on("10.0.1.23", &["eth1"]), None);
        assert_eq!(read("10.0.1.23").as_deref(), Some("02:42:ac:11:00:02"));
        assert_eq!(read("10.0.1.2").as_deref(), Some("02:42:ac:11:00:09"));
        for unknown in ["10.0.1.24", "10.0.1.25", "10.0.1.26"] {
            assert_eq!(read(unknown), None, "{unknown}");
        }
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
}
