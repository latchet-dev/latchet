//! The gateway runs on Unix only. These stubs keep the workspace building
//! elsewhere and fail every operation.

use std::io;
use std::net::IpAddr;
use std::path::Path;

use tokio::net::TcpStream;

/// A stream that never connects.
pub type LocalStream = TcpStream;

fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the MCU gateway runs on Unix only",
    ))
}

pub struct LocalListener;

impl LocalListener {
    pub async fn accept(&self) -> io::Result<(LocalStream, ())> {
        unsupported()
    }
}

#[derive(Debug)]
pub struct StateLock;

pub fn create_private_dir(_: &Path) -> io::Result<()> {
    unsupported()
}
pub fn sync_parent(_: &Path) -> io::Result<()> {
    unsupported()
}
pub fn write_private(_: &Path, _: &[u8]) -> io::Result<()> {
    unsupported()
}
pub fn read_bounded(_: &Path, _: usize) -> io::Result<Option<Vec<u8>>> {
    unsupported()
}
pub fn check_private(_: &Path) -> io::Result<()> {
    unsupported()
}
pub fn remove_file_durably(_: &Path) -> io::Result<()> {
    unsupported()
}
pub fn rename_durably(_: &Path, _: &Path) -> io::Result<()> {
    unsupported()
}
pub fn remove_dir(_: &Path) -> io::Result<()> {
    unsupported()
}
pub fn lock_state(_: &Path) -> io::Result<StateLock> {
    unsupported()
}
pub fn bind_local(_: &Path) -> io::Result<LocalListener> {
    unsupported()
}
pub async fn connect_local(_: &Path) -> io::Result<LocalStream> {
    unsupported()
}
pub fn keepalive(_: &TcpStream) -> io::Result<()> {
    unsupported()
}
pub fn user_timeout(_: &TcpStream) -> io::Result<()> {
    unsupported()
}
pub fn arp_table() -> io::Result<super::ArpTable> {
    unsupported()
}
pub fn hardware_address(_: IpAddr, _: &[&str]) -> io::Result<String> {
    unsupported()
}
pub fn watch_socket(_: &TcpStream) -> io::Result<socket2::Socket> {
    unsupported()
}
pub async fn shutdown_signal() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}
