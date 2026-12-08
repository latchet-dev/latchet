//! The firewall mark that keeps the daemon's own traffic out of the tunnel.
//!
//! A host that sends all of its traffic into the TUN device must still let the
//! daemon reach the control server, relays and peers on the real network, or the
//! tunnel would carry itself. The operator routes by a socket mark, so every
//! socket the node opens for the outside world is marked here, in one place.
//! Without a mark nothing changes.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::net::{lookup_host, TcpSocket, TcpStream, ToSocketAddrs, UdpSocket};

use crate::sys::Markable;

/// The mark for new sockets, zero for none.
///
/// It is process wide because the mark describes the host's routing setup, not
/// one node, and every socket site would otherwise need it passed down.
static MARK: AtomicU32 = AtomicU32::new(0);

/// Marks every socket this process opens from now on.
///
/// The mark is tried on a throwaway socket first, so a host that refuses it
/// (no network administration capability, or no support on the platform) fails
/// here with the system's reason instead of later on a live connection.
pub fn set_bypass_mark(mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bypass mark must not be zero",
        ));
    }
    let probe = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    crate::sys::set_socket_mark(&probe, mark)?;
    MARK.store(mark, Ordering::Relaxed);
    Ok(())
}

/// The mark in force, if any.
pub fn bypass_mark() -> Option<u32> {
    match MARK.load(Ordering::Relaxed) {
        0 => None,
        mark => Some(mark),
    }
}

/// Applies the mark to a socket, when one is set.
pub fn mark_socket<S: Markable>(socket: &S) -> io::Result<()> {
    match bypass_mark() {
        Some(mark) => crate::sys::set_socket_mark(socket, mark),
        None => Ok(()),
    }
}

/// Opens a TCP connection whose socket carries the mark.
///
/// Names are resolved here and the addresses tried in order, as the standard
/// connect does, because the mark has to be on the socket before it connects.
pub async fn connect_tcp<A: ToSocketAddrs>(target: A) -> io::Result<TcpStream> {
    if bypass_mark().is_none() {
        return TcpStream::connect(target).await;
    }
    let mut last = None;
    for address in lookup_host(target).await? {
        match connect_one(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the name has no address")))
}

async fn connect_one(address: SocketAddr) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    mark_socket(&socket)?;
    socket.connect(address).await
}

/// Binds a UDP socket that carries the mark.
pub async fn bind_udp<A: ToSocketAddrs>(address: A) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address).await?;
    mark_socket(&socket)?;
    Ok(socket)
}
