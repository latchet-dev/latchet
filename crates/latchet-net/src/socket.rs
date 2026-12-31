//! Dual-stack and `SO_REUSEPORT` UDP/TCP socket binding helpers.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, UdpSocket};

/// Where a wildcard bind lands when the socket can carry both families.
///
/// A wildcard IPv4 listen address means every address this host has. Binding
/// the IPv6 wildcard with the v6-only option cleared gives exactly that on a
/// dual-stack host, while an explicit address is bound as asked.
fn dual_stack_address(address: SocketAddr) -> Option<SocketAddr> {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            address.port(),
        )),
        IpAddr::V6(_) => Some(address),
        _ => None,
    }
}

/// Binds a UDP socket that carries both address families when it can.
///
/// The fallback is the plain bind, so a host without IPv6 keeps working.
pub async fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    if let Some(address) = dual_stack_address(address) {
        if let Ok(socket) = dual_stack_udp(address, false) {
            return UdpSocket::from_std(socket);
        }
    }
    UdpSocket::bind(address).await
}

/// Binds up to `count` UDP sockets that all answer on the same address and port.
///
/// The sockets form a `SO_REUSEPORT` group: the kernel hashes the four tuple of
/// an incoming datagram and hands it to exactly one socket of the group, so the
/// datagrams of one peer always arrive on the same socket. A caller that runs
/// one task per socket therefore gets a stable assignment of peers to tasks
/// without a shared table on the receive path.
///
/// A platform or kernel without `SO_REUSEPORT` gets a single socket, which is
/// exactly the behaviour of `bind_udp`, so the caller does not need to know.
pub async fn bind_udp_group(address: SocketAddr, count: usize) -> io::Result<Vec<UdpSocket>> {
    if count > 1 {
        if let Some(group) = udp_group(address, count) {
            let mut sockets = Vec::with_capacity(group.len());
            for socket in group {
                sockets.push(UdpSocket::from_std(socket)?);
            }
            return Ok(sockets);
        }
    }
    Ok(vec![bind_udp(address).await?])
}

/// Creates the sockets of a reuse port group, or `None` when the host cannot.
///
/// A failure here is not fatal: the caller falls back to one socket, which is
/// the behaviour every platform had before. The partially bound group is
/// dropped on error, so the port is free again for the single socket.
fn udp_group(address: SocketAddr, count: usize) -> Option<Vec<std::net::UdpSocket>> {
    let dual = dual_stack_address(address);
    // Prefer the dual-stack group, fall back to an IPv4 group on a host
    // without IPv6, and to a single socket when reuse port groups do not work
    // at all. A partially bound group is dropped, which frees the port again.
    if let Some(group) = udp_group_for(dual, address, count) {
        return Some(group);
    }
    if address.is_ipv4() {
        if let Some(group) = udp_group_for(None, address, count) {
            return Some(group);
        }
    }
    None
}

/// Binds the sockets of one group, dual-stack when `dual` is set.
fn udp_group_for(
    dual: Option<SocketAddr>,
    plain: SocketAddr,
    count: usize,
) -> Option<Vec<std::net::UdpSocket>> {
    let mut sockets = Vec::with_capacity(count);
    let mut address = dual.unwrap_or(plain);
    for _ in 0..count {
        let socket = match dual {
            Some(_) => dual_stack_udp(address, true).ok()?,
            None => plain_udp(address, true).ok()?,
        };
        // A port of zero is chosen by the kernel for the first socket; every
        // later socket of the group must join that exact port, or the group
        // would be several independent sockets.
        if address.port() == 0 {
            address = socket.local_addr().ok()?;
        }
        sockets.push(socket);
    }
    Some(sockets)
}

/// Binds a TCP listener that accepts both address families when it can.
pub async fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    if let Some(address) = dual_stack_address(address) {
        if let Ok(listener) = dual_stack_tcp(address) {
            return TcpListener::from_std(listener);
        }
    }
    TcpListener::bind(address).await
}

/// Creates a UDP socket for one address, dual-stack when it is IPv6.
fn dual_stack_udp(address: SocketAddr, reuse_port: bool) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    if reuse_port {
        crate::sys::set_reuse_port(&socket)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Creates an IPv4 UDP socket for one address.
fn plain_udp(address: SocketAddr, reuse_port: bool) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if reuse_port {
        crate::sys::set_reuse_port(&socket)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Creates a listening TCP socket for one address, dual-stack when it is IPv6.
fn dual_stack_tcp(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn a_socket_group_shares_one_address_and_port() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let sockets = bind_udp_group(address, 4).await.expect("bind a group");
        // A host without reuse port groups gets one socket, which is the
        // fallback, so the group assertions only apply when there is a group.
        if sockets.len() < 4 {
            return;
        }
        let port = sockets[0].local_addr().expect("local address").port();
        assert_ne!(port, 0);
        for socket in &sockets {
            assert_eq!(
                socket.local_addr().expect("local address").port(),
                port,
                "every socket of the group must answer on the same port"
            );
        }
    }

    #[tokio::test]
    async fn one_source_address_reaches_one_socket_of_the_group() {
        let sockets = bind_udp_group(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 4)
            .await
            .expect("bind a group");
        if sockets.len() < 4 {
            return;
        }
        let address = sockets[0].local_addr().expect("local address");
        // A separate source socket, so the send path chooses by the four tuple
        // exactly like a node behind the network does.
        let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind the sender");
        let payload = [0x5au8; 32];
        for _ in 0..8 {
            sender.send_to(&payload, address).await.expect("send");
        }
        // The delivery happens inside the kernel on loopback, so a short
        // settle and a non-blocking drain from the standard sockets is enough;
        // waiting on tokio readiness for the three empty sockets would stall.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut received = 0usize;
        let mut sockets_with_data = 0usize;
        for socket in sockets {
            let socket = socket.into_std().expect("standard socket");
            let mut buffer = [0u8; 64];
            let mut mine = 0usize;
            while let Ok((len, _)) = socket.recv_from(&mut buffer) {
                assert_eq!(len, payload.len());
                mine += 1;
                received += 1;
            }
            if mine > 0 {
                sockets_with_data += 1;
            }
        }
        assert_eq!(received, 8, "every datagram must be delivered");
        assert_eq!(
            sockets_with_data, 1,
            "one source address must always reach the same socket of the group"
        );
    }
}
