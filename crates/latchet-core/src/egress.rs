//! The firewall mark that keeps the daemon's own traffic out of the tunnel.
//!
//! A host that sends all of its traffic into the TUN device must still let the
//! daemon reach the control server, relays and peers on the real network, or the
//! tunnel would carry itself. The operator routes by a socket mark, so every
//! socket the node opens for the outside world is marked here, in one place.
//! Without a mark nothing changes.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::time::Duration;

use tokio::net::{lookup_host, TcpSocket, TcpStream, ToSocketAddrs, UdpSocket};

use crate::sys::Markable;

/// RFC 8305 Section 5 connection attempt delay before starting the next
/// address concurrently.
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Last address family that succeeded for a dual-stack connection in this
/// process: 0 = none yet (IPv6 first per RFC 8305), 4 = IPv4, 6 = IPv6.
static PREFERRED_FAMILY: AtomicU8 = AtomicU8::new(0);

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
    let addresses: Vec<SocketAddr> = lookup_host(target).await?.collect();
    connect_tcp_addrs(addresses).await
}

/// Opens a TCP connection to one of the already resolved addresses.
pub async fn connect_tcp_addrs<I>(addresses: I) -> io::Result<TcpStream>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let addresses: Vec<SocketAddr> = addresses.into_iter().collect();
    connect_addrs_with(
        addresses,
        &PREFERRED_FAMILY,
        CONNECTION_ATTEMPT_DELAY,
        connect_one,
    )
    .await
}

async fn connect_addrs_with<F, Fut>(
    addresses: Vec<SocketAddr>,
    _preferred: &AtomicU8,
    _attempt_delay: Duration,
    dial: F,
) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let mut last = None;
    for address in addresses {
        match dial(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the name has no address")))
}

async fn connect_one(address: SocketAddr) -> io::Result<TcpStream> {
    if bypass_mark().is_none() {
        return TcpStream::connect(address).await;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tokio::net::TcpListener;

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    async fn spawn_listener_v4() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4 listener");
        let addr = listener.local_addr().expect("v4 local addr");
        let task =
            tokio::spawn(async move { while let Ok((_stream, _)) = listener.accept().await {} });
        (addr, task)
    }

    #[tokio::test]
    async fn blackhole_ipv6_falls_back_to_reachable_ipv4_within_happy_eyeballs_delay() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let blackhole_v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let v6_dropped = Arc::new(AtomicBool::new(false));
        let preferred = AtomicU8::new(0);

        let started = Instant::now();
        let v6_dropped_clone = Arc::clone(&v6_dropped);
        let result = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![blackhole_v6, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let dropped = Arc::clone(&v6_dropped_clone);
                    async move {
                        if addr == blackhole_v6 {
                            let _guard = DropFlag(dropped);
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(addr).await
                        }
                    }
                },
            ),
        )
        .await;

        let elapsed = started.elapsed();
        let stream = result
            .expect("must not time out on blackholed IPv6")
            .expect("must connect over reachable IPv4");
        assert_eq!(stream.peer_addr().expect("peer addr"), v4_addr);
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(600),
            "expected IPv4 fallback around ~250-300ms, got {elapsed:?}"
        );
        // Yield once so the aborted blackhole task drops its guard.
        tokio::task::yield_now().await;
        assert!(
            v6_dropped.load(Ordering::SeqCst),
            "losing blackhole IPv6 attempt must be cancelled when IPv4 wins"
        );
        server.abort();
    }

    #[tokio::test]
    async fn remembers_last_successful_address_family_for_next_connect() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));
        let preferred = AtomicU8::new(0);

        // First attempt: default prefers IPv6, which is blackholed; IPv4 wins after ~250ms.
        let first = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v6_addr, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| async move {
                    if addr == v6_addr {
                        pending::<io::Result<TcpStream>>().await
                    } else {
                        TcpStream::connect(addr).await
                    }
                },
            ),
        )
        .await
        .expect("first connect timed out")
        .expect("first connect failed");
        assert_eq!(first.peer_addr().expect("peer"), v4_addr);

        // Second attempt: IPv4 is now preferred, so it connects immediately without waiting 250ms.
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let attempts_clone = Arc::clone(&attempts);
        let started = Instant::now();
        let second = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v6_addr, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let log = Arc::clone(&attempts_clone);
                    async move {
                        log.lock().expect("lock").push(addr);
                        if addr == v6_addr {
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(addr).await
                        }
                    }
                },
            ),
        )
        .await
        .expect("second connect timed out")
        .expect("second connect failed");
        let elapsed = started.elapsed();
        assert_eq!(second.peer_addr().expect("peer"), v4_addr);
        assert!(
            elapsed < Duration::from_millis(150),
            "remembered IPv4 should connect immediately, took {elapsed:?}"
        );
        assert_eq!(
            attempts.lock().expect("lock").first().copied(),
            Some(v4_addr),
            "IPv4 must be attempted first after it won previously"
        );

        // Third attempt: now IPv4 blackholes and IPv6 succeeds; preference flips back to IPv6.
        let third = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v4_addr, v6_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| async move {
                    if addr == v4_addr {
                        pending::<io::Result<TcpStream>>().await
                    } else {
                        // Simulate a reachable IPv6 endpoint via our local listener so the test
                        // does not depend on host IPv6 loopback availability.
                        TcpStream::connect(v4_addr).await
                    }
                },
            ),
        )
        .await
        .expect("third connect timed out")
        .expect("third connect failed");
        drop(third);

        // Fourth attempt: IPv6 should now be attempted first immediately.
        let attempts4 = Arc::new(Mutex::new(Vec::new()));
        let attempts4_clone = Arc::clone(&attempts4);
        let started4 = Instant::now();
        let _fourth = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v4_addr, v6_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let log = Arc::clone(&attempts4_clone);
                    async move {
                        log.lock().expect("lock").push(addr);
                        if addr == v4_addr {
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(v4_addr).await
                        }
                    }
                },
            ),
        )
        .await
        .expect("fourth connect timed out")
        .expect("fourth connect failed");
        assert!(
            started4.elapsed() < Duration::from_millis(150),
            "remembered IPv6 should connect immediately"
        );
        assert_eq!(
            attempts4.lock().expect("lock").first().copied(),
            Some(v6_addr),
            "IPv6 must be attempted first after it won previously"
        );
        server.abort();
    }

    #[tokio::test]
    async fn all_unreachable_returns_last_error() {
        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3), 443));
        let v4_addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let preferred = AtomicU8::new(0);

        let error = connect_addrs_with(
            vec![v6_addr, v4_addr],
            &preferred,
            Duration::from_millis(30),
            move |addr| async move {
                if addr == v6_addr {
                    Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "first failed",
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "last failed",
                    ))
                }
            },
        )
        .await
        .expect_err("all unreachable must fail");

        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.to_string().contains("last failed"));
    }

    #[tokio::test]
    async fn interleaves_v6_and_v4_with_default_v6_first() {
        let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10), 443));
        let v6_b = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 11), 443));
        let v4_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443));
        let v4_b = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 443));
        let preferred = AtomicU8::new(0);
        let order = Arc::new(Mutex::new(Vec::new()));
        let order_clone = Arc::clone(&order);

        let err = connect_addrs_with(
            vec![v4_a, v4_b, v6_a, v6_b],
            &preferred,
            Duration::from_millis(20),
            move |addr| {
                let log = Arc::clone(&order_clone);
                async move {
                    log.lock().expect("lock").push(addr);
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                }
            },
        )
        .await
        .expect_err("all fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(
            *order.lock().expect("lock"),
            vec![v6_a, v4_a, v6_b, v4_b],
            "addresses must be interleaved v6/v4 starting with v6 by default"
        );
    }

    #[tokio::test]
    async fn single_family_behaves_unchanged() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let preferred = AtomicU8::new(0);

        // Single reachable IPv4 connects immediately and leaves preferred family untouched.
        let started = Instant::now();
        let stream = connect_addrs_with(
            vec![v4_addr],
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            connect_one,
        )
        .await
        .expect("single v4 connects");
        assert_eq!(stream.peer_addr().expect("peer"), v4_addr);
        assert!(started.elapsed() < Duration::from_millis(150));
        assert_eq!(preferred.load(Ordering::Relaxed), 0);

        // Multiple IPv4-only addresses preserve resolver order and fail fast to the second.
        let v4_dead = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 20), 443));
        let order = Arc::new(Mutex::new(Vec::new()));
        let order_clone = Arc::clone(&order);
        let started2 = Instant::now();
        let stream2 = connect_addrs_with(
            vec![v4_dead, v4_addr],
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            move |addr| {
                let log = Arc::clone(&order_clone);
                async move {
                    log.lock().expect("lock").push(addr);
                    if addr == v4_dead {
                        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "dead"))
                    } else {
                        TcpStream::connect(addr).await
                    }
                }
            },
        )
        .await
        .expect("second v4 connects");
        assert_eq!(stream2.peer_addr().expect("peer"), v4_addr);
        assert_eq!(*order.lock().expect("lock"), vec![v4_dead, v4_addr]);
        assert!(
            started2.elapsed() < Duration::from_millis(150),
            "fast failure on first address should not wait 250ms"
        );
        assert_eq!(preferred.load(Ordering::Relaxed), 0);

        // Empty list returns InvalidInput.
        let empty_err = connect_addrs_with(
            Vec::new(),
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            connect_one,
        )
        .await
        .expect_err("empty list must fail");
        assert_eq!(empty_err.kind(), io::ErrorKind::InvalidInput);

        // Public connect_tcp works with a real single IPv4 address.
        let direct = connect_tcp(v4_addr).await.expect("public connect_tcp");
        assert_eq!(direct.peer_addr().expect("peer"), v4_addr);

        server.abort();
    }
}
