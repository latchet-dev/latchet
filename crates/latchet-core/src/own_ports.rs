//! The local ports this process listens on for its own user.
//!
//! A forward or a local proxy opens connections into the network under this
//! node's identity. When every local port is published, those listeners have to
//! stay out: a peer that reached one would act as this node towards the others.
//! A router refuses them for the same reason.

#[cfg(feature = "router")]
use std::net::IpAddr;
#[cfg(feature = "daemon")]
use std::net::Ipv4Addr;
use std::net::SocketAddr;

use latchet_proto::policy::Proto;
#[cfg(feature = "daemon")]
use std::collections::HashMap;
#[cfg(feature = "daemon")]
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The listeners, with how often each is claimed.
#[cfg(feature = "daemon")]
type Listeners = HashMap<(Proto, SocketAddr), usize>;

#[cfg(feature = "daemon")]
static PORTS: Mutex<Option<Listeners>> = Mutex::new(None);

#[cfg(feature = "daemon")]
fn ports() -> MutexGuard<'static, Option<Listeners>> {
    PORTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks one listener as this process's own until it is dropped.
///
/// Claim a named port before binding it, so there is no moment at which the
/// listener exists without the mark.
pub struct OwnPort {
    #[cfg(feature = "daemon")]
    listener: (Proto, SocketAddr),
}

impl OwnPort {
    /// Marks the address the listener is bound to.
    pub fn claim(proto: Proto, listen: SocketAddr) -> Self {
        #[cfg(feature = "daemon")]
        {
            *ports()
                .get_or_insert_with(HashMap::new)
                .entry((proto, listen))
                .or_insert(0) += 1;
            // An open routed UDP association may already send there.
            crate::routes::own_routes_changed();
            Self {
                listener: (proto, listen),
            }
        }
        #[cfg(not(feature = "daemon"))]
        {
            let _ = (proto, listen);
            Self {}
        }
    }
}

#[cfg(feature = "daemon")]
impl Drop for OwnPort {
    fn drop(&mut self) {
        if let Some(ports) = ports().as_mut() {
            if let Some(count) = ports.get_mut(&self.listener) {
                *count -= 1;
                if *count == 0 {
                    ports.remove(&self.listener);
                }
            }
        }
    }
}

/// True while this process listens on the port for its own user where
/// publishing every port leads, 127.0.0.1. A listener on another address
/// leaves the port there to whoever else serves it.
#[cfg(feature = "daemon")]
pub(crate) fn is_own(proto: Proto, port: u16) -> bool {
    is_own_at(proto, Ipv4Addr::LOCALHOST.into(), port)
}

/// True while such a listener takes connections to this address of the host.
/// Another program can have the same port on another address.
#[cfg(feature = "daemon")]
pub(crate) fn is_own_at(proto: Proto, ip: IpAddr, port: u16) -> bool {
    any(proto, port, |listen| {
        listen.is_unspecified() || listen.to_canonical() == ip
    })
}

#[cfg(feature = "daemon")]
fn any(proto: Proto, port: u16, at: impl Fn(IpAddr) -> bool) -> bool {
    ports().as_ref().is_some_and(|ports| {
        ports
            .keys()
            .any(|(own, listen)| *own == proto && listen.port() == port && at(listen.ip()))
    })
}

/// Only the daemon records its ports.
#[cfg(all(feature = "router", not(feature = "daemon")))]
pub(crate) fn is_own_at(_proto: Proto, _ip: IpAddr, _port: u16) -> bool {
    false
}

#[cfg(all(test, feature = "daemon"))]
mod tests {
    use super::*;

    fn on(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    #[test]
    fn a_listener_covers_its_own_address_and_a_wildcard_every_one() {
        let lan: IpAddr = "192.0.2.1".parse().unwrap();
        let first = OwnPort::claim(Proto::Udp, on("127.0.0.1", 2));
        assert!(is_own(Proto::Udp, 2));
        assert!(!is_own_at(Proto::Udp, lan, 2));
        for listen in ["192.0.2.1", "0.0.0.0", "::"] {
            let own = OwnPort::claim(Proto::Udp, on(listen, 2));
            assert!(is_own_at(Proto::Udp, lan, 2), "{listen}");
            drop(own);
        }
        drop(first);
    }

    #[test]
    fn a_listener_on_another_address_leaves_the_loopback_port_alone() {
        let lan = OwnPort::claim(Proto::Tcp, on("192.0.2.1", 3));
        assert!(!is_own(Proto::Tcp, 3));
        let _local = OwnPort::claim(Proto::Tcp, on("127.0.0.1", 3));
        assert!(is_own(Proto::Tcp, 3));
        drop(lan);
    }

    #[test]
    fn a_port_stays_own_until_its_last_listener_is_gone() {
        let first = OwnPort::claim(Proto::Tcp, on("127.0.0.1", 1));
        let second = OwnPort::claim(Proto::Tcp, on("127.0.0.1", 1));
        drop(first);
        assert!(is_own(Proto::Tcp, 1));
        assert!(!is_own(Proto::Udp, 1));
        drop(second);
        assert!(!is_own(Proto::Tcp, 1));
    }
}
