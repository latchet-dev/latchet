//! Who may use a forward that listens on an address of the local network.
//!
//! Such a listener acts with this node's access for whoever connects, so it
//! takes connections from named ranges only and no single address can use up
//! all of its places.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::warn;

use crate::services::FORWARD_CONNECTIONS;

/// Most TCP connections one address may hold open on one forward.
const PER_SOURCE: usize = FORWARD_CONNECTIONS / 4;
/// How often a refused connection is logged.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// A range of IPv4 or IPv6 addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IpNet {
    network: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// The range of `prefix` bits that holds `address`.
    pub fn new(address: IpAddr, prefix: u8) -> Self {
        let network = match address {
            IpAddr::V4(v4) => {
                let prefix = u32::from(prefix.min(32));
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let prefix = u32::from(prefix.min(128));
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        let bits = if address.is_ipv4() { 32 } else { 128 };
        Self {
            network,
            prefix: prefix.min(bits),
        }
    }

    /// True for a range of IPv4 addresses.
    pub fn is_ipv4(&self) -> bool {
        self.network.is_ipv4()
    }

    /// True when the range is one address.
    pub fn is_single(&self) -> bool {
        self.prefix == if self.is_ipv4() { 32 } else { 128 }
    }

    /// True for the first and the last address of a range of IPv4 addresses,
    /// which name the subnet and everyone in it, not one machine.
    pub fn is_edge(&self, address: IpAddr) -> bool {
        let (IpAddr::V4(network), IpAddr::V4(address)) = (self.network, address) else {
            return false;
        };
        // A subnet of two addresses or one has no such addresses.
        let Some(last) = u32::MAX.checked_shr(u32::from(self.prefix)) else {
            return false;
        };
        let (network, address) = (u32::from(network), u32::from(address));
        self.prefix < 31 && (address == network || address == network | last)
    }

    /// True when the address is in the range.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv4() == self.network.is_ipv4()
            && Self::new(address, self.prefix).network == self.network
    }
}

impl FromStr for IpNet {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const FORM: &str = "write it as ADDRESS/BITS, for example 10.0.1.0/24";
        let (address, prefix) = text.split_once('/').ok_or(FORM)?;
        let address: IpAddr = address.parse().map_err(|_| FORM)?;
        let prefix: u8 = prefix.parse().map_err(|_| FORM)?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err(FORM);
        }
        let net = Self::new(address, prefix);
        if net.network != address {
            return Err("the address has bits set beyond the prefix");
        }
        Ok(net)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// True for an address that only a private or local network uses.
pub fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // 100.64.0.0/10 is the range of carrier-grade NAT.
            v4.is_private() || v4.is_link_local() || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Why an address cannot take a listener for the local network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAttached {
    /// No interface of this machine has it.
    NotHere,
    /// It belongs to the tunnel of a node.
    Tunnel,
}

/// The network interfaces of this machine, as listed once.
#[derive(Debug)]
pub struct Interfaces(Vec<if_addrs::Interface>);

impl Interfaces {
    /// Lists them. A failure says nothing about which addresses exist.
    pub fn read() -> std::io::Result<Self> {
        if_addrs::get_if_addrs().map(Self)
    }

    /// True when an interface has `address`.
    pub fn has(&self, address: IpAddr) -> bool {
        self.0.iter().any(|interface| interface.ip() == address)
    }

    /// The smallest subnet of an interface that holds `address`, a tunnel of a
    /// node left out.
    pub fn subnet_holding(&self, address: IpAddr) -> Option<IpNet> {
        self.0
            .iter()
            .filter_map(|interface| {
                let own = interface.ip();
                let prefix = match &interface.addr {
                    if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                    if_addrs::IfAddr::V6(v6) => v6.prefixlen,
                };
                let subnet = IpNet::new(own, prefix);
                (!crate::path::is_tun_adapter(own, prefix) && subnet.contains(address))
                    .then_some(subnet)
            })
            .max_by_key(|subnet| subnet.prefix)
    }

    /// The address this machine has in the subnet that holds `address`.
    pub fn address_facing(&self, address: IpAddr) -> Option<IpAddr> {
        self.facing(address).map(if_addrs::Interface::ip).next()
    }

    /// The names of the interfaces in the subnet that holds `address`.
    pub fn names_facing(&self, address: IpAddr) -> Vec<&str> {
        // A further address of an interface may carry a label, as in "eth0:1".
        self.facing(address)
            .filter_map(|interface| interface.name.split(':').next())
            .collect()
    }

    fn facing(&self, address: IpAddr) -> impl Iterator<Item = &if_addrs::Interface> {
        let subnet = self.subnet_holding(address);
        self.0.iter().filter(move |interface| {
            let prefix = match &interface.addr {
                if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                if_addrs::IfAddr::V6(v6) => v6.prefixlen,
            };
            Some(IpNet::new(interface.ip(), prefix)) == subnet
        })
    }

    /// The subnets of the interfaces that have `address`.
    ///
    /// `tun_device` and `own_ip6` name this node's own tunnel; the tunnel of
    /// another daemon on the machine is known by the shape of its address.
    pub fn subnets_of(
        &self,
        address: IpAddr,
        tun_device: Option<&str>,
        own_ip6: Option<Ipv6Addr>,
    ) -> Result<Vec<IpNet>, NotAttached> {
        if own_ip6.is_some_and(|own| address == IpAddr::V6(own)) {
            return Err(NotAttached::Tunnel);
        }
        let mut subnets = Vec::new();
        for interface in &self.0 {
            let prefix = match &interface.addr {
                if_addrs::IfAddr::V4(v4) => v4.prefixlen,
                if_addrs::IfAddr::V6(v6) => v6.prefixlen,
            };
            if interface.ip() != address {
                continue;
            }
            if tun_device == Some(interface.name.as_str())
                || crate::path::is_tun_adapter(address, prefix)
            {
                return Err(NotAttached::Tunnel);
            }
            subnets.push(IpNet::new(address, prefix));
        }
        if subnets.is_empty() {
            return Err(NotAttached::NotHere);
        }
        subnets.sort();
        subnets.dedup();
        Ok(subnets)
    }
}

/// The ranges one listener accepts, and what each address holds of it.
#[derive(Debug)]
pub struct Sources {
    listen: SocketAddr,
    allowed: watch::Sender<Vec<IpNet>>,
    open: Mutex<HashMap<IpAddr, usize>>,
    logged: Mutex<Option<Instant>>,
}

fn holds(allowed: &[IpNet], source: IpAddr) -> bool {
    allowed.iter().any(|net| net.contains(source))
}

impl Sources {
    /// Accepts `allowed` on the listener at `listen`.
    pub fn new(listen: SocketAddr, allowed: Vec<IpNet>) -> Arc<Self> {
        Arc::new(Self {
            listen,
            allowed: watch::Sender::new(allowed),
            open: Mutex::default(),
            logged: Mutex::default(),
        })
    }

    /// The ranges accepted now.
    pub fn allowed(&self) -> Vec<IpNet> {
        self.allowed.borrow().clone()
    }

    /// Replaces the ranges; none ends every use of the listener. What a source
    /// outside them has open ends through [`revoked`](Self::revoked).
    pub fn set(&self, allowed: Vec<IpNet>) {
        self.allowed.send_if_modified(|now| {
            let changed = *now != allowed;
            *now = allowed;
            changed
        });
    }

    /// Returns when `source` may not use the listener any more.
    pub async fn revoked(&self, source: IpAddr) {
        let mut allowed = self.allowed.subscribe();
        // The sender lives in `self`, so the wait cannot fail.
        let _ = allowed.wait_for(|allowed| !holds(allowed, source)).await;
    }

    /// Whether `source` may use the listener; a refusal is logged, at most
    /// once a minute.
    pub fn allows(&self, source: IpAddr) -> bool {
        let allowed = holds(&self.allowed.borrow(), source);
        if !allowed {
            let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
            if logged.is_none_or(|at| at.elapsed() >= LOG_EVERY) {
                *logged = Some(Instant::now());
                warn!(%source, listen = %self.listen, "refused a connection from an address that is not allowed");
            }
        }
        allowed
    }

    /// A place for one TCP connection from `source`, or none when it is not
    /// allowed or already holds its share.
    pub(crate) fn admit(self: &Arc<Self>, source: IpAddr) -> Option<SourceSlot> {
        if !self.allows(source) {
            return None;
        }
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(source).or_insert(0);
        if *count >= PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(SourceSlot {
            sources: Arc::clone(self),
            source,
        })
    }
}

/// One connection counted against its address until dropped.
pub(crate) struct SourceSlot {
    sources: Arc<Sources>,
    source: IpAddr,
}

impl SourceSlot {
    /// Returns when the connection's source may not use the listener any more.
    pub(crate) async fn revoked(&self) {
        self.sources.revoked(self.source).await;
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut open = self
            .sources
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn a_range_holds_its_addresses_and_only_those() {
        assert!(net("10.0.1.0/24").contains(ip("10.0.1.200")));
        assert!(!net("10.0.1.0/24").contains(ip("10.0.2.1")));
        assert!(net("10.0.1.0/24").contains(ip("::ffff:10.0.1.3")));
        assert!(net("fd00:1::/64").contains(ip("fd00:1::9")));
        assert!(!net("fd00:1::/64").contains(ip("10.0.1.1")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert_eq!(IpNet::new(ip("10.1.2.3"), 24).to_string(), "10.1.2.0/24");
        for bad in ["10.0.0.1", "10.0.0.1/24", "10.0.0.0/33", "::/129", "x/8"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_ends_of_a_subnet_are_told_from_machines() {
        let subnet = net("10.0.1.0/24");
        assert!(subnet.is_edge(ip("10.0.1.0")) && subnet.is_edge(ip("10.0.1.255")));
        assert!(!subnet.is_edge(ip("10.0.1.1")) && !subnet.is_edge(ip("10.0.1.254")));
        assert!(!net("10.0.1.2/31").is_edge(ip("10.0.1.2")));
        assert!(!net("10.0.1.2/32").is_edge(ip("10.0.1.2")));
        assert!(!net("fd00::/64").is_edge(ip("fd00::")));
    }

    #[test]
    fn private_addresses_are_told_from_public_ones() {
        for yes in ["10.0.0.1", "172.31.0.1", "10.9.0.1", "169.254.1.1"] {
            assert!(is_private(ip(yes)), "{yes}");
        }
        assert!(is_private(ip("100.64.0.1")) && is_private(ip("fd00::1")));
        assert!(is_private(ip("fe80::1")));
        for no in ["8.8.8.8", "100.128.0.1", "172.32.0.1", "2001:db8::1"] {
            assert!(!is_private(ip(no)), "{no}");
        }
    }

    #[test]
    fn an_address_holds_a_share_of_the_places_and_a_stranger_none() {
        let sources = Sources::new("10.0.1.10:5432".parse().unwrap(), vec![net("10.0.1.0/24")]);
        assert!(sources.admit(ip("10.0.2.1")).is_none());
        let held: Vec<_> = (0..PER_SOURCE)
            .map(|_| sources.admit(ip("10.0.1.5")).expect("within the share"))
            .collect();
        assert!(sources.admit(ip("10.0.1.5")).is_none());
        assert!(sources.admit(ip("10.0.1.6")).is_some());
        drop(held);
        assert!(sources.admit(ip("10.0.1.5")).is_some());
        sources.set(vec![net("172.31.0.0/16")]);
        assert!(!sources.allows(ip("10.0.1.5")));
    }

    #[test]
    fn an_address_no_interface_has_is_not_here() {
        let here = Interfaces::read().expect("interfaces");
        assert_eq!(
            here.subnets_of(ip("192.0.2.77"), None, None),
            Err(NotAttached::NotHere)
        );
        let own: Ipv6Addr = "fd12::1".parse().unwrap();
        assert_eq!(
            here.subnets_of(own.into(), None, Some(own)),
            Err(NotAttached::Tunnel)
        );
        let loopback = here
            .subnets_of(ip("127.0.0.1"), None, None)
            .expect("loopback");
        assert!(loopback[0].contains(ip("127.0.0.1")));
    }

    #[tokio::test]
    async fn a_source_is_told_when_it_loses_the_right() {
        let sources = Sources::new("10.0.1.10:5432".parse().unwrap(), vec![net("10.0.1.0/24")]);
        let lost = sources.revoked(ip("10.0.1.5"));
        tokio::pin!(lost);
        let now = Duration::from_millis(20);
        assert!(tokio::time::timeout(now, &mut lost).await.is_err());
        sources.set(vec![net("10.0.1.0/28")]);
        assert!(tokio::time::timeout(now, &mut lost).await.is_err());
        sources.set(vec![net("10.0.1.8/29")]);
        tokio::time::timeout(Duration::from_secs(1), lost)
            .await
            .expect("told");
    }
}
