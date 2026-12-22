//! Address types carried in the protocol.
//!
//! Endpoint addresses (candidate addresses, relay addresses, observed source
//! addresses) carry either family. The binary form is a family byte followed by
//! the address and a port, and the text form is a.b.c.d:port; an IPv6 endpoint
//! is the same structure with the family byte 6 and a bracketed text form.
//! Overlay addresses are IPv4 only.
//!
//! The all-zero IPv4 endpoint is the "no address observed" value: a host that
//! speaks to a peer over IPv6 has no IPv4 source address to report, and the
//! fixed-width fields of the older messages cannot hold an IPv6 one.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

/// An endpoint address as it appears in JSON and in binary messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointAddr {
    ip: IpAddr,
    port: u16,
}

impl EndpointAddr {
    /// Builds an IPv4 address. The port must be non-zero.
    pub const fn new(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            ip: IpAddr::V4(ip),
            port,
        }
    }

    /// Builds an IPv4 address from its parts, rejecting a zero port.
    pub fn try_new(ip: Ipv4Addr, port: u16) -> Option<Self> {
        if port == 0 {
            None
        } else {
            Some(Self::new(ip, port))
        }
    }

    /// Builds an address of either family, rejecting a zero port.
    pub fn from_ip(ip: IpAddr, port: u16) -> Option<Self> {
        if port == 0 {
            None
        } else {
            Some(Self { ip, port })
        }
    }

    /// Builds an address from a socket address, rejecting port zero.
    pub fn from_socket_addr(addr: SocketAddr) -> Option<Self> {
        Self::from_ip(addr.ip(), addr.port())
    }

    /// The address that means "no address was observed".
    pub const fn unspecified() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        }
    }

    /// True when this is the [EndpointAddr::unspecified] value.
    pub const fn is_unspecified(&self) -> bool {
        self.port == 0
    }

    /// The address part.
    pub const fn ip(&self) -> IpAddr {
        self.ip
    }

    /// The address part when it is an IPv4 address.
    pub const fn ipv4(&self) -> Option<Ipv4Addr> {
        match self.ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        }
    }

    /// The port part.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The address as a socket address.
    pub const fn to_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    /// True when this endpoint is a valid unicast UDP/TCP address usable for
    /// peer-relay candidate lists and NAT hole-punching targets.
    ///
    /// Rejects port 0, unspecified (`0.0.0.0`, `::`), loopback (`127.0.0.0/8`,
    /// `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, broadcast
    /// (`255.255.255.255`), and IPv4-mapped IPv6 addresses.
    pub const fn is_valid_unicast_endpoint(&self) -> bool {
        if self.port == 0 {
            return false;
        }
        match self.ip {
            IpAddr::V4(ip) => {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_link_local()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            }
            IpAddr::V6(ip) => {
                if ip.to_ipv4_mapped().is_some() {
                    return false;
                }
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
            }
        }
    }

    /// True when this IP is RFC 1918 private, CGNAT (`100.64.0.0/10`), or IPv6 ULA (`fc00::/7`).
    pub const fn is_private_or_ula_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                v4.is_private() || (a == 100 && (b & 0b1100_0000) == 64)
            }
            IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        }
    }

    /// True when this IP is a globally routable unicast address (neither private/ULA nor special).
    pub const fn is_globally_routable_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !Self::is_private_or_ula_ip(IpAddr::V4(v4))
            }
            IpAddr::V6(v6) => {
                v6.to_ipv4_mapped().is_none()
                    && !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local()
                    && !Self::is_private_or_ula_ip(IpAddr::V6(v6))
            }
        }
    }

    /// Parses the canonical text form: a.b.c.d:port or [a::b]:port.
    ///
    /// Exactly one colon is accepted in the IPv4 form and the brackets are
    /// required in the IPv6 form, so one address has exactly one text form.
    pub fn parse(text: &str) -> Result<Self, AddrError> {
        if let Some(rest) = text.strip_prefix('[') {
            let (ip, tail) = rest.split_once(']').ok_or(AddrError::NotIpv6)?;
            let port = tail.strip_prefix(':').ok_or(AddrError::MissingPort)?;
            let ip: Ipv6Addr = ip.parse().map_err(|_| AddrError::NotIpv6)?;
            let port: u16 = port.parse().map_err(|_| AddrError::BadPort)?;
            if port == 0 {
                if ip.is_unspecified() {
                    return Ok(Self::unspecified());
                }
                return Err(AddrError::BadPort);
            }
            return Ok(Self {
                ip: IpAddr::V6(ip),
                port,
            });
        }
        let mut parts = text.split(':');
        let ip = parts.next().unwrap_or_default();
        let port = parts.next().ok_or(AddrError::MissingPort)?;
        if parts.next().is_some() {
            return Err(AddrError::NotIpv4);
        }
        let ip: Ipv4Addr = ip.parse().map_err(|_| AddrError::NotIpv4)?;
        let port: u16 = port.parse().map_err(|_| AddrError::BadPort)?;
        if port == 0 {
            if ip.is_unspecified() {
                return Ok(Self::unspecified());
            }
            return Err(AddrError::BadPort);
        }
        Ok(Self::new(ip, port))
    }
}

impl fmt::Display for EndpointAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

impl FromStr for EndpointAddr {
    type Err = AddrError;

    fn from_str(s: &str) -> Result<Self, AddrError> {
        EndpointAddr::parse(s)
    }
}

impl Serialize for EndpointAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EndpointAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AddrVisitor;

        impl Visitor<'_> for AddrVisitor {
            type Value = EndpointAddr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an address in a.b.c.d:port or [a::b]:port form")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<EndpointAddr, E> {
                EndpointAddr::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(AddrVisitor)
    }
}

/// Why a text address was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddrError {
    /// The text is not an IPv4 address.
    #[error("not an IPv4 address")]
    NotIpv4,
    /// A bracketed text is not an IPv6 address.
    #[error("not an IPv6 address")]
    NotIpv6,
    /// The text has no port.
    #[error("missing port")]
    MissingPort,
    /// The port is not a number between 1 and 65535.
    #[error("port must be between 1 and 65535")]
    BadPort,
}

/// An IPv4 CIDR range, used for overlay allocation and public ingress filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Parses "a.b.c.d/prefix".
    ///
    /// The address must be the network address itself: a host bit set is
    /// rejected, so one range has exactly one text form.
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let (addr, prefix) = text.rsplit_once('/').ok_or(CidrError::MissingPrefix)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| CidrError::NotIpv4)?;
        let prefix: u8 = prefix.parse().map_err(|_| CidrError::BadPrefix)?;
        if prefix > 32 {
            return Err(CidrError::BadPrefix);
        }
        let cidr = Self::new(addr, prefix);
        if cidr.network != u32::from_be_bytes(addr.octets()) {
            return Err(CidrError::HostBitsSet);
        }
        Ok(cidr)
    }

    /// Builds a range from an address and a prefix length.
    ///
    /// A prefix above 32 is treated as 32 so this function cannot overflow; use
    /// [Ipv4Cidr::parse] to validate text input.
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        Self {
            network: u32::from_be_bytes(addr.octets()) & mask_for(prefix),
            prefix,
        }
    }

    /// True when the address falls inside the range.
    pub const fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from_be_bytes(addr.octets()) & mask_for(self.prefix) == self.network
    }

    /// The prefix length.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// The network address: the first address of the range.
    pub const fn network(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            (self.network >> 24) as u8,
            (self.network >> 16) as u8,
            (self.network >> 8) as u8,
            self.network as u8,
        )
    }
}

/// Prefix mask with the prefix clamped to 32 so no shift can underflow.
const fn mask_for(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, CidrError> {
        Ipv4Cidr::parse(s)
    }
}

impl Serialize for Ipv4Cidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ipv4Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CidrVisitor;

        impl Visitor<'_> for CidrVisitor {
            type Value = Ipv4Cidr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an IPv4 range in a.b.c.d/prefix form")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Ipv4Cidr, E> {
                Ipv4Cidr::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(CidrVisitor)
    }
}

/// Why a CIDR text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// The text has no /prefix part.
    #[error("missing /prefix")]
    MissingPrefix,
    /// The address part is not an IPv4 address.
    #[error("not an IPv4 address")]
    NotIpv4,
    /// The prefix length is not a number between 0 and 32.
    #[error("prefix must be between 0 and 32")]
    BadPrefix,
    /// The address has host bits set outside its prefix.
    #[error("cidr address has host bits set")]
    HostBitsSet,
}

/// The part of a source address that per-source limits are counted under.
///
/// One IPv6 host is normally given a whole /64, so counting single addresses
/// would not bound it. An IPv4-mapped address is the IPv4 client it stands for.
pub fn source_prefix(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_addr_text_is_strict() {
        let a = EndpointAddr::parse("203.0.113.9:41000").unwrap();
        assert_eq!(a.to_string(), "203.0.113.9:41000");
        assert_eq!(
            EndpointAddr::parse("203.0.113.9").unwrap_err(),
            AddrError::MissingPort
        );
        assert_eq!(
            EndpointAddr::parse("203.0.113.9:0").unwrap_err(),
            AddrError::BadPort
        );
        assert_eq!(
            EndpointAddr::parse("203.0.113.9:65536").unwrap_err(),
            AddrError::BadPort
        );
        // No leading zeros in an octet: one address has one text form.
        assert_eq!(
            EndpointAddr::parse("203.0.113.09:80").unwrap_err(),
            AddrError::NotIpv4
        );
        // The IPv4 form rejects a second colon; an IPv6 literal needs brackets.
        assert_eq!(
            EndpointAddr::parse("2001:db8::1:80").unwrap_err(),
            AddrError::NotIpv4
        );
        assert_eq!(
            EndpointAddr::parse("[2001:db8::1:80").unwrap_err(),
            AddrError::NotIpv6
        );
    }

    #[test]
    fn endpoint_addr_text_carries_ipv6_in_brackets() {
        let a = EndpointAddr::parse("[2001:db8::1]:41000").unwrap();
        assert_eq!(a.to_string(), "[2001:db8::1]:41000");
        assert_eq!(a.port(), 41000);
        assert_eq!(a.ipv4(), None);
        assert_eq!(a.ip(), "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            EndpointAddr::parse("[::1]").unwrap_err(),
            AddrError::MissingPort
        );
    }

    #[test]
    fn endpoint_addr_serde_round_trip() {
        let text = "\"198.51.100.1:7301\"";
        let a: EndpointAddr = serde_json::from_str(text).unwrap();
        assert_eq!(a.to_string(), "198.51.100.1:7301");
        assert_eq!(serde_json::to_string(&a).unwrap(), text);

        let text = "\"[2001:db8::1]:7301\"";
        let a: EndpointAddr = serde_json::from_str(text).unwrap();
        assert_eq!(a.to_string(), "[2001:db8::1]:7301");
        assert_eq!(serde_json::to_string(&a).unwrap(), text);
    }

    #[test]
    fn the_unspecified_address_round_trips() {
        let unspecified = EndpointAddr::unspecified();
        assert!(unspecified.is_unspecified());
        assert_eq!(unspecified.to_string(), "0.0.0.0:0");
        assert_eq!(EndpointAddr::parse("0.0.0.0:0").unwrap(), unspecified);
        assert_eq!(EndpointAddr::parse("[::]:0").unwrap(), unspecified);
        // A real address still cannot carry port zero.
        assert_eq!(
            EndpointAddr::parse("198.51.100.1:0").unwrap_err(),
            AddrError::BadPort
        );
    }

    #[test]
    fn cidr_contains_is_network_ordered() {
        let overlay = Ipv4Cidr::parse("100.64.0.0/10").unwrap();
        assert!(overlay.contains(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(overlay.contains(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!overlay.contains(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(!overlay.contains(Ipv4Addr::new(100, 63, 255, 255)));
        assert_eq!(overlay.network(), Ipv4Addr::new(100, 64, 0, 0));
        let all = Ipv4Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn cidr_rejects_bad_text() {
        assert_eq!(
            Ipv4Cidr::parse("10.0.0.0").unwrap_err(),
            CidrError::MissingPrefix
        );
        assert_eq!(
            Ipv4Cidr::parse("10.0.0.0/33").unwrap_err(),
            CidrError::BadPrefix
        );
        assert_eq!(Ipv4Cidr::parse("::1/128").unwrap_err(), CidrError::NotIpv4);
        // Host bits set means the text is not the canonical network form.
        assert_eq!(
            Ipv4Cidr::parse("10.1.2.3/8").unwrap_err(),
            CidrError::HostBitsSet
        );
        assert!(Ipv4Cidr::parse("10.0.0.0/8").is_ok());
    }
}
