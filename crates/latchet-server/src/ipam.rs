// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Overlay address allocation.
//!
//! Every registered node owns one address from the network's overlay range for
//! as long as it is registered. Allocation returns the lowest free address so
//! that two servers holding the same node set assign the same addresses, and it
//! never returns an address that a host with the managed hosts block would
//! confuse with a network or broadcast address.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use latchet_proto::ip::Ipv4Cidr;

/// The address pool of one network.
///
/// The pool is stateless: the caller passes the addresses that are currently
/// assigned, so the pool cannot drift from the state file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressPool {
    range: Ipv4Cidr,
    /// First address of the range, as a big-endian integer.
    network: u32,
    /// Last address of the range, as a big-endian integer.
    last: u32,
}

/// Why an address could not be allocated, released or validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpamError {
    /// The configured prefix is outside the range the protocol supports.
    #[error("the overlay range must have a prefix length between 8 and 24")]
    PrefixOutOfRange,
    /// The range has no usable address left.
    #[error("the overlay range has no free address left")]
    Exhausted,
    /// The address does not belong to this network's overlay range.
    #[error("the address is outside the overlay range")]
    OutOfRange,
    /// The address belongs to the range but is never assigned to a node.
    #[error("the address is reserved inside the overlay range")]
    Reserved,
}

impl AddressPool {
    /// Creates a pool for a range with a prefix length the protocol supports.
    pub fn new(range: Ipv4Cidr) -> Result<Self, IpamError> {
        let prefix = range.prefix();
        if !(8..=24).contains(&prefix) {
            return Err(IpamError::PrefixOutOfRange);
        }
        // The canonical display form writes the range with its host bits
        // cleared, which is the network address the bounds are computed from.
        let text = range.to_string();
        let network = text
            .split('/')
            .next()
            .and_then(|address| address.parse::<Ipv4Addr>().ok())
            .map(|address| u32::from_be_bytes(address.octets()))
            .ok_or(IpamError::OutOfRange)?;
        let mask = u32::MAX << (32 - prefix);
        let last = network | !mask;
        Ok(Self {
            range,
            network,
            last,
        })
    }

    /// Parses "a.b.c.d/prefix" and creates a pool for it.
    pub fn parse(text: &str) -> Result<Self, IpamError> {
        let range = Ipv4Cidr::parse(text).map_err(|_| IpamError::OutOfRange)?;
        Self::new(range)
    }

    /// The configured range.
    pub fn range(&self) -> Ipv4Cidr {
        self.range
    }

    /// True when an address may be assigned to a node.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        self.range.contains(addr) && !self.reserved(addr)
    }

    /// The lowest address that is not in `used`.
    pub fn allocate(&self, used: &BTreeSet<Ipv4Addr>) -> Result<Ipv4Addr, IpamError> {
        // The first address of the range is its network address and the last
        // one its broadcast address; neither is ever assigned to a node.
        let mut candidate = self.network.saturating_add(1);
        while candidate < self.last {
            let addr = Ipv4Addr::from(candidate);
            if self.contains(addr) && !used.contains(&addr) {
                return Ok(addr);
            }
            candidate += 1;
        }
        Err(IpamError::Exhausted)
    }

    /// Returns an assigned address to the pool.
    pub fn release(&self, used: &mut BTreeSet<Ipv4Addr>, addr: Ipv4Addr) -> Result<(), IpamError> {
        if !self.range.contains(addr) {
            return Err(IpamError::OutOfRange);
        }
        used.remove(&addr);
        Ok(())
    }

    /// Checks that a persisted address is one this pool could have assigned.
    pub fn validate(&self, addr: Ipv4Addr) -> Result<(), IpamError> {
        if !self.range.contains(addr) {
            return Err(IpamError::OutOfRange);
        }
        if self.reserved(addr) {
            return Err(IpamError::Reserved);
        }
        Ok(())
    }

    fn reserved(&self, addr: Ipv4Addr) -> bool {
        // The DNS responder, the relay hop addresses and the TUN mapping ranges
        // are local-only; they are never assigned to a node even when the
        // configured range contains them.
        if addr == latchet_proto::naming::DNS_OVERLAY_ADDR
            || latchet_proto::naming::is_relay_representative_address(addr)
            || latchet_proto::naming::is_mapped_range_address(addr)
        {
            return true;
        }
        let value = u32::from_be_bytes(addr.octets());
        value == self.network
            || value == self.last
            || addr.octets()[3] == 0
            || addr.octets()[3] == 255
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> AddressPool {
        AddressPool::parse("100.64.0.0/10").unwrap()
    }

    #[test]
    fn allocation_starts_at_the_lowest_usable_address() {
        let pool = pool();
        let used = BTreeSet::new();
        assert_eq!(pool.allocate(&used).unwrap(), Ipv4Addr::new(100, 64, 0, 1));
    }

    #[test]
    fn the_network_broadcast_and_dot_zero_dot_255_addresses_are_never_assigned() {
        let pool = pool();
        for addr in [
            "100.64.0.0",
            "100.127.255.255",
            "100.64.1.0",
            "100.64.1.255",
        ] {
            let addr: Ipv4Addr = addr.parse().unwrap();
            assert_eq!(pool.validate(addr), Err(IpamError::Reserved), "{addr}");
            assert!(!pool.contains(addr), "{addr}");
        }
        assert_eq!(pool.validate(Ipv4Addr::new(100, 64, 0, 1)), Ok(()));
        assert_eq!(
            pool.validate(Ipv4Addr::new(10, 0, 0, 1)),
            Err(IpamError::OutOfRange)
        );
    }

    #[test]
    fn the_dns_overlay_address_is_never_assigned() {
        let dns = latchet_proto::naming::DNS_OVERLAY_ADDR;
        let pool = AddressPool::parse("100.127.0.0/16").unwrap();
        assert!(
            pool.range().contains(dns),
            "the test range contains the DNS address"
        );
        assert_eq!(pool.validate(dns), Err(IpamError::Reserved));
        assert!(!pool.contains(dns));
        // The relay hop block and the TUN mapping ranges are skipped too, so the
        // first usable address is right after the relay block.
        assert_eq!(
            pool.allocate(&BTreeSet::new()).unwrap(),
            Ipv4Addr::new(100, 127, 1, 1)
        );
        for addr in [
            Ipv4Addr::new(100, 127, 0, 7),
            Ipv4Addr::new(100, 127, 128, 1),
            Ipv4Addr::new(100, 127, 192, 1),
            Ipv4Addr::new(100, 127, 255, 54),
        ] {
            assert_eq!(pool.validate(addr), Err(IpamError::Reserved), "{addr}");
        }
        assert_eq!(pool.validate(Ipv4Addr::new(100, 127, 127, 254)), Ok(()));
    }

    #[test]
    fn allocation_skips_dot_zero_and_dot_255() {
        let pool = AddressPool::parse("100.64.0.0/24").unwrap();
        let mut used = BTreeSet::new();
        assert_eq!(pool.allocate(&used).unwrap(), Ipv4Addr::new(100, 64, 0, 1));
        used.insert(Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(pool.allocate(&used).unwrap(), Ipv4Addr::new(100, 64, 0, 2));
        for last in 2..=254u8 {
            used.insert(Ipv4Addr::new(100, 64, 0, last));
        }
        // .0 and .255 are reserved, so a /24 is exhausted here.
        assert_eq!(pool.allocate(&used), Err(IpamError::Exhausted));
    }

    #[test]
    fn released_addresses_are_reused_in_order() {
        let pool = pool();
        let mut used = BTreeSet::new();
        let first = pool.allocate(&used).unwrap();
        used.insert(first);
        let second = pool.allocate(&used).unwrap();
        used.insert(second);
        let third = pool.allocate(&used).unwrap();
        assert_eq!(first, Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(second, Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(third, Ipv4Addr::new(100, 64, 0, 3));
        pool.release(&mut used, second).unwrap();
        assert_eq!(pool.allocate(&used).unwrap(), second);
        assert_eq!(
            pool.release(&mut used, Ipv4Addr::new(10, 0, 0, 1)),
            Err(IpamError::OutOfRange)
        );
    }

    #[test]
    fn only_prefix_lengths_between_eight_and_twenty_four_are_accepted() {
        assert!(AddressPool::parse("10.0.0.0/8").is_ok());
        assert!(AddressPool::parse("10.0.0.0/24").is_ok());
        assert_eq!(
            AddressPool::parse("10.0.0.0/7").unwrap_err(),
            IpamError::PrefixOutOfRange
        );
        assert_eq!(
            AddressPool::parse("10.0.0.0/25").unwrap_err(),
            IpamError::PrefixOutOfRange
        );
        assert!(AddressPool::parse("not-a-range").is_err());
    }
}
