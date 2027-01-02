//! The /16 block TUN mode takes its local-only IPv4 addresses from.
//!
//! Peers have no IPv4 address of their own on this machine until the machine
//! gives them one, so every address TUN mode hands out (the adapter's own
//! address, one address per peer name, mapped names, rewrite identities, relay
//! hops in traceroute, the DNS answerer) lives in one /16 the host routes into
//! the adapter. Which /16 that is depends on the host: another VPN, a proxy
//! tool or a corporate route may already use one, so the block is picked from a
//! fixed list of candidates instead of being a constant. Every candidate has the
//! same layout, so the rest of the code only ever works with offsets.
//!
//! Choosing is a pure function over facts the caller gathered from the host.
//! Nothing here reads the system or writes a file; the caller keeps the chosen
//! block so a restart keeps it.

use std::fmt;
use std::net::Ipv4Addr;

use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::naming::{LOCAL_BLOCK_CANDIDATES, LOCAL_BLOCK_SELF_HOST};

/// Shortest foreign route that counts against a candidate.
///
/// Shorter prefixes are a default route split in pieces so it wins over the
/// real default route (`0.0.0.0/1` from OpenVPN, `64.0.0.0/2` from proxy tools
/// in TUN mode). They already cover every candidate, and a more specific /16 of
/// ours wins over them in the routing table, so they rule nothing out.
pub const MIN_CONFLICTING_PREFIX: u8 = 8;

/// The carrier-grade NAT range other overlay tools and carriers use.
const CGNAT: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);

/// The range proxy tools hand out fake-ip addresses from.
pub(crate) const FAKE_IP_RANGE: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15);

/// One /16 block of local-only addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalBlock {
    first: u8,
    second: u8,
}

impl LocalBlock {
    /// Every candidate block, in order of preference.
    pub fn candidates() -> Vec<LocalBlock> {
        LOCAL_BLOCK_CANDIDATES
            .iter()
            .filter_map(|text| Self::parse(text))
            .collect()
    }

    /// The candidate block whose network address is `network`, or `None` when
    /// no candidate starts there.
    ///
    /// A stored value is read through this, so a value from an older list or a
    /// hand-edited file never becomes a block.
    pub fn candidate(network: Ipv4Addr) -> Option<LocalBlock> {
        Self::candidates()
            .into_iter()
            .find(|block| block.network() == network)
    }

    /// Parses a `/16` in CIDR notation.
    fn parse(text: &str) -> Option<LocalBlock> {
        let cidr = Ipv4Cidr::parse(text).ok()?;
        if cidr.prefix() != 16 {
            return None;
        }
        let [first, second, _, _] = cidr.network().octets();
        Some(LocalBlock { first, second })
    }

    fn at(&self, third: u8, fourth: u8) -> Ipv4Addr {
        Ipv4Addr::new(self.first, self.second, third, fourth)
    }

    /// The first address of the block.
    pub fn network(&self) -> Ipv4Addr {
        self.at(0, 0)
    }

    /// The whole block, the one route the host sends into the adapter.
    pub fn cidr(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.network(), 16)
    }

    /// True when `address` is inside the block.
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        self.cidr().contains(address)
    }

    /// Whether proxy tools use the addresses of this block too.
    pub fn is_in_proxy_range(&self) -> bool {
        FAKE_IP_RANGE.contains(self.network())
    }

    /// Addresses that stand for relays in traceroute replies.
    pub fn relay_hops(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.at(0, 0), 24)
    }

    /// The traceroute hop address of one relay.
    ///
    /// The host byte is derived from the relay id the same way on every node,
    /// so members print the same last byte for one relay.
    pub fn relay_hop(&self, relay: &str) -> Ipv4Addr {
        let host = latchet_proto::naming::relay_representative_address(relay).octets()[3];
        self.at(0, host)
    }

    /// The adapter's own address. Also the address of this node's own name.
    pub fn self_addr(&self) -> Ipv4Addr {
        let [third, fourth] = LOCAL_BLOCK_SELF_HOST;
        self.at(third, fourth)
    }

    /// Addresses pinned to peer names for as long as the process lives.
    pub fn pinned(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.at(64, 0), 18)
    }

    /// Addresses handed out for a while to custom names and route host names.
    pub fn dynamic(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.at(128, 0), 18)
    }

    /// Application-side identities of connections the system stack rewrites.
    ///
    /// Its last /24 holds the DNS address and is never handed out.
    pub fn flow_identities(&self) -> Ipv4Cidr {
        Ipv4Cidr::new(self.at(192, 0), 18)
    }

    /// The address the DNS answerer listens on.
    pub fn dns(&self) -> Ipv4Addr {
        let [_, _, third, fourth] = latchet_proto::naming::DNS_OVERLAY_ADDR.octets();
        self.at(third, fourth)
    }

    /// The `/24` around the DNS address, where nothing is allocated.
    pub fn is_dns_block_address(&self, address: Ipv4Addr) -> bool {
        Ipv4Cidr::new(self.at(255, 0), 24).contains(address)
    }
}

impl fmt::Display for LocalBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.cidr())
    }
}

/// A route on the host that does not go through this node's adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRoute {
    /// The destination of the route.
    pub cidr: Ipv4Cidr,
    /// Who owns it, as the user would recognise it: an interface name or a
    /// program.
    pub owner: String,
}

/// An address on the host that is not on this node's adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddress {
    /// The address.
    pub address: Ipv4Addr,
    /// Who owns it or what it is for: an interface name, "default gateway",
    /// "DNS server", "control server", a relay.
    pub owner: String,
}

/// What the host already uses, gathered by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// Routes that do not go through this node's adapter.
    pub routes: Vec<HostRoute>,
    /// Interface addresses that are not on this node's adapter.
    pub addresses: Vec<HostAddress>,
    /// Addresses this node itself has to keep reaching outside the adapter:
    /// default gateways, DNS servers, the control server, relays.
    pub reserved: Vec<HostAddress>,
    /// Set when something on the host uses the carrier-grade NAT range
    /// `100.64.0.0/10` (another overlay network, a carrier address), with a
    /// description of what it is.
    pub cgnat_occupied: Option<String>,
    /// Destinations of the routes this node may use, without exit routes.
    pub route_targets: Vec<Ipv4Cidr>,
    /// The fake-ip address the system resolver gave for a public name, when
    /// it gave one (see [fake_ip_answer]). The DNS server's router routes
    /// those addresses itself, without a route on this host to show it.
    pub fake_ip: Option<Ipv4Addr>,
}

/// The answer among `answers` for a public name that can only be a fake-ip
/// address: one in `198.18.0.0/15` or in a candidate block. No public name has
/// an address there.
pub fn fake_ip_answer(answers: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    answers.iter().copied().find(|address| {
        FAKE_IP_RANGE.contains(*address)
            || LocalBlock::candidates()
                .iter()
                .any(|block| block.contains(*address))
    })
}

/// The range a fake-ip answer stands for: proxy tools take their addresses
/// from all of `198.18.0.0/15`, anything else from the /16 around it.
fn fake_ip_range(answer: Ipv4Addr) -> Ipv4Cidr {
    if FAKE_IP_RANGE.contains(answer) {
        FAKE_IP_RANGE
    } else {
        Ipv4Cidr::new(answer, 16)
    }
}

/// A candidate that cannot be used, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// The candidate.
    pub block: LocalBlock,
    /// One readable sentence naming what is in the way.
    pub reason: String,
}

/// Picks the block to use.
///
/// The stored block stays as long as it is usable, even when an earlier
/// candidate became free again: moving would change every address the host
/// already resolved. Otherwise the first usable candidate wins. A stored block
/// that is not in `candidates` counts as nothing stored. When no candidate is
/// usable, every candidate comes back with its reason.
pub fn choose(
    candidates: &[LocalBlock],
    stored: Option<LocalBlock>,
    facts: &HostFacts,
) -> Result<LocalBlock, Vec<Blocked>> {
    if let Some(stored) = stored.filter(|block| candidates.contains(block)) {
        if conflict(stored, facts).is_none() {
            return Ok(stored);
        }
    }
    let mut blocked = Vec::with_capacity(candidates.len());
    for &block in candidates {
        match conflict(block, facts) {
            None => return Ok(block),
            Some(reason) => blocked.push(Blocked { block, reason }),
        }
    }
    Err(blocked)
}

/// Why `block` cannot be used on this host, or `None` when it can.
pub fn conflict(block: LocalBlock, facts: &HostFacts) -> Option<String> {
    let cidr = block.cidr();
    if let Some(route) = facts
        .routes
        .iter()
        .find(|route| route.cidr.prefix() >= MIN_CONFLICTING_PREFIX && overlaps(route.cidr, cidr))
    {
        return Some(if route.cidr == cidr {
            format!("{} has a route to {block}", route.owner)
        } else {
            format!(
                "{} has a route to {}, which overlaps {block}",
                route.owner, route.cidr
            )
        });
    }
    if let Some(address) = facts
        .addresses
        .iter()
        .find(|address| cidr.contains(address.address))
    {
        return Some(format!(
            "{} has the address {} inside {block}",
            address.owner, address.address
        ));
    }
    if let Some(occupant) = facts
        .cgnat_occupied
        .as_deref()
        .filter(|_| overlaps(CGNAT, cidr))
    {
        return Some(format!("{occupant} uses {CGNAT}, which contains {block}"));
    }
    if let Some(address) = facts
        .reserved
        .iter()
        .find(|address| cidr.contains(address.address))
    {
        return Some(format!(
            "the {} {} is inside {block}",
            address.owner, address.address
        ));
    }
    if let Some(answer) = facts.fake_ip {
        let range = fake_ip_range(answer);
        if overlaps(range, cidr) {
            return Some(format!(
                "the DNS server answers public names with fake-ip addresses in {range} ({answer})"
            ));
        }
    }
    if let Some(target) = facts
        .route_targets
        .iter()
        .find(|target| overlaps(**target, cidr))
    {
        return Some(format!(
            "a route of this network leads to {target}, which overlaps {block}"
        ));
    }
    None
}

/// True when two ranges share at least one address.
fn overlaps(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::{FLOW_IDENTITY_CIDR, HOST_MAPPING_CIDR};

    fn cidr(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).expect("a range")
    }

    fn route(text: &str, owner: &str) -> HostRoute {
        HostRoute {
            cidr: cidr(text),
            owner: owner.to_owned(),
        }
    }

    fn offset(base: Ipv4Addr, address: Ipv4Addr) -> u32 {
        u32::from(address) - u32::from(base)
    }

    #[test]
    fn every_candidate_block_has_the_same_layout_as_the_first() {
        let candidates = LocalBlock::candidates();
        assert_eq!(candidates.len(), LOCAL_BLOCK_CANDIDATES.len());
        let first = candidates[0];
        // The first candidate reproduces the fixed layout the older code uses.
        assert_eq!(
            first.relay_hops(),
            cidr(latchet_proto::naming::RELAY_ROUTE_IPV4_CIDR)
        );
        assert_eq!(first.dynamic(), HOST_MAPPING_CIDR);
        assert_eq!(first.flow_identities(), FLOW_IDENTITY_CIDR);
        assert_eq!(first.dns(), latchet_proto::naming::DNS_OVERLAY_ADDR);
        assert_eq!(first.self_addr(), Ipv4Addr::new(100, 127, 1, 1));
        assert_eq!(
            first.relay_hop("relay-a"),
            latchet_proto::naming::relay_representative_address("relay-a")
        );
        let layout = |block: LocalBlock| {
            let base = block.network();
            (
                offset(base, block.relay_hops().network()),
                block.relay_hops().prefix(),
                offset(base, block.self_addr()),
                offset(base, block.pinned().network()),
                block.pinned().prefix(),
                offset(base, block.dynamic().network()),
                block.dynamic().prefix(),
                offset(base, block.flow_identities().network()),
                block.flow_identities().prefix(),
                offset(base, block.dns()),
                offset(base, block.relay_hop("relay-a")),
            )
        };
        for block in &candidates {
            assert_eq!(block.cidr().prefix(), 16);
            assert_eq!(layout(*block), layout(first), "{block}");
            assert!(block.is_dns_block_address(block.dns()));
            assert!(block.flow_identities().contains(block.dns()));
            assert!(!block.pinned().contains(block.self_addr()));
            assert_eq!(LocalBlock::candidate(block.network()), Some(*block));
        }
        assert_eq!(LocalBlock::candidate(Ipv4Addr::new(10, 0, 0, 0)), None);
    }

    #[test]
    fn a_stored_block_is_kept_while_it_is_usable_even_if_an_earlier_one_is_free() {
        let candidates = LocalBlock::candidates();
        let facts = HostFacts::default();
        assert_eq!(choose(&candidates, None, &facts), Ok(candidates[0]));
        assert_eq!(
            choose(&candidates, Some(candidates[2]), &facts),
            Ok(candidates[2])
        );
        // Once the stored block is taken, the first free candidate wins, even one
        // ahead of it.
        let facts = HostFacts {
            routes: vec![route("198.18.0.0/15", "a proxy tool")],
            ..HostFacts::default()
        };
        assert_eq!(
            choose(&candidates, Some(candidates[2]), &facts),
            Ok(candidates[0])
        );
        // A stored value that is not a candidate counts as nothing stored.
        let stray = LocalBlock {
            first: 10,
            second: 0,
        };
        assert_eq!(
            choose(&candidates, Some(stray), &HostFacts::default()),
            Ok(candidates[0])
        );
    }

    /// A DNS server that hands out fake-ip addresses in 198.18.0.0/15 rules
    /// out both blocks there, though no route on the host shows it.
    #[test]
    fn a_fake_ip_dns_server_rules_out_both_blocks_in_198_18() {
        let candidates = LocalBlock::candidates();
        let answer = fake_ip_answer(&[
            Ipv4Addr::new(93, 184, 215, 14),
            Ipv4Addr::new(198, 18, 61, 252),
        ]);
        assert_eq!(answer, Some(Ipv4Addr::new(198, 18, 61, 252)));
        let facts = HostFacts {
            routes: vec![route("100.127.0.0/16", "a VPN")],
            fake_ip: answer,
            ..HostFacts::default()
        };
        assert_eq!(choose(&candidates, None, &facts), Ok(candidates[3]));
        let reason = conflict(candidates[1], &facts).expect("taken");
        assert!(
            reason.contains("fake-ip addresses in 198.18.0.0/15"),
            "{reason}"
        );
        assert!(conflict(candidates[2], &facts).is_some());
        // An ordinary public answer, or none, rules nothing out.
        assert_eq!(fake_ip_answer(&[Ipv4Addr::new(93, 184, 215, 14)]), None);
        assert_eq!(fake_ip_answer(&[]), None);
        // A fake answer in another candidate rules out that block alone.
        let facts = HostFacts {
            fake_ip: fake_ip_answer(&[Ipv4Addr::new(10, 213, 9, 9)]),
            ..HostFacts::default()
        };
        let free: Vec<bool> = candidates
            .iter()
            .map(|block| conflict(*block, &facts).is_none())
            .collect();
        assert_eq!(free, [true, true, true, false]);
    }

    #[test]
    fn a_cgnat_occupant_skips_every_candidate_inside_100_64() {
        let candidates = LocalBlock::candidates();
        let facts = HostFacts {
            cgnat_occupied: Some(String::from("Tailscale")),
            ..HostFacts::default()
        };
        for block in &candidates {
            let inside = CGNAT.contains(block.network());
            assert_eq!(conflict(*block, &facts).is_some(), inside, "{block}");
        }
        // The stored block goes too when it sits in the range.
        let chosen = choose(&candidates, Some(candidates[0]), &facts).expect("a block");
        assert!(!CGNAT.contains(chosen.network()));
        assert_eq!(chosen, candidates[1]);
        // A foreign interface address in the range alone is enough as well.
        let facts = HostFacts {
            addresses: vec![HostAddress {
                address: Ipv4Addr::new(100, 127, 3, 4),
                owner: String::from("utun5"),
            }],
            ..HostFacts::default()
        };
        assert_eq!(choose(&candidates, None, &facts), Ok(candidates[1]));
    }

    #[test]
    fn a_foreign_route_of_prefix_15_blocks_a_candidate_and_one_of_prefix_2_does_not() {
        let candidates = LocalBlock::candidates();
        let wide = HostFacts {
            routes: vec![
                route("0.0.0.0/1", "tun0"),
                route("64.0.0.0/2", "utun4"),
                route("128.0.0.0/1", "tun0"),
                route("0.0.0.0/0", "eth0"),
            ],
            ..HostFacts::default()
        };
        for block in &candidates {
            assert_eq!(conflict(*block, &wide), None, "{block}");
        }
        let narrow = HostFacts {
            routes: vec![route("198.18.0.0/15", "utun9")],
            ..HostFacts::default()
        };
        let reason = conflict(candidates[1], &narrow).expect("blocked");
        assert!(reason.contains("utun9") && reason.contains("198.18.0.0/15"));
        assert_eq!(
            conflict(candidates[2], &narrow).as_deref(),
            Some("utun9 has a route to 198.18.0.0/15, which overlaps 198.18.0.0/16")
        );
        let same = HostFacts {
            routes: vec![route("100.127.0.0/16", "eth1")],
            ..HostFacts::default()
        };
        assert_eq!(
            conflict(candidates[0], &same).as_deref(),
            Some("eth1 has a route to 100.127.0.0/16"),
            "a route to the block itself is named once"
        );
        assert!(conflict(candidates[2], &narrow).is_some());
        assert!(conflict(candidates[0], &narrow).is_none());
        // Prefix 8 is the shortest that still counts; a single host route counts.
        let eight = HostFacts {
            routes: vec![route("10.0.0.0/8", "corp-vpn")],
            ..HostFacts::default()
        };
        assert!(conflict(candidates[3], &eight).is_some());
        let host = HostFacts {
            routes: vec![route("100.127.40.2/32", "wg0")],
            ..HostFacts::default()
        };
        assert!(conflict(candidates[0], &host).is_some());
    }

    #[test]
    fn a_route_target_over_a_candidate_blocks_it() {
        let candidates = LocalBlock::candidates();
        let facts = HostFacts {
            route_targets: vec![cidr("10.213.7.0/24")],
            ..HostFacts::default()
        };
        assert!(conflict(candidates[3], &facts).is_some());
        assert!(conflict(candidates[0], &facts).is_none());
        // A reserved address inside a candidate blocks it the same way.
        let facts = HostFacts {
            reserved: vec![HostAddress {
                address: Ipv4Addr::new(198, 19, 0, 1),
                owner: String::from("DNS server"),
            }],
            ..HostFacts::default()
        };
        let reason = conflict(candidates[1], &facts).expect("blocked");
        assert!(reason.contains("DNS server") && reason.contains("198.19.0.1"));
    }

    #[test]
    fn no_usable_candidate_reports_a_reason_for_each() {
        let candidates = LocalBlock::candidates();
        let facts = HostFacts {
            routes: vec![
                route("198.18.0.0/15", "a proxy tool"),
                route("10.0.0.0/8", "corp-vpn"),
            ],
            cgnat_occupied: Some(String::from("Tailscale")),
            ..HostFacts::default()
        };
        let blocked = choose(&candidates, Some(candidates[3]), &facts).expect_err("none usable");
        assert_eq!(blocked.len(), candidates.len());
        for (entry, block) in blocked.iter().zip(&candidates) {
            assert_eq!(entry.block, *block);
            assert!(!entry.reason.is_empty());
        }
        assert!(blocked[0].reason.contains("Tailscale"));
        assert!(blocked[3].reason.contains("corp-vpn"));
    }
}
