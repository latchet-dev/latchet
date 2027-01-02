//! Names that only exist on this machine.
//!
//! A route can name a target by host name, and the local resolver has to answer
//! that name with an address the packet stack can recognise. The address is not
//! a real one: it is an address of a reserved range, allocated for a short while
//! per name, and a connection to it is turned into a routed request that carries
//! the name. This table is that allocation: bounded in the number of entries,
//! expiring each entry on its own, and shared between the resolver that hands
//! the address out and the code that turns a connection to it back into a name.
//!
//! The table never parses anything from the network: names come from the network
//! map and from queries the local host sent.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::joined::MAX_NETWORKS;
use crate::names::Owners;

use latchet_proto::identity::NetworkId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{RouteOut, RouteTarget};

/// Address range reserved for names the local resolver maps onto a route.
///
/// The range lies in the overlay block `100.127.0.0/16` that the node address
/// pool never assigns from, so a mapped address cannot collide with a peer. It
/// stays out of `198.18.0.0/15`, which proxy tools use for their own fake
/// addresses. It holds 16382 usable addresses, far above the table capacity.
/// The host is told to route it into the virtual interface.
pub const HOST_MAPPING_CIDR: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(100, 127, 128, 0), 18);

/// Address range reserved for the application-side identities the rewritten
/// system stack uses.
///
/// When the operating system's own TCP stack terminates a captured connection,
/// the daemon gives the local application a synthetic source address so that the
/// kernel's replies come back out through the virtual interface. Those addresses
/// are drawn from this range, which is routed into the interface like the host
/// mapping range. Its last /24 holds the DNS address and is never handed out
/// (see [is_identity_assignable]), leaving 16128 identities, far above the
/// number of flows one node tracks.
pub const FLOW_IDENTITY_CIDR: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(100, 127, 192, 0), 18);

/// Both reserved ranges as one route destination for the host.
///
/// The host installs one route for this range instead of one per table.
pub const MAPPED_RANGES_CIDR: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(100, 127, 128, 0), 17);

/// True when a flow identity may be handed out at `address`: the block around
/// the DNS address is kept free.
///
/// Identities sit in the top /18 of a local /16 block, whichever block was
/// chosen, and the DNS address sits in the last /24 of that block, so the check
/// looks at the third byte only.
pub fn is_identity_assignable(address: Ipv4Addr) -> bool {
    address.octets()[2] != 255
}

/// Local-only unique local IPv6 /48 prefix derived from `SHA-256("latchet local-ip6 v1")`.
///
/// Keeping local mappings and synthetic rewrite identities in a ULA prefix keeps
/// them out of public address space and below IPv4 in RFC 6724 default address
/// selection, so dual-stack applications keep preferring IPv4 unless IPv6 is asked for.
pub const LOCAL_RESERVED_IPV6_PREFIX_BYTES: [u8; 6] = [0xfd, 0x81, 0xa0, 0xf3, 0x8d, 0x5a];

/// Combined local reserved IPv6 /48 network address (`fd81:a0f3:8d5a::/48`).
pub const LOCAL_RESERVED_IPV6_NET: Ipv6Addr = Ipv6Addr::new(0xfd81, 0xa0f3, 0x8d5a, 0, 0, 0, 0, 0);

/// Prefix length of [LOCAL_RESERVED_IPV6_NET].
pub const LOCAL_RESERVED_IPV6_PREFIX: u8 = 48;

/// Local IPv6 range reserved for names the resolver maps onto a custom name or route
/// (`fd81:a0f3:8d5a:1::/64`).
pub const HOST_MAPPING_IPV6_NET: Ipv6Addr =
    Ipv6Addr::new(0xfd81, 0xa0f3, 0x8d5a, 0x0001, 0, 0, 0, 0);

/// Prefix length of [HOST_MAPPING_IPV6_NET].
pub const HOST_MAPPING_IPV6_PREFIX: u8 = 64;

/// Local IPv6 range reserved for synthetic source identities in system-stack TCP rewrite
/// (`fd81:a0f3:8d5a:2::/64`).
pub const FLOW_IDENTITY_IPV6_NET: Ipv6Addr =
    Ipv6Addr::new(0xfd81, 0xa0f3, 0x8d5a, 0x0002, 0, 0, 0, 0);

/// Prefix length of [FLOW_IDENTITY_IPV6_NET].
pub const FLOW_IDENTITY_IPV6_PREFIX: u8 = 64;

/// Local IPv6 range whose addresses represent relays in IPv6 TUN traceroute replies
/// (`fd81:a0f3:8d5a:3::/64`).
pub const RELAY_ROUTE_IPV6_NET: Ipv6Addr =
    Ipv6Addr::new(0xfd81, 0xa0f3, 0x8d5a, 0x0003, 0, 0, 0, 0);

/// Prefix length of [RELAY_ROUTE_IPV6_NET].
pub const RELAY_ROUTE_IPV6_PREFIX: u8 = 64;

/// The IPv6 address the TUN device always has, where the local kernel listens.
///
/// The address of a network comes and goes with the network; connections of
/// the others must not depend on it.
pub const LOCAL_DEVICE_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd81, 0xa0f3, 0x8d5a, 4, 0, 0, 0, 1);

/// True when `address` lies inside [HOST_MAPPING_IPV6_NET]/[HOST_MAPPING_IPV6_PREFIX].
pub const fn is_host_mapping_v6(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[0]
        && octets[1] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[1]
        && octets[2] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[2]
        && octets[3] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[3]
        && octets[4] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[4]
        && octets[5] == LOCAL_RESERVED_IPV6_PREFIX_BYTES[5]
        && octets[6] == 0x00
        && octets[7] == 0x01
}

/// Deterministic representative IPv6 address of one relay for IPv6 traceroute hops.
///
/// Mirrors the FNV-1a derivation used for IPv4 relay representative addresses so
/// every node prints the same IPv6 hop address for a given relay identifier.
pub fn relay_representative_ipv6(relay: &str) -> Ipv6Addr {
    let mut hash: u32 = 2_166_136_261;
    for byte in relay.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    let host = if hash == 0 { 1 } else { hash };
    Ipv6Addr::new(
        0xfd81,
        0xa0f3,
        0x8d5a,
        0x0003,
        0,
        0,
        (host >> 16) as u16,
        (host & 0xffff) as u16,
    )
}

/// Converts a non-zero offset within the IPv4 mapping range to its paired IPv6 mapping address.
fn paired_v6_for_offset(offset: u32) -> Ipv6Addr {
    Ipv6Addr::new(
        0xfd81,
        0xa0f3,
        0x8d5a,
        0x0001,
        0,
        0,
        (offset >> 16) as u16,
        (offset & 0xffff) as u16,
    )
}

/// Extracts the mapping slot offset from an IPv6 host mapping address, if valid.
fn offset_from_v6(address: Ipv6Addr) -> Option<u32> {
    if !is_host_mapping_v6(address) {
        return None;
    }
    let segs = address.segments();
    if segs[4] != 0 || segs[5] != 0 {
        return None;
    }
    let offset = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
    (offset != 0).then_some(offset)
}

/// How many mapped names the table holds by default.
pub const DEFAULT_MAPPING_CAPACITY: usize = 256;

/// Largest number of mapped names any configuration can ask for.
pub const MAX_MAPPING_CAPACITY: usize = 4096;

/// How long one mapped name lives by default, in milliseconds.
pub const DEFAULT_MAPPING_TTL_MS: u64 = 300_000;

/// Longest name the table accepts, in bytes, matching the DNS limit.
pub const MAX_MAPPED_NAME: usize = 253;

/// One name to address allocation table.
///
/// The table is shared between tasks, so every operation takes the lock for the
/// duration of one map change and nothing else.
#[derive(Debug)]
pub struct MappingTable {
    range: Ipv4Cidr,
    capacity: usize,
    ttl_ms: u64,
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// One entry per allocated address.
    entries: HashMap<Ipv4Addr, Entry>,
    /// The same entries keyed by name, so a repeated query reuses the address.
    by_name: HashMap<String, Ipv4Addr>,
    /// Which network a name belongs to.
    owners: Arc<Owners>,
    given: Given,
}

/// Which network each address of the range was given to first. It stays with
/// that network: an application may keep an address for as long as it runs, and
/// must not meet a host of another network there.
#[derive(Debug, Default)]
struct Given {
    /// The networks seen so far.
    networks: Vec<GivenTo>,
    /// The place of the network in that list plus one, by address. Zero is an
    /// address nobody had.
    by_offset: Vec<u8>,
    /// Where a network starts, see [MappingTable::begin_anywhere].
    begin: u32,
}

#[derive(Debug)]
struct GivenTo {
    network: Option<NetworkId>,
    /// How many addresses it has.
    count: usize,
    /// The last one it was given, by its place in the range.
    last: u32,
}

impl Given {
    fn tag(&mut self, network: Option<NetworkId>) -> u8 {
        let known = self
            .networks
            .iter()
            .position(|known| known.network == network);
        let place = known.unwrap_or_else(|| {
            // So many networks in one run share the last place.
            if self.networks.len() < usize::from(u8::MAX) {
                self.networks.push(GivenTo {
                    network,
                    count: 0,
                    last: self.begin,
                });
            }
            self.networks.len() - 1
        });
        place as u8 + 1
    }

    fn count(&self, tag: u8) -> usize {
        self.networks[usize::from(tag) - 1].count
    }

    fn give(&mut self, offset: u32, tag: u8) {
        let before = std::mem::replace(&mut self.by_offset[offset as usize], tag);
        if before != 0 {
            self.networks[usize::from(before) - 1].count -= 1;
        }
        let to = &mut self.networks[usize::from(tag) - 1];
        to.count += 1;
        to.last = offset;
    }
}

#[derive(Debug)]
struct Entry {
    name: String,
    /// The network it was made for, see [Given].
    tag: u8,
    expires_ms: u64,
}

impl MappingTable {
    /// Creates an empty table for one address range.
    ///
    /// A capacity of zero is clamped to one and anything above
    /// [MAX_MAPPING_CAPACITY] is clamped down, so the allocation can never grow
    /// beyond a bound the caller did not ask for. The range must supply at least
    /// one usable address.
    pub fn new(range: Ipv4Cidr, capacity: usize, ttl_ms: u64) -> Self {
        let usable = usable_addresses(range);
        let capacity = capacity.clamp(1, MAX_MAPPING_CAPACITY).min(usable);
        Self {
            range,
            capacity,
            ttl_ms: ttl_ms.max(1_000),
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                by_name: HashMap::new(),
                owners: Arc::default(),
                given: Given::default(),
            }),
        }
    }

    /// Has the table begin somewhere in its range, not at the first address.
    ///
    /// Nothing is kept of it across a restart. An application that kept an
    /// address would otherwise likely meet the name of another network there.
    pub fn begin_anywhere(&self) {
        use ring::rand::SecureRandom;
        let mut random = [0; 4];
        if ring::rand::SystemRandom::new().fill(&mut random).is_ok() {
            let offset = u32::from_ne_bytes(random) % (usable_addresses(self.range) as u32).max(1);
            self.lock().given.begin = offset;
        }
    }

    /// Says which network each name belongs to from now on.
    pub(crate) fn set_owners(&self, owners: Arc<Owners>) {
        self.lock().owners = owners;
    }

    /// The address range mapped names come from.
    pub fn range(&self) -> Ipv4Cidr {
        self.range
    }

    /// The largest number of names the table holds at once.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// How long one mapping lives.
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// The number of live names.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// True when the table holds no name.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The address for a name, allocating one when the name has none yet.
    ///
    /// Returns `None` when the name is outside the range of what the table
    /// accepts, or when every address of the range is taken. When the table is
    /// full the entry closest to expiry is dropped first, so a new name is served
    /// instead of failing while old entries sit at their last seconds. It is one
    /// of the network with the most names, so none pushes out the others.
    pub fn bind(&self, name: &str, now_ms: u64) -> Option<Ipv4Addr> {
        let name = normalize(name)?;
        let mut inner = self.lock();
        inner.expire(now_ms);
        if let Some(address) = inner.by_name.get(&name).copied() {
            // A resolver keeps the answer it is about to get this long.
            let answered =
                now_ms.saturating_add(self.ttl_ms.min(u64::from(crate::dns::TTL_SECS) * 1_000));
            if let Some(entry) = inner.entries.get_mut(&address) {
                entry.expires_ms = entry.expires_ms.max(answered);
            }
            return Some(address);
        }
        let owner = inner.owners.of_name(&name);
        let tag = inner.given.tag(owner);
        if inner.entries.len() >= self.capacity {
            inner.evict_earliest(tag);
        }
        let address = inner.allocate(self.range, tag)?;
        let entry = Entry {
            name: name.clone(),
            tag,
            expires_ms: now_ms.saturating_add(self.ttl_ms),
        };
        inner.by_name.insert(name, address);
        inner.entries.insert(address, entry);
        Some(address)
    }

    /// The IPv6 address paired with a mapped name, allocating one when the name
    /// has none yet.
    ///
    /// A name shares one table slot across its IPv4 and IPv6 addresses so dual-stack
    /// lookups never consume two slots and expire together.
    pub fn bind_v6(&self, name: &str, now_ms: u64) -> Option<Ipv6Addr> {
        let ipv4 = self.bind(name, now_ms)?;
        let offset = u32::from(ipv4).checked_sub(u32::from(self.range.network()))?;
        (offset != 0).then(|| paired_v6_for_offset(offset))
    }

    /// The name behind an address, or `None` when the address is not mapped or
    /// its mapping has expired.
    ///
    /// Looking an address up keeps its mapping alive for another lifetime: an
    /// application that keeps connecting to the address it resolved once keeps
    /// its name, and only an address nobody uses lapses.
    pub fn lookup(&self, address: Ipv4Addr, now_ms: u64) -> Option<String> {
        let ttl_ms = self.ttl_ms;
        let mut inner = self.lock();
        inner.expire(now_ms);
        let entry = inner.entries.get_mut(&address)?;
        entry.expires_ms = now_ms.saturating_add(ttl_ms);
        Some(entry.name.clone())
    }

    /// The name behind an IPv6 mapped address, refreshing its expiry on hit.
    pub fn lookup_v6(&self, address: Ipv6Addr, now_ms: u64) -> Option<String> {
        let offset = offset_from_v6(address)?;
        let raw = u32::from(self.range.network()).checked_add(offset)?;
        let ipv4 = Ipv4Addr::from(raw);
        if !self.range.contains(ipv4) {
            return None;
        }
        self.lookup(ipv4, now_ms)
    }

    /// The name behind either an IPv4 or an IPv6 mapped address.
    pub fn lookup_ip(&self, address: IpAddr, now_ms: u64) -> Option<String> {
        match address {
            IpAddr::V4(v4) => self.lookup(v4, now_ms),
            IpAddr::V6(v6) => self.lookup_v6(v6, now_ms),
        }
    }

    /// Drops the mappings of the names `keep` refuses.
    ///
    /// The allocator goes on from where it was, so a dropped address is given
    /// to another name of its network only once the whole range has been used.
    pub fn retain(&self, keep: impl Fn(&str) -> bool) {
        let mut inner = self.lock();
        let Inner {
            entries, by_name, ..
        } = &mut *inner;
        entries.retain(|_, entry| {
            let kept = keep(&entry.name);
            if !kept {
                by_name.remove(&entry.name);
            }
            kept
        });
    }

    /// Drops every mapping that has expired.
    pub fn sweep(&self, now_ms: u64) {
        self.lock().expire(now_ms);
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while a mapping was being changed leaves the map consistent:
        // every operation is one map change under the lock.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Inner {
    fn expire(&mut self, now_ms: u64) {
        let expired: Vec<Ipv4Addr> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_ms <= now_ms)
            .map(|(address, _)| *address)
            .collect();
        for address in expired {
            if let Some(entry) = self.entries.remove(&address) {
                self.by_name.remove(&entry.name);
            }
        }
    }

    /// Makes room for a name of the network `tag`.
    fn evict_earliest(&mut self, tag: u8) {
        let mut counts = [0usize; 256];
        for entry in self.entries.values() {
            counts[usize::from(entry.tag)] += 1;
        }
        let most = (0..=u8::MAX).max_by_key(|other| (counts[usize::from(*other)], *other == tag));
        let victim = self
            .entries
            .iter()
            .filter(|(_, entry)| Some(entry.tag) == most)
            .min_by_key(|(_, entry)| entry.expires_ms)
            .map(|(address, _)| *address);
        if let Some(address) = victim {
            if let Some(entry) = self.entries.remove(&address) {
                self.by_name.remove(&entry.name);
            }
        }
    }

    /// Finds the next free address for a name of the network `tag`, walking the
    /// range from the last one it was given.
    ///
    /// It is one nobody had, of which each of several networks takes only its
    /// share, or else the one the network gave up longest ago. When there is
    /// none, it is one of the network that was given the most.
    fn allocate(&mut self, range: Ipv4Cidr, tag: u8) -> Option<Ipv4Addr> {
        let network = u32::from(range.network());
        let last = network | (u32::MAX >> range.prefix());
        // The first and last addresses of the range are the network and the
        // broadcast address; they never name a host.
        if last <= network + 1 {
            return None;
        }
        let span = last - network - 1;
        self.given.by_offset.resize(span as usize + 1, 0);
        let share = (span as usize / MAX_NETWORKS).max(1);
        let takes_new = self.given.networks.len() < 2 || self.given.count(tag) < share;
        let most = (1..=self.given.networks.len() as u8).max_by_key(|tag| self.given.count(*tag));
        let start = self.given.networks[usize::from(tag) - 1].last;
        let walk = (0..span).map(|step| (start + step) % span + 1);
        let had = |offset: u32| self.given.by_offset[offset as usize];
        let at = |offset: u32| Ipv4Addr::from(network + offset);
        let is_free = |offset: &u32| !self.entries.contains_key(&at(*offset));
        let new = || walk.clone().find(|offset| had(*offset) == 0);
        let of = |tag| move |offset: &u32| had(*offset) == tag;
        let offset = takes_new
            .then(new)
            .flatten()
            .or_else(|| walk.clone().filter(of(tag)).find(is_free))
            .or_else(|| walk.clone().filter(of(most?)).find(is_free))
            .or_else(|| walk.clone().find(is_free))?;
        let address = at(offset);
        self.given.give(offset, tag);
        Some(address)
    }
}

/// True when the text is a name the table can hold.
///
/// The name is lower-cased so a query that differs only in case reuses the same
/// mapping; only ASCII letters, digits, hyphens and dots are accepted, the same
/// grammar the network map uses for names.
pub fn normalize(name: &str) -> Option<String> {
    let lowered = name.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() || trimmed.len() > MAX_MAPPED_NAME {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return None;
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
        return None;
    }
    Some(trimmed.to_owned())
}

/// The route that a name in a mapped address has to be requested through.
///
/// The route has to admit the protocol and port and its target list has to name
/// the host, which is the same check the router performs, so a name the local
/// resolver mapped cannot be used to reach a target the policy does not cover.
pub fn route_for_hostname<'a>(
    routes: &'a [RouteOut],
    host: &str,
    proto: Proto,
    port: u16,
) -> Option<&'a RouteOut> {
    routes.iter().find(|route| {
        route.admits(proto, port)
            && route.targets.iter().any(|target| match target {
                RouteTarget::Host(pattern) => pattern.matches(host),
                RouteTarget::Ip(_) | RouteTarget::Cidr(_) => false,
            })
    })
}

/// The IPv4 addresses and prefix lengths of the route targets a node may use.
///
/// Host name targets are left out: the kernel cannot route a name, so such a
/// target is reached through the proxy or through the local answerer, not through
/// a kernel route. A catch-all target is left to the caller for the same reason:
/// installing it would capture the control channel too.
pub fn ipv4_route_targets(routes: &[RouteOut]) -> Vec<(Ipv4Addr, u8)> {
    let mut targets: Vec<(Ipv4Addr, u8)> = Vec::new();
    for route in routes {
        for target in &route.targets {
            match target {
                RouteTarget::Ip(ip) => targets.push((*ip, 32)),
                RouteTarget::Cidr(cidr) => targets.push((cidr.network(), cidr.prefix())),
                RouteTarget::Host(_) => {}
            }
        }
    }
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// The number of addresses in a range that can name a host.
fn usable_addresses(range: Ipv4Cidr) -> usize {
    let last = u32::from(range.network()) | (u32::MAX >> range.prefix());
    last.saturating_sub(u32::from(range.network()))
        .saturating_sub(1) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_answered_again_lasts_as_long_as_the_answer() {
        let table = MappingTable::new(
            crate::block::LocalBlock::candidates()[0].dynamic(),
            8,
            300_000,
        );
        let address = table.bind("db.corp.example", 0).expect("address");
        assert_eq!(table.bind("db.corp.example", 290_000), Some(address));
        assert!(table.lookup(address, 340_000).is_some());
    }

    /// An application may keep an address longer than this table lives.
    #[test]
    fn a_new_table_does_not_give_out_the_addresses_of_the_last_one_again() {
        let first = || {
            let table = MappingTable::new(HOST_MAPPING_CIDR, 8, 60_000);
            table.begin_anywhere();
            table.bind("db.example", 0).unwrap()
        };
        let found: std::collections::HashSet<_> = (0..20).map(|_| first()).collect();
        assert!(found.len() > 10);
        assert!(found
            .iter()
            .all(|address| HOST_MAPPING_CIDR.contains(*address)));
    }

    const NAME: &str = "db.corp.internal";

    fn table(capacity: usize) -> MappingTable {
        MappingTable::new(HOST_MAPPING_CIDR, capacity, 1_000)
    }

    /// A name gets one address and a second query for the same name reuses it,
    /// so a host that resolves twice does not leave two entries behind.
    #[test]
    fn a_name_keeps_one_address() {
        let table = table(8);
        let first = table.bind(NAME, 0).expect("an address");
        let second = table.bind(NAME, 500).expect("an address");
        assert_eq!(first, second);
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup(first, 500).as_deref(), Some(NAME));
    }

    /// The table answers only inside its reserved range.
    #[test]
    fn addresses_come_from_the_reserved_range() {
        let table = table(8);
        for index in 0..8 {
            let address = table
                .bind(&format!("n{index}.corp.internal"), 0)
                .expect("an address");
            assert!(HOST_MAPPING_CIDR.contains(address));
        }
    }

    /// Expiry is per entry and checked on lookup, so a stale mapping is never
    /// used to route a connection.
    #[test]
    fn an_expired_mapping_is_gone() {
        let table = table(8);
        let address = table.bind(NAME, 0).expect("an address");
        assert!(table.lookup(address, 1_000).is_none());
        assert_eq!(table.len(), 0);
        // The address is free again and can serve a different name.
        let other = table
            .bind("other.corp.internal", 1_500)
            .expect("an address");
        assert!(HOST_MAPPING_CIDR.contains(other));
    }

    /// An address that keeps being used keeps its name; one nobody uses lapses.
    #[test]
    fn a_used_mapping_does_not_expire() {
        let table = table(8);
        let used = table.bind(NAME, 0).expect("an address");
        let idle = table.bind("idle.corp.internal", 0).expect("an address");
        for now in [900, 1_800, 2_700, 3_600] {
            assert_eq!(table.lookup(used, now).as_deref(), Some(NAME), "at {now}");
        }
        assert!(table.lookup(idle, 3_600).is_none());
    }

    /// A full table drops the entry closest to expiry instead of refusing the
    /// new name, and it never exceeds its capacity.
    #[test]
    fn a_full_table_evicts_the_earliest_expiry() {
        let table = table(2);
        let first = table.bind("a.corp.internal", 0).expect("an address");
        let _second = table.bind("b.corp.internal", 400).expect("an address");
        let third = table.bind("c.corp.internal", 500).expect("an address");
        assert_eq!(table.len(), 2);
        assert!(table.capacity() == 2);
        // The entry created at 0 expires first, so it is the one that went.
        assert!(table.lookup(first, 500).is_none());
        assert!(HOST_MAPPING_CIDR.contains(third));
    }

    /// Names the table cannot hold are refused rather than stored.
    #[test]
    fn a_bad_name_is_refused() {
        let table = table(4);
        assert!(table.bind("", 0).is_none());
        assert!(table.bind("has space", 0).is_none());
        assert!(table.bind(&"a".repeat(MAX_MAPPED_NAME + 1), 0).is_none());
        assert!(table.bind("..corp", 0).is_none());
        assert_eq!(table.len(), 0);
        // Case and a trailing dot describe the same name.
        let lower = table.bind("db.corp.internal", 0).expect("an address");
        let upper = table.bind("DB.Corp.Internal.", 10).expect("an address");
        assert_eq!(lower, upper);
    }

    /// A route admits the mapped name only for the protocol and port it names.
    #[test]
    fn a_mapped_name_needs_a_route_that_covers_it() {
        const JSON: &[u8] = br#"{
            "name": "crm",
            "via": "0000000000000000000000000000000000000000000000000000000000000001",
            "targets": ["*.corp.internal"],
            "ports": ["tcp:8080"]
        }"#;
        let route: RouteOut = latchet_proto::json::from_slice(JSON).expect("a route");
        let routes = std::slice::from_ref(&route);
        assert!(route_for_hostname(routes, "http.corp.internal", Proto::Tcp, 8080).is_some());
        assert!(route_for_hostname(routes, "http.corp.internal", Proto::Tcp, 22).is_none());
        assert!(route_for_hostname(routes, "corp.internal", Proto::Tcp, 8080).is_none());
        assert!(route_for_hostname(routes, "db.corp.internal", Proto::Udp, 8080).is_none());
    }

    /// Nothing the TUN mode installs or allocates may fall in 198.18.0.0/15,
    /// the range proxy tools use for their fake addresses.
    #[test]
    fn no_local_range_overlaps_the_proxy_fake_ip_range() {
        let fake = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15);
        let overlaps = |a: Ipv4Cidr| fake.contains(a.network()) || a.contains(fake.network());
        for range in [HOST_MAPPING_CIDR, FLOW_IDENTITY_CIDR, MAPPED_RANGES_CIDR] {
            assert!(!overlaps(range), "{range}");
            // Both tables live inside the reserved block the address pool skips.
            assert!(latchet_proto::naming::is_mapped_range_address(
                range.network()
            ));
        }
        assert!(MAPPED_RANGES_CIDR.contains(HOST_MAPPING_CIDR.network()));
        assert!(MAPPED_RANGES_CIDR.contains(FLOW_IDENTITY_CIDR.network()));
        assert!(!HOST_MAPPING_CIDR.contains(FLOW_IDENTITY_CIDR.network()));
        assert!(!overlaps(
            Ipv4Cidr::parse(latchet_proto::naming::MAPPED_IPV4_CIDR).unwrap()
        ));
        let relay = Ipv4Cidr::parse(latchet_proto::naming::RELAY_ROUTE_IPV4_CIDR).unwrap();
        assert!(!MAPPED_RANGES_CIDR.contains(relay.network()));
        assert!(!MAPPED_RANGES_CIDR
            .contains(latchet_proto::naming::relay_representative_address("any")));
    }

    /// The mapping table never hands out an address of the DNS block or the
    /// relay block, even when it is filled to its capacity.
    #[test]
    fn the_mapping_table_stays_inside_its_range_and_off_the_reserved_blocks() {
        let table = MappingTable::new(HOST_MAPPING_CIDR, MAX_MAPPING_CAPACITY, 60_000);
        for i in 0..MAX_MAPPING_CAPACITY + 10 {
            let address = table.bind(&format!("h{i}.example.com"), 1).unwrap();
            assert!(HOST_MAPPING_CIDR.contains(address), "{address}");
            assert!(!latchet_proto::naming::is_dns_block_address(address));
            assert!(!latchet_proto::naming::is_relay_representative_address(
                address
            ));
        }
        assert!(MAX_MAPPING_CAPACITY < usable_addresses(HOST_MAPPING_CIDR));
        assert!(!is_identity_assignable(Ipv4Addr::new(100, 127, 255, 53)));
        assert!(is_identity_assignable(Ipv4Addr::new(100, 127, 254, 255)));
    }

    /// Whichever block was chosen, the identity allocator never reaches the
    /// block's DNS address or the /24 around it.
    #[test]
    fn no_block_hands_out_its_dns_block_as_an_identity() {
        for block in crate::block::LocalBlock::candidates() {
            let identities = block.flow_identities();
            let base = u32::from(identities.network());
            for offset in 0..(1u32 << 14) {
                let address = Ipv4Addr::from(base + offset);
                assert_eq!(
                    is_identity_assignable(address),
                    !block.is_dns_block_address(address),
                    "{address}"
                );
            }
            assert!(!is_identity_assignable(block.dns()));
        }
    }

    #[test]
    fn ipv6_mapping_shares_slot_and_expiry_with_ipv4() {
        let table = table(4);
        let v4 = table.bind(NAME, 0).expect("ipv4");
        let v6 = table.bind_v6(NAME, 100).expect("ipv6");
        assert_eq!(table.len(), 1, "dual-stack binding uses one slot");
        assert!(is_host_mapping_v6(v6));
        assert_eq!(table.lookup_v6(v6, 500).as_deref(), Some(NAME));
        assert_eq!(table.lookup_ip(IpAddr::V6(v6), 900).as_deref(), Some(NAME));
        assert_eq!(
            table.lookup_ip(IpAddr::V4(v4), 1_200).as_deref(),
            Some(NAME)
        );
        // Still alive because lookups refreshed the shared entry.
        assert_eq!(table.lookup_v6(v6, 1_800).as_deref(), Some(NAME));
        // Expires once idle past TTL.
        assert!(table.lookup_v6(v6, 3_000).is_none());
        assert!(table.lookup(v4, 3_000).is_none());
    }

    #[test]
    fn relay_representative_ipv6_is_deterministic_and_in_range() {
        let a = relay_representative_ipv6("relay-eu-1");
        let b = relay_representative_ipv6("relay-eu-1");
        let c = relay_representative_ipv6("relay-us-1");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(&a.octets()[..6], &LOCAL_RESERVED_IPV6_PREFIX_BYTES);
        assert_eq!(&a.octets()[6..8], &[0x00, 0x03]);
    }
}
