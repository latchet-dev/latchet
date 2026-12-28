//! A minimal DNS answerer for the reserved overlay address.
//!
//! In system level access mode the host is told to send queries for the network
//! suffix, for the custom names the map carries and for the reverse zone of the
//! overlay to one reserved address that is routed into the virtual interface.
//! The answerer answers four kinds of question: names of nodes in the network
//! map, which get the node's overlay address, or on a local block the local
//! address pinned to the name; custom names and names that a route's target
//! list covers, which get an address from the host mapping table (the
//! connection to that address picks the target when it is made); and the
//! reverse lookup of an overlay or mapped address. A name under the network
//! suffix that nobody owns is answered with name error, so the system goes on to
//! the next search domain instead of asking the public DNS. Every other question
//! is refused, so a resolver that also asks other servers falls back to them
//! instead of treating the name as absent.
//!
//! The input is a UDP payload read from the local virtual interface, never from
//! a peer: nothing a peer sends reaches this parser. The parser is still written
//! as if the input were hostile: every read is bounds checked, a name is limited
//! to the DNS name limit, compression pointers must point strictly backwards so
//! a pointer loop cannot form, a message larger than the classic UDP limit is
//! dropped, and a malformed message is answered with a format error rather than
//! ignored. The encoder only ever produces an answer built from the question and
//! one address, so its output is bounded by construction.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::names::{lookup_name, network_prefix, NameEntry};
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::{RouteOut, RouteTarget};

use crate::block::LocalBlock;
use crate::mapping::{self, MappingTable};
use crate::pinned::PinnedNames;

/// Largest DNS message the answerer accepts or produces.
///
/// The classic UDP payload limit: a resolver that needs bigger answers has to
/// fall back to another server anyway, and refusing here keeps the reply within
/// one datagram the stack can always fragment-free emit.
pub const MAX_MESSAGE: usize = 512;

/// The only port a query may be sent to.
pub const PORT: u16 = 53;

/// Longest name the parser accepts, in bytes, matching the DNS limit.
pub const MAX_NAME: usize = 253;

/// Question type A: one IPv4 address.
pub const TYPE_A: u16 = 1;

/// Question type AAAA: one IPv6 address.
pub const TYPE_AAAA: u16 = 28;

/// Question type PTR: the name behind an address.
pub const TYPE_PTR: u16 = 12;

/// Question class IN.
pub const CLASS_IN: u16 = 1;

/// How long an answer may be cached by the resolver, in seconds.
///
/// Short because both the network map and the route list can change while the
/// host keeps a cached answer.
pub const TTL_SECS: u32 = 60;

/// Parses a DNS record type name (`A`, `AAAA`, or `PTR`, case-insensitive).
pub fn parse_qtype(text: &str) -> Option<u16> {
    if text.eq_ignore_ascii_case("A") {
        Some(TYPE_A)
    } else if text.eq_ignore_ascii_case("AAAA") {
        Some(TYPE_AAAA)
    } else if text.eq_ignore_ascii_case("PTR") {
        Some(TYPE_PTR)
    } else {
        None
    }
}

/// The canonical text form of a supported DNS record type.
pub const fn qtype_name(qtype: u16) -> Option<&'static str> {
    match qtype {
        TYPE_A => Some("A"),
        TYPE_AAAA => Some("AAAA"),
        TYPE_PTR => Some("PTR"),
        _ => None,
    }
}

/// Formats an IPv4 address as its `*.in-addr.arpa` reverse lookup name.
pub fn reverse_name_v4(address: Ipv4Addr) -> String {
    let [a, b, c, d] = address.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Formats an IPv6 address as its 32-nibble `*.ip6.arpa` reverse lookup name.
pub fn reverse_name_v6(address: Ipv6Addr) -> String {
    reverse_domain_v6_bytes(&address.octets())
}

/// Structured result of evaluating a DNS query against the live answerer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryResult {
    /// DNS response code (`NOERROR`, `NXDOMAIN`, `REFUSED`, or `SERVFAIL`).
    pub rcode: &'static str,
    /// Cache TTL in seconds (`0` when no answers are returned).
    pub ttl: u32,
    /// Matching record values (IPv4/IPv6 addresses or PTR hostnames).
    pub answers: Vec<String>,
    /// Where the answer came from (`node`, `custom`, `route`, `mapping`,
    /// `placeholder`, `suffix`, `reverse`, `reserved`, or `none`).
    pub source: &'static str,
}

const HEADER_LEN: usize = 12;
const POINTER: u8 = 0xc0;
const MAX_POINTER_JUMPS: usize = 16;
const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

/// Why a query could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// The message is longer than [MAX_MESSAGE].
    TooLarge,
    /// The message ends before a field it announced.
    Truncated,
    /// The message is not a single question of opcode QUERY.
    NotAQuery,
    /// A name is malformed: a bad label, bad characters or a pointer loop.
    BadName,
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            DnsError::TooLarge => "the DNS message is too large",
            DnsError::Truncated => "the DNS message is truncated",
            DnsError::NotAQuery => "the DNS message is not one query",
            DnsError::BadName => "the DNS name is malformed",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for DnsError {}

/// One parsed question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Transaction id, echoed in the answer.
    pub id: u16,
    /// Whether the resolver asked for recursion; echoed back.
    pub rd: bool,
    /// The name, lower-cased and without a trailing dot.
    pub name: String,
    /// Question type.
    pub qtype: u16,
    /// Question class.
    pub qclass: u16,
}

/// Parses the first question of one query message.
///
/// Only a standard query with exactly one question is accepted: a response, an
/// update or a multi-question message is not something this answerer serves.
pub fn parse_query(message: &[u8]) -> Result<Query, DnsError> {
    if message.len() > MAX_MESSAGE {
        return Err(DnsError::TooLarge);
    }
    if message.len() < HEADER_LEN {
        return Err(DnsError::Truncated);
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 != 0 {
        return Err(DnsError::NotAQuery);
    }
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return Err(DnsError::NotAQuery);
    }
    let questions = u16::from_be_bytes([message[4], message[5]]);
    if questions != 1 {
        return Err(DnsError::NotAQuery);
    }
    let rd = flags & 0x0100 != 0;
    let (name, next) = read_name(message, HEADER_LEN)?;
    let tail = message.get(next..next + 4).ok_or(DnsError::Truncated)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Ok(Query {
        id,
        rd,
        name,
        qtype,
        qclass,
    })
}

/// Reads one possibly compressed name starting at `start`.
///
/// Returns the lower-cased name and the offset just after the name in the
/// question. A compression pointer must point strictly before the pointer that
/// leads to it; that rule alone makes a loop impossible, and the jump count is
/// bounded as well in case a future message carries a pathological chain.
fn read_name(message: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    let mut name = String::new();
    let mut offset = start;
    let mut after_name: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    loop {
        let length = *message.get(offset).ok_or(DnsError::Truncated)?;
        if length & POINTER == POINTER {
            let low = *message.get(offset + 1).ok_or(DnsError::Truncated)?;
            let target = (usize::from(length & 0x3f) << 8) | usize::from(low);
            if after_name.is_none() {
                after_name = Some(offset + 2);
            }
            if target >= offset {
                return Err(DnsError::BadName);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(DnsError::BadName);
            }
            offset = target;
            continue;
        }
        if length & POINTER != 0 {
            return Err(DnsError::BadName);
        }
        if length == 0 {
            offset += 1;
            break;
        }
        if length > 63 {
            return Err(DnsError::BadName);
        }
        let end = offset
            .checked_add(1 + usize::from(length))
            .ok_or(DnsError::BadName)?;
        let label = message.get(offset + 1..end).ok_or(DnsError::Truncated)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
        {
            return Err(DnsError::BadName);
        }
        labels += 1;
        if labels > 128 {
            return Err(DnsError::BadName);
        }
        if !name.is_empty() {
            name.push('.');
        }
        for byte in label {
            name.push(byte.to_ascii_lowercase() as char);
        }
        if name.len() > MAX_NAME {
            return Err(DnsError::BadName);
        }
        offset = end;
    }
    if name.is_empty() {
        return Err(DnsError::BadName);
    }
    Ok((name, after_name.unwrap_or(offset)))
}

/// What the answer section of a reply carries.
enum Answer<'a> {
    /// Nothing.
    None,
    /// One IPv4 address.
    A(Ipv4Addr, u32),
    /// One IPv6 address.
    Aaaa(Ipv6Addr, u32),
    /// The name behind an address.
    Ptr(&'a str, u32),
}

/// Encodes one answer message.
fn encode(query: &Query, rcode: u8, answer: Answer<'_>) -> Option<Vec<u8>> {
    let mut message = Vec::with_capacity(HEADER_LEN + query.name.len() + 2 + 4 + 28);
    message.extend_from_slice(&query.id.to_be_bytes());
    // Responsive and authoritative; the recursion-desired bit is echoed as the
    // resolver sent it. A resolver that asked for recursion also gets the
    // recursion-available bit on a real answer: without it nslookup reports
    // "recursion not available" and goes on to the next server, which then
    // answers NXDOMAIN for a name only this answerer knows. A refusal does
    // not claim it, since nothing is resolved for the name.
    let mut flags = 0x8400u16;
    if query.rd {
        flags |= 0x0100;
        if rcode != RCODE_REFUSED {
            flags |= 0x0080;
        }
    }
    flags |= u16::from(rcode & 0x0f);
    message.extend_from_slice(&flags.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&(u16::from(!matches!(answer, Answer::None))).to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut message, &query.name)?;
    message.extend_from_slice(&query.qtype.to_be_bytes());
    message.extend_from_slice(&query.qclass.to_be_bytes());
    // The question name starts at the fixed header offset, so a compression
    // pointer to it costs two bytes.
    match answer {
        Answer::None => {}
        Answer::A(address, ttl) => {
            message.extend_from_slice(&[POINTER, HEADER_LEN as u8]);
            message.extend_from_slice(&TYPE_A.to_be_bytes());
            message.extend_from_slice(&CLASS_IN.to_be_bytes());
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&4u16.to_be_bytes());
            message.extend_from_slice(&address.octets());
        }
        Answer::Aaaa(address, ttl) => {
            message.extend_from_slice(&[POINTER, HEADER_LEN as u8]);
            message.extend_from_slice(&TYPE_AAAA.to_be_bytes());
            message.extend_from_slice(&CLASS_IN.to_be_bytes());
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&16u16.to_be_bytes());
            message.extend_from_slice(&address.octets());
        }
        Answer::Ptr(name, ttl) => {
            let mut target = Vec::with_capacity(name.len() + 2);
            encode_name(&mut target, name)?;
            message.extend_from_slice(&[POINTER, HEADER_LEN as u8]);
            message.extend_from_slice(&TYPE_PTR.to_be_bytes());
            message.extend_from_slice(&CLASS_IN.to_be_bytes());
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&u16::try_from(target.len()).ok()?.to_be_bytes());
            message.extend_from_slice(&target);
        }
    }
    if message.len() > MAX_MESSAGE {
        return None;
    }
    Some(message)
}

/// Writes a name as a sequence of length-prefixed labels.
fn encode_name(message: &mut Vec<u8>, name: &str) -> Option<()> {
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    Some(())
}

/// A format-error answer for a message that could not be parsed.
///
/// The transaction id is read from the header when there is one, so a client can
/// match the answer to its query and give up instead of retrying.
fn format_error(message: &[u8]) -> Option<Vec<u8>> {
    // The answer is a header, so a shorter query would be answered with more
    // bytes than it brought.
    if message.len() < HEADER_LEN || message.len() > MAX_MESSAGE {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let mut answer = Vec::with_capacity(HEADER_LEN);
    answer.extend_from_slice(&id.to_be_bytes());
    let mut response = 0x8000u16 | 0x0080;
    if flags & 0x0100 != 0 {
        response |= 0x0100;
    }
    response |= u16::from(RCODE_FORMERR);
    answer.extend_from_slice(&response.to_be_bytes());
    answer.extend_from_slice(&0u16.to_be_bytes());
    answer.extend_from_slice(&0u16.to_be_bytes());
    answer.extend_from_slice(&0u16.to_be_bytes());
    answer.extend_from_slice(&0u16.to_be_bytes());
    Some(answer)
}

/// The names this node answers and the routes a mapped name may use.
#[derive(Debug, Clone, Default)]
pub struct Records {
    /// Network suffix, lower-cased.
    suffix: String,
    /// Fully qualified node names and their IPv4 addresses. A name without an
    /// IPv4 address still exists: it answers AAAA, and A with no record.
    names: HashMap<String, Option<Ipv4Addr>>,
    /// Fully qualified node names and their derived IPv6 overlay addresses.
    names_v6: HashMap<String, Ipv6Addr>,
    /// Host patterns of the routes this node may use.
    hosts: Vec<latchet_proto::routes::HostPattern>,
    /// The custom names the map carries, sorted by name.
    custom: Vec<NameEntry>,
    /// The name behind each IPv4 overlay address of a visible node.
    reverse: HashMap<Ipv4Addr, String>,
    /// The name behind each IPv6 overlay address of a visible node.
    reverse_v6: HashMap<Ipv6Addr, String>,
    /// The IPv4 overlay range whose reverse lookups this answerer owns.
    overlay: Option<Ipv4Cidr>,
    /// The IPv6 overlay /48 prefix whose reverse lookups and mapped AAAA records
    /// this answerer owns.
    overlay_v6: Option<[u8; 6]>,
    /// The local block the IPv4 answers come from. When set, the whole block
    /// is the owned reverse zone and replaces the overlay and mapped ranges.
    block: Option<LocalBlock>,
}

/// The domains the system resolver has to send to the answerer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Domains {
    /// Domains that are also searched for a single label.
    pub search: Vec<String>,
    /// Domains whose queries go to the answerer, search domains included.
    pub route: Vec<String>,
}

impl Records {
    /// Records that answer nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds the records a placeholder responder consults: which names exist.
    ///
    /// The placeholder answers every one of them with its one fixed address, so
    /// no per-node address is kept.
    pub fn from_netmap_names(map: &Netmap) -> Self {
        let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
        let mut records = Self::from_parts(&map.network.suffix, &[], routes);
        if records.suffix.is_empty() {
            return records;
        }
        let own = std::iter::once(map.self_node.name.as_str());
        for name in own.chain(map.named_peers().map(|peer| peer.name.as_str())) {
            let short = name.to_ascii_lowercase();
            if short != "localhost" && mapping::normalize(&short).is_some() {
                records.names.insert(short.clone(), None);
            }
            let fqdn = format!("{short}.{}", records.suffix);
            if mapping::normalize(&fqdn).is_some() {
                records.names.insert(fqdn, None);
            }
        }
        records.custom = map.names.clone().unwrap_or_default();
        records
    }

    /// Builds the records for TUN mode on a local block.
    ///
    /// A peer's name answers A with the address the pinned table holds for it,
    /// and this node's own name answers with the adapter address. AAAA answers
    /// with the node's IPv6 address from the map. Custom names and route host
    /// names are answered from the mapping table as before. The reverse zone is
    /// the whole block.
    pub fn from_block(map: &Netmap, block: LocalBlock, pinned: &PinnedNames) -> Self {
        let mut records = Self::block_zones(map, block);
        if records.suffix.is_empty() {
            return records;
        }
        let own = (map.self_node.name.as_str(), map.self_node.ip6, true);
        let peers = map
            .named_peers()
            .map(|peer| (peer.name.as_str(), peer.ip6, false));
        for (name, ip6, is_self) in std::iter::once(own).chain(peers) {
            let fqdn = format!("{}.{}", name.to_ascii_lowercase(), records.suffix);
            // Names are unique in a network; should a peer still carry this
            // node's name, the node's own records win.
            if mapping::normalize(&fqdn).is_none() || records.names.contains_key(&fqdn) {
                continue;
            }
            let address = if is_self {
                Some(block.self_addr())
            } else {
                pinned
                    .address_of(&fqdn)
                    .filter(|address| block.pinned().contains(*address))
            };
            if let Some(address) = address {
                records.reverse.insert(address, fqdn.clone());
            }
            records.names_v6.insert(fqdn.clone(), ip6);
            records.reverse_v6.insert(ip6, fqdn.clone());
            records.names.insert(fqdn, address);
        }
        records
    }

    /// IPv4 packet interface zones without building a second copy of the peer tables.
    pub fn block_domains(map: &Netmap, block: LocalBlock) -> Domains {
        Self::block_zones(map, block).without_v6().domains()
    }

    fn block_zones(map: &Netmap, block: LocalBlock) -> Self {
        let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
        let mut records = Self::from_parts(&map.network.suffix, &[], routes);
        if records.suffix.is_empty() {
            return records;
        }
        records.block = Some(block);
        records.overlay = Some(block.cidr());
        records.custom = map.names.clone().unwrap_or_default();
        records.overlay_v6 = Some(network_prefix(&map.network.id));
        records
    }

    /// The local block these records answer from, when they were built for one.
    pub fn block(&self) -> Option<LocalBlock> {
        self.block
    }

    /// The same records without any IPv6 answer, for a host whose device does
    /// not carry IPv6: a name then has no AAAA record to try and fail on.
    pub fn without_v6(mut self) -> Self {
        self.names_v6.clear();
        self.reverse_v6.clear();
        self.overlay_v6 = None;
        self
    }

    /// Sets the IPv6 overlay /48 prefix whose reverse lookups and mapped AAAA
    /// answers are active.
    pub fn with_overlay_v6(mut self, prefix: [u8; 6]) -> Self {
        self.overlay_v6 = Some(prefix);
        self
    }

    /// Adds an IPv6 overlay address for one node under the suffix.
    pub fn with_node_v6(mut self, name: &str, address: Ipv6Addr) -> Self {
        if !self.suffix.is_empty() {
            let fqdn = format!("{}.{}", name.to_ascii_lowercase(), self.suffix);
            if mapping::normalize(&fqdn).is_some() {
                self.names_v6.insert(fqdn.clone(), address);
                self.reverse_v6.insert(address, fqdn);
            }
        }
        self
    }

    /// The custom names the records answer.
    pub fn custom_names(&self) -> &[NameEntry] {
        &self.custom
    }

    /// The domains the system resolver has to route to the answerer.
    ///
    /// The network suffix is searched as well as routed, so a single label such
    /// as `db` finds `db.<suffix>`. Every custom name adds its own routing
    /// domain, the host names of the routes add theirs, and the reverse zones of
    /// the overlay and of the mapped addresses are routed so that `getent hosts
    /// <address>` finds the name.
    pub fn domains(&self) -> Domains {
        let mut domains = Domains::default();
        if self.suffix.is_empty() {
            return domains;
        }
        fn add(domains: &mut Domains, domain: String) {
            if !domains.route.contains(&domain) {
                domains.route.push(domain);
            }
        }
        domains.search.push(self.suffix.clone());
        add(&mut domains, self.suffix.clone());
        for entry in &self.custom {
            let name = entry.name.strip_prefix("*.").unwrap_or(&entry.name);
            add(&mut domains, name.to_owned());
        }
        for pattern in &self.hosts {
            let name = pattern
                .as_str()
                .strip_prefix("*.")
                .unwrap_or(pattern.as_str());
            add(&mut domains, name.to_owned());
        }
        if let Some(overlay) = self.overlay {
            for domain in reverse_domains(overlay) {
                add(&mut domains, domain);
            }
        }
        // A local block already covers its mapped range.
        if self.block.is_none() {
            for domain in reverse_domains(mapping::MAPPED_RANGES_CIDR) {
                add(&mut domains, domain);
            }
        }
        if let Some(prefix) = self.overlay_v6 {
            add(&mut domains, reverse_domain_v6_48(prefix));
            add(
                &mut domains,
                reverse_domain_v6_64(mapping::HOST_MAPPING_IPV6_NET),
            );
        }
        domains
    }

    /// Builds the records from the parts a node keeps without a full map.
    ///
    /// `nodes` are plain node names; the suffix is appended here so the caller
    /// cannot accidentally answer a name outside the network.
    pub fn from_parts(suffix: &str, nodes: &[(String, Ipv4Addr)], routes: &[RouteOut]) -> Self {
        let suffix = suffix.to_ascii_lowercase();
        if suffix.is_empty() {
            // A network always has a suffix; without one there is no domain to
            // answer for, so no name is answered at all.
            return Self::empty();
        }
        let mut names = HashMap::with_capacity(nodes.len());
        for (name, address) in nodes {
            let fqdn = format!("{}.{suffix}", name.to_ascii_lowercase());
            if mapping::normalize(&fqdn).is_some() {
                names.insert(fqdn, Some(*address));
            }
        }
        let mut hosts = Vec::new();
        for route in routes {
            for target in &route.targets {
                if let RouteTarget::Host(pattern) = target {
                    if !hosts.contains(pattern) {
                        hosts.push(pattern.clone());
                    }
                }
            }
        }
        Self {
            suffix,
            names,
            names_v6: HashMap::new(),
            hosts,
            custom: Vec::new(),
            reverse: HashMap::new(),
            reverse_v6: HashMap::new(),
            overlay: None,
            overlay_v6: None,
            block: None,
        }
    }

    /// The network suffix these records answer for.
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// The number of node names that answer with an address.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// True when no node name is known.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// The answerer: one reserved address, one set of records, one mapping table.
#[derive(Debug)]
pub struct Responder {
    address: Ipv4Addr,
    records: Records,
    mapping: Arc<MappingTable>,
    /// Answer every private name with this address and bind nothing.
    ///
    /// Used without a TUN device, where a mapped address would lead nowhere.
    placeholder: Option<Ipv4Addr>,
}

impl Responder {
    /// Builds a responder listening on one reserved address.
    pub fn new(address: Ipv4Addr, mapping: Arc<MappingTable>) -> Self {
        Self {
            address,
            records: Records::empty(),
            mapping,
            placeholder: None,
        }
    }

    /// Builds a responder for TUN mode on a local block: it listens on the
    /// block's DNS address and maps names into the block's dynamic range.
    pub fn for_block(block: LocalBlock, capacity: usize, ttl_ms: u64) -> Self {
        Self::new(
            block.dns(),
            Arc::new(MappingTable::new(block.dynamic(), capacity, ttl_ms)),
        )
    }

    /// Builds a responder for a machine without a TUN device.
    ///
    /// A name of the network, a custom name or a host name that a route covers
    /// is answered with `address`, and the mapping table stays empty. Reverse
    /// lookups are refused: there is nothing to look up.
    pub fn placeholder(address: Ipv4Addr) -> Self {
        let mapping = Arc::new(MappingTable::new(mapping::HOST_MAPPING_CIDR, 1, 1_000));
        Self {
            address,
            records: Records::empty(),
            mapping,
            placeholder: Some(address),
        }
    }

    /// The reserved address queries have to be sent to.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Replaces the records, for example when a network map was applied.
    pub fn set_records(&mut self, records: Records) {
        self.records = records;
    }

    /// The current records.
    pub fn records(&self) -> &Records {
        &self.records
    }

    /// The mapping table answers for routed host names come from.
    pub fn mapping(&self) -> &Arc<MappingTable> {
        &self.mapping
    }

    /// Evaluates one `A`, `AAAA`, or `PTR` query against the live records and
    /// mapping table, returning structured answers, response code, TTL, and
    /// resolution source.
    pub fn query(&self, name: &str, qtype: u16, now_ms: u64) -> QueryResult {
        let normalized = name.to_ascii_lowercase();
        let name = normalized.strip_suffix('.').unwrap_or(&normalized);
        let no_answers = |rcode: &'static str, source: &'static str| QueryResult {
            rcode,
            ttl: 0,
            answers: Vec::new(),
            source,
        };
        let single = |answer: String, source: &'static str| QueryResult {
            rcode: "NOERROR",
            ttl: TTL_SECS,
            answers: vec![answer],
            source,
        };

        let first_label = name.split('.').next().unwrap_or("");
        if latchet_proto::identity::is_reserved_label(first_label) {
            return if self.owns(name) {
                no_answers("NXDOMAIN", "reserved")
            } else {
                no_answers("REFUSED", "none")
            };
        }
        if let Some(address) = self.placeholder {
            let known = self.records.names.contains_key(name)
                || self.custom_name(name).is_some()
                || self.covers_host(name);
            if known {
                return if qtype == TYPE_A {
                    single(address.to_string(), "placeholder")
                } else {
                    no_answers("NOERROR", "placeholder")
                };
            }
            if self.under_suffix(name) {
                return no_answers("NXDOMAIN", "suffix");
            }
            return no_answers("REFUSED", "none");
        }
        if name.ends_with(".in-addr.arpa") {
            return self.query_reverse(name, qtype, now_ms);
        }
        if name.ends_with(".ip6.arpa") {
            return self.query_reverse_v6(name, qtype, now_ms);
        }
        if let Some(address) = self.records.names.get(name) {
            if let (TYPE_A, Some(address)) = (qtype, address) {
                return single(address.to_string(), "node");
            }
            if qtype == TYPE_AAAA {
                if let Some(address_v6) = self.records.names_v6.get(name) {
                    return single(address_v6.to_string(), "node");
                }
            }
            return no_answers("NOERROR", "node");
        }
        let service = self.custom_name(name);
        if service.is_some() || self.covers_host(name) {
            let source = if service.is_some() { "custom" } else { "route" };
            let host = service.unwrap_or(name);
            if qtype == TYPE_A {
                return match self.mapping.bind(host, now_ms) {
                    Some(address) => single(address.to_string(), source),
                    None => no_answers("SERVFAIL", source),
                };
            }
            if qtype == TYPE_AAAA && self.records.overlay_v6.is_some() {
                return match self.mapping.bind_v6(host, now_ms) {
                    Some(address) => single(address.to_string(), source),
                    None => no_answers("SERVFAIL", source),
                };
            }
            return no_answers("NOERROR", source);
        }
        if self.under_suffix(name) {
            return no_answers("NXDOMAIN", "suffix");
        }
        no_answers("REFUSED", "none")
    }

    fn query_reverse_miss(&self, name: &str) -> QueryResult {
        let rcode = if self.records.block.is_some() && self.owns(name) {
            "NXDOMAIN"
        } else {
            "REFUSED"
        };
        QueryResult {
            rcode,
            ttl: 0,
            answers: Vec::new(),
            source: if rcode == "NXDOMAIN" {
                "reverse"
            } else {
                "none"
            },
        }
    }

    fn query_reverse(&self, name: &str, qtype: u16, now_ms: u64) -> QueryResult {
        let Some(address) = parse_reverse(name) else {
            return self.query_reverse_miss(name);
        };
        let owned_overlay = self
            .records
            .overlay
            .is_some_and(|overlay| overlay.contains(address));
        let owned_mapped = match self.records.block {
            Some(_) => self.mapping.range().contains(address),
            None => mapping::MAPPED_RANGES_CIDR.contains(address),
        };
        if !owned_overlay && !owned_mapped {
            return self.query_reverse_miss(name);
        }
        let (resolved, source) = if owned_mapped {
            (self.mapping.lookup(address, now_ms), "mapping")
        } else {
            (self.records.reverse.get(&address).cloned(), "node")
        };
        match resolved {
            Some(target) if qtype == TYPE_PTR => QueryResult {
                rcode: "NOERROR",
                ttl: TTL_SECS,
                answers: vec![target],
                source,
            },
            Some(_) => QueryResult {
                rcode: "NOERROR",
                ttl: 0,
                answers: Vec::new(),
                source,
            },
            None => QueryResult {
                rcode: "NXDOMAIN",
                ttl: 0,
                answers: Vec::new(),
                source: "reverse",
            },
        }
    }

    fn query_reverse_v6(&self, name: &str, qtype: u16, now_ms: u64) -> QueryResult {
        let Some(address) = parse_reverse_v6(name) else {
            return self.query_reverse_miss(name);
        };
        let owned_overlay = self
            .records
            .overlay_v6
            .is_some_and(|prefix| address.octets()[..6] == prefix);
        let owned_mapped =
            self.records.overlay_v6.is_some() && mapping::is_host_mapping_v6(address);
        if !owned_overlay && !owned_mapped {
            return self.query_reverse_miss(name);
        }
        let (resolved, source) = if owned_mapped {
            (self.mapping.lookup_v6(address, now_ms), "mapping")
        } else {
            (self.records.reverse_v6.get(&address).cloned(), "node")
        };
        match resolved {
            Some(target) if qtype == TYPE_PTR => QueryResult {
                rcode: "NOERROR",
                ttl: TTL_SECS,
                answers: vec![target],
                source,
            },
            Some(_) => QueryResult {
                rcode: "NOERROR",
                ttl: 0,
                answers: Vec::new(),
                source,
            },
            None => QueryResult {
                rcode: "NXDOMAIN",
                ttl: 0,
                answers: Vec::new(),
                source: "reverse",
            },
        }
    }

    /// A packet host may fall back to the system resolver on REFUSED. Keep
    /// even incomplete reverse queries for local zones on this side.
    pub fn packet_answer(&self, message: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        let reply = self.answer(message, now_ms)?;
        if reply[3] & 15 == RCODE_REFUSED {
            let query = parse_query(message).ok()?;
            if self.owns(&query.name) {
                return encode(&query, RCODE_NXDOMAIN, Answer::None);
            }
        }
        Some(reply)
    }

    /// Answers one query, or returns `None` when the message is too large to
    /// look at and must be dropped.
    pub fn answer(&self, message: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        let query = match parse_query(message) {
            Ok(query) => query,
            Err(DnsError::TooLarge) => return None,
            Err(_) => return format_error(message),
        };
        if query.qclass != CLASS_IN {
            // The ownership check comes first: a name of this network must
            // not be refused, because a forwarder reads a refusal as "ask
            // the system's servers". The class is simply not carried.
            let code = if self.owns(&query.name) {
                RCODE_NOTIMP
            } else {
                RCODE_REFUSED
            };
            return encode(&query, code, Answer::None);
        }
        // Windows looks up these labels under every suffix it knows, to find a
        // proxy or a tunnel; nothing in the network owns them.
        let first_label = query.name.split('.').next().unwrap_or("");
        if latchet_proto::identity::is_reserved_label(first_label) {
            // Only under a name this answerer owns; a resolver that also asks
            // other servers must be free to find a real `wpad` of the company
            // network elsewhere.
            let owned = self.owns(&query.name);
            let code = if owned { RCODE_NXDOMAIN } else { RCODE_REFUSED };
            return encode(&query, code, Answer::None);
        }
        if let Some(address) = self.placeholder {
            return self.answer_placeholder(&query, address);
        }
        if query.name.ends_with(".in-addr.arpa") {
            return self.answer_reverse(&query, now_ms);
        }
        if query.name.ends_with(".ip6.arpa") {
            return self.answer_reverse_v6(&query, now_ms);
        }
        if let Some(address) = self.records.names.get(&query.name) {
            if let (TYPE_A, Some(address)) = (query.qtype, address) {
                return encode(&query, RCODE_NOERROR, Answer::A(*address, TTL_SECS));
            }
            if query.qtype == TYPE_AAAA {
                if let Some(address_v6) = self.records.names_v6.get(&query.name) {
                    return encode(&query, RCODE_NOERROR, Answer::Aaaa(*address_v6, TTL_SECS));
                }
            }
            // The name exists, so any other type (or AAAA when no IPv6 overlay
            // address was provided) gets an empty successful answer instead of
            // falling back to another server.
            return encode(&query, RCODE_NOERROR, Answer::None);
        }
        // A custom name, or a name a route covers, gets a mapped address; the
        // connection to it decides the target. A custom name wins over a route
        // pattern because the administrator wrote it for exactly this name.
        let service = self.custom_name(&query.name);
        if service.is_some() || self.covers_host(&query.name) {
            let host = service.unwrap_or(&query.name);
            if query.qtype == TYPE_A {
                return match self.mapping.bind(host, now_ms) {
                    Some(address) => encode(&query, RCODE_NOERROR, Answer::A(address, TTL_SECS)),
                    // Every address of the mapping range is in use. The name is
                    // known to be routable, so a server failure is the honest
                    // answer: retry.
                    None => encode(&query, RCODE_SERVFAIL, Answer::None),
                };
            }
            if query.qtype == TYPE_AAAA && self.records.overlay_v6.is_some() {
                return match self.mapping.bind_v6(host, now_ms) {
                    Some(address) => encode(&query, RCODE_NOERROR, Answer::Aaaa(address, TTL_SECS)),
                    None => encode(&query, RCODE_SERVFAIL, Answer::None),
                };
            }
            return encode(&query, RCODE_NOERROR, Answer::None);
        }
        // Under the network suffix nobody else knows the name either: say it
        // does not exist, so the system tries its next search domain and never
        // asks the public DNS for it.
        if self.under_suffix(&query.name) {
            return encode(&query, RCODE_NXDOMAIN, Answer::None);
        }
        // A name this answerer does not own is refused whether or not the
        // question type is one it could answer: a resolver that also asks other
        // servers has to fall back to them.
        encode(&query, RCODE_REFUSED, Answer::None)
    }

    /// Answers without a TUN device: one fixed address for every private name.
    fn answer_placeholder(&self, query: &Query, address: Ipv4Addr) -> Option<Vec<u8>> {
        let known = self.records.names.contains_key(&query.name)
            || self.custom_name(&query.name).is_some()
            || self.covers_host(&query.name);
        if known {
            if query.qtype == TYPE_A {
                return encode(query, RCODE_NOERROR, Answer::A(address, TTL_SECS));
            }
            // The name exists; any other type gets an empty successful answer,
            // so no IPv6 address ever leads around the proxy.
            return encode(query, RCODE_NOERROR, Answer::None);
        }
        if self.under_suffix(&query.name) {
            return encode(query, RCODE_NXDOMAIN, Answer::None);
        }
        encode(query, RCODE_REFUSED, Answer::None)
    }

    // Packet hosts forward refusals. Keep owned questions private even
    // when a partial or malformed reverse name identifies no address.
    fn reverse_miss(&self, query: &Query) -> Option<Vec<u8>> {
        if self.records.block.is_some() && self.owns(&query.name) {
            return encode(query, RCODE_NXDOMAIN, Answer::None);
        }
        encode(query, RCODE_REFUSED, Answer::None)
    }

    /// Answers a question in the reverse zone.
    ///
    /// Only the overlay range of the network and the mapped range are owned: an
    /// address of a visible node answers with the node's full name, a mapped
    /// address with the name it stands for, and any other address in those
    /// ranges does not exist. Everything else is refused.
    fn answer_reverse(&self, query: &Query, now_ms: u64) -> Option<Vec<u8>> {
        let Some(address) = parse_reverse(&query.name) else {
            return self.reverse_miss(query);
        };
        let owned_overlay = self
            .records
            .overlay
            .is_some_and(|overlay| overlay.contains(address));
        let owned_mapped = match self.records.block {
            Some(_) => self.mapping.range().contains(address),
            None => mapping::MAPPED_RANGES_CIDR.contains(address),
        };
        if !owned_overlay && !owned_mapped {
            return self.reverse_miss(query);
        }
        let name = if owned_mapped {
            self.mapping.lookup(address, now_ms)
        } else {
            self.records.reverse.get(&address).cloned()
        };
        match name {
            Some(name) if query.qtype == TYPE_PTR => {
                encode(query, RCODE_NOERROR, Answer::Ptr(&name, TTL_SECS))
            }
            Some(_) => encode(query, RCODE_NOERROR, Answer::None),
            None => encode(query, RCODE_NXDOMAIN, Answer::None),
        }
    }

    /// Answers a question in the IPv6 reverse zone (`*.ip6.arpa`).
    ///
    /// Only the network's derived /48 overlay prefix and the local IPv6 host
    /// mapping /64 are owned; anything else is refused.
    fn answer_reverse_v6(&self, query: &Query, now_ms: u64) -> Option<Vec<u8>> {
        let Some(address) = parse_reverse_v6(&query.name) else {
            return self.reverse_miss(query);
        };
        let owned_overlay = self
            .records
            .overlay_v6
            .is_some_and(|prefix| address.octets()[..6] == prefix);
        let owned_mapped =
            self.records.overlay_v6.is_some() && mapping::is_host_mapping_v6(address);
        if !owned_overlay && !owned_mapped {
            return self.reverse_miss(query);
        }
        let name = if owned_mapped {
            self.mapping.lookup_v6(address, now_ms)
        } else {
            self.records.reverse_v6.get(&address).cloned()
        };
        match name {
            Some(name) if query.qtype == TYPE_PTR => {
                encode(query, RCODE_NOERROR, Answer::Ptr(&name, TTL_SECS))
            }
            Some(_) => encode(query, RCODE_NOERROR, Answer::None),
            None => encode(query, RCODE_NXDOMAIN, Answer::None),
        }
    }

    /// True when the name belongs to this network: its suffix, a custom name,
    /// a name a route covers, or a name in the reverse zones it serves.
    ///
    /// A forwarder must never hand such a name to another server, whatever
    /// the answer to it was.
    pub fn owns(&self, name: &str) -> bool {
        if self.under_suffix(name)
            || self.records.names.contains_key(name)
            || self.custom_name(name).is_some()
            || self.covers_host(name)
        {
            return true;
        }
        // Forward names are fully decided above: reusing the routed domain
        // list here (which also carries custom/route host names in apex
        // form) would misclassify an unrelated public name as owned whenever
        // it happens to share a suffix with one of those entries. Only the
        // reverse zones are left to check, and only when the name can be one.
        if !(name.ends_with(".in-addr.arpa") || name.ends_with(".ip6.arpa")) {
            return false;
        }
        let mut zones = Vec::new();
        if let Some(overlay) = self.records.overlay {
            zones.extend(reverse_domains(overlay));
        }
        zones.extend(reverse_domains(self.mapping.range()));
        if self.records.block.is_none() {
            zones.extend(reverse_domains(mapping::MAPPED_RANGES_CIDR));
        }
        if let Some(prefix) = self.records.overlay_v6 {
            zones.push(reverse_domain_v6_48(prefix));
            zones.push(reverse_domain_v6_64(mapping::HOST_MAPPING_IPV6_NET));
        }
        // A reverse name above a served zone (a partial name) is also kept
        // back: answering it publicly would reveal the zone.
        zones.iter().any(|zone| {
            name == zone
                || name
                    .strip_suffix(zone.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
                || zone
                    .strip_suffix(name)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }

    // Both forms of a service name must share one mapped address.
    fn custom_name<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        if name.contains('.') {
            return lookup_name(&self.records.custom, name).map(|_| name);
        }
        self.records
            .custom
            .iter()
            .find(|entry| entry.name.split_once('.') == Some((name, self.records.suffix.as_str())))
            .map(|entry| entry.name.as_str())
    }

    /// True when the name is the network suffix or lies below it.
    fn under_suffix(&self, name: &str) -> bool {
        let suffix = &self.records.suffix;
        !suffix.is_empty()
            && (name == suffix
                || (name.len() > suffix.len()
                    && name.ends_with(suffix.as_str())
                    && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'))
    }

    /// True when a route target list covers the name.
    fn covers_host(&self, name: &str) -> bool {
        self.records
            .hosts
            .iter()
            .any(|pattern| pattern.matches(name))
    }
}

/// The address a reverse name stands for, when the name is a full one.
fn parse_reverse(name: &str) -> Option<Ipv4Addr> {
    let body = name.strip_suffix(".in-addr.arpa")?;
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for label in body.split('.') {
        if count == 4
            || label.is_empty()
            || label.len() > 3
            || !label.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        octets[3 - count] = label.parse().ok()?;
        count += 1;
    }
    (count == 4).then(|| Ipv4Addr::from(octets))
}

/// Parses a full 32-nibble `*.ip6.arpa` reverse name into an IPv6 address.
fn parse_reverse_v6(name: &str) -> Option<Ipv6Addr> {
    let body = name.strip_suffix(".ip6.arpa")?;
    let mut nibbles = [0u8; 32];
    let mut count = 0usize;
    for label in body.split('.') {
        if count == 32 || label.len() != 1 {
            return None;
        }
        let digit = match label.as_bytes()[0] {
            b @ b'0'..=b'9' => b - b'0',
            b @ b'a'..=b'f' => b - b'a' + 10,
            _ => return None,
        };
        nibbles[31 - count] = digit;
        count += 1;
    }
    if count != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (index, octet) in octets.iter_mut().enumerate() {
        *octet = (nibbles[index * 2] << 4) | nibbles[index * 2 + 1];
    }
    Some(Ipv6Addr::from(octets))
}

/// The `ip6.arpa` reverse zone covering a /48 IPv6 prefix (12 hex nibbles).
pub fn reverse_domain_v6_48(prefix: [u8; 6]) -> String {
    reverse_domain_v6_bytes(&prefix)
}

/// The `ip6.arpa` reverse zone covering a /64 IPv6 prefix (16 hex nibbles).
pub fn reverse_domain_v6_64(network: Ipv6Addr) -> String {
    reverse_domain_v6_bytes(&network.octets()[..8])
}

fn reverse_domain_v6_bytes(bytes: &[u8]) -> String {
    let mut labels = Vec::with_capacity(bytes.len() * 2 + 2);
    for &byte in bytes.iter().rev() {
        labels.push(format!("{:x}", byte & 0x0f));
        labels.push(format!("{:x}", byte >> 4));
    }
    labels.push(String::from("ip6"));
    labels.push(String::from("arpa"));
    labels.join(".")
}

/// The reverse zones that together cover a range.
///
/// A zone is a whole number of octets, so a range such as /10 becomes 64 zones
/// of a /16 each. A range that would need more than 64 zones is covered by the
/// next larger zone instead, which this answerer refuses outside the range.
pub fn reverse_domains(cidr: Ipv4Cidr) -> Vec<String> {
    let prefix = u32::from(cidr.prefix());
    let mut kept = prefix.div_ceil(8).clamp(1, 3);
    while kept > 1 && 1u32 << (kept * 8).saturating_sub(prefix).min(8) > 64 {
        kept -= 1;
    }
    let network = cidr.network().octets();
    let free_bits = (kept * 8).saturating_sub(prefix).min(8);
    let last = kept as usize - 1;
    let first = u32::from(network[last]);
    let mut domains = Vec::new();
    for step in 0..(1u32 << free_bits) {
        let mut labels: Vec<String> = Vec::new();
        for position in (0..kept as usize).rev() {
            let value = if position == last {
                first + step
            } else {
                u32::from(network[position])
            };
            labels.push(value.to_string());
        }
        domains.push(format!("{}.in-addr.arpa", labels.join(".")));
    }
    domains
}

/// Answers one query against a responder built for tests and fuzz targets.
///
/// The records name one node, one custom name and one route pattern, which is enough to
/// exercise every branch of the parser and encoder without a network.
pub fn answer_with_fixture(message: &[u8], now_ms: u64) -> Option<Vec<u8>> {
    let records = fixture_records();
    let table = Arc::new(MappingTable::new(mapping::HOST_MAPPING_CIDR, 8, 60_000));
    let mut responder = Responder::new(latchet_proto::naming::DNS_OVERLAY_ADDR, table);
    responder.set_records(records);
    responder.answer(message, now_ms)
}

/// The records [answer_with_fixture] uses.
pub fn fixture_records() -> Records {
    let nodes = [(String::from("node"), Ipv4Addr::new(100, 64, 0, 1))];
    let route: RouteOut = latchet_proto::json::from_slice(
        br#"{
            "name": "crm",
            "via": "0000000000000000000000000000000000000000000000000000000000000001",
            "targets": ["*.corp.internal"],
            "ports": ["tcp:8080"]
        }"#,
    )
    .expect("the fixture route is valid");
    let mut records = Records::from_parts("latchet.internal", &nodes, &[route]);
    // A custom name, a reverse entry and an overlay range, so the fuzz target
    // and the tests reach the custom-name and reverse branches too.
    records.custom = vec![NameEntry {
        name: String::from("*.app.example.org"),
        targets: vec![latchet_proto::names::NameTarget::Node {
            key: latchet_proto::identity::NodeId::from_bytes([1; 32]),
        }],
    }];
    records.reverse = [(
        Ipv4Addr::new(100, 64, 0, 1),
        String::from("node.latchet.internal"),
    )]
    .into_iter()
    .collect();
    records.overlay = Ipv4Cidr::parse("100.64.0.0/10").ok();
    let fixture_network = latchet_proto::identity::NetworkId::from_bytes([7u8; 16]);
    let fixture_node = latchet_proto::identity::NodeId::from_bytes([1u8; 32]);
    let fixture_ip6 = latchet_proto::names::node_ip6(&fixture_network, &fixture_node);
    records = records
        .with_overlay_v6(network_prefix(&fixture_network))
        .with_node_v6("node", fixture_ip6);
    records
}

/// Answers one query against a responder on a local block, built for tests and
/// fuzz targets.
///
/// The records hold this node, two peers with pinned addresses (one with an
/// IPv6 address), an exact and a wildcard custom name and one route pattern, so
/// the block-specific forward and reverse branches are reached too.
pub fn answer_with_block_fixture(message: &[u8], now_ms: u64) -> Option<Vec<u8>> {
    let (block, pinned, map) = block_fixture();
    let mut responder = Responder::for_block(block, 8, 60_000);
    responder.set_records(Records::from_block(&map, block, &pinned));
    responder.answer(message, now_ms)
}

/// The block, pinned table and map [answer_with_block_fixture] uses.
pub fn block_fixture() -> (LocalBlock, PinnedNames, Netmap) {
    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::names::NameTarget;
    use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};
    let block = LocalBlock::candidates()[1];
    let network = NetworkId::from_bytes([7; 16]);
    let key = |byte: u8| NodeId::from_bytes([byte; 32]);
    let name = |text: &str| NodeName::parse(text).expect("the fixture name is valid");
    let peer = |byte: u8, text: &str| Peer {
        key: key(byte),
        name: name(text),
        ip6: latchet_proto::names::node_ip6(&network, &key(byte)),
        tags: Vec::new(),
        online: true,
        paused: false,
        endpoints: Vec::new(),
        home_relay: None,
        services: Vec::new(),
        allow_in: latchet_proto::policy::AllowList::empty(),
        allow_out: latchet_proto::policy::AllowList::empty(),
        lock: None,
        offers: Default::default(),
        shared: false,
    };
    let route: RouteOut = latchet_proto::json::from_slice(
        br#"{
            "name": "crm",
            "via": "0000000000000000000000000000000000000000000000000000000000000002",
            "targets": ["*.corp.internal"],
            "ports": ["tcp:8080"]
        }"#,
    )
    .expect("the fixture route is valid");
    let map = Netmap {
        version: 1,
        network: Network {
            id: network,
            suffix: String::from("latchet.internal"),
        },
        self_node: SelfNode {
            key: key(1),
            name: name("me"),
            ip6: latchet_proto::names::node_ip6(&network, &key(1)),
            tags: Vec::new(),
            expires_at: None,
            routes_out: Some(vec![route]),
            routes_in: None,
        },
        peers: vec![peer(2, "db"), peer(3, "web")],
        relays: Vec::new(),
        relay_ticket: RelayTicket::from_raw(b"{}", &[0; 64]),
        endpoints: Vec::new(),
        server_time: 0,
        server_key_next: None,
        lock_policy: None,
        names: Some(vec![
            NameEntry {
                name: String::from("*.dev.example.com"),
                targets: vec![NameTarget::Node { key: key(3) }],
            },
            NameEntry {
                name: String::from("api.example.com"),
                targets: vec![NameTarget::Node { key: key(2) }],
            },
        ]),
        multihop_offers: None,
    };
    let mut pinned = PinnedNames::new(block, [3; 16]);
    pinned.sync(["db.latchet.internal", "web.latchet.internal"]);
    (block, pinned, map)
}

#[cfg(test)]
mod tests;
