//! Exit-node raw DNS resolution and response filtering for `STREAM_DNS_QUERY_VIA`.
//!
//! Resolves client DNS wire queries through the exit node's own OS-configured
//! nameservers (never hardcoding public resolvers), prevents resolver loops
//! back into this host's TUN device or local DNS listeners, and returns a
//! deterministic `NXDOMAIN` for local-only names or answers that resolve
//! exclusively to private/special ranges without an explicit non-exit route.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use latchet_proto::identity::NodeId;
use latchet_proto::limits::MAX_DNS_RESPONSE_LEN;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{self, RouteIn};

const DNS_HEADER_LEN: usize = 12;
const DNS_PORT: u16 = 53;
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_POINTER_JUMPS: usize = 16;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;

/// Maximum number of OS upstreams tried for one query.
const MAX_UPSTREAMS: usize = 3;
/// Per-upstream UDP/TCP timeout.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
/// How long discovered OS nameservers are cached before re-reading.
const UPSTREAMS_TTL: Duration = Duration::from_secs(10);

type UpstreamCache = Option<(Instant, Vec<SocketAddr>)>;

static UPSTREAM_CACHE: LazyLock<Mutex<UpstreamCache>> = LazyLock::new(|| Mutex::new(None));

#[cfg(test)]
static TEST_UPSTREAMS: LazyLock<Mutex<Option<Vec<SocketAddr>>>> =
    LazyLock::new(|| Mutex::new(None));

/// Overrides upstream DNS servers in tests so tests never depend on host `/etc/resolv.conf`.
#[cfg(test)]
pub(crate) fn set_test_upstreams(upstreams: Option<Vec<SocketAddr>>) {
    *TEST_UPSTREAMS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = upstreams;
}

/// Parsed DNS question from a standard single-question query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Transaction ID.
    pub id: u16,
    /// Recursion Desired flag.
    pub rd: bool,
    /// Lower-cased query name without a trailing dot.
    pub name: String,
    /// Question type (e.g. A=1, AAAA=28, TXT=16, SRV=33).
    pub qtype: u16,
    /// Question class (e.g. IN=1).
    pub qclass: u16,
    /// Byte offset immediately after the question section (QNAME + QTYPE + QCLASS).
    pub question_end: usize,
}

/// Parses the first question of a raw DNS wire query.
///
/// Rejects messages shorter than a DNS header, responses (QR=1), non-standard
/// opcodes, or messages whose QDCOUNT != 1. All reads are bounds-checked and
/// compression pointers may only jump strictly backwards.
pub fn parse_dns_question(message: &[u8]) -> Option<DnsQuestion> {
    if message.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    if qdcount != 1 {
        return None;
    }
    let rd = flags & 0x0100 != 0;
    let (name, next) = read_dns_name(message, DNS_HEADER_LEN)?;
    let tail = message.get(next..next + 4)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Some(DnsQuestion {
        id,
        rd,
        name,
        qtype,
        qclass,
        question_end: next + 4,
    })
}

/// Reads a DNS wire name starting at `offset`, returning `(lowercase_name, next_offset)`.
fn read_dns_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_after_name = start;
    let mut jumps = 0usize;

    loop {
        let len = *message.get(pos)?;
        if len == 0 {
            if !jumped {
                end_after_name = pos + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let low = *message.get(pos + 1)?;
            let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
            // Only backward pointers are allowed to prevent compression loops.
            if target >= pos || jumps >= MAX_POINTER_JUMPS {
                return None;
            }
            if !jumped {
                end_after_name = pos + 2;
                jumped = true;
            }
            pos = target;
            jumps += 1;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label_start = pos + 1;
        let label_end = label_start + usize::from(len);
        let label = message.get(label_start..label_end)?;
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + label.len() > MAX_DNS_NAME_LEN {
            return None;
        }
        for &byte in label {
            // Allow standard printable ASCII DNS label bytes (including '_' for SRV/TXT).
            if !(0x21..=0x7e).contains(&byte) {
                return None;
            }
            name.push(byte.to_ascii_lowercase() as char);
        }
        pos = label_end;
    }

    Some((name, end_after_name))
}

/// Skips a DNS wire name starting at `offset`, returning the offset immediately after it.
fn skip_dns_name(message: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *message.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            let low = *message.get(pos + 1)?;
            let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
            if target >= pos {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > message.len() {
            return None;
        }
    }
}

/// True when `name` is a local-only name that an exit node must not resolve
/// against its private LAN: single-label names, `.lan`, `.local`, and `.home.arpa`.
pub fn is_local_only_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.contains('.') {
        return true;
    }
    trimmed == "lan"
        || trimmed.ends_with(".lan")
        || trimmed == "local"
        || trimmed.ends_with(".local")
        || trimmed == "home.arpa"
        || trimmed.ends_with(".home.arpa")
}

/// Synthesizes a deterministic `NXDOMAIN` wire response for `query`.
///
/// Echoes the transaction ID, RD bit, and question section, with QR=1, RA=1,
/// RCODE=3 (`NXDOMAIN`), and zero answer/authority/additional records.
pub fn synthesize_nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    let question = parse_dns_question(query)?;
    let mut out = Vec::with_capacity(question.question_end);
    out.extend_from_slice(&question.id.to_be_bytes());
    let flags_hi = 0x80 | if question.rd { 0x01 } else { 0x00 };
    let flags_lo = 0x80 | RCODE_NXDOMAIN;
    out.push(flags_hi);
    out.push(flags_lo);
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end]);
    Some(out)
}

/// Filters an upstream DNS response so answers that resolve exclusively to
/// `PRIVATE_RANGES` or `SPECIAL_RANGES` (or non-global IPv6 addresses) return
/// deterministic `NXDOMAIN` unless an explicit non-exit route allows them.
///
/// Non-address responses (`TXT`, `SRV`, `MX`, `CNAME`, `HTTPS`, `NXDOMAIN`,
/// `NODATA`, etc.) are returned untouched, preserving all records and TTLs.
pub fn filter_response_addresses(
    routes: &[RouteIn],
    src: NodeId,
    query: &[u8],
    response: Vec<u8>,
) -> Vec<u8> {
    if response.len() < DNS_HEADER_LEN {
        return synthesize_nxdomain(query).unwrap_or(response);
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]);
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    if ancount == 0 {
        return response;
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some(after_name) = skip_dns_name(&response, pos) else {
            return response;
        };
        let Some(next) = after_name.checked_add(4) else {
            return response;
        };
        if next > response.len() {
            return response;
        }
        pos = next;
    }

    let mut address_records = 0usize;
    let mut allowed_address_records = 0usize;

    for _ in 0..ancount {
        let Some(after_name) = skip_dns_name(&response, pos) else {
            break;
        };
        let Some(rr_hdr) = response.get(after_name..after_name + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([rr_hdr[0], rr_hdr[1]]);
        let rclass = u16::from_be_bytes([rr_hdr[2], rr_hdr[3]]);
        let rdlen = usize::from(u16::from_be_bytes([rr_hdr[8], rr_hdr[9]]));
        let rdata_start = after_name + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        let Some(rdata) = response.get(rdata_start..rdata_end) else {
            break;
        };
        if rclass == CLASS_IN && rtype == TYPE_A && rdlen == 4 {
            address_records += 1;
            let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
            if ip_v4_allowed(routes, src, ip) {
                allowed_address_records += 1;
            }
        } else if rclass == CLASS_IN && rtype == TYPE_AAAA && rdlen == 16 {
            address_records += 1;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            let ip = Ipv6Addr::from(octets);
            if ip_v6_allowed(routes, src, ip) {
                allowed_address_records += 1;
            }
        }
        pos = rdata_end;
    }

    if address_records > 0 && allowed_address_records == 0 {
        return synthesize_nxdomain(query).unwrap_or(response);
    }
    response
}

fn ip_v4_allowed(routes: &[RouteIn], src: NodeId, ip: Ipv4Addr) -> bool {
    if !routes::is_private(ip) && !routes::is_special(ip) {
        return true;
    }
    routes::allows_private_or_special_ip_non_exit(routes, src, ip)
}

fn ip_v6_allowed(routes: &[RouteIn], src: NodeId, ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ip_v4_allowed(routes, src, v4);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_multicast = (seg0 & 0xff00) == 0xff00;
    !(ip.is_unspecified() || ip.is_loopback() || is_ula || is_link_local || is_multicast)
}

/// Filters discovered OS nameservers to prevent resolver loops back into this
/// host's TUN device or own local DNS listeners.
pub fn filter_upstreams(servers: Vec<IpAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for ip in servers {
        if !upstream_is_safe(ip) {
            continue;
        }
        let addr = SocketAddr::new(ip, DNS_PORT);
        if !out.contains(&addr) {
            out.push(addr);
            if out.len() >= MAX_UPSTREAMS {
                break;
            }
        }
    }
    out
}

fn upstream_is_safe(ip: IpAddr) -> bool {
    if ip.is_unspecified() {
        return false;
    }
    if crate::routes::is_own_address(ip) {
        return false;
    }
    if let IpAddr::V4(v4) = ip {
        if !v4.is_loopback() && crate::routes::enters_own_device(v4) {
            return false;
        }
    }
    if crate::own_ports::is_own_at(Proto::Udp, ip, DNS_PORT) {
        return false;
    }
    true
}

/// Discovers and caches the exit node's own OS nameservers (excluding any that
/// would loop back into this node's TUN device or local listeners).
async fn upstreams() -> Vec<SocketAddr> {
    #[cfg(test)]
    if let Some(overridden) = TEST_UPSTREAMS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
    {
        return overridden;
    }
    {
        let cache = UPSTREAM_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((at, list)) = cache.as_ref() {
            if at.elapsed() < UPSTREAMS_TTL {
                return list.clone();
            }
        }
    }
    let discovered = tokio::task::spawn_blocking(crate::sys::system_nameservers)
        .await
        .map(filter_upstreams)
        .unwrap_or_default();
    *UPSTREAM_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        Some((Instant::now(), discovered.clone()));
    discovered
}

/// Forwards a raw DNS wire query to the exit node's own OS nameservers.
///
/// Tries UDP first and retries over TCP if the upstream sets the TC (truncated)
/// flag so large `TXT`, `SRV`, and `HTTPS` answers are preserved intact.
pub async fn resolve_raw(query: &[u8]) -> Option<Vec<u8>> {
    let question = parse_dns_question(query)?;
    let servers = upstreams().await;
    if servers.is_empty() {
        return None;
    }
    for upstream in servers {
        if let Some(reply) = exchange_udp(upstream, query, question.question_end).await {
            if reply.len() >= DNS_HEADER_LEN && (reply[2] & 0x02) != 0 {
                if let Some(tcp_reply) = exchange_tcp(upstream, query, question.question_end).await
                {
                    return Some(tcp_reply);
                }
            }
            return Some(reply);
        }
    }
    None
}

async fn exchange_udp(upstream: SocketAddr, query: &[u8], question_end: usize) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = match upstream {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    socket.connect(upstream).await.ok()?;
    socket.send(query).await.ok()?;
    let mut buf = vec![0u8; MAX_DNS_RESPONSE_LEN];
    let wait = async {
        loop {
            let n = socket.recv(&mut buf).await.ok()?;
            if is_answer_to(query, question_end, &buf[..n]) {
                return Some(n);
            }
        }
    };
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, wait).await.ok()??;
    buf.truncate(n);
    Some(buf)
}

async fn exchange_tcp(upstream: SocketAddr, query: &[u8], question_end: usize) -> Option<Vec<u8>> {
    let len = u16::try_from(query.len()).ok()?;
    let wait = async {
        let mut stream = TcpStream::connect(upstream).await.ok()?;
        stream.write_all(&len.to_be_bytes()).await.ok()?;
        stream.write_all(query).await.ok()?;
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.ok()?;
        let reply_len = usize::from(u16::from_be_bytes(hdr));
        if !(DNS_HEADER_LEN..=MAX_DNS_RESPONSE_LEN).contains(&reply_len) {
            return None;
        }
        let mut reply = vec![0u8; reply_len];
        stream.read_exact(&mut reply).await.ok()?;
        is_answer_to(query, question_end, &reply).then_some(reply)
    };
    tokio::time::timeout(UPSTREAM_TIMEOUT, wait).await.ok()?
}

/// True when `reply` is a DNS response matching `query`'s transaction ID and question.
fn is_answer_to(query: &[u8], question_end: usize, reply: &[u8]) -> bool {
    if reply.len() < DNS_HEADER_LEN
        || query.len() < question_end
        || reply[..2] != query[..2]
        || reply[2] & 0x80 == 0
    {
        return false;
    }
    let name_end = question_end - 4;
    u16::from_be_bytes([reply[4], reply[5]]) == 1
        && reply.len() >= question_end
        && reply[DNS_HEADER_LEN..name_end].eq_ignore_ascii_case(&query[DNS_HEADER_LEN..name_end])
        && reply[name_end..question_end] == query[name_end..question_end]
}

#[cfg(test)]
mod tests;
