// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Forwarding of names the network does not own, for the containers' address.
//!
//! A container whose DNS is the answerer's address asks it for every name,
//! including public ones. A resolver that only falls back to a second server
//! on REFUSED is not enough: musl takes the first answer that arrives, and
//! Docker's own resolver may not move on, so the address has to answer public
//! names itself. They go to the host's system name servers, one bounded
//! datagram at a time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::sys::host_net::parse_nameservers;
use crate::sys::local_dns::RECEIVE_BUFFER;

/// Queries in flight at once; more are answered with the refusal they got.
const MAX_IN_FLIGHT: usize = 64;
/// How long one upstream gets to answer.
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1500);
/// Upstreams tried for one query.
const MAX_UPSTREAMS: usize = 3;
/// How long the list of system name servers is reused.
const UPSTREAMS_TTL: Duration = Duration::from_secs(10);
/// Bytes read from the resolver file.
const MAX_RESOLV_BYTES: u64 = 16 * 1024;
const RCODE_REFUSED: u8 = 5;

/// Forwards refused queries to the system name servers.
pub struct Forwarder {
    resolv_conf: PathBuf,
    /// Addresses that must never be an upstream: asking them would loop.
    own: Vec<Ipv4Addr>,
    permits: Arc<Semaphore>,
    cache: Mutex<Option<(Instant, Vec<Ipv4Addr>)>>,
}

impl Forwarder {
    pub fn new(resolv_conf: impl Into<PathBuf>, own: Vec<Ipv4Addr>) -> Arc<Self> {
        Arc::new(Self {
            resolv_conf: resolv_conf.into(),
            own,
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            cache: Mutex::new(None),
        })
    }

    /// The system name servers except our own addresses, read again when the
    /// last reading is old: `--dns=resolv-conf` and a DHCP renewal change the
    /// file while the daemon runs.
    fn upstreams(&self) -> Vec<SocketAddr> {
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, list)) = cache.as_ref() {
            if at.elapsed() < UPSTREAMS_TTL {
                return to_sockets(list);
            }
        }
        let list = read_upstreams(&self.resolv_conf, &self.own);
        *cache = Some((Instant::now(), list.clone()));
        to_sockets(&list)
    }

    /// Forwards `query` and returns the first valid answer. `None` when no
    /// upstream is known, too many queries are in flight, or none answered.
    pub async fn forward(&self, query: &[u8]) -> Option<Vec<u8>> {
        let upstreams = self.upstreams();
        if upstreams.is_empty() {
            return None;
        }
        let _permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        forward_to(&upstreams, query).await
    }
}

fn to_sockets(list: &[Ipv4Addr]) -> Vec<SocketAddr> {
    list.iter()
        .map(|address| SocketAddr::from((*address, 53)))
        .collect()
}

fn read_upstreams(path: &std::path::Path, own: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    use std::io::Read;
    let mut text = String::new();
    let read = std::fs::File::open(path)
        .and_then(|file| file.take(MAX_RESOLV_BYTES).read_to_string(&mut text));
    if read.is_err() {
        return Vec::new();
    }
    filter_upstreams(parse_nameservers(&text), own)
}

fn filter_upstreams(servers: Vec<Ipv4Addr>, own: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    servers
        .into_iter()
        .filter(|address| !own.contains(address) && !address.is_unspecified())
        .take(MAX_UPSTREAMS)
        .collect()
}

/// Asks each upstream in turn from a fresh socket with its own random port,
/// and takes only an answer of the same query that comes from that upstream.
async fn forward_to(upstreams: &[SocketAddr], query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    for upstream in upstreams {
        let Ok(socket) = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await else {
            return None;
        };
        if socket.connect(upstream).await.is_err() || socket.send(query).await.is_err() {
            continue;
        }
        let mut buffer = vec![0u8; RECEIVE_BUFFER];
        let wait = async {
            loop {
                let length = socket.recv(&mut buffer).await.ok()?;
                if is_answer_to(query, &buffer[..length]) {
                    return Some(length);
                }
            }
        };
        if let Ok(Some(length)) = tokio::time::timeout(UPSTREAM_TIMEOUT, wait).await {
            buffer.truncate(length);
            return Some(buffer);
        }
    }
    None
}

/// Same id and question, and marked as a response.
fn is_answer_to(query: &[u8], reply: &[u8]) -> bool {
    reply.len() >= 12 && reply[..2] == query[..2] && reply[2] & 0x80 != 0
}

/// True when `reply` is a refusal.
pub fn is_refused(reply: &[u8]) -> bool {
    reply.len() >= 12 && reply[3] & 0x0f == RCODE_REFUSED
}

/// True for a source address that belongs to this host or its private
/// networks; a public source is never served as a forwarder.
pub fn is_private_source(source: IpAddr) -> bool {
    match source {
        IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || (address.octets()[0] == 100 && address.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16) -> Vec<u8> {
        let mut message = id.to_be_bytes().to_vec();
        message.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1]);
        message
    }

    /// Replies to one query with `code` after copying its id.
    async fn upstream(code: u8) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            while let Ok((length, source)) = socket.recv_from(&mut buffer).await {
                let mut reply = buffer[..length].to_vec();
                reply[2] |= 0x80;
                reply[3] = (reply[3] & 0xf0) | code;
                let _ = socket.send_to(&reply, source).await;
            }
        });
        address
    }

    #[tokio::test]
    async fn the_answer_of_the_upstream_comes_back() {
        let server = upstream(3).await;
        let reply = forward_to(&[server], &query(7)).await.expect("an answer");
        assert_eq!(&reply[..2], &7u16.to_be_bytes());
        assert_eq!(reply[3] & 0x0f, 3);
    }

    #[tokio::test]
    async fn a_silent_upstream_is_skipped_and_none_at_all_gives_nothing() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live = upstream(0).await;
        let both = [silent.local_addr().unwrap(), live];
        assert!(forward_to(&both, &query(9)).await.is_some());
        assert!(forward_to(&both[..1], &query(9)).await.is_none());
        assert!(forward_to(&[], &query(9)).await.is_none());
    }

    #[test]
    fn our_own_addresses_are_never_upstreams() {
        let own = [
            Ipv4Addr::new(172, 17, 0, 1),
            Ipv4Addr::new(100, 64, 255, 53),
        ];
        let text = "nameserver 100.64.255.53\nnameserver 172.17.0.1\nnameserver 192.168.1.1\nnameserver 127.0.0.53\nnameserver ::1\n";
        assert_eq!(
            filter_upstreams(parse_nameservers(text), &own),
            [Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(127, 0, 0, 53)]
        );
    }

    #[test]
    fn only_refusals_are_forwarded_and_only_private_sources_are_served() {
        let mut reply = query(1);
        reply[3] = 5;
        assert!(is_refused(&reply));
        reply[3] = 3;
        assert!(!is_refused(&reply));
        assert!(!is_refused(&[0; 4]));
        for yes in [
            "172.17.0.2",
            "10.1.1.1",
            "192.168.0.5",
            "127.0.0.1",
            "100.100.1.1",
        ] {
            assert!(is_private_source(yes.parse().unwrap()), "{yes}");
        }
        for no in ["8.8.8.8", "100.128.0.1", "::1"] {
            assert!(!is_private_source(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn an_answer_must_match_the_query_id() {
        let asked = query(5);
        let mut reply = query(5);
        reply[2] |= 0x80;
        assert!(is_answer_to(&asked, &reply));
        reply[1] ^= 1;
        assert!(!is_answer_to(&asked, &reply));
        assert!(!is_answer_to(&asked, &asked));
    }
}
