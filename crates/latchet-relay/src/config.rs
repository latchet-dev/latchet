// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Relay configuration and its conservative defaults.
//!
//! A relay needs three inputs and nothing else: its own ed25519 identity, the
//! public key of the server that issues relay tickets, and its listen
//! addresses. Everything else is a limit, and every limit is bounded at both
//! ends so that a mistyped value cannot turn into an unbounded allocation or
//! into a relay that forwards nothing.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use latchet_core::tls::Identity;
use latchet_proto::identity::NodeId;
use latchet_proto::limits::{MAX_RELAY_PAIR_ENTRIES, MAX_RELAY_PAYLOAD};
use latchet_proto::relay::{DEFAULT_KEEPALIVE_SECS, MAX_KEEPALIVE_SECS, MIN_KEEPALIVE_SECS};

use crate::clock::{Clock, SystemClock};
use crate::error::RelayError;

/// The default UDP and TCP/TLS listen address.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:7301";

/// Seconds without a message after which a session is dropped.
pub const SESSION_EXPIRY_SECS: u64 = 60;

/// Default interval between signed routing table disk polls.
pub const DEFAULT_ROUTING_TABLE_POLL_SECS: u64 = 10;

/// The token buckets, table sizes and intervals of a relay.
///
/// The defaults are the values the protocol specifies. Every one of them is
/// configurable because an operator of a small network wants tighter limits
/// than an operator of a large one, and because a test needs to raise a limit
/// to exercise a path that a real deployment would rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayLimits {
    /// Pre-authentication datagrams per source address, per second.
    pub preauth_packets_per_sec: u32,
    /// Burst of pre-authentication datagrams per source address.
    pub preauth_packets_burst: u32,
    /// HELLO messages per source address, per second.
    pub hellos_per_sec: u32,
    /// Burst of HELLO messages per source address.
    pub hellos_burst: u32,
    /// Failed AUTH messages per source address, per minute.
    pub auth_failures_per_minute: u32,
    /// Forwarded packets per session, per second.
    pub session_packets_per_sec: u32,
    /// Burst of forwarded packets per session.
    pub session_packets_burst: u32,
    /// Forwarded bytes per session, per second.
    pub session_bytes_per_sec: u64,
    /// Burst of forwarded bytes per session.
    pub session_bytes_burst: u64,
    /// PEER_GONE answers per (source, destination) pair, per second.
    pub peer_gone_per_pair_per_sec: u32,
    /// PEER_GONE answers per source address, per second.
    pub peer_gone_per_source_per_sec: u32,
    /// Concurrent authenticated sessions.
    pub max_sessions: usize,
    /// Concurrent TCP/TLS fallback connections.
    ///
    /// The protocol bounds sessions but not the connections a peer may open
    /// before it authenticates, and every such connection costs a task, a
    /// socket and a TLS session. The cap keeps that cost fixed; a connection
    /// above it is closed immediately.
    pub max_tcp_connections: usize,
    /// Entries in the pre-authentication source address table.
    pub source_table_capacity: usize,
    /// Forwarded bytes per second across the whole relay, or 0 for unlimited.
    ///
    /// The default keeps today's behaviour: the relay's only byte caps are
    /// the per-session ones, and an operator of a public relay raises this to
    /// bound what all sessions together may carry.
    pub total_bytes_per_sec: u64,
    /// Burst of forwarded bytes across the whole relay.
    pub total_bytes_burst: u64,
    /// Authenticated sessions one network may hold at once.
    ///
    /// The network comes from the authenticated ticket, so nothing is known
    /// before AUTH; this caps what one admission later occupies.
    pub network_max_sessions: usize,
    /// Forwarded bytes per second for one network, or 0 for unlimited.
    pub network_bytes_per_sec: u64,
    /// Burst of forwarded bytes for one network.
    pub network_bytes_burst: u64,
    /// Networks tracked at once. The table is fixed size: an entry holds two
    /// counters and a bucket, and a network above the capacity is refused at
    /// AUTH instead of evicting a live one.
    pub network_table_capacity: usize,
    /// Keepalive interval announced in AUTH_OK, in seconds.
    ///
    /// The protocol accepts 1 to 60 seconds; five is the default because it
    /// bounds the time to notice a dead relay to fifteen seconds.
    pub keepalive_secs: u16,
    /// Forwarded multihop packets per `(src_relay, dst_relay)` pair, per second.
    pub pair_packets_per_sec: u32,
    /// Burst of forwarded multihop packets per relay pair.
    pub pair_packets_burst: u32,
    /// Forwarded multihop bytes per `(src_relay, dst_relay)` pair, per second.
    pub pair_bytes_per_sec: u64,
    /// Burst of forwarded multihop bytes per relay pair.
    pub pair_bytes_burst: u64,
    /// Concurrent `(src_relay, dst_relay)` pairs tracked at once.
    pub max_relay_pairs: usize,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            preauth_packets_per_sec: 100,
            preauth_packets_burst: 200,
            hellos_per_sec: 20,
            hellos_burst: 40,
            auth_failures_per_minute: 10,
            // The relay only forwards sessions admitted with a ticket signed by
            // this network's server, so these buckets bound a member's own nodes,
            // not the public. The previous values (500 packets/s, 2 MiB/s) held
            // an ordinary relayed stream to about 10 Mbit/s; these carry a
            // full-duplex stream and leave the pre-authentication limits as the
            // protection against an unknown source.
            session_packets_per_sec: 20_000,
            session_packets_burst: 2_000,
            session_bytes_per_sec: 25 * 1024 * 1024,
            session_bytes_burst: 4 * 1024 * 1024,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 10,
            max_sessions: 10_000,
            max_tcp_connections: 1024,
            source_table_capacity: 4096,
            // Everything a network can occupy on a public relay is unlimited
            // by default except the session count, which is the protocol's
            // documented default; an operator of a shared relay sets the rest.
            total_bytes_per_sec: 0,
            total_bytes_burst: 4 * 1024 * 1024,
            network_max_sessions: 1_000,
            network_bytes_per_sec: 0,
            network_bytes_burst: 4 * 1024 * 1024,
            network_table_capacity: 10_000,
            keepalive_secs: DEFAULT_KEEPALIVE_SECS,
            pair_packets_per_sec: 200_000,
            pair_packets_burst: 20_000,
            pair_bytes_per_sec: 250 * 1024 * 1024,
            pair_bytes_burst: 16 * 1024 * 1024,
            max_relay_pairs: MAX_RELAY_PAIR_ENTRIES,
        }
    }
}

impl RelayLimits {
    /// Checks the limits against the ranges the protocol defines.
    pub fn validate(&self) -> Result<(), RelayError> {
        if !(MIN_KEEPALIVE_SECS..=MAX_KEEPALIVE_SECS).contains(&self.keepalive_secs) {
            return Err(RelayError::Config(
                "the keepalive interval must be between 1 and 60 seconds",
            ));
        }
        let rates = [
            self.preauth_packets_per_sec,
            self.preauth_packets_burst,
            self.hellos_per_sec,
            self.hellos_burst,
            self.auth_failures_per_minute,
            self.session_packets_per_sec,
            self.session_packets_burst,
            self.peer_gone_per_pair_per_sec,
            self.peer_gone_per_source_per_sec,
            self.pair_packets_per_sec,
            self.pair_packets_burst,
        ];
        if rates.contains(&0) {
            return Err(RelayError::Config(
                "every rate limit and every burst must be at least 1",
            ));
        }
        if self.session_bytes_per_sec == 0 || self.pair_bytes_per_sec == 0 {
            return Err(RelayError::Config(
                "the forwarded byte rate must be at least 1 byte per second",
            ));
        }
        // A burst below one maximum sized payload would drop every packet, so
        // the relay would look healthy and forward nothing.
        if self.session_bytes_burst < MAX_RELAY_PAYLOAD as u64
            || self.pair_bytes_burst < MAX_RELAY_PAYLOAD as u64
        {
            return Err(RelayError::Config(
                "the forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        if self.max_sessions == 0 {
            return Err(RelayError::Config("at least one session must be allowed"));
        }
        if self.max_tcp_connections == 0 {
            return Err(RelayError::Config(
                "at least one fallback connection must be allowed",
            ));
        }
        if self.source_table_capacity == 0 {
            return Err(RelayError::Config(
                "the pre-authentication source table must hold at least one address",
            ));
        }
        if self.network_max_sessions == 0 {
            return Err(RelayError::Config(
                "at least one session per network must be allowed",
            ));
        }
        if self.network_table_capacity == 0 {
            return Err(RelayError::Config(
                "the network table must hold at least one network",
            ));
        }
        if !(1..=MAX_RELAY_PAIR_ENTRIES).contains(&self.max_relay_pairs) {
            return Err(RelayError::Config(
                "the relay pair capacity must be between 1 and 1024",
            ));
        }
        // An optional rate of 0 is unlimited; a rate above zero needs a burst
        // that can carry at least one maximum sized payload, or the relay
        // would look healthy and forward nothing.
        if self.total_bytes_per_sec > 0 && self.total_bytes_burst < MAX_RELAY_PAYLOAD as u64 {
            return Err(RelayError::Config(
                "the total forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        if self.network_bytes_per_sec > 0 && self.network_bytes_burst < MAX_RELAY_PAYLOAD as u64 {
            return Err(RelayError::Config(
                "the per-network forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        Ok(())
    }
}

/// Everything a relay needs to start.
pub struct RelayConfig {
    /// This relay's long lived key; its certificate is derived from it.
    pub identity: Arc<Identity>,
    /// The public keys of the server whose signatures are accepted on tickets.
    ///
    /// A rotating deployment has the current key and the announced next one at
    /// the same time, and the previous one for the seven days after a switch.
    pub server_keys: Vec<NodeId>,
    /// UDP listen address. Both families are accepted.
    pub listen: SocketAddr,
    /// TCP/TLS fallback listen address, or `None` to serve UDP only.
    pub tcp_listen: Option<SocketAddr>,
    /// Optional locally provisioned signed routing table.
    pub routing_table: Option<PathBuf>,
    /// How frequently the relay polls `routing_table` for updates or expiry.
    pub routing_table_poll_interval: Duration,
    /// Optional owner-only local Unix socket path exporting read-only statistics.
    pub stats_socket: Option<PathBuf>,
    /// Pool whose tickets this relay accepts.
    pub pool: Option<String>,
    /// Rate limits and table sizes.
    pub limits: RelayLimits,
    /// The clock used for cookies, limiters and expiry.
    pub clock: Arc<dyn Clock>,
}

impl RelayConfig {
    /// Builds a configuration that listens on UDP and, on the same address, on
    /// TCP with TLS for the fallback transport.
    pub fn new(identity: Arc<Identity>, server_keys: Vec<NodeId>, listen: SocketAddr) -> Self {
        Self {
            identity,
            server_keys,
            listen,
            tcp_listen: Some(listen),
            routing_table: None,
            routing_table_poll_interval: Duration::from_secs(DEFAULT_ROUTING_TABLE_POLL_SECS),
            stats_socket: None,
            pool: None,
            limits: RelayLimits::default(),
            clock: Arc::new(SystemClock::new()),
        }
    }

    /// Replaces the TCP/TLS fallback listen address.
    pub fn with_tcp_listen(mut self, address: Option<SocketAddr>) -> Self {
        self.tcp_listen = address;
        self
    }

    /// Configures the local signed routing table path.
    pub fn with_routing_table(mut self, path: Option<PathBuf>) -> Self {
        self.routing_table = path;
        self
    }

    /// Configures how frequently the routing table file is polled.
    pub fn with_routing_table_poll_interval(mut self, interval: Duration) -> Self {
        self.routing_table_poll_interval = interval;
        self
    }

    /// Configures the owner-only local Unix socket exporting read-only statistics.
    pub fn with_stats_socket(mut self, path: Option<PathBuf>) -> Self {
        self.stats_socket = path;
        self
    }

    /// Replaces the limits.
    pub fn with_limits(mut self, limits: RelayLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Replaces the clock.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// This relay's public key.
    pub fn relay_key(&self) -> NodeId {
        NodeId::from_bytes(self.identity.node_key())
    }

    /// Checks everything that can be checked before binding a socket.
    pub fn validate(&self) -> Result<(), RelayError> {
        self.limits.validate()?;
        if self.routing_table_poll_interval.is_zero() {
            return Err(RelayError::Config(
                "the routing table poll interval must be greater than zero",
            ));
        }
        check_listen(self.listen)?;
        if let Some(address) = self.tcp_listen {
            check_listen(address)?;
        }
        check_server_keys(&self.server_keys, self.relay_key())?;
        Ok(())
    }
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConfig")
            .field("relay_key", &self.relay_key().short())
            .field("server_keys", &self.server_keys.len())
            .field("listen", &self.listen)
            .field("tcp_listen", &self.tcp_listen)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Checks a trusted server key list: bounded, unique and not the relay's key.
///
/// The key that signs tickets must not be the key this relay presents. A relay
/// knows its own private key, so a shared key would let every relay that saw a
/// ticket mint tickets for any node in any network.
pub(crate) fn check_server_keys(
    server_keys: &[NodeId],
    relay_key: NodeId,
) -> Result<(), RelayError> {
    if server_keys.is_empty() {
        return Err(RelayError::Config(
            "at least one server key is needed to verify relay tickets",
        ));
    }
    if server_keys.len() > latchet_proto::limits::MAX_TRUSTED_SERVER_KEYS {
        return Err(RelayError::Config(
            "too many server keys: a relay trusts at most four",
        ));
    }
    let mut seen: Vec<NodeId> = Vec::with_capacity(server_keys.len());
    for key in server_keys {
        if *key == relay_key {
            return Err(RelayError::Config(
                "the relay key must not be the server key: a relay must not be able to issue tickets",
            ));
        }
        if seen.contains(key) {
            return Err(RelayError::Config("a server key is listed twice"));
        }
        seen.push(*key);
    }
    Ok(())
}

fn check_listen(address: SocketAddr) -> Result<(), RelayError> {
    // Both families are accepted: the observed-address field of AUTH_OK and
    // KEEPALIVE_ACK carries an IPv6 address, and CHALLENGE reports the
    // unspecified address for an IPv6 source so its fixed size does not grow.
    let _ = address;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn config() -> RelayConfig {
        RelayConfig::new(
            Arc::new(Identity::from_seed(&[7u8; 32]).expect("identity")),
            vec![NodeId::from_bytes([9u8; 32])],
            SocketAddr::from((Ipv4Addr::LOCALHOST, 7301)),
        )
    }

    #[test]
    fn the_defaults_match_the_protocol() {
        let limits = RelayLimits::default();
        limits.validate().unwrap();
        assert_eq!(limits.preauth_packets_per_sec, 100);
        assert_eq!(limits.preauth_packets_burst, 200);
        assert_eq!(limits.hellos_per_sec, 20);
        assert_eq!(limits.hellos_burst, 40);
        assert_eq!(limits.auth_failures_per_minute, 10);
        assert_eq!(limits.session_packets_per_sec, 20_000);
        assert_eq!(limits.session_packets_burst, 2_000);
        assert_eq!(limits.session_bytes_per_sec, 25 * 1024 * 1024);
        assert_eq!(limits.session_bytes_burst, 4 * 1024 * 1024);
        assert_eq!(limits.peer_gone_per_pair_per_sec, 1);
        assert_eq!(limits.peer_gone_per_source_per_sec, 10);
        assert_eq!(limits.max_sessions, 10_000);
        assert_eq!(limits.max_tcp_connections, 1024);
        assert_eq!(limits.network_table_capacity, 10_000);
        assert_eq!(limits.keepalive_secs, 5);
        assert_eq!(limits.pair_packets_per_sec, 200_000);
        assert_eq!(limits.pair_packets_burst, 20_000);
        assert_eq!(limits.pair_bytes_per_sec, 250 * 1024 * 1024);
        assert_eq!(limits.pair_bytes_burst, 16 * 1024 * 1024);
        assert_eq!(limits.max_relay_pairs, 1024);
        assert_eq!(SESSION_EXPIRY_SECS, 60);
    }

    #[test]
    fn a_shared_relay_and_server_key_is_refused() {
        let identity = Arc::new(Identity::from_seed(&[3u8; 32]).expect("identity"));
        let key = NodeId::from_bytes(identity.node_key());
        let config = RelayConfig::new(
            identity,
            vec![key],
            SocketAddr::from((Ipv4Addr::LOCALHOST, 7301)),
        );
        assert!(matches!(config.validate(), Err(RelayError::Config(_))));
    }

    #[test]
    fn ipv6_listen_addresses_are_accepted() {
        let identity = Arc::new(Identity::from_seed(&[4u8; 32]).expect("identity"));
        let mut config = config();
        config.identity = identity;
        config.listen = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 7301);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn zero_routing_table_poll_interval_is_refused() {
        let config = config().with_routing_table_poll_interval(Duration::ZERO);
        assert!(matches!(config.validate(), Err(RelayError::Config(_))));
    }

    #[test]
    fn out_of_range_limits_are_refused() {
        for limits in [
            RelayLimits {
                keepalive_secs: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                keepalive_secs: 61,
                ..RelayLimits::default()
            },
            RelayLimits {
                max_sessions: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                source_table_capacity: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                session_bytes_burst: 1,
                ..RelayLimits::default()
            },
            RelayLimits {
                session_packets_per_sec: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                pair_packets_per_sec: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                pair_packets_burst: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                pair_bytes_per_sec: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                pair_bytes_burst: 1,
                ..RelayLimits::default()
            },
            RelayLimits {
                max_relay_pairs: 0,
                ..RelayLimits::default()
            },
            RelayLimits {
                max_relay_pairs: 1025,
                ..RelayLimits::default()
            },
        ] {
            assert!(limits.validate().is_err(), "{limits:?} was accepted");
        }
    }
}
