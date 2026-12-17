//! Pure forwarding limits and server-key validation shared by platform relays
//! and daemon-hosted peer relays.

use latchet_proto::identity::NodeId;
use latchet_proto::limits::{MAX_PEER_RELAY_PAYLOAD, MAX_RELAY_PAYLOAD, MAX_TRUSTED_SERVER_KEYS};
use latchet_proto::relay::{DEFAULT_KEEPALIVE_SECS, MAX_KEEPALIVE_SECS, MIN_KEEPALIVE_SECS};

use crate::error::CoreError;

/// Seconds without a message after which a session is dropped.
pub const SESSION_EXPIRY_SECS: u64 = 60;

/// Hard upper bound on concurrent hosted sessions for a daemon peer relay.
pub const PEER_RELAY_HARD_MAX_SESSIONS: usize = 256;

/// Token buckets, table capacities, and payload ceilings for the forwarding core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardLimits {
    /// Pre-authentication datagrams per source key, per second.
    pub preauth_packets_per_sec: u32,
    /// Burst of pre-authentication datagrams per source key.
    pub preauth_packets_burst: u32,
    /// HELLO messages per source key, per second.
    pub hellos_per_sec: u32,
    /// Burst of HELLO messages per source key.
    pub hellos_burst: u32,
    /// Failed AUTH messages per source key, per minute.
    pub auth_failures_per_minute: u32,
    /// Coarse global datagram rate for unproven (pre-cookie) traffic, per second.
    pub unproven_packets_per_sec: u64,
    /// Burst for unproven (pre-cookie) traffic.
    pub unproven_packets_burst: u64,
    /// Forwarded packets per session, per second.
    pub session_packets_per_sec: u32,
    /// Burst of forwarded packets per session.
    pub session_packets_burst: u32,
    /// Forwarded bytes per session, per second.
    pub session_bytes_per_sec: u64,
    /// Burst of forwarded bytes per session.
    pub session_bytes_burst: u64,
    /// PEER_GONE answers per `(source, destination)` pair, per second.
    pub peer_gone_per_pair_per_sec: u32,
    /// PEER_GONE answers per source, per second.
    pub peer_gone_per_source_per_sec: u32,
    /// Bounded `(source, destination)` pair table size for PEER_GONE throttling.
    pub peer_gone_pair_capacity: usize,
    /// Concurrent authenticated sessions.
    pub max_sessions: usize,
    /// Entries in the pre-authentication source limiter table.
    pub source_table_capacity: usize,
    /// Forwarded bytes per second across the whole relay, or 0 for unlimited.
    pub total_bytes_per_sec: u64,
    /// Burst of forwarded bytes across the whole relay.
    pub total_bytes_burst: u64,
    /// Authenticated sessions one network may hold at once.
    pub network_max_sessions: usize,
    /// Forwarded bytes per second for one network, or 0 for unlimited.
    pub network_bytes_per_sec: u64,
    /// Burst of forwarded bytes for one network.
    pub network_bytes_burst: u64,
    /// Networks tracked at once in the fixed-size network table.
    pub network_table_capacity: usize,
    /// Keepalive interval announced in AUTH_OK, in seconds.
    pub keepalive_secs: u16,
    /// Maximum inner payload length accepted on `SEND`, in bytes.
    pub max_payload: usize,
}

impl ForwardLimits {
    /// Protocol defaults for a dedicated platform relay (`latchet-relay`).
    pub fn platform_default() -> Self {
        let source_table_capacity = 4096usize;
        let preauth_packets_per_sec = 100u32;
        let unproven = Self::platform_unproven_rate(source_table_capacity, preauth_packets_per_sec);
        Self {
            preauth_packets_per_sec,
            preauth_packets_burst: 200,
            hellos_per_sec: 20,
            hellos_burst: 40,
            auth_failures_per_minute: 10,
            unproven_packets_per_sec: unproven,
            unproven_packets_burst: unproven,
            session_packets_per_sec: 20_000,
            session_packets_burst: 2_000,
            session_bytes_per_sec: 25 * 1024 * 1024,
            session_bytes_burst: 4 * 1024 * 1024,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 10,
            peer_gone_pair_capacity: 64,
            max_sessions: 10_000,
            source_table_capacity,
            total_bytes_per_sec: 0,
            total_bytes_burst: 4 * 1024 * 1024,
            network_max_sessions: 1_000,
            network_bytes_per_sec: 0,
            network_bytes_burst: 4 * 1024 * 1024,
            network_table_capacity: 10_000,
            keepalive_secs: DEFAULT_KEEPALIVE_SECS,
            max_payload: MAX_RELAY_PAYLOAD,
        }
    }

    /// Tight host-protection defaults for a daemon peer relay (`docs/spec/peer-relay.md` §9.1).
    pub fn peer_relay_default() -> Self {
        Self {
            preauth_packets_per_sec: 50,
            preauth_packets_burst: 100,
            hellos_per_sec: 10,
            hellos_burst: 20,
            auth_failures_per_minute: 10,
            unproven_packets_per_sec: 500,
            unproven_packets_burst: 1_000,
            session_packets_per_sec: 5_000,
            session_packets_burst: 500,
            session_bytes_per_sec: 5 * 1024 * 1024,
            session_bytes_burst: 1024 * 1024,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 10,
            peer_gone_pair_capacity: 32,
            max_sessions: 64,
            source_table_capacity: 256,
            total_bytes_per_sec: 10 * 1024 * 1024,
            total_bytes_burst: 2 * 1024 * 1024,
            network_max_sessions: 64,
            network_bytes_per_sec: 0,
            network_bytes_burst: 2 * 1024 * 1024,
            network_table_capacity: 1,
            keepalive_secs: DEFAULT_KEEPALIVE_SECS,
            max_payload: MAX_PEER_RELAY_PAYLOAD,
        }
    }

    /// Computes the platform relay default unproven datagram rate from table capacity.
    pub fn platform_unproven_rate(
        source_table_capacity: usize,
        preauth_packets_per_sec: u32,
    ) -> u64 {
        (source_table_capacity as u64)
            .saturating_mul(u64::from(preauth_packets_per_sec))
            .max(10_000)
    }

    /// Validates all forwarding limits against protocol invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !(MIN_KEEPALIVE_SECS..=MAX_KEEPALIVE_SECS).contains(&self.keepalive_secs) {
            return Err(CoreError::Config(
                "the keepalive interval must be between 1 and 60 seconds",
            ));
        }
        if !(1..=MAX_RELAY_PAYLOAD).contains(&self.max_payload) {
            return Err(CoreError::Config(
                "the maximum relay payload must be between 1 and 1350 bytes",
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
        ];
        if rates.contains(&0)
            || self.unproven_packets_per_sec == 0
            || self.unproven_packets_burst == 0
        {
            return Err(CoreError::Config(
                "every rate limit and every burst must be at least 1",
            ));
        }
        if self.session_bytes_per_sec == 0 {
            return Err(CoreError::Config(
                "the forwarded byte rate must be at least 1 byte per second",
            ));
        }
        let min_burst = self.max_payload as u64;
        if self.session_bytes_burst < min_burst {
            return Err(CoreError::Config(
                "the forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        if self.max_sessions == 0 {
            return Err(CoreError::Config("at least one session must be allowed"));
        }
        if self.source_table_capacity == 0 {
            return Err(CoreError::Config(
                "the pre-authentication source table must hold at least one address",
            ));
        }
        if self.peer_gone_pair_capacity == 0 {
            return Err(CoreError::Config(
                "the peer-gone pair table must hold at least one entry",
            ));
        }
        if self.network_max_sessions == 0 {
            return Err(CoreError::Config(
                "at least one session per network must be allowed",
            ));
        }
        if self.network_table_capacity == 0 {
            return Err(CoreError::Config(
                "the network table must hold at least one network",
            ));
        }
        if self.total_bytes_per_sec > 0 && self.total_bytes_burst < min_burst {
            return Err(CoreError::Config(
                "the total forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        if self.network_bytes_per_sec > 0 && self.network_bytes_burst < min_burst {
            return Err(CoreError::Config(
                "the per-network forwarded byte burst must hold at least one maximum sized relay payload",
            ));
        }
        Ok(())
    }
}

impl Default for ForwardLimits {
    fn default() -> Self {
        Self::platform_default()
    }
}

/// Checks a trusted server key list: bounded, unique and not equal to `relay_key`.
pub fn check_server_keys(server_keys: &[NodeId], relay_key: NodeId) -> Result<(), CoreError> {
    if server_keys.is_empty() {
        return Err(CoreError::Config(
            "at least one server key is needed to verify relay tickets",
        ));
    }
    if server_keys.len() > MAX_TRUSTED_SERVER_KEYS {
        return Err(CoreError::Config(
            "too many server keys: a relay trusts at most four",
        ));
    }
    let mut seen: Vec<NodeId> = Vec::with_capacity(server_keys.len());
    for key in server_keys {
        if *key == relay_key {
            return Err(CoreError::Config(
                "the relay key must not be the server key: a relay must not be able to issue tickets",
            ));
        }
        if seen.contains(key) {
            return Err(CoreError::Config("a server key is listed twice"));
        }
        seen.push(*key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_relay_defaults_match_spec() {
        let limits = ForwardLimits::peer_relay_default();
        limits.validate().unwrap();
        assert_eq!(limits.max_sessions, 64);
        assert_eq!(limits.network_table_capacity, 1);
        assert_eq!(limits.total_bytes_per_sec, 10 * 1024 * 1024);
        assert_eq!(limits.total_bytes_burst, 2 * 1024 * 1024);
        assert_eq!(limits.session_bytes_per_sec, 5 * 1024 * 1024);
        assert_eq!(limits.session_bytes_burst, 1024 * 1024);
        assert_eq!(limits.session_packets_per_sec, 5_000);
        assert_eq!(limits.session_packets_burst, 500);
        assert_eq!(limits.unproven_packets_per_sec, 500);
        assert_eq!(limits.unproven_packets_burst, 1_000);
        assert_eq!(limits.source_table_capacity, 256);
        assert_eq!(limits.peer_gone_pair_capacity, 32);
        assert_eq!(limits.max_payload, 1280);
    }

    #[test]
    fn invalid_max_payload_is_refused() {
        let mut limits = ForwardLimits::peer_relay_default();
        limits.max_payload = 0;
        assert!(limits.validate().is_err());
        limits.max_payload = MAX_RELAY_PAYLOAD + 1;
        assert!(limits.validate().is_err());
    }
}
