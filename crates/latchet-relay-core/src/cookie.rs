//! Stateless challenge cookies for direct UDP/TCP, chained platform-relay, and
//! inter-relay link authentication.
//!
//! No per-client state is stored before a successful `AUTH`. The cookie is the
//! first 16 bytes of an HMAC-SHA256 over the source identifier, client identity,
//! and 30-second time slice.

use std::fmt;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{
    chained_cookie_input, cookie_input, cookie_time_slice, link_cookie_input, COOKIE_LEN,
};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::CoreError;

const COOKIE_SECRET_LEN: usize = 32;

/// Source identity bound into a stateless node challenge cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CookieSource {
    /// Direct UDP or TCP/TLS client endpoint address.
    Address(EndpointAddr),
    /// Chained client arriving through a platform relay (`0x00` domain prefix).
    Chained {
        /// Platform relay identity carrying the encapsulated traffic.
        platform_relay: NodeId,
        /// Authenticated peer identity reported in outer `RECV.src`.
        peer: NodeId,
    },
}

/// The relay's stateless cookie secret.
pub struct CookieSecret {
    key: hmac::Key,
}

impl CookieSecret {
    /// Draws a fresh secret from the operating system random number generator.
    pub fn generate() -> Result<Self, CoreError> {
        let mut secret = [0u8; COOKIE_SECRET_LEN];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| CoreError::Random)?;
        Ok(Self::from_bytes(&secret))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(secret: &[u8; COOKIE_SECRET_LEN]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    #[cfg(not(test))]
    fn from_bytes(secret: &[u8; COOKIE_SECRET_LEN]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    /// The cookie for a direct source address, node, and timestamp.
    pub fn issue(&self, source: EndpointAddr, node: NodeId, unix_secs: u64) -> [u8; COOKIE_LEN] {
        self.compute_node(source, node, cookie_time_slice(unix_secs))
    }

    /// True when the cookie was issued for this direct source address and node
    /// in the current or previous 30-second time slice.
    pub fn accepts(
        &self,
        cookie: &[u8; COOKIE_LEN],
        source: EndpointAddr,
        node: NodeId,
        unix_secs: u64,
    ) -> bool {
        let current = cookie_time_slice(unix_secs);
        [current, current.saturating_sub(1)]
            .iter()
            .any(|slice| self.equal(&self.compute_node(source, node, *slice), cookie))
    }

    /// The cookie for a client attached through a platform relay (`0x00` domain prefix).
    pub fn issue_chained(
        &self,
        platform_relay: NodeId,
        peer: NodeId,
        unix_secs: u64,
    ) -> [u8; COOKIE_LEN] {
        self.compute_chained(platform_relay, peer, cookie_time_slice(unix_secs))
    }

    /// True when the chained cookie was issued for `(platform_relay, peer)` in
    /// the current or previous 30-second time slice.
    pub fn accepts_chained(
        &self,
        cookie: &[u8; COOKIE_LEN],
        platform_relay: NodeId,
        peer: NodeId,
        unix_secs: u64,
    ) -> bool {
        let current = cookie_time_slice(unix_secs);
        [current, current.saturating_sub(1)]
            .iter()
            .any(|slice| self.equal(&self.compute_chained(platform_relay, peer, *slice), cookie))
    }

    /// Issues a cookie for either a direct endpoint or a chained platform-relay client.
    pub fn issue_for(
        &self,
        source: CookieSource,
        node: NodeId,
        unix_secs: u64,
    ) -> [u8; COOKIE_LEN] {
        match source {
            CookieSource::Address(addr) => self.issue(addr, node, unix_secs),
            CookieSource::Chained {
                platform_relay,
                peer,
            } => self.issue_chained(platform_relay, peer, unix_secs),
        }
    }

    /// Verifies a cookie for either a direct endpoint or a chained platform-relay client.
    pub fn accepts_for(
        &self,
        cookie: &[u8; COOKIE_LEN],
        source: CookieSource,
        node: NodeId,
        unix_secs: u64,
    ) -> bool {
        match source {
            CookieSource::Address(addr) => self.accepts(cookie, addr, node, unix_secs),
            CookieSource::Chained {
                platform_relay,
                peer,
            } => peer == node && self.accepts_chained(cookie, platform_relay, peer, unix_secs),
        }
    }

    /// Stateless inter-relay link cookie bound to UDP source, initiator, and responder.
    pub fn issue_link(
        &self,
        source: EndpointAddr,
        src_relay: NodeId,
        dst_relay: NodeId,
        unix_secs: u64,
    ) -> [u8; COOKIE_LEN] {
        self.compute_link(source, src_relay, dst_relay, cookie_time_slice(unix_secs))
    }

    /// True when the inter-relay cookie was issued for this source and relay pair
    /// in the current or previous time slice.
    pub fn accepts_link(
        &self,
        cookie: &[u8; COOKIE_LEN],
        source: EndpointAddr,
        src_relay: NodeId,
        dst_relay: NodeId,
        unix_secs: u64,
    ) -> bool {
        let current = cookie_time_slice(unix_secs);
        [current, current.saturating_sub(1)].iter().any(|slice| {
            self.equal(
                &self.compute_link(source, src_relay, dst_relay, *slice),
                cookie,
            )
        })
    }

    /// Constant-time equality via HMAC verification under the secret key.
    fn equal(&self, left: &[u8; COOKIE_LEN], right: &[u8; COOKIE_LEN]) -> bool {
        let tag = hmac::sign(&self.key, left);
        hmac::verify(&self.key, right, tag.as_ref()).is_ok()
    }

    fn compute_node(&self, source: EndpointAddr, node: NodeId, slice: u32) -> [u8; COOKIE_LEN] {
        self.hmac_prefix(&cookie_input(source, node, slice))
    }

    fn compute_chained(
        &self,
        platform_relay: NodeId,
        peer: NodeId,
        slice: u32,
    ) -> [u8; COOKIE_LEN] {
        self.hmac_prefix(&chained_cookie_input(platform_relay, peer, slice))
    }

    fn compute_link(
        &self,
        source: EndpointAddr,
        src_relay: NodeId,
        dst_relay: NodeId,
        slice: u32,
    ) -> [u8; COOKIE_LEN] {
        self.hmac_prefix(&link_cookie_input(source, src_relay, dst_relay, slice))
    }

    fn hmac_prefix(&self, input: &[u8]) -> [u8; COOKIE_LEN] {
        let tag = hmac::sign(&self.key, input);
        let mut cookie = [0u8; COOKIE_LEN];
        cookie.copy_from_slice(&tag.as_ref()[..COOKIE_LEN]);
        cookie
    }
}

impl fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieSecret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::relay::COOKIE_TIME_SLICE_SECS;
    use std::net::Ipv4Addr;

    fn source() -> EndpointAddr {
        EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 9), 41000)
    }

    fn node() -> NodeId {
        NodeId::from_bytes([0x11; 32])
    }

    fn secret() -> CookieSecret {
        CookieSecret::from_bytes(&[0x5a; COOKIE_SECRET_LEN])
    }

    #[test]
    fn a_cookie_is_accepted_in_its_own_slice() {
        let secret = secret();
        let cookie = secret.issue(source(), node(), 100);
        assert!(secret.accepts(&cookie, source(), node(), 100));
        assert!(secret.accepts(&cookie, source(), node(), 100 + COOKIE_TIME_SLICE_SECS - 1));
    }

    #[test]
    fn the_previous_slice_is_accepted_and_older_slices_are_not() {
        let secret = secret();
        let cookie = secret.issue(source(), node(), 90);
        assert!(secret.accepts(&cookie, source(), node(), 90));
        assert!(secret.accepts(&cookie, source(), node(), 120));
        assert!(!secret.accepts(&cookie, source(), node(), 150));
    }

    #[test]
    fn chained_cookies_bind_platform_relay_and_peer_and_do_not_alias_udp() {
        let secret = secret();
        let platform_relay = NodeId::from_bytes([0x33; 32]);
        let peer = node();
        let other_relay = NodeId::from_bytes([0x44; 32]);
        let other_peer = NodeId::from_bytes([0x55; 32]);
        let cookie = secret.issue_chained(platform_relay, peer, 90);
        assert!(secret.accepts_chained(&cookie, platform_relay, peer, 90));
        assert!(secret.accepts_chained(&cookie, platform_relay, peer, 120));
        assert!(!secret.accepts_chained(&cookie, platform_relay, peer, 150));
        assert!(!secret.accepts_chained(&cookie, other_relay, peer, 90));
        assert!(!secret.accepts_chained(&cookie, platform_relay, other_peer, 90));
        assert!(!secret.accepts(&cookie, source(), peer, 90));
        assert!(!secret.accepts_for(
            &cookie,
            CookieSource::Chained {
                platform_relay,
                peer
            },
            other_peer,
            90
        ));
    }

    #[test]
    fn the_secret_never_appears_in_debug_output() {
        let secret = CookieSecret::from_bytes(&[0xab; COOKIE_SECRET_LEN]);
        let text = format!("{secret:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("ab"));
    }
}
