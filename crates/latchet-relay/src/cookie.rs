// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The stateless challenge cookie.
//!
//! A relay must not keep any per-client state before a successful AUTH, so the
//! challenge it sends back cannot be remembered. Instead the cookie is the
//! first sixteen bytes of an HMAC over the client's source address, the node
//! key and the current time slice. The AUTH message carries the cookie back and
//! the relay recomputes it: nothing is stored, and an attacker who observes a
//! cookie cannot use it from another address or for another node.
//!
//! The HMAC key is generated at startup from the operating system random number
//! generator and never leaves the process. Restarting a relay invalidates every
//! outstanding cookie, which is harmless because a node that loses its cookie
//! simply starts again from HELLO.

use std::fmt;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{cookie_input, cookie_time_slice, link_cookie_input, COOKIE_LEN};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::RelayError;

/// The number of bytes in a time slice key.
const COOKIE_SECRET_LEN: usize = 32;

/// The relay's cookie secret.
pub struct CookieSecret {
    key: hmac::Key,
}

impl CookieSecret {
    /// Draws a fresh secret from the operating system random number generator.
    pub fn generate() -> Result<Self, RelayError> {
        let mut secret = [0u8; COOKIE_SECRET_LEN];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| RelayError::Random)?;
        Ok(Self::from_bytes(&secret))
    }

    fn from_bytes(secret: &[u8; COOKIE_SECRET_LEN]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    /// The cookie for a source address, a node and a moment in time.
    pub fn issue(&self, source: EndpointAddr, node: NodeId, unix_secs: u64) -> [u8; COOKIE_LEN] {
        self.compute_node(source, node, cookie_time_slice(unix_secs))
    }

    /// True when the cookie was issued for this address and node in the
    /// current or the previous time slice.
    ///
    /// Two slices are accepted so that a cookie does not become invalid the
    /// instant a slice ends; the window is still at most sixty seconds.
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

    /// Constant time equality of two cookies.
    ///
    /// A byte by byte comparison stops at the first difference, which would
    /// tell an attacker how much of a cookie they guessed right. Hashing both
    /// candidates under the cookie key turns equality into a tag check, and
    /// ring's HMAC verification compares the whole tag in constant time; no
    /// comparison loop is written here.
    fn equal(&self, left: &[u8; COOKIE_LEN], right: &[u8; COOKIE_LEN]) -> bool {
        let tag = hmac::sign(&self.key, left);
        hmac::verify(&self.key, right, tag.as_ref()).is_ok()
    }

    fn compute_node(&self, source: EndpointAddr, node: NodeId, slice: u32) -> [u8; COOKIE_LEN] {
        self.hmac_prefix(&cookie_input(source, node, slice))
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
        // The secret is key material: it must never reach a log line.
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
        // Slice 3 is the issue slice at t=90; slice 4 is the next one.
        assert!(secret.accepts(&cookie, source(), node(), 90));
        assert!(secret.accepts(&cookie, source(), node(), 120));
        assert!(!secret.accepts(&cookie, source(), node(), 150));
        assert!(!secret.accepts(&cookie, source(), node(), 180));
    }

    #[test]
    fn a_cookie_is_bound_to_the_source_address() {
        let secret = secret();
        let cookie = secret.issue(source(), node(), 90);
        let other = EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 9), 41001);
        assert!(!secret.accepts(&cookie, other, node(), 90));
        let other_ip = EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 10), 41000);
        assert!(!secret.accepts(&cookie, other_ip, node(), 90));
    }

    #[test]
    fn a_cookie_is_bound_to_the_node() {
        let secret = secret();
        let cookie = secret.issue(source(), node(), 90);
        let other = NodeId::from_bytes([0x12; 32]);
        assert!(!secret.accepts(&cookie, source(), other, 90));
    }

    #[test]
    fn a_different_secret_produces_a_different_cookie() {
        let first = secret();
        let second = CookieSecret::from_bytes(&[0x5b; COOKIE_SECRET_LEN]);
        let cookie = first.issue(source(), node(), 90);
        assert!(!second.accepts(&cookie, source(), node(), 90));
    }

    #[test]
    fn the_secret_never_appears_in_debug_output() {
        let secret = CookieSecret::from_bytes(&[0xab; COOKIE_SECRET_LEN]);
        let text = format!("{secret:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("ab"));
    }

    #[test]
    fn link_cookies_bind_source_and_both_relay_keys_and_do_not_alias_node_cookies() {
        let secret = secret();
        let src_relay = node();
        let dst_relay = NodeId::from_bytes([0x22; 32]);
        let cookie = secret.issue_link(source(), src_relay, dst_relay, 90);
        assert!(secret.accepts_link(&cookie, source(), src_relay, dst_relay, 90));
        assert!(secret.accepts_link(&cookie, source(), src_relay, dst_relay, 120));
        assert!(!secret.accepts_link(&cookie, source(), src_relay, dst_relay, 150));
        assert!(!secret.accepts_link(&cookie, source(), dst_relay, src_relay, 90));
        let other = EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 9), 41001);
        assert!(!secret.accepts_link(&cookie, other, src_relay, dst_relay, 90));
        assert!(!secret.accepts(&cookie, source(), src_relay, 90));
    }
}
