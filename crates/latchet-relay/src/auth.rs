// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Verification of the AUTH message.
//!
//! A relay authenticates a node on two independent facts: a ticket that the
//! control server signed for that node and network, and a signature the node
//! itself made over the challenge cookie and the relay's own key. The ticket
//! says "the server admitted this node"; the second signature says "this packet
//! comes from the holder of the node key, at the address the relay challenged".
//! Neither alone is enough, which is why both are checked and why the order of
//! the checks is fixed: no signature is computed over a message whose simpler
//! preconditions already fail.

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::valid_relay_pool_name;
use latchet_proto::relay::{
    auth_signing_input, Auth, AuthErrCode, Challenge, Hello, LinkAuth, LinkChallenge, LinkHello,
};
use latchet_proto::sign::relay_ticket_signing_input;
use ring::signature::{self, UnparsedPublicKey};

use crate::cookie::CookieSecret;
use crate::error::RelayError;

/// What a successful AUTH proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// The authenticated node.
    pub node: NodeId,
    /// The network the ticket was issued for.
    pub net: NetworkId,
    /// Ticket expiry in UNIX seconds; the session must not outlive it.
    pub exp: u64,
    /// Whether this node can use multihop.
    pub mh: bool,
    /// Multihop constraint profile, when supplied.
    pub cp: Option<u8>,
}

/// The keys and the cookie secret a relay authenticates with.
pub struct Authenticator {
    /// The server keys a ticket may be signed with, replaced when the embedded
    /// relay follows a rotation.
    server_keys: std::sync::RwLock<Vec<NodeId>>,
    relay_key: NodeId,
    cookies: CookieSecret,
    pool: Option<String>,
}

impl Authenticator {
    /// Builds an authenticator for one relay.
    pub fn new(server_keys: Vec<NodeId>, relay_key: NodeId) -> Result<Self, RelayError> {
        Self::with_pool(server_keys, relay_key, None)
    }

    /// Builds an authenticator for a relay assigned to an optional pool.
    pub fn with_pool(
        server_keys: Vec<NodeId>,
        relay_key: NodeId,
        pool: Option<String>,
    ) -> Result<Self, RelayError> {
        crate::config::check_server_keys(&server_keys, relay_key)?;
        if pool
            .as_deref()
            .is_some_and(|pool| !valid_relay_pool_name(pool))
        {
            return Err(RelayError::Config(
                "relay pool must be 1 to 32 lowercase letters, digits or hyphens",
            ));
        }
        Ok(Self {
            server_keys: std::sync::RwLock::new(server_keys),
            relay_key,
            cookies: CookieSecret::generate()?,
            pool,
        })
    }

    /// This relay's public key, the one a node signs together with the cookie.
    pub fn relay_key(&self) -> NodeId {
        self.relay_key
    }

    /// The server keys tickets are verified against right now.
    pub fn server_keys(&self) -> Vec<NodeId> {
        self.server_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replaces the trusted server keys.
    ///
    /// Used by the embedded relay, which follows the server's rotation without a
    /// restart; a standalone relay keeps its configured list for its lifetime.
    pub fn set_server_keys(&self, server_keys: Vec<NodeId>) -> Result<(), RelayError> {
        crate::config::check_server_keys(&server_keys, self.relay_key)?;
        *self
            .server_keys
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = server_keys;
        Ok(())
    }

    /// The challenge answer to a HELLO.
    pub fn challenge(&self, source: EndpointAddr, hello: Hello, unix_secs: u64) -> Challenge {
        Challenge {
            nonce: hello.nonce,
            cookie: self.cookies.issue(source, hello.node, unix_secs),
            observed_addr: source,
        }
    }

    /// True when the cookie in an AUTH message is one this relay issued to
    /// `source`.
    ///
    /// The cookie check is cheap and proves the source address replies, so it
    /// runs before any per-source state is charged.
    pub fn cookie_proven(&self, source: EndpointAddr, auth: &Auth, unix_secs: u64) -> bool {
        self.cookies
            .accepts(&auth.cookie, source, auth.node, unix_secs)
    }

    /// The stateless challenge answer to an inter-relay `LINK_HELLO`.
    pub fn link_challenge(
        &self,
        source: EndpointAddr,
        hello: &LinkHello,
        unix_secs: u64,
    ) -> LinkChallenge {
        LinkChallenge {
            nonce: hello.nonce,
            cookie: self
                .cookies
                .issue_link(source, hello.src_relay, hello.dst_relay, unix_secs),
            observed_addr: source,
        }
    }

    /// True when the cookie in `LINK_AUTH` matches this relay's stateless link secret.
    pub fn link_cookie_proven(
        &self,
        source: EndpointAddr,
        auth: &LinkAuth,
        unix_secs: u64,
    ) -> bool {
        self.cookies.accepts_link(
            &auth.cookie,
            source,
            auth.src_relay,
            auth.dst_relay,
            unix_secs,
        )
    }

    /// Verifies an AUTH message.
    ///
    /// The checks run in the order the protocol fixes, so that a message that
    /// fails a cheap check never costs a signature verification: cookie, ticket
    /// signature, ticket shape and audience, ticket node, ticket expiry, node signature.
    pub fn verify(
        &self,
        source: EndpointAddr,
        auth: &Auth,
        unix_secs: u64,
    ) -> Result<Grant, AuthErrCode> {
        if !self
            .cookies
            .accepts(&auth.cookie, source, auth.node, unix_secs)
        {
            return Err(AuthErrCode::BadCookie);
        }

        // Any of the trusted keys may have signed this ticket: during a server
        // key rotation the current and the announced next key are both valid.
        let ticket_input = relay_ticket_signing_input(&auth.ticket_payload);
        let verified = self.server_keys().into_iter().any(|key| {
            UnparsedPublicKey::new(&signature::ED25519, key.as_bytes())
                .verify(&ticket_input, &auth.ticket_sig)
                .is_ok()
        });
        if !verified {
            return Err(AuthErrCode::TicketInvalid);
        }

        let ticket = auth
            .decode_ticket_payload()
            .map_err(|_| AuthErrCode::TicketInvalid)?;
        let audience_matches = match (&ticket.aud, &self.pool) {
            (None, None) => true,
            (Some(pools), Some(pool)) => pools.contains(pool),
            _ => false,
        };
        if !audience_matches {
            return Err(AuthErrCode::TicketInvalid);
        }
        if ticket.node != auth.node {
            return Err(AuthErrCode::NodeMismatch);
        }
        if ticket.exp <= unix_secs {
            return Err(AuthErrCode::TicketExpired);
        }

        let signing_input = auth_signing_input(&auth.cookie, self.relay_key, auth.nonce);
        let node_key = UnparsedPublicKey::new(&signature::ED25519, auth.node.as_bytes());
        if node_key.verify(&signing_input, &auth.node_sig).is_err() {
            return Err(AuthErrCode::NodeSigInvalid);
        }

        Ok(Grant {
            node: ticket.node,
            net: ticket.net,
            exp: ticket.exp,
            mh: ticket.mh.unwrap_or(false),
            cp: ticket.cp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::RelayTicketPayload;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::Ipv4Addr;

    const SERVER_SEED: [u8; 32] = [0x51; 32];
    const RELAY_SEED: [u8; 32] = [0x52; 32];
    const NOW: u64 = 1_760_000_000;

    fn source() -> EndpointAddr {
        EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 7), 40000)
    }

    fn other_source() -> EndpointAddr {
        EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 8), 40000)
    }

    fn network() -> NetworkId {
        NetworkId::from_bytes([0x31; 16])
    }

    fn keypair(seed: &[u8; 32]) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(seed).expect("key pair")
    }

    fn node_id(keypair: &Ed25519KeyPair) -> NodeId {
        NodeId::from_bytes(keypair.public_key().as_ref().try_into().expect("32 bytes"))
    }

    struct Fixture {
        authenticator: Authenticator,
        server: Ed25519KeyPair,
        node_key: Ed25519KeyPair,
        node: NodeId,
        relay: NodeId,
    }

    fn fixture() -> Fixture {
        let server = keypair(&SERVER_SEED);
        let relay = keypair(&RELAY_SEED);
        let node_key = keypair(&[0x61; 32]);
        let node = node_id(&node_key);
        let relay = node_id(&relay);
        let authenticator =
            Authenticator::new(vec![node_id(&server)], relay).expect("authenticator");
        Fixture {
            authenticator,
            server,
            node_key,
            node,
            relay,
        }
    }

    fn ticket_payload(node: NodeId, net: NetworkId, exp: u64) -> Vec<u8> {
        serde_json::to_vec(&RelayTicketPayload::new(node, net, exp)).expect("payload")
    }

    fn sign_ticket(server: &Ed25519KeyPair, payload: &[u8]) -> [u8; 64] {
        let signature = server.sign(&relay_ticket_signing_input(payload));
        let mut out = [0u8; 64];
        out.copy_from_slice(signature.as_ref());
        out
    }

    fn signed_auth(fixture: &Fixture, source: EndpointAddr, exp: u64) -> Auth {
        let cookie = fixture
            .authenticator
            .challenge(
                source,
                Hello {
                    nonce: [0x55; 16],
                    node: fixture.node,
                },
                NOW,
            )
            .cookie;
        let payload = ticket_payload(fixture.node, network(), exp);
        let ticket_sig = sign_ticket(&fixture.server, &payload);
        let node_signature =
            fixture
                .node_key
                .sign(&auth_signing_input(&cookie, fixture.relay, [0x66; 16]));
        let mut node_sig = [0u8; 64];
        node_sig.copy_from_slice(node_signature.as_ref());
        Auth {
            nonce: [0x66; 16],
            node: fixture.node,
            cookie,
            ticket_payload: payload,
            ticket_sig,
            node_sig,
        }
    }

    #[test]
    fn a_ticket_signed_over_the_payload_alone_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        let signature = fixture.server.sign(&auth.ticket_payload);
        auth.ticket_sig.copy_from_slice(signature.as_ref());
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }

    #[test]
    fn a_well_formed_auth_is_accepted() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW + 3600);
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Ok(Grant {
                node: fixture.node,
                net: network(),
                exp: NOW + 3600,
                mh: false,
                cp: None,
            })
        );
    }

    #[test]
    fn the_ticket_and_relay_pool_must_match() {
        let audiences: [Option<Vec<&str>>; 4] = [
            None,
            Some(vec!["shared"]),
            Some(vec!["pro", "shared"]),
            Some(vec!["dedicated"]),
        ];
        for (pool, accepted) in [
            (None, [true, false, false, false]),
            (Some("shared"), [false, true, true, false]),
            (Some("pro"), [false, false, true, false]),
        ] {
            let mut fixture = fixture();
            fixture.authenticator = Authenticator::with_pool(
                vec![node_id(&fixture.server)],
                fixture.relay,
                pool.map(str::to_owned),
            )
            .unwrap();
            for (audience, accept) in audiences.iter().zip(accepted) {
                let mut auth = signed_auth(&fixture, source(), NOW + 3600);
                let mut ticket = auth.decode_ticket_payload().unwrap();
                ticket.aud = audience
                    .as_ref()
                    .map(|pools| pools.iter().map(|pool| (*pool).into()).collect());
                ticket.mh = Some(true);
                ticket.cp = Some(0);
                auth.ticket_payload = serde_json::to_vec(&ticket).unwrap();
                auth.ticket_sig = sign_ticket(&fixture.server, &auth.ticket_payload);
                let result = fixture.authenticator.verify(source(), &auth, NOW);
                if accept {
                    let grant = result.unwrap();
                    assert!(grant.mh);
                    assert_eq!(grant.cp, Some(0));
                } else {
                    assert_eq!(result, Err(AuthErrCode::TicketInvalid));
                }
            }
        }
        let fixture = fixture();
        assert!(Authenticator::with_pool(
            vec![node_id(&fixture.server)],
            fixture.relay,
            Some("Invalid_Pool".into())
        )
        .is_err());
    }

    #[test]
    fn a_cookie_for_another_address_is_refused() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW + 3600);
        assert_eq!(
            fixture.authenticator.verify(other_source(), &auth, NOW),
            Err(AuthErrCode::BadCookie)
        );
    }

    #[test]
    fn a_cookie_from_another_relay_is_refused() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW + 3600);
        // A different relay has a different cookie secret.
        let other = Authenticator::new(
            fixture.authenticator.server_keys(),
            NodeId::from_bytes([0x77; 32]),
        )
        .expect("authenticator");
        assert_eq!(
            other.verify(source(), &auth, NOW),
            Err(AuthErrCode::BadCookie)
        );
    }

    #[test]
    fn a_ticket_signed_by_another_key_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        let impostor = keypair(&[0x62; 32]);
        auth.ticket_sig = sign_ticket(&impostor, &auth.ticket_payload);
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }

    #[test]
    fn a_tampered_ticket_payload_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        auth.ticket_payload = ticket_payload(fixture.node, network(), NOW + 7200);
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }

    #[test]
    fn an_expired_ticket_is_refused() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW);
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketExpired)
        );
    }

    #[test]
    fn a_ticket_for_another_node_is_refused() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW + 3600);
        let other_node = node_id(&keypair(&[0x63; 32]));
        let payload = ticket_payload(other_node, network(), NOW + 3600);
        let mut forged = auth.clone();
        forged.ticket_payload = payload;
        forged.ticket_sig = sign_ticket(&fixture.server, &forged.ticket_payload);
        assert_eq!(
            fixture.authenticator.verify(source(), &forged, NOW),
            Err(AuthErrCode::NodeMismatch)
        );
    }

    #[test]
    fn a_node_signature_over_another_relay_key_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        // Signed for a different relay: a captured AUTH must not be reusable
        // against another relay.
        let other_relay = NodeId::from_bytes([0x78; 32]);
        let other_signature =
            fixture
                .node_key
                .sign(&auth_signing_input(&auth.cookie, other_relay, auth.nonce));
        auth.node_sig.copy_from_slice(other_signature.as_ref());
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::NodeSigInvalid)
        );
    }

    #[test]
    fn a_node_signature_by_another_key_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        let impostor = keypair(&[0x64; 32]);
        let signature = impostor.sign(&auth_signing_input(&auth.cookie, fixture.relay, auth.nonce));
        auth.node_sig.copy_from_slice(signature.as_ref());
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::NodeSigInvalid)
        );
    }

    #[test]
    fn a_malformed_ticket_object_is_refused() {
        let fixture = fixture();
        let mut auth = signed_auth(&fixture, source(), NOW + 3600);
        // Signed correctly, but not the documented object.
        auth.ticket_payload = br#"{"node":"00"}"#.to_vec();
        auth.ticket_sig = sign_ticket(&fixture.server, &auth.ticket_payload);
        assert_eq!(
            fixture.authenticator.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }

    #[test]
    fn the_challenge_cookie_can_be_replayed_only_from_the_same_address() {
        let fixture = fixture();
        let auth = signed_auth(&fixture, source(), NOW + 3600);
        assert!(fixture.authenticator.verify(source(), &auth, NOW).is_ok());
        assert_eq!(
            fixture
                .authenticator
                .verify(other_source(), &auth, NOW)
                .unwrap_err(),
            AuthErrCode::BadCookie
        );
    }

    #[test]
    fn a_shared_relay_and_server_key_is_refused() {
        let key = NodeId::from_bytes([0x55; 32]);
        assert!(Authenticator::new(vec![key], key).is_err());
    }
}
