//! Verification of the `AUTH` message for both platform relays (`relay-ticket/1`)
//! and daemon-hosted peer relays (`peer-relay-ticket/1`).

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::valid_relay_pool_name;
use latchet_proto::relay::{
    auth_signing_input, Auth, AuthErrCode, Challenge, Hello, LinkAuth, LinkChallenge, LinkHello,
};
use latchet_proto::sign::{peer_relay_ticket_signing_input, relay_ticket_signing_input};
use ring::signature::{self, UnparsedPublicKey};

use crate::config::check_server_keys;
use crate::cookie::{CookieSecret, CookieSource};
use crate::error::CoreError;

/// Which ticket domain and scope checks an [`Authenticator`] enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketMode {
    /// Dedicated platform relay accepting `relay-ticket/1` tickets for an optional pool.
    Platform {
        /// Optional relay pool name required in `ticket.aud`.
        pool: Option<String>,
    },
    /// Daemon-hosted peer relay accepting only `peer-relay-ticket/1` tickets
    /// scoped to `(local_net, local_node)`.
    PeerRelay {
        /// The host daemon's own network ID.
        local_net: NetworkId,
        /// The host daemon's own node ID.
        local_node: NodeId,
    },
}

/// What a successful `AUTH` proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The authenticated client node.
    pub node: NodeId,
    /// The network the ticket was issued for.
    pub net: NetworkId,
    /// Ticket expiry in UNIX seconds; the session must not outlive it.
    pub exp: u64,
    /// Whether this node can use platform multihop (always `false` on peer relays).
    pub mh: bool,
    /// Multihop constraint profile, when supplied (always `None` on peer relays).
    pub cp: Option<u8>,
    /// The other networks this node is shared into (always empty on peer relays).
    pub xn: Vec<NetworkId>,
}

/// The server keys, ticket mode, and cookie secret a relay authenticates with.
pub struct Authenticator {
    server_keys: std::sync::RwLock<Vec<NodeId>>,
    relay_key: NodeId,
    cookies: CookieSecret,
    mode: TicketMode,
}

impl Authenticator {
    /// Builds a platform-relay authenticator with no pool restriction.
    pub fn new(server_keys: Vec<NodeId>, relay_key: NodeId) -> Result<Self, CoreError> {
        Self::with_pool(server_keys, relay_key, None)
    }

    /// Builds a platform-relay authenticator with an optional pool restriction.
    pub fn with_pool(
        server_keys: Vec<NodeId>,
        relay_key: NodeId,
        pool: Option<String>,
    ) -> Result<Self, CoreError> {
        check_server_keys(&server_keys, relay_key)?;
        if pool
            .as_deref()
            .is_some_and(|pool| !valid_relay_pool_name(pool))
        {
            return Err(CoreError::Config(
                "relay pool must be 1 to 32 lowercase letters, digits or hyphens",
            ));
        }
        Ok(Self {
            server_keys: std::sync::RwLock::new(server_keys),
            relay_key,
            cookies: CookieSecret::generate()?,
            mode: TicketMode::Platform { pool },
        })
    }

    /// Builds a peer-relay authenticator accepting only `peer-relay-ticket/1`
    /// tickets bound to `(local_net, local_node)`.
    pub fn for_peer_relay(
        server_keys: Vec<NodeId>,
        local_net: NetworkId,
        local_node: NodeId,
    ) -> Result<Self, CoreError> {
        check_server_keys(&server_keys, local_node)?;
        Ok(Self {
            server_keys: std::sync::RwLock::new(server_keys),
            relay_key: local_node,
            cookies: CookieSecret::generate()?,
            mode: TicketMode::PeerRelay {
                local_net,
                local_node,
            },
        })
    }

    /// This relay's public key, which clients sign together with the cookie.
    pub fn relay_key(&self) -> NodeId {
        self.relay_key
    }

    /// Active ticket verification mode.
    pub fn mode(&self) -> &TicketMode {
        &self.mode
    }

    /// The server keys tickets are verified against right now.
    pub fn server_keys(&self) -> Vec<NodeId> {
        self.server_keys
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replaces the trusted server keys (for key rotation without restart).
    pub fn set_server_keys(&self, server_keys: Vec<NodeId>) -> Result<(), CoreError> {
        check_server_keys(&server_keys, self.relay_key)?;
        *self
            .server_keys
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = server_keys;
        Ok(())
    }

    /// The challenge answer to a direct UDP/TCP `HELLO`.
    pub fn challenge(&self, source: EndpointAddr, hello: Hello, unix_secs: u64) -> Challenge {
        self.challenge_for(CookieSource::Address(source), source, hello, unix_secs)
    }

    /// The challenge answer to a `HELLO` from either a direct address or a chained platform relay.
    pub fn challenge_for(
        &self,
        cookie_source: CookieSource,
        observed_addr: EndpointAddr,
        hello: Hello,
        unix_secs: u64,
    ) -> Challenge {
        Challenge {
            nonce: hello.nonce,
            cookie: self.cookies.issue_for(cookie_source, hello.node, unix_secs),
            observed_addr,
        }
    }

    /// True when the cookie in an `AUTH` message was issued for `source`.
    pub fn cookie_proven(&self, source: EndpointAddr, auth: &Auth, unix_secs: u64) -> bool {
        self.cookie_proven_for(CookieSource::Address(source), auth, unix_secs)
    }

    /// True when the cookie in an `AUTH` message was issued for `cookie_source`.
    pub fn cookie_proven_for(
        &self,
        cookie_source: CookieSource,
        auth: &Auth,
        unix_secs: u64,
    ) -> bool {
        self.cookies
            .accepts_for(&auth.cookie, cookie_source, auth.node, unix_secs)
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

    /// Verifies an `AUTH` message arriving directly from `source`.
    pub fn verify(
        &self,
        source: EndpointAddr,
        auth: &Auth,
        unix_secs: u64,
    ) -> Result<Grant, AuthErrCode> {
        self.verify_for(CookieSource::Address(source), auth, unix_secs)
    }

    /// Verifies an `AUTH` message arriving from `cookie_source`.
    pub fn verify_for(
        &self,
        cookie_source: CookieSource,
        auth: &Auth,
        unix_secs: u64,
    ) -> Result<Grant, AuthErrCode> {
        if !self.cookie_proven_for(cookie_source, auth, unix_secs) {
            return Err(AuthErrCode::BadCookie);
        }
        self.verify_after_cookie(auth, unix_secs)
    }

    /// Verifies ticket signature, claims, expiry, and node signature after the
    /// caller has already verified the stateless cookie and checked pre-auth limits.
    pub fn verify_after_cookie(&self, auth: &Auth, unix_secs: u64) -> Result<Grant, AuthErrCode> {
        let grant = match &self.mode {
            TicketMode::Platform { pool } => {
                let ticket_input = relay_ticket_signing_input(&auth.ticket_payload);
                if !self.verify_server_sig(&ticket_input, &auth.ticket_sig) {
                    return Err(AuthErrCode::TicketInvalid);
                }
                let ticket = auth
                    .decode_ticket_payload()
                    .map_err(|_| AuthErrCode::TicketInvalid)?;
                let audience_matches = match (&ticket.aud, pool) {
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
                Grant {
                    node: ticket.node,
                    net: ticket.net,
                    exp: ticket.exp,
                    mh: ticket.mh.unwrap_or(false),
                    cp: ticket.cp,
                    xn: ticket.xn.unwrap_or_default(),
                }
            }
            TicketMode::PeerRelay {
                local_net,
                local_node,
            } => {
                let ticket_input = peer_relay_ticket_signing_input(&auth.ticket_payload);
                if !self.verify_server_sig(&ticket_input, &auth.ticket_sig) {
                    return Err(AuthErrCode::TicketInvalid);
                }
                let ticket = auth
                    .decode_peer_relay_ticket_payload()
                    .map_err(|_| AuthErrCode::TicketInvalid)?;
                if ticket.net != *local_net
                    || ticket.relay != *local_node
                    || ticket.node == *local_node
                {
                    return Err(AuthErrCode::TicketInvalid);
                }
                if ticket.node != auth.node {
                    return Err(AuthErrCode::NodeMismatch);
                }
                if ticket.exp <= unix_secs {
                    return Err(AuthErrCode::TicketExpired);
                }
                Grant {
                    node: ticket.node,
                    net: ticket.net,
                    exp: ticket.exp,
                    mh: false,
                    cp: None,
                    xn: Vec::new(),
                }
            }
        };

        let signing_input = auth_signing_input(&auth.cookie, self.relay_key, auth.nonce);
        let node_key = UnparsedPublicKey::new(&signature::ED25519, auth.node.as_bytes());
        if node_key.verify(&signing_input, &auth.node_sig).is_err() {
            return Err(AuthErrCode::NodeSigInvalid);
        }

        Ok(grant)
    }

    fn verify_server_sig(&self, input: &[u8], sig: &[u8; 64]) -> bool {
        self.server_keys().into_iter().any(|key| {
            UnparsedPublicKey::new(&signature::ED25519, key.as_bytes())
                .verify(input, sig)
                .is_ok()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::{PeerRelayTicketPayload, RelayTicketPayload};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::Ipv4Addr;

    const NOW: u64 = 1_760_000_000;

    fn source() -> EndpointAddr {
        EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 7), 40000)
    }

    fn network() -> NetworkId {
        NetworkId::from_bytes([0x31; 16])
    }

    fn keypair(seed: &[u8; 32]) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(seed).expect("key pair")
    }

    fn node_id(kp: &Ed25519KeyPair) -> NodeId {
        NodeId::from_bytes(kp.public_key().as_ref().try_into().expect("32 bytes"))
    }

    fn sign_bytes(kp: &Ed25519KeyPair, input: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(kp.sign(input).as_ref());
        out
    }

    #[test]
    fn platform_and_peer_relay_tickets_are_mutually_exclusive() {
        let server = keypair(&[0x51; 32]);
        let relay = keypair(&[0x52; 32]);
        let client = keypair(&[0x61; 32]);
        let relay_id = node_id(&relay);
        let client_id = node_id(&client);

        let plat_auth = Authenticator::new(vec![node_id(&server)], relay_id).unwrap();
        let peer_auth =
            Authenticator::for_peer_relay(vec![node_id(&server)], network(), relay_id).unwrap();

        let peer_payload = PeerRelayTicketPayload::new(client_id, network(), relay_id, NOW + 1800)
            .encode()
            .unwrap();
        let peer_sig = sign_bytes(&server, &peer_relay_ticket_signing_input(&peer_payload));

        let plat_payload = RelayTicketPayload::new(client_id, network(), NOW + 1800)
            .encode()
            .unwrap();
        let plat_sig = sign_bytes(&server, &relay_ticket_signing_input(&plat_payload));

        let cookie_peer = peer_auth
            .challenge(
                source(),
                Hello {
                    nonce: [1; 16],
                    node: client_id,
                },
                NOW,
            )
            .cookie;
        let auth_with_peer_ticket = Auth {
            nonce: [2; 16],
            node: client_id,
            cookie: cookie_peer,
            ticket_payload: peer_payload.clone(),
            ticket_sig: peer_sig,
            node_sig: sign_bytes(
                &client,
                &auth_signing_input(&cookie_peer, relay_id, [2; 16]),
            ),
        };
        assert_eq!(
            peer_auth.verify(source(), &auth_with_peer_ticket, NOW),
            Ok(Grant {
                node: client_id,
                net: network(),
                exp: NOW + 1800,
                mh: false,
                cp: None,
                xn: Vec::new(),
            })
        );

        // Platform ticket rejected by peer relay.
        let auth_plat_on_peer = Auth {
            nonce: [3; 16],
            node: client_id,
            cookie: cookie_peer,
            ticket_payload: plat_payload,
            ticket_sig: plat_sig,
            node_sig: sign_bytes(
                &client,
                &auth_signing_input(&cookie_peer, relay_id, [3; 16]),
            ),
        };
        assert_eq!(
            peer_auth.verify(source(), &auth_plat_on_peer, NOW),
            Err(AuthErrCode::TicketInvalid)
        );

        // Peer-relay ticket rejected by platform relay.
        let cookie_plat = plat_auth
            .challenge(
                source(),
                Hello {
                    nonce: [4; 16],
                    node: client_id,
                },
                NOW,
            )
            .cookie;
        let auth_peer_on_plat = Auth {
            nonce: [5; 16],
            node: client_id,
            cookie: cookie_plat,
            ticket_payload: peer_payload,
            ticket_sig: peer_sig,
            node_sig: sign_bytes(
                &client,
                &auth_signing_input(&cookie_plat, relay_id, [5; 16]),
            ),
        };
        assert_eq!(
            plat_auth.verify(source(), &auth_peer_on_plat, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }

    #[test]
    fn peer_relay_rejects_wrong_network_and_wrong_relay_scope() {
        let server = keypair(&[0x51; 32]);
        let relay = keypair(&[0x52; 32]);
        let other_relay = keypair(&[0x53; 32]);
        let client = keypair(&[0x61; 32]);
        let relay_id = node_id(&relay);
        let client_id = node_id(&client);

        let peer_auth =
            Authenticator::for_peer_relay(vec![node_id(&server)], network(), relay_id).unwrap();
        let cookie = peer_auth
            .challenge(
                source(),
                Hello {
                    nonce: [1; 16],
                    node: client_id,
                },
                NOW,
            )
            .cookie;

        // Wrong network.
        let wrong_net = PeerRelayTicketPayload::new(
            client_id,
            NetworkId::from_bytes([0x99; 16]),
            relay_id,
            NOW + 1800,
        )
        .encode()
        .unwrap();
        let auth = Auth {
            nonce: [2; 16],
            node: client_id,
            cookie,
            ticket_sig: sign_bytes(&server, &peer_relay_ticket_signing_input(&wrong_net)),
            ticket_payload: wrong_net,
            node_sig: sign_bytes(&client, &auth_signing_input(&cookie, relay_id, [2; 16])),
        };
        assert_eq!(
            peer_auth.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );

        // Wrong relay.
        let wrong_relay =
            PeerRelayTicketPayload::new(client_id, network(), node_id(&other_relay), NOW + 1800)
                .encode()
                .unwrap();
        let auth = Auth {
            nonce: [3; 16],
            node: client_id,
            cookie,
            ticket_sig: sign_bytes(&server, &peer_relay_ticket_signing_input(&wrong_relay)),
            ticket_payload: wrong_relay,
            node_sig: sign_bytes(&client, &auth_signing_input(&cookie, relay_id, [3; 16])),
        };
        assert_eq!(
            peer_auth.verify(source(), &auth, NOW),
            Err(AuthErrCode::TicketInvalid)
        );
    }
}
