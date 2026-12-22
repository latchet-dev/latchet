//! Shared `HELLO`/`AUTH`/`SEND`/`KEEPALIVE` forwarding engine, in-place
//! `SEND -> RECV` header rewriting, loop prevention, and aggregate statistics.

use std::net::{IpAddr, SocketAddr};

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{
    auth_ok_signing_input, AuthErr, AuthErrCode, AuthOk, Hello, KeepaliveAck, Nonce, PeerGone,
    RelayMessage, Send as RelaySend, NONCE_LEN, RELAY_AUTH, RELAY_HELLO, RELAY_KEEPALIVE,
    RELAY_RECV, RELAY_SEND,
};
use ring::signature::Ed25519KeyPair;
use tracing::debug;

use crate::auth::{Authenticator, Grant};
use crate::config::{ForwardLimits, SESSION_EXPIRY_SECS};
use crate::cookie::CookieSource;
use crate::error::CoreError;
use crate::limit::{NetworkTable, PreAuthLimiter, PreAuthSourceKey, TotalByteLimiter};
use crate::session::{Inserted, Session, SessionTable, SourceKey};

/// Normalizes IPv4-mapped IPv6 addresses to IPv4 so session and cookie lookups
/// match the peer's true address family.
pub fn canonical_sockaddr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Aggregate counters exported by a peer-relay host (zero client identity or IP metadata).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ForwardStats {
    /// Currently active authenticated hosted sessions.
    pub active_sessions: usize,
    /// Configured maximum concurrent sessions.
    pub max_sessions: usize,
    /// Total forwarded payload bytes received.
    pub forwarded_bytes_in: u64,
    /// Total forwarded payload bytes transmitted.
    pub forwarded_bytes_out: u64,
    /// Total forwarded payload packets.
    pub forwarded_packets: u64,
    /// Total packets dropped due to rate limits.
    pub dropped_rate_limit: u64,
}

/// What the caller should emit after feeding one message into [`ForwardEngine`].
#[derive(Debug)]
pub enum EngineAction {
    /// Drop / nothing to send.
    Nothing,
    /// Reply directly to the sender on the same transport.
    Reply(Vec<u8>),
    /// The input buffer has been rewritten in place to `0x27 RECV(src, payload)`
    /// across `buffer[start..end]`; deliver it to `dst_key`.
    ForwardSlice {
        /// Destination session transport key.
        dst_key: SourceKey,
        /// Start byte offset in the input buffer (`NONCE_LEN`).
        start: usize,
        /// End byte offset in the input buffer.
        end: usize,
        /// Network ID of the forwarded packet.
        net: NetworkId,
        /// Inner payload length in bytes.
        payload_len: u64,
    },
}

/// Outcome of handling one inbound relay message, including any evicted sessions
/// whose transport queues the caller may need to close.
#[derive(Debug)]
pub struct EngineOutcome<O> {
    /// Transport action to perform.
    pub action: EngineAction,
    /// Sessions displaced or expired during handling.
    pub evicted: [Option<Box<Session<O>>>; 3],
}

impl<O> EngineOutcome<O> {
    fn nothing() -> Self {
        Self {
            action: EngineAction::Nothing,
            evicted: [None, None, None],
        }
    }
}

/// Synchronous, zero-allocation-hot-path relay forwarding engine.
pub struct ForwardEngine<O> {
    auth: Authenticator,
    signer: Ed25519KeyPair,
    limits: ForwardLimits,
    expiry_ms: u64,
    forbid_chained_to_chained: bool,
    sessions: SessionTable<O>,
    preauth: PreAuthLimiter,
    networks: NetworkTable,
    total: TotalByteLimiter,
    forwarded_bytes_in: u64,
    forwarded_bytes_out: u64,
    forwarded_packets: u64,
    dropped_rate_limit: u64,
}

impl<O> ForwardEngine<O> {
    /// Creates a peer-relay forwarding engine using `peer-relay-ticket/1`,
    /// host-protection limits, and chained-to-chained hairpin prevention.
    pub fn new_peer_relay(
        server_keys: Vec<NodeId>,
        local_net: NetworkId,
        local_node: NodeId,
        signing_seed: &[u8; 32],
        limits: ForwardLimits,
    ) -> Result<Self, CoreError> {
        limits.validate()?;
        if limits.max_sessions > 256 {
            return Err(CoreError::Config(
                "peer relays support at most 256 sessions",
            ));
        }
        let auth = Authenticator::for_peer_relay(server_keys, local_net, local_node)?;
        let signer = Ed25519KeyPair::from_seed_unchecked(signing_seed)
            .map_err(|_| CoreError::Config("invalid peer-relay signing key"))?;
        Ok(Self {
            auth,
            signer,
            limits,
            expiry_ms: SESSION_EXPIRY_SECS * 1000,
            forbid_chained_to_chained: true,
            sessions: SessionTable::new(limits.max_sessions),
            preauth: PreAuthLimiter::new(limits),
            networks: NetworkTable::new(limits),
            total: TotalByteLimiter::new(limits),
            forwarded_bytes_in: 0,
            forwarded_bytes_out: 0,
            forwarded_packets: 0,
            dropped_rate_limit: 0,
        })
    }

    /// Replaces trusted server keys (e.g. during control-plane key rotation).
    pub fn set_server_keys(&self, server_keys: Vec<NodeId>) -> Result<(), CoreError> {
        self.auth.set_server_keys(server_keys)
    }

    /// Returns the configured forwarding limits.
    pub fn limits(&self) -> ForwardLimits {
        self.limits
    }

    /// Returns read-only aggregate forwarding statistics.
    pub fn stats(&self) -> ForwardStats {
        ForwardStats {
            active_sessions: self.sessions.len(),
            max_sessions: self.limits.max_sessions,
            forwarded_bytes_in: self.forwarded_bytes_in,
            forwarded_bytes_out: self.forwarded_bytes_out,
            forwarded_packets: self.forwarded_packets,
            dropped_rate_limit: self.dropped_rate_limit,
        }
    }

    /// Access to the active session table.
    pub fn sessions(&self) -> &SessionTable<O> {
        &self.sessions
    }

    /// Immediately clears all hosted sessions (e.g. on local opt-out or `host_allowed: false`).
    pub fn clear_sessions(&mut self) -> Vec<Session<O>> {
        self.sessions.clear()
    }

    /// Evicts a chained session when the underlying platform relay reports `PEER_GONE`.
    pub fn evict_platform_peer(&mut self, relay: NodeId, peer: NodeId) -> Option<Session<O>> {
        self.sessions
            .remove(&SourceKey::ViaPlatformRelay { relay, peer })
    }

    /// Runs periodic expiry for sessions, pre-auth source entries, and idle networks.
    pub fn expire(&mut self, now_ms: u64, unix_secs: u64) -> Vec<Session<O>> {
        let expired = self.sessions.expire(now_ms, self.expiry_ms, unix_secs);
        let live: Vec<NetworkId> = self.sessions.networks_in_use().copied().collect();
        self.networks.prune(&live, now_ms);
        self.preauth.expire(now_ms);
        expired
    }

    /// Builds a stateless `CHALLENGE` datagram for a control-coordinated NAT punch
    /// (`peer_relay_punch` kind `"punch"`) without storing any per-client state.
    pub fn punch_challenge(
        &self,
        target: EndpointAddr,
        node: NodeId,
        nonce: Nonce,
        unix_secs: u64,
    ) -> Option<Vec<u8>> {
        let challenge = self
            .auth
            .challenge(target, Hello { nonce, node }, unix_secs);
        RelayMessage::Challenge(challenge).encode().ok()
    }

    /// Records a successfully delivered forwarded payload in aggregate counters.
    pub fn record_tx(&mut self, net: NetworkId, now_ms: u64, payload_len: u64) {
        self.forwarded_packets = self.forwarded_packets.saturating_add(1);
        self.networks.record_tx(net, now_ms, payload_len);
        self.forwarded_bytes_out = self.forwarded_bytes_out.saturating_add(payload_len);
    }

    /// Processes one inbound node-to-relay message (`0x20`, `0x23`, `0x26`, `0x29`).
    ///
    /// On a forwarded `SEND`, `buffer` is rewritten in place to `0x27 RECV` at
    /// `buffer[NONCE_LEN..]` with zero heap allocation.
    pub fn handle_in_place(
        &mut self,
        key: SourceKey,
        buffer: &mut [u8],
        now_ms: u64,
        unix_secs: u64,
        make_outbound: impl FnOnce() -> O,
    ) -> EngineOutcome<O> {
        let key = match key {
            SourceKey::Udp(addr) => SourceKey::Udp(canonical_sockaddr(addr)),
            other => other,
        };
        let Some(&type_byte) = buffer.first() else {
            return EngineOutcome::nothing();
        };
        if !matches!(
            type_byte,
            RELAY_HELLO | RELAY_AUTH | RELAY_SEND | RELAY_KEEPALIVE
        ) {
            return EngineOutcome::nothing();
        }
        let Some((cookie_source, observed, preauth_key, chained_peer)) = source_context(key) else {
            return EngineOutcome::nothing();
        };

        let mut outcome = EngineOutcome::nothing();
        if let Some(expired) = self
            .sessions
            .remove_expired(&key, now_ms, self.expiry_ms, unix_secs)
        {
            outcome.evicted[2] = Some(Box::new(expired));
        }

        if self.sessions.get(&key).is_some() {
            let (action, [ev0, ev1]) = self.handle_session_message(
                key,
                cookie_source,
                observed,
                preauth_key,
                chained_peer,
                buffer,
                now_ms,
                unix_secs,
                make_outbound,
            );
            outcome.action = action;
            outcome.evicted[0] = ev0;
            outcome.evicted[1] = ev1;
            return outcome;
        }

        // Pre-authentication path: only charge the coarse unproven bucket before cookie verification.
        if !self.preauth.allow_unproven(now_ms) {
            self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
            debug!(?key, type_byte, "relay preauth: unproven datagram limit");
            return outcome;
        }

        match type_byte {
            RELAY_HELLO => {
                let Ok(RelayMessage::Hello(hello)) = RelayMessage::decode(buffer) else {
                    return outcome;
                };
                if chained_peer.is_some_and(|peer| hello.node != peer) {
                    return outcome;
                }
                let challenge = self
                    .auth
                    .challenge_for(cookie_source, observed, hello, unix_secs);
                outcome.action = encode_reply(RelayMessage::Challenge(challenge));
                outcome
            }
            RELAY_AUTH => {
                let Ok(RelayMessage::Auth(auth)) = RelayMessage::decode(buffer) else {
                    return outcome;
                };
                if chained_peer.is_some_and(|peer| auth.node != peer) {
                    return outcome;
                }
                if !self.auth.cookie_proven_for(cookie_source, &auth, unix_secs) {
                    outcome.action = auth_error(auth.nonce, AuthErrCode::BadCookie);
                    return outcome;
                }
                let Some(entry) = self.preauth.entry(preauth_key, now_ms) else {
                    self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                    return outcome;
                };
                if !entry.take_datagram(now_ms) || !entry.auth_allowed(now_ms) {
                    self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                    return outcome;
                }
                match self.auth.verify_after_cookie(&auth, unix_secs) {
                    Ok(grant) => {
                        let (action, [ev0, ev1]) = self.insert_session(
                            key,
                            grant,
                            auth.nonce,
                            observed,
                            now_ms,
                            make_outbound(),
                        );
                        outcome.action = action;
                        outcome.evicted[0] = ev0;
                        outcome.evicted[1] = ev1;
                        outcome
                    }
                    Err(code) => {
                        if code != AuthErrCode::BadCookie {
                            entry.record_auth_failure(now_ms);
                        }
                        outcome.action = auth_error(auth.nonce, code);
                        outcome
                    }
                }
            }
            _ => outcome,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_session_message(
        &mut self,
        key: SourceKey,
        cookie_source: CookieSource,
        observed: EndpointAddr,
        preauth_key: PreAuthSourceKey,
        chained_peer: Option<NodeId>,
        buffer: &mut [u8],
        now_ms: u64,
        unix_secs: u64,
        make_outbound: impl FnOnce() -> O,
    ) -> (EngineAction, [Option<Box<Session<O>>>; 2]) {
        let type_byte = buffer[0];
        {
            let Some(session) = self.sessions.get_mut(&key) else {
                return (EngineAction::Nothing, [None, None]);
            };
            session.touch(now_ms);
            if !session.rates_mut().allow_packet(now_ms, 0) {
                self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                return (EngineAction::Nothing, [None, None]);
            }
        }
        match type_byte {
            RELAY_SEND => self.handle_send(key, buffer, now_ms, unix_secs),
            RELAY_KEEPALIVE => {
                let Ok(RelayMessage::Keepalive(nonce)) = RelayMessage::decode(buffer) else {
                    return (EngineAction::Nothing, [None, None]);
                };
                (
                    encode_reply(RelayMessage::KeepaliveAck(KeepaliveAck {
                        nonce,
                        observed_addr: observed,
                    })),
                    [None, None],
                )
            }
            RELAY_HELLO => {
                let Ok(RelayMessage::Hello(hello)) = RelayMessage::decode(buffer) else {
                    return (EngineAction::Nothing, [None, None]);
                };
                if chained_peer.is_some_and(|peer| hello.node != peer) {
                    return (EngineAction::Nothing, [None, None]);
                }
                (
                    encode_reply(RelayMessage::Challenge(self.auth.challenge_for(
                        cookie_source,
                        observed,
                        hello,
                        unix_secs,
                    ))),
                    [None, None],
                )
            }
            RELAY_AUTH => {
                let Ok(RelayMessage::Auth(auth)) = RelayMessage::decode(buffer) else {
                    return (EngineAction::Nothing, [None, None]);
                };
                if chained_peer.is_some_and(|peer| auth.node != peer) {
                    return (EngineAction::Nothing, [None, None]);
                }
                if !self.auth.cookie_proven_for(cookie_source, &auth, unix_secs) {
                    return (auth_error(auth.nonce, AuthErrCode::BadCookie), [None, None]);
                }
                let Some(entry) = self.preauth.entry(preauth_key, now_ms) else {
                    self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                    return (EngineAction::Nothing, [None, None]);
                };
                if !entry.auth_allowed(now_ms)
                    || !self
                        .sessions
                        .get_mut(&key)
                        .is_some_and(|session| session.rates_mut().allow_auth(now_ms))
                {
                    self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                    return (EngineAction::Nothing, [None, None]);
                }
                match self.auth.verify_after_cookie(&auth, unix_secs) {
                    Ok(grant) => self.insert_session(
                        key,
                        grant,
                        auth.nonce,
                        observed,
                        now_ms,
                        make_outbound(),
                    ),
                    Err(code) => {
                        if code != AuthErrCode::BadCookie {
                            entry.record_auth_failure(now_ms);
                        }
                        (auth_error(auth.nonce, code), [None, None])
                    }
                }
            }
            _ => (EngineAction::Nothing, [None, None]),
        }
    }

    fn handle_send(
        &mut self,
        key: SourceKey,
        buffer: &mut [u8],
        now_ms: u64,
        unix_secs: u64,
    ) -> (EngineAction, [Option<Box<Session<O>>>; 2]) {
        let len = buffer.len();
        let Ok((nonce, dst, payload)) = RelaySend::decode_parts(buffer) else {
            return (EngineAction::Nothing, [None, None]);
        };
        if payload.len() > self.limits.max_payload {
            return (EngineAction::Nothing, [None, None]);
        }
        let payload_len = payload.len() as u64;
        let (node, net) = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return (EngineAction::Nothing, [None, None]);
            };
            if !session.rates_mut().allow_bytes(now_ms, payload_len) {
                self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
                return (EngineAction::Nothing, [None, None]);
            }
            (session.node(), session.net())
        };
        if !self.total.allow(now_ms, payload_len)
            || !self.networks.allow_bytes(net, now_ms, payload_len)
        {
            self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
            return (EngineAction::Nothing, [None, None]);
        }
        let Some(dst_key) = self.sessions.key_of(net, dst) else {
            return (self.peer_gone(key, dst, nonce, now_ms), [None, None]);
        };
        if dst == node {
            return (self.peer_gone(key, dst, nonce, now_ms), [None, None]);
        }
        if self.forbid_chained_to_chained
            && matches!(key, SourceKey::ViaPlatformRelay { .. })
            && matches!(dst_key, SourceKey::ViaPlatformRelay { .. })
        {
            // Never hairpin P -> R -> P; at least one leg must be direct UDP.
            return (self.peer_gone(key, dst, nonce, now_ms), [None, None]);
        }
        let mut expired_dst = None;
        if self
            .sessions
            .get(&dst_key)
            .is_some_and(|session| session.is_expired(now_ms, self.expiry_ms, unix_secs))
        {
            expired_dst = self.sessions.remove(&dst_key).map(Box::new);
            return (self.peer_gone(key, dst, nonce, now_ms), [expired_dst, None]);
        }
        if self.sessions.get(&dst_key).is_none() {
            return (self.peer_gone(key, dst, nonce, now_ms), [None, None]);
        }

        // Rewrite SEND header into RECV header in place without copying the payload.
        let frame = &mut buffer[NONCE_LEN..];
        frame[0] = RELAY_RECV;
        frame[1..33].copy_from_slice(node.as_bytes());
        self.networks.record_rx(net, now_ms, payload_len);
        self.forwarded_bytes_in = self.forwarded_bytes_in.saturating_add(payload_len);
        (
            EngineAction::ForwardSlice {
                dst_key,
                start: NONCE_LEN,
                end: len,
                net,
                payload_len,
            },
            [expired_dst, None],
        )
    }

    fn insert_session(
        &mut self,
        key: SourceKey,
        grant: Grant,
        nonce: Nonce,
        observed: EndpointAddr,
        now_ms: u64,
        outbound: O,
    ) -> (EngineAction, [Option<Box<Session<O>>>; 2]) {
        if let Some(existing) = self.sessions.get_mut(&key) {
            if existing.identity() == (grant.net, grant.node) {
                if grant.exp >= existing.expires_at() {
                    existing.set_multihop(grant.mh, grant.cp);
                }
                existing.refresh(now_ms, grant.exp);
                return (self.auth_ok(grant.node, nonce, observed), [None, None]);
            }
        }
        let live_in_net = self.sessions.count_in_net(grant.net)
            - usize::from(
                self.sessions.key_of(grant.net, grant.node).is_some()
                    || self
                        .sessions
                        .get(&key)
                        .is_some_and(|session| session.net() == grant.net),
            );
        if !self.networks.allow_session(grant.net, live_in_net, now_ms) {
            return (auth_error(nonce, AuthErrCode::RateLimited), [None, None]);
        }
        let mut session = Session::new(
            grant.node,
            grant.net,
            now_ms,
            grant.exp,
            outbound,
            &self.limits,
        );
        session.set_multihop(grant.mh, grant.cp);
        match self.sessions.insert(key, session) {
            Inserted::Full => (auth_error(nonce, AuthErrCode::RateLimited), [None, None]),
            Inserted::Ok(removed) => (self.auth_ok(grant.node, nonce, observed), removed),
        }
    }

    fn auth_ok(&self, node: NodeId, nonce: Nonce, observed_addr: EndpointAddr) -> EngineAction {
        let keepalive_secs = self.limits.keepalive_secs;
        let input = auth_ok_signing_input(
            nonce,
            node,
            self.auth.relay_key(),
            observed_addr,
            keepalive_secs,
        );
        let mut signature = [0u8; 64];
        signature.copy_from_slice(self.signer.sign(&input).as_ref());
        encode_reply(RelayMessage::AuthOk(AuthOk {
            nonce,
            keepalive_secs,
            observed_addr,
            signature,
        }))
    }

    fn peer_gone(
        &mut self,
        key: SourceKey,
        dst: NodeId,
        nonce: Nonce,
        now_ms: u64,
    ) -> EngineAction {
        let Some(session) = self.sessions.get_mut(&key) else {
            return EngineAction::Nothing;
        };
        if !session.rates_mut().allow_peer_gone(dst, now_ms) {
            return EngineAction::Nothing;
        }
        encode_reply(RelayMessage::PeerGone(PeerGone { nonce, dst }))
    }
}

fn source_context(
    key: SourceKey,
) -> Option<(CookieSource, EndpointAddr, PreAuthSourceKey, Option<NodeId>)> {
    match key {
        SourceKey::Udp(addr) | SourceKey::Tcp(addr) => {
            let canonical = canonical_sockaddr(addr);
            let observed = EndpointAddr::from_socket_addr(canonical)?;
            Some((
                CookieSource::Address(observed),
                observed,
                PreAuthSourceKey::from(canonical.ip()),
                None,
            ))
        }
        SourceKey::ViaPlatformRelay { relay, peer } => Some((
            CookieSource::Chained {
                platform_relay: relay,
                peer,
            },
            EndpointAddr::unspecified(),
            PreAuthSourceKey::PlatformPeer(peer),
            Some(peer),
        )),
    }
}

fn encode_reply(message: RelayMessage) -> EngineAction {
    match message.encode() {
        Ok(bytes) => EngineAction::Reply(bytes),
        Err(_) => EngineAction::Nothing,
    }
}

fn auth_error(nonce: Nonce, code: AuthErrCode) -> EngineAction {
    encode_reply(RelayMessage::AuthErr(AuthErr { nonce, code }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::PeerRelayTicketPayload;
    use latchet_proto::relay::Auth;
    use latchet_proto::sign::peer_relay_ticket_signing_input;
    use ring::signature::KeyPair;
    use std::net::Ipv4Addr;

    const NOW: u64 = 1_760_000_000;

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn nid(kp: &Ed25519KeyPair) -> NodeId {
        NodeId::from_bytes(kp.public_key().as_ref().try_into().unwrap())
    }

    fn sign(kp: &Ed25519KeyPair, input: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(kp.sign(input).as_ref());
        out
    }

    fn auth_client(
        engine: &mut ForwardEngine<()>,
        server: &Ed25519KeyPair,
        client: &Ed25519KeyPair,
        net: NetworkId,
        relay_id: NodeId,
        key: SourceKey,
    ) -> Vec<u8> {
        let mut hello = RelayMessage::Hello(Hello {
            nonce: [1; 16],
            node: nid(client),
        })
        .encode()
        .unwrap();
        let EngineAction::Reply(ch_bytes) = engine
            .handle_in_place(key, &mut hello, 10, NOW, || ())
            .action
        else {
            panic!("expected CHALLENGE");
        };
        let RelayMessage::Challenge(ch) = RelayMessage::decode(&ch_bytes).unwrap() else {
            panic!("expected Challenge");
        };
        if matches!(key, SourceKey::ViaPlatformRelay { .. }) {
            assert_eq!(ch.observed_addr, EndpointAddr::unspecified());
        }
        let payload = PeerRelayTicketPayload::new(nid(client), net, relay_id, NOW + 1800)
            .encode()
            .unwrap();
        let ticket_sig = sign(server, &peer_relay_ticket_signing_input(&payload));
        let node_sig = sign(
            client,
            &latchet_proto::relay::auth_signing_input(&ch.cookie, relay_id, [2; 16]),
        );
        let mut auth = RelayMessage::Auth(Auth {
            nonce: [2; 16],
            node: nid(client),
            cookie: ch.cookie,
            ticket_payload: payload,
            ticket_sig,
            node_sig,
        })
        .encode()
        .unwrap();
        let sent = auth.clone();
        let EngineAction::Reply(ok_bytes) = engine
            .handle_in_place(key, &mut auth, 20, NOW, || ())
            .action
        else {
            panic!("expected AUTH_OK");
        };
        assert!(matches!(
            RelayMessage::decode(&ok_bytes).unwrap(),
            RelayMessage::AuthOk(_)
        ));
        sent
    }

    #[test]
    fn a_session_may_only_re_authenticate_at_a_limited_rate() {
        let server = kp(0x51);
        let client = kp(0x61);
        let net = NetworkId::from_bytes([0x31; 16]);
        let relay_id = nid(&kp(0x52));
        let mut engine = ForwardEngine::<()>::new_peer_relay(
            vec![nid(&server)],
            net,
            relay_id,
            &[0x52; 32],
            ForwardLimits::peer_relay_default(),
        )
        .unwrap();
        let key = SourceKey::Udp(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 40001)));
        let auth = auth_client(&mut engine, &server, &client, net, relay_id, key);
        let replies = (0..1000)
            .filter(|_| {
                let outcome = engine.handle_in_place(key, &mut auth.clone(), 20, NOW, || ());
                matches!(outcome.action, EngineAction::Reply(_))
            })
            .count();
        assert_eq!(replies, 5);
    }

    #[test]
    fn peer_relay_forwards_direct_and_chained_and_forbids_hairpin() {
        let server = kp(0x51);
        let relay = kp(0x52);
        let client_a = kp(0x61);
        let client_b = kp(0x62);
        let client_c = kp(0x63);
        let net = NetworkId::from_bytes([0x31; 16]);
        let relay_id = nid(&relay);
        let platform_relay = NodeId::from_bytes([0x99; 32]);

        let mut engine = ForwardEngine::<()>::new_peer_relay(
            vec![nid(&server)],
            net,
            relay_id,
            &[0x52; 32],
            ForwardLimits::peer_relay_default(),
        )
        .unwrap();

        let key_a = SourceKey::Udp(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 40001)));
        let key_b = SourceKey::ViaPlatformRelay {
            relay: platform_relay,
            peer: nid(&client_b),
        };
        let key_c = SourceKey::ViaPlatformRelay {
            relay: platform_relay,
            peer: nid(&client_c),
        };

        auth_client(&mut engine, &server, &client_a, net, relay_id, key_a);
        auth_client(&mut engine, &server, &client_b, net, relay_id, key_b);
        auth_client(&mut engine, &server, &client_c, net, relay_id, key_c);
        assert_eq!(engine.stats().active_sessions, 3);

        // Direct A -> Chained B succeeds up to 1280 bytes.
        let mut send = RelayMessage::Send(RelaySend {
            nonce: [7; 16],
            dst: nid(&client_b),
            payload: vec![0xab; 1280],
        })
        .encode()
        .unwrap();
        let outcome = engine.handle_in_place(key_a, &mut send, 30, NOW, || ());
        match outcome.action {
            EngineAction::ForwardSlice {
                dst_key,
                start,
                end,
                payload_len,
                ..
            } => {
                assert_eq!(dst_key, key_b);
                assert_eq!(payload_len, 1280);
                let RelayMessage::Recv(recv) = RelayMessage::decode(&send[start..end]).unwrap()
                else {
                    panic!("expected RECV");
                };
                assert_eq!(recv.src, nid(&client_a));
                assert_eq!(recv.payload.len(), 1280);
            }
            other => panic!("expected ForwardSlice, got {other:?}"),
        }

        // Payload > 1280 bytes is dropped silently on peer relay.
        let mut oversize = RelayMessage::Send(RelaySend {
            nonce: [8; 16],
            dst: nid(&client_b),
            payload: vec![0xcd; 1281],
        })
        .encode()
        .unwrap();
        assert!(matches!(
            engine
                .handle_in_place(key_a, &mut oversize, 40, NOW, || ())
                .action,
            EngineAction::Nothing
        ));

        // Chained B -> Chained C hairpin is forbidden and returns PEER_GONE.
        let mut hairpin = RelayMessage::Send(RelaySend {
            nonce: [9; 16],
            dst: nid(&client_c),
            payload: vec![0x42; 64],
        })
        .encode()
        .unwrap();
        let EngineAction::Reply(pg_bytes) = engine
            .handle_in_place(key_b, &mut hairpin, 50, NOW, || ())
            .action
        else {
            panic!("expected PEER_GONE on chained-to-chained hairpin");
        };
        assert!(matches!(
            RelayMessage::decode(&pg_bytes).unwrap(),
            RelayMessage::PeerGone(pg) if pg.dst == nid(&client_c)
        ));

        // Spoofed HELLO.node != outer peer on ViaPlatformRelay is dropped silently.
        let mut spoof = RelayMessage::Hello(Hello {
            nonce: [10; 16],
            node: nid(&client_a),
        })
        .encode()
        .unwrap();
        assert!(matches!(
            engine
                .handle_in_place(key_b, &mut spoof, 60, NOW, || ())
                .action,
            EngineAction::Nothing
        ));
    }
}
