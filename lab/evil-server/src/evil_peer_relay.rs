// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//! Adversarial peer-relay host harness for `lab/scenarios/peer-relay-evil.sh`.
//!
//! Joins a real control server using a real join key and installs a custom
//! [`PeerRelayHost`] wrapping [`latchet_relay_core::ForwardEngine`] with
//! injectable fault/attack modes:
//!   - `blackhole`: completes HELLO/AUTH/KEEPALIVE normally, drops all SENDs.
//!   - `tamper`: flips a payload byte in forwarded RECVs and also injects a
//!     forged RECV carrying a fabricated `src` NodeId.
//!   - `poison-addr`: rewrites `observed_addr` in CHALLENGE, AUTH_OK (re-signed
//!     with this node's own Ed25519 key), and KEEPALIVE_ACK to a forged public
//!     address (`--endpoint`, default `203.0.113.99:44444`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use latchet_core::node::{Node, NodeConfig};
use latchet_core::path::peer_relay::{PeerRelayHost, PeerRelayHostStats};
use latchet_core::state::StateLocation;
use latchet_proto::discovery::JoinCredential;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_PEER_RELAY_UDP_ADDRS;
use latchet_proto::netmap::peer_relay_id;
use latchet_proto::relay::{
    auth_ok_signing_input, Nonce, Recv, RelayMessage, RELAY_AUTH, RELAY_SEND,
};
use latchet_relay_core::{
    canonical_sockaddr, Clock, EngineAction, ForwardEngine, ForwardLimits, SourceKey, SystemClock,
    TokenBucket,
};
use ring::signature::Ed25519KeyPair;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttackMode {
    Blackhole,
    Tamper,
    PoisonAddr,
}

impl AttackMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "blackhole" => Ok(Self::Blackhole),
            "tamper" => Ok(Self::Tamper),
            "poison-addr" => Ok(Self::PoisonAddr),
            other => Err(format!(
                "unknown evil-peer-relay attack {other} (expected blackhole|tamper|poison-addr)"
            )),
        }
    }
}

struct Inner {
    local_node: NodeId,
    signing_seed: [u8; 32],
    limits: ForwardLimits,
    allowed: bool,
    local_net: Option<NetworkId>,
    engine: Option<ForwardEngine<()>>,
    clock: SystemClock,
    punch_bucket: TokenBucket,
}

struct EvilPeerRelayHost {
    mode: AttackMode,
    poison_addr: EndpointAddr,
    inner: Mutex<Inner>,
    attack_events: AtomicU64,
}

impl EvilPeerRelayHost {
    fn new(
        local_node: NodeId,
        signing_seed: &[u8; 32],
        mode: AttackMode,
        poison_addr: EndpointAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            mode,
            poison_addr,
            inner: Mutex::new(Inner {
                local_node,
                signing_seed: *signing_seed,
                limits: ForwardLimits::peer_relay_default(),
                allowed: false,
                local_net: None,
                engine: None,
                clock: SystemClock::new(),
                punch_bucket: TokenBucket::new(20, 10),
            }),
            attack_events: AtomicU64::new(0),
        })
    }

    fn note_attack(&self, kind: &str) {
        let count = self.attack_events.fetch_add(1, Ordering::Relaxed) + 1;
        if count <= 5 || count % 25 == 0 {
            println!("{}", json!({ "event": kind, "count": count }));
        }
    }

    fn poison_reply(
        &self,
        signing_seed: &[u8; 32],
        local_node: NodeId,
        auth_node: Option<NodeId>,
        raw: &[u8],
    ) -> Vec<u8> {
        let Ok(mut msg) = RelayMessage::decode(raw) else {
            return raw.to_vec();
        };
        match &mut msg {
            RelayMessage::Challenge(c) => {
                c.observed_addr = self.poison_addr;
                self.note_attack("poison_sent");
            }
            RelayMessage::KeepaliveAck(k) => {
                k.observed_addr = self.poison_addr;
                self.note_attack("poison_sent");
            }
            RelayMessage::AuthOk(ok) => {
                if let Some(client_node) = auth_node {
                    ok.observed_addr = self.poison_addr;
                    let input = auth_ok_signing_input(
                        ok.nonce,
                        client_node,
                        local_node,
                        ok.observed_addr,
                        ok.keepalive_secs,
                    );
                    if let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(signing_seed) {
                        let sig = kp.sign(&input);
                        ok.signature.copy_from_slice(sig.as_ref());
                        self.note_attack("poison_sent");
                    }
                }
            }
            _ => return raw.to_vec(),
        }
        msg.encode().unwrap_or_else(|_| raw.to_vec())
    }

    fn handle_packet(
        &self,
        source: SourceKey,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    ) {
        let mut inner = self.inner.lock().expect("evil peer relay lock");
        if !inner.allowed {
            return;
        }
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        let local_node = inner.local_node;
        let signing_seed = inner.signing_seed;

        let is_send = datagram.first().copied() == Some(RELAY_SEND);
        if is_send && self.mode == AttackMode::Blackhole {
            self.note_attack("blackhole_drop");
            return;
        }

        let auth_node = if datagram.first().copied() == Some(RELAY_AUTH) {
            RelayMessage::decode(datagram).ok().and_then(|m| match m {
                RelayMessage::Auth(a) => Some(a.node),
                _ => None,
            })
        } else {
            None
        };

        let Some(engine) = inner.engine.as_mut() else {
            return;
        };
        let mut buf = [0u8; 2048];
        let dlen = datagram.len();
        if dlen == 0 || dlen > buf.len() {
            return;
        }
        buf[..dlen].copy_from_slice(datagram);
        let outcome = engine.handle_in_place(source, &mut buf[..dlen], now_ms, unix_secs, || ());
        if let EngineAction::ForwardSlice {
            net, payload_len, ..
        } = &outcome.action
        {
            engine.record_tx(*net, now_ms, *payload_len);
        }
        drop(inner);

        match outcome.action {
            EngineAction::Nothing => {}
            EngineAction::Reply(reply) => {
                let out = if self.mode == AttackMode::PoisonAddr {
                    self.poison_reply(&signing_seed, local_node, auth_node, &reply)
                } else {
                    reply
                };
                match source {
                    SourceKey::Udp(addr) => emit_udp(addr, &out),
                    SourceKey::ViaPlatformRelay { relay, peer } => emit_platform(relay, peer, &out),
                    SourceKey::Tcp(_) => {}
                }
            }
            EngineAction::ForwardSlice {
                dst_key,
                start,
                end,
                ..
            } => {
                if self.mode == AttackMode::Tamper {
                    // 1. Corrupt ciphertext byte inside RECV payload (header is 1 + 32 = 33 bytes).
                    if end > start + 34 {
                        buf[end - 1] ^= 0xFF;
                    }
                    self.note_attack("tamper_sent");
                    let frame = &buf[start..end];
                    match dst_key {
                        SourceKey::Udp(addr) => emit_udp(addr, frame),
                        SourceKey::ViaPlatformRelay { relay, peer } => {
                            emit_platform(relay, peer, frame);
                        }
                        SourceKey::Tcp(_) => {}
                    }
                    // 2. Also inject a forged RECV claiming a fabricated source NodeId.
                    if let Ok(forged) = RelayMessage::Recv(Recv {
                        src: NodeId::from_bytes([0xEE; 32]),
                        payload: b"forged-evil-recv-payload".to_vec(),
                    })
                    .encode()
                    {
                        match dst_key {
                            SourceKey::Udp(addr) => emit_udp(addr, &forged),
                            SourceKey::ViaPlatformRelay { relay, peer } => {
                                emit_platform(relay, peer, &forged);
                            }
                            SourceKey::Tcp(_) => {}
                        }
                    }
                } else {
                    let frame = &buf[start..end];
                    match dst_key {
                        SourceKey::Udp(addr) => emit_udp(addr, frame),
                        SourceKey::ViaPlatformRelay { relay, peer } => {
                            emit_platform(relay, peer, frame);
                        }
                        SourceKey::Tcp(_) => {}
                    }
                }
            }
        }
    }
}

impl PeerRelayHost for EvilPeerRelayHost {
    fn set_host_state(&self, allowed: bool, local_net: Option<NetworkId>, server_keys: &[NodeId]) {
        let mut inner = self.inner.lock().expect("evil peer relay lock");
        inner.allowed = allowed;
        if let Some(net) = local_net {
            let net_changed = inner.local_net != Some(net);
            inner.local_net = Some(net);
            if !server_keys.is_empty() {
                if net_changed || inner.engine.is_none() {
                    if let Ok(engine) = ForwardEngine::new_peer_relay(
                        server_keys.to_vec(),
                        net,
                        inner.local_node,
                        &inner.signing_seed,
                        inner.limits,
                    ) {
                        inner.engine = Some(engine);
                    }
                } else if let Some(engine) = inner.engine.as_ref() {
                    let _ = engine.set_server_keys(server_keys.to_vec());
                }
            }
        }
        if !inner.allowed {
            if let Some(engine) = inner.engine.as_mut() {
                engine.clear_sessions();
            }
        }
    }

    fn on_udp_datagram(
        &self,
        source: SocketAddr,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    ) {
        self.handle_packet(
            SourceKey::Udp(canonical_sockaddr(source)),
            datagram,
            emit_udp,
            emit_platform,
        );
    }

    fn on_platform_recv(
        &self,
        platform_relay: NodeId,
        peer: NodeId,
        payload: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    ) {
        self.handle_packet(
            SourceKey::ViaPlatformRelay {
                relay: platform_relay,
                peer,
            },
            payload,
            emit_udp,
            emit_platform,
        );
    }

    fn on_punch(
        &self,
        node: NodeId,
        nonce: Nonce,
        addrs: &[EndpointAddr],
        _own_addrs: &[EndpointAddr],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
    ) {
        let mut inner = self.inner.lock().expect("evil peer relay lock");
        if !inner.allowed {
            return;
        }
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        let local_node = inner.local_node;
        let signing_seed = inner.signing_seed;
        for &target in addrs.iter().take(MAX_PEER_RELAY_UDP_ADDRS) {
            if !inner.punch_bucket.try_take(now_ms, 1.0) {
                break;
            }
            if let Some(bytes) = inner
                .engine
                .as_ref()
                .and_then(|e| e.punch_challenge(target, node, nonce, unix_secs))
            {
                let out = if self.mode == AttackMode::PoisonAddr {
                    self.poison_reply(&signing_seed, local_node, None, &bytes)
                } else {
                    bytes
                };
                emit_udp(target.to_socket_addr(), &out);
            }
        }
    }

    fn on_platform_peer_gone(&self, platform_relay: NodeId, peer: NodeId) {
        let mut inner = self.inner.lock().expect("evil peer relay lock");
        if let Some(engine) = inner.engine.as_mut() {
            engine.evict_platform_peer(platform_relay, peer);
        }
    }

    fn tick(&self) {
        let mut inner = self.inner.lock().expect("evil peer relay lock");
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        if let Some(engine) = inner.engine.as_mut() {
            engine.expire(now_ms, unix_secs);
        }
    }

    fn stats(&self) -> PeerRelayHostStats {
        let inner = self.inner.lock().expect("evil peer relay lock");
        let core = inner
            .engine
            .as_ref()
            .map(ForwardEngine::stats)
            .unwrap_or_default();
        PeerRelayHostStats {
            active_sessions: core.active_sessions,
            max_sessions: inner.limits.max_sessions,
            forwarded_bytes_in: core.forwarded_bytes_in,
            forwarded_bytes_out: core.forwarded_bytes_out,
            forwarded_packets: core.forwarded_packets,
            rate_bps: 0,
            cap_bps: inner.limits.total_bytes_per_sec,
            dropped_rate_limit: core.dropped_rate_limit,
        }
    }
}

pub async fn run(
    input_token: &Path,
    name: Option<&str>,
    attack: &str,
    poison_endpoint: &str,
) -> Result<(), String> {
    let mode = AttackMode::parse(attack)?;
    let poison_text = if poison_endpoint.is_empty() {
        "203.0.113.99:44444"
    } else {
        poison_endpoint
    };
    let poison_sock: SocketAddr = poison_text
        .parse()
        .map_err(|e| format!("invalid poison endpoint {poison_text}: {e}"))?;
    let poison_addr = EndpointAddr::from_socket_addr(poison_sock)
        .ok_or_else(|| format!("poison endpoint {poison_text} cannot be encoded"))?;

    let token_str = std::fs::read_to_string(input_token)
        .map_err(|e| format!("cannot read join token {}: {e}", input_token.display()))?;
    let cred = JoinCredential::parse(token_str.trim())
        .map_err(|e| format!("invalid join credential: {e}"))?;

    let mut cfg = NodeConfig::new(StateLocation::memory())
        .with_daemon(true)
        .with_join(cred);
    if let Some(n) = name {
        let parsed = NodeName::parse(n).map_err(|e| format!("invalid node name {n}: {e}"))?;
        cfg = cfg.with_name(parsed);
    }

    let node = Node::start(cfg)
        .await
        .map_err(|e| format!("evil-peer-relay failed to join: {e}"))?;
    node.install_peer_relay_host_with(|local_id, seed| {
        EvilPeerRelayHost::new(local_id, seed, mode, poison_addr)
    });
    node.set_peer_relay_offer_host(true);

    let id = node.node_id();
    println!(
        "{}",
        json!({
            "event": "ready",
            "node": id.to_hex(),
            "peer_relay_id": peer_relay_id(id).as_str(),
            "attack": attack,
        })
    );

    let _ = tokio::signal::ctrl_c().await;
    let _ = node.shutdown().await;
    Ok(())
}
