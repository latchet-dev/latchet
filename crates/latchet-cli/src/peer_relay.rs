//! Daemon-hosted peer-relay forwarding engine (`docs/spec/peer-relay.md` §9).
//!
//! Wraps Apache-2.0 [`latchet_relay_core::ForwardEngine`] behind the
//! [`latchet_core::path::peer_relay::PeerRelayHost`] hook so `latchet-cli` can
//! host peer relays on the daemon's existing UDP socket while SDK crates
//! (`latchet`, `latchet-ffi`) never link `latchet-relay-core`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use latchet_core::path::peer_relay::{PeerRelayHost, PeerRelayHostStats};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_PEER_RELAY_UDP_ADDRS;
use latchet_proto::relay::Nonce;
use latchet_relay_core::{
    canonical_sockaddr, Clock, EngineAction, FairForwardQueue, ForwardEngine, ForwardLimits,
    SendOutcome, SourceKey, SystemClock, TokenBucket,
};

/// Stack buffer size for in-place `SEND -> RECV` rewriting on immutable UDP slices (§9.1).
const STACK_REWRITE_BUF: usize = 2048;
/// Control-triggered NAT punch outbound rate limit: 10 pkt/s, burst 20 (§9.1).
const PUNCH_RATE_PPS: u64 = 10;
const PUNCH_BURST: u64 = 20;

struct HostInner {
    local_node: NodeId,
    signing_seed: [u8; 32],
    limits: ForwardLimits,
    /// Local user consent (`latchet set relay on|off` / `--relay=on|off`).
    /// Strictly narrows: admin `host_allowed: true` can NEVER override `local_enabled == false`.
    local_enabled: bool,
    /// Control-plane authorization (`peer_relays.host_allowed`).
    admin_allowed: bool,
    local_net: Option<NetworkId>,
    server_keys: Vec<NodeId>,
    engine: Option<ForwardEngine<SourceKey>>,
    clock: SystemClock,
    punch_bucket: TokenBucket,
    queue: FairForwardQueue,
    yield_until: u64,
    /// Rolling 1-second throughput measurement window.
    rate_window_start_ms: u64,
    rate_window_start_bytes: u64,
    rate_bps: u64,
}

impl HostInner {
    fn effective_allowed(&self) -> bool {
        self.local_enabled && self.admin_allowed
    }

    fn update_rate_window(&mut self, now_ms: u64) {
        let total_out = self
            .engine
            .as_ref()
            .map(|e| e.stats().forwarded_bytes_out)
            .unwrap_or(0);
        let elapsed_ms = now_ms.saturating_sub(self.rate_window_start_ms);
        if elapsed_ms >= 1_000 {
            let delta = total_out.saturating_sub(self.rate_window_start_bytes);
            self.rate_bps = delta.saturating_mul(1_000) / elapsed_ms;
            self.rate_window_start_ms = now_ms;
            self.rate_window_start_bytes = total_out;
        }
    }

    fn ensure_engine(&mut self) -> Option<&mut ForwardEngine<SourceKey>> {
        if !self.effective_allowed() {
            return None;
        }
        if self.engine.is_none() {
            let net = self.local_net?;
            if self.server_keys.is_empty() {
                return None;
            }
            let engine = ForwardEngine::new_peer_relay(
                self.server_keys.clone(),
                net,
                self.local_node,
                &self.signing_seed,
                self.limits,
            )
            .ok()?;
            self.engine = Some(engine);
        }
        self.engine.as_mut()
    }

    fn clear_if_disallowed(&mut self) {
        if !self.effective_allowed() {
            if let Some(engine) = self.engine.as_mut() {
                engine.clear_sessions();
            }
            self.queue.drop_all();
            self.engine = None;
            self.rate_bps = 0;
        }
    }
}

/// Daemon peer-relay host installed on `PathLayer`.
pub struct DaemonPeerRelayHost {
    inner: Mutex<HostInner>,
}

impl DaemonPeerRelayHost {
    /// Creates a new daemon peer-relay host with the default host-protection limits
    /// and 64 concurrent sessions.
    pub fn new(local_node: NodeId, signing_seed: &[u8; 32], local_enabled: bool) -> Arc<Self> {
        Self::with_limits(
            local_node,
            signing_seed,
            local_enabled,
            ForwardLimits::peer_relay_default(),
        )
    }

    /// Creates a host with explicit limits (used by unit tests).
    pub fn with_limits(
        local_node: NodeId,
        signing_seed: &[u8; 32],
        local_enabled: bool,
        limits: ForwardLimits,
    ) -> Arc<Self> {
        let clock = SystemClock::new();
        let now_ms = clock.now_millis();
        Arc::new(Self {
            inner: Mutex::new(HostInner {
                local_node,
                signing_seed: *signing_seed,
                limits,
                local_enabled,
                admin_allowed: false,
                local_net: None,
                server_keys: Vec::new(),
                engine: None,
                clock,
                queue: FairForwardQueue::default(),
                yield_until: 0,
                punch_bucket: TokenBucket::new(PUNCH_BURST, PUNCH_RATE_PPS),
                rate_window_start_ms: now_ms,
                rate_window_start_bytes: 0,
                rate_bps: 0,
            }),
        })
    }

    /// Updates local user consent (`latchet set relay on|off`).
    ///
    /// When set to `false`, all active hosted sessions are cleared immediately (`<= 1 s`).
    pub fn set_local_enabled(&self, enabled: bool) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        inner.local_enabled = enabled;
        inner.clear_if_disallowed();
    }

    fn handle_packet(
        &self,
        source_key: SourceKey,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    ) {
        if datagram.is_empty() || datagram.len() > STACK_REWRITE_BUF {
            return;
        }
        // Stack buffer keeps the UDP forwarding hot path free of heap allocations (§9.1).
        let mut buf = [0u8; STACK_REWRITE_BUF];
        let len = datagram.len();
        buf[..len].copy_from_slice(datagram);

        let mut inner = self.inner.lock().expect("peer relay host lock");
        if !inner.effective_allowed() {
            return;
        }
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        let Some(engine) = inner.ensure_engine() else {
            return;
        };
        let outcome =
            engine.handle_in_place(source_key, &mut buf[..len], now_ms, unix_secs, || {
                source_key
            });
        for old in outcome.evicted.into_iter().flatten() {
            inner.queue.evict_session(*old.outbound());
        }
        match outcome.action {
            EngineAction::Nothing => {}
            EngineAction::Reply(bytes) => match source_key {
                SourceKey::Udp(addr) => emit_udp(addr, &bytes),
                SourceKey::ViaPlatformRelay { relay, peer } => emit_platform(relay, peer, &bytes),
                SourceKey::Tcp(_) => {}
            },
            EngineAction::ForwardSlice {
                dst_key,
                start,
                end,
                net,
                payload_len,
            } => {
                if now_ms < inner.yield_until {
                    inner.queue.record_congested_drop(1);
                } else {
                    inner.queue.enqueue(
                        source_key,
                        dst_key,
                        net,
                        &buf[start..end],
                        payload_len,
                        now_ms,
                    );
                }
            }
        }
    }
}

impl PeerRelayHost for DaemonPeerRelayHost {
    fn set_host_state(&self, allowed: bool, local_net: Option<NetworkId>, server_keys: &[NodeId]) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        inner.admin_allowed = allowed;
        if let Some(net) = local_net {
            let net_changed = inner.local_net != Some(net);
            inner.local_net = Some(net);
            if net_changed {
                inner.queue.drop_all();
                inner.engine = None;
            }
        }
        if !server_keys.is_empty() {
            inner.server_keys = server_keys.to_vec();
            if let Some(engine) = inner.engine.as_ref() {
                let _ = engine.set_server_keys(inner.server_keys.clone());
            }
        }
        inner.clear_if_disallowed();
    }

    fn on_udp_datagram(
        &self,
        source: SocketAddr,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    ) {
        let canonical = canonical_sockaddr(source);
        self.handle_packet(SourceKey::Udp(canonical), datagram, emit_udp, emit_platform);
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
        own_addrs: &[EndpointAddr],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
    ) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        if !inner.effective_allowed() {
            return;
        }
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        if inner.ensure_engine().is_none() {
            return;
        }
        for &target in addrs.iter().take(MAX_PEER_RELAY_UDP_ADDRS) {
            // Before the check, which asks the system for the route.
            if !inner.punch_bucket.try_take(now_ms, 1.0) {
                break;
            }
            if !is_safe_punch_target(target, own_addrs) {
                continue;
            }
            if let Some(bytes) = inner
                .engine
                .as_ref()
                .and_then(|e| e.punch_challenge(target, node, nonce, unix_secs))
            {
                emit_udp(target.to_socket_addr(), &bytes);
            }
        }
    }

    fn on_platform_peer_gone(&self, platform_relay: NodeId, peer: NodeId) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        if let Some(engine) = inner.engine.as_mut() {
            if let Some(old) = engine.evict_platform_peer(platform_relay, peer) {
                inner.queue.evict_session(*old.outbound());
            }
        }
    }

    fn on_own_congestion(&self) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        inner.yield_until = inner.clock.now_millis() + latchet_relay_core::DEFAULT_MAX_SOJOURN_MS;
        inner.queue.drop_all();
    }

    fn drain_queued(
        &self,
        udp: &mut dyn FnMut(SocketAddr, &[u8]) -> bool,
        platform: &mut dyn FnMut(NodeId, NodeId, &[u8]) -> bool,
    ) -> bool {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        let now = inner.clock.now_millis();
        let HostInner { engine, queue, .. } = &mut *inner;
        let Some(engine) = engine else { return false };
        queue.drain(now, |dst, net, len, frame| {
            let accepted = match dst {
                SourceKey::Udp(addr) => udp(addr, frame),
                SourceKey::ViaPlatformRelay { relay, peer } => platform(relay, peer, frame),
                SourceKey::Tcp(_) => false,
            };
            if accepted {
                engine.record_tx(net, now, len);
                SendOutcome::Sent
            } else {
                SendOutcome::Congested
            }
        });
        !queue.is_empty()
    }

    fn tick(&self) {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        let now_ms = inner.clock.now_millis();
        let unix_secs = inner.clock.unix_secs();
        if let Some(engine) = inner.engine.as_mut() {
            for old in engine.expire(now_ms, unix_secs) {
                inner.queue.evict_session(*old.outbound());
            }
        }
        inner.update_rate_window(now_ms);
    }

    fn stats(&self) -> PeerRelayHostStats {
        let mut inner = self.inner.lock().expect("peer relay host lock");
        let now_ms = inner.clock.now_millis();
        inner.update_rate_window(now_ms);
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
            rate_bps: inner.rate_bps,
            dropped_congestion: inner.queue.dropped_congested(),
        }
    }
}

/// Host-side destination address filter for `peer_relay_punch` (§10.2).
///
/// Rejects unspecified, loopback, link-local, multicast, broadcast, port 0,
/// any of the host's own addresses and what is behind its own TUN device, so a
/// compromised control server cannot bounce UDP packets off this host toward
/// loopback/link-local services, itself or another network it is in.
pub fn is_safe_punch_target(target: EndpointAddr, own_addrs: &[EndpointAddr]) -> bool {
    if !target.is_valid_unicast_endpoint() {
        return false;
    }
    let ip = target.ip();
    if own_addrs.iter().any(|own| *own == target || own.ip() == ip) {
        return false;
    }
    !latchet_core::routes::enters_own_tunnel(target.to_socket_addr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::PeerRelayTicketPayload;
    use latchet_proto::relay::{auth_signing_input, Auth, Hello, RelayMessage, Send as RelaySend};
    use latchet_proto::sign::peer_relay_ticket_signing_input;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn nid(k: &Ed25519KeyPair) -> NodeId {
        NodeId::from_slice(k.public_key().as_ref()).unwrap()
    }

    fn make_ticket(
        server: &Ed25519KeyPair,
        node: NodeId,
        relay: NodeId,
        net: NetworkId,
    ) -> (Vec<u8>, [u8; 64]) {
        let payload = serde_json::to_vec(&PeerRelayTicketPayload::new(
            node,
            net,
            relay,
            4_000_000_000,
        ))
        .unwrap();
        let mut sig = [0u8; 64];
        sig.copy_from_slice(
            server
                .sign(&peer_relay_ticket_signing_input(&payload))
                .as_ref(),
        );
        (payload, sig)
    }

    fn auth_client(
        host: &DaemonPeerRelayHost,
        server: &Ed25519KeyPair,
        relay_id: NodeId,
        net: NetworkId,
        client_seed: u8,
        addr: SocketAddr,
    ) -> NodeId {
        let client = kp(client_seed);
        let client_id = nid(&client);
        let hello = RelayMessage::Hello(Hello {
            nonce: [client_seed; 16],
            node: client_id,
        })
        .encode()
        .unwrap();
        let mut replies = Vec::new();
        host.on_udp_datagram(
            addr,
            &hello,
            &mut |to, bytes| replies.push((to, bytes.to_vec())),
            &mut |_, _, _| {},
        );
        assert_eq!(replies.len(), 1);
        let RelayMessage::Challenge(ch) = RelayMessage::decode(&replies[0].1).unwrap() else {
            panic!("expected challenge");
        };
        let (ticket_payload, ticket_sig) = make_ticket(server, client_id, relay_id, net);
        let mut node_sig = [0u8; 64];
        node_sig.copy_from_slice(
            client
                .sign(&auth_signing_input(&ch.cookie, relay_id, [client_seed; 16]))
                .as_ref(),
        );
        let auth = RelayMessage::Auth(Auth {
            nonce: [client_seed; 16],
            node: client_id,
            cookie: ch.cookie,
            ticket_payload,
            ticket_sig,
            node_sig,
        })
        .encode()
        .unwrap();
        replies.clear();
        host.on_udp_datagram(
            addr,
            &auth,
            &mut |to, bytes| replies.push((to, bytes.to_vec())),
            &mut |_, _, _| {},
        );
        assert_eq!(replies.len(), 1);
        assert!(matches!(
            RelayMessage::decode(&replies[0].1).unwrap(),
            RelayMessage::AuthOk(_)
        ));
        client_id
    }

    #[test]
    fn host_forwards_and_clears_immediately_on_local_optout() {
        let server = kp(0x10);
        let host_kp = kp(0x11);
        let relay_id = nid(&host_kp);
        let net = NetworkId::from_bytes([0x99; 16]);
        let host = DaemonPeerRelayHost::new(relay_id, &[0x11; 32], true);
        host.set_host_state(true, Some(net), &[nid(&server)]);

        let a_addr: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let b_addr: SocketAddr = "198.51.100.2:40002".parse().unwrap();
        let a_id = auth_client(&host, &server, relay_id, net, 0x21, a_addr);
        let b_id = auth_client(&host, &server, relay_id, net, 0x22, b_addr);

        let stats = host.stats();
        assert_eq!(stats.active_sessions, 2);
        assert_eq!(stats.max_sessions, 64);

        let send = RelaySend::encode_parts([0xAA; 16], &b_id, &[0x40, 1, 2, 3]).unwrap();
        let mut forwarded = Vec::new();
        host.on_udp_datagram(
            a_addr,
            &send,
            &mut |to, bytes| forwarded.push((to, bytes.to_vec())),
            &mut |_, _, _| {},
        );
        host.drain_queued(
            &mut |to, bytes| {
                forwarded.push((to, bytes.to_vec()));
                true
            },
            &mut |_, _, _| false,
        );
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, b_addr);
        let RelayMessage::Recv(recv) = RelayMessage::decode(&forwarded[0].1).unwrap() else {
            panic!("expected RECV");
        };
        assert_eq!(recv.src, a_id);
        assert_eq!(recv.payload, vec![0x40, 1, 2, 3]);
        assert_eq!(host.stats().forwarded_packets, 1);

        // Local opt-out clears sessions immediately and cannot be overridden by admin_allowed=true.
        host.set_local_enabled(false);
        assert_eq!(host.stats().active_sessions, 0);
        host.set_host_state(true, Some(net), &[nid(&server)]);
        forwarded.clear();
        host.on_udp_datagram(
            a_addr,
            &send,
            &mut |to, bytes| forwarded.push((to, bytes.to_vec())),
            &mut |_, _, _| {},
        );
        assert!(forwarded.is_empty());
    }

    #[test]
    fn punch_filter_rejects_unsafe_and_own_addresses() {
        let own = [EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 5), 51820)];
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::LOCALHOST, 4000),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::UNSPECIFIED, 4000),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::new(169, 254, 1, 2), 4000),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::new(224, 0, 0, 1), 4000),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::BROADCAST, 4000),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 5), 9999),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::from_ip(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 4000).unwrap(),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 9), 0),
            &own
        ));
        assert!(!is_safe_punch_target(
            EndpointAddr::from_ip("fd81:a0f3:8d5a:1::5".parse().unwrap(), 4000).unwrap(),
            &own
        ));
        assert!(is_safe_punch_target(
            EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 9), 4000),
            &own
        ));
    }

    #[test]
    #[ignore]
    fn measure_host_forwarding() {
        use std::net::UdpSocket;
        use std::time::Instant;
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = kp(0x10);
        let host_kp = kp(0x11);
        let relay_id = nid(&host_kp);
        let net = NetworkId::from_bytes([0x99; 16]);
        let limits = ForwardLimits {
            session_packets_per_sec: u32::MAX,
            session_packets_burst: u32::MAX,
            ..ForwardLimits::peer_relay_default()
        };
        let host = DaemonPeerRelayHost::with_limits(relay_id, &[0x11; 32], true, limits);
        host.set_host_state(true, Some(net), &[nid(&server)]);

        let a_addr: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let b_addr: SocketAddr = rx.local_addr().unwrap();
        let _a_id = auth_client(&host, &server, relay_id, net, 0x21, a_addr);
        let b_id = auth_client(&host, &server, relay_id, net, 0x22, b_addr);

        for size in [1, 1280] {
            let frame = RelaySend::encode_parts([0xaa; 16], &b_id, &vec![0x40; size]).unwrap();
            let mut recv = [0; 1400];
            let t = Instant::now();
            let before = host.stats().forwarded_packets;
            for _ in 0..25000 {
                for _ in 0..8 {
                    host.on_udp_datagram(a_addr, &frame, &mut |_, _| {}, &mut |_, _, _| {});
                }
                host.drain_queued(
                    &mut |dst, b| {
                        tx.send_to(b, dst).unwrap();
                        rx.recv(&mut recv).unwrap();
                        true
                    },
                    &mut |_, _, _| false,
                );
            }
            let seconds = t.elapsed().as_secs_f64();
            let packets = host.stats().forwarded_packets - before;
            println!(
                "host size={size} packets={packets} seconds={seconds} pps={}",
                packets as f64 / seconds
            );
        }
    }
}
