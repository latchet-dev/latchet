use super::*;
use latchet_proto::netmap::{PeerRelayTicketPayload, RelayTicket};
use ring::signature::KeyPair;

fn kp(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn nid(kp: &Ed25519KeyPair) -> NodeId {
    NodeId::from_bytes(kp.public_key().as_ref().try_into().unwrap())
}

fn sign_ticket(
    server: &Ed25519KeyPair,
    node: NodeId,
    net: NetworkId,
    relay: NodeId,
    exp: u64,
) -> RelayTicket {
    let payload = PeerRelayTicketPayload::new(node, net, relay, exp)
        .encode()
        .unwrap();
    let sig = server.sign(&peer_relay_ticket_signing_input(&payload));
    let mut raw = [0u8; 64];
    raw.copy_from_slice(sig.as_ref());
    RelayTicket::from_raw(&payload, &raw)
}

#[test]
fn composite_cost_hysteresis_and_direct_recovery_rules() {
    assert!(
        composite_cost_ms(20.0, 0.0, BIAS_DIRECT_MS)
            < composite_cost_ms(20.0, 0.0, BIAS_PEER_RELAY_DIRECT_MS)
    );
    assert!(!beats_with_hysteresis(85.0, 100.0));
    assert!(!beats_with_hysteresis(15.0, 20.0));
    assert!(beats_with_hysteresis(79.0, 100.0));
    assert!(direct_recovery_upgrades(24.0, 0.0, 25.0, 0.0));
    assert!(!direct_recovery_upgrades(20.0, 25.0, 25.0, 0.0));
    assert_eq!(stall_window(Some(50.0)), Duration::from_secs(2));
    assert_eq!(stall_window(Some(1000.0)), Duration::from_secs(3));
    assert_eq!(stall_window(Some(2500.0)), Duration::from_secs(5));
}

#[test]
fn quic_loss_requires_delta_sent_at_least_20_and_never_uses_acks() {
    let mut m = PathMetrics::default();
    m.update_from_quic(PeerQuicStats {
        rtt_us: 20_000,
        sent_packets: 100,
        lost_packets: 0,
        acks_rx: 50,
    });
    assert_eq!(m.loss_pct, 0.0);
    m.update_from_quic(PeerQuicStats {
        rtt_us: 20_000,
        sent_packets: 110,
        lost_packets: 5,
        acks_rx: 52,
    });
    assert_eq!(m.loss_pct, 0.0);
    m.update_from_quic(PeerQuicStats {
        rtt_us: 20_000,
        sent_packets: 120,
        lost_packets: 5,
        acks_rx: 55,
    });
    assert!((m.loss_pct - 25.0).abs() < 0.01);
    assert!(m.is_degraded());
}

#[test]
fn wake_grace_ignores_peer_gone_and_stall_triggers_exponential_cooldown() {
    let server = kp(1);
    let local = kp(2);
    let peer = kp(3);
    let relay = kp(4);
    let net = NetworkId::from_bytes([0xAA; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr = PeerRelayManager::new(nid(&local), &[2u8; 32], trust);
    mgr.local_net = Some(net);
    mgr.known_peers.push(nid(&peer));
    mgr.known_peers.sort_unstable_by_key(|k| *k.as_bytes());

    let addr: SocketAddr = "203.0.113.10:50000".parse().unwrap();
    let ev = PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: vec![PeerRelayCandidate {
            id: peer_relay_id(nid(&relay)),
            key: nid(&relay),
            udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
            home_relay: None,
            peers: vec![],
            ticket: sign_ticket(&server, nid(&local), net, nid(&relay), unix_secs() + 1800),
        }],
    };
    assert_eq!(mgr.apply_peer_relays(ev), Some(false));

    let t0 = Instant::now();
    let acts = mgr.activate_relay(nid(&relay), nid(&peer), true, t0);
    assert!(acts
        .iter()
        .any(|a| matches!(a, ClientAction::ControlWake { .. })));

    let entry = mgr.relay_mut(&nid(&relay)).unwrap();
    entry.hs = None;
    entry.ready = Some(ReadySession {
        transport: LinkTransport::Direct(addr),
        keepalive: Duration::from_secs(10),
        last_rx: t0,
        last_keepalive_sent: None,
        keepalive_nonce: None,
        missed_keepalives: 0,
        session_ticket_exp: unix_secs() + 1800,
        last_used: t0,
    });
    mgr.peer_state_mut(nid(&peer)).active = Some(ActivePeerRelay::new(nid(&relay), false, t0));
    let (action, _) = mgr
        .send_quic(*nid(&peer).as_bytes(), &[0x40; 64], t0)
        .unwrap();
    let ClientAction::SendUdp { bytes, .. } = action else {
        panic!("expected SendUdp");
    };
    let (nonce, _, _) = RelaySend::decode_parts(&bytes).unwrap();
    let pg = RelayMessage::PeerGone(latchet_proto::relay::PeerGone {
        nonce,
        dst: nid(&peer),
    })
    .encode()
    .unwrap();
    mgr.on_udp_message(nid(&relay), addr, &pg, t0 + Duration::from_secs(1));
    assert!(mgr.peer_state(nid(&peer)).and_then(|p| p.active).is_some());
    assert!(!mgr.is_in_cooldown(nid(&relay), t0 + Duration::from_secs(1)));

    let inputs = vec![PeerEvalInput {
        peer: nid(&peer),
        direct_ready: false,
        direct_rtt_ms: None,
        direct_loss_pct: None,
        platform_ready: true,
        platform_tcp: false,
        platform_rtt_ms: Some(40.0),
        platform_loss_pct: Some(0.0),
        quic: None,
    }];
    mgr.tick(t0 + Duration::from_millis(2100), &inputs, &[]);
    assert!(mgr.peer_state(nid(&peer)).and_then(|p| p.active).is_none());
    assert!(mgr.is_in_cooldown(nid(&relay), t0 + Duration::from_millis(2100)));
    assert!(mgr.in_failover_dual_send(*nid(&peer).as_bytes(), t0 + Duration::from_millis(2500)));
}

#[test]
fn relayed_ping_pong_round_trip_decodes_and_confirms_selection() {
    let server = kp(31);
    let node_a = kp(32);
    let node_b = kp(33);
    let relay = kp(34);
    let net = NetworkId::from_bytes([0xCC; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr_a = PeerRelayManager::new(nid(&node_a), &[32u8; 32], trust.clone());
    let mut mgr_b = PeerRelayManager::new(nid(&node_b), &[33u8; 32], trust);
    mgr_a.local_net = Some(net);
    mgr_b.local_net = Some(net);
    mgr_a.known_peers.push(nid(&node_b));
    mgr_b.known_peers.push(nid(&node_a));

    let addr: SocketAddr = "203.0.113.19:50000".parse().unwrap();
    let make_ev = |client: NodeId| PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: vec![PeerRelayCandidate {
            id: peer_relay_id(nid(&relay)),
            key: nid(&relay),
            udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
            home_relay: None,
            peers: vec![],
            ticket: sign_ticket(&server, client, net, nid(&relay), unix_secs() + 1800),
        }],
    };
    mgr_a.apply_peer_relays(make_ev(nid(&node_a)));
    mgr_b.apply_peer_relays(make_ev(nid(&node_b)));

    let t0 = Instant::now();
    for mgr in [&mut mgr_a, &mut mgr_b] {
        mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        });
    }

    // The first probe reaches the relay before B has authenticated.
    mgr_a
        .relay_mut(&nid(&relay))
        .unwrap()
        .set_wake(nid(&node_b), t0);
    let ClientAction::SendUdp { bytes, .. } = mgr_a
        .send_relayed_ping(nid(&relay), nid(&node_b), t0)
        .unwrap()
    else {
        panic!("expected UDP probe");
    };
    let (nonce, _, _) = RelaySend::decode_parts(&bytes).unwrap();
    let gone = RelayMessage::PeerGone(latchet_proto::relay::PeerGone {
        nonce,
        dst: nid(&node_b),
    })
    .encode()
    .unwrap();
    mgr_a.on_udp_message(nid(&relay), addr, &gone, t0 + Duration::from_millis(1));

    for i in 1..=3u64 {
        let t_send = t0 + Duration::from_millis(i * 500);
        let ping_action = mgr_a
            .send_relayed_ping(nid(&relay), nid(&node_b), t_send)
            .expect("relayed ping");
        let ClientAction::SendUdp { bytes: send_a, .. } = ping_action else {
            panic!("expected SendUdp");
        };
        let (_, _, ping_payload) = RelaySend::decode_parts(&send_a).unwrap();
        let recv_at_b = RelayMessage::Recv(latchet_proto::relay::Recv {
            src: nid(&node_a),
            payload: ping_payload.to_vec(),
        })
        .encode()
        .unwrap();
        let b_actions = mgr_b.on_udp_message(nid(&relay), addr, &recv_at_b, t_send);
        assert_eq!(b_actions.len(), 1, "B must reply with a valid PONG");
        let ClientAction::SendUdp { bytes: send_b, .. } = &b_actions[0] else {
            panic!("expected SendUdp PONG");
        };
        let (_, _, pong_payload) = RelaySend::decode_parts(send_b).unwrap();
        let decoded_pong = Pong::decode(pong_payload).expect("valid relayed PONG");
        assert_eq!(
            decoded_pong.observed_addr,
            EndpointAddr::unspecified(),
            "spec §7.2: relayed PONG MUST set observed_addr to 0.0.0.0:0"
        );
        let recv_at_a = RelayMessage::Recv(latchet_proto::relay::Recv {
            src: nid(&node_b),
            payload: pong_payload.to_vec(),
        })
        .encode()
        .unwrap();
        mgr_a.on_udp_message(
            nid(&relay),
            addr,
            &recv_at_a,
            t_send + Duration::from_millis(1),
        );
    }

    let m = mgr_a
        .metric(nid(&relay), nid(&node_b))
        .expect("metrics recorded");
    assert!(m.is_confirmed(), "3 valid PONGs must confirm the path");
    assert!(m.srtt_ms.unwrap() < 5.0);

    let inputs = vec![PeerEvalInput {
        peer: nid(&node_b),
        direct_ready: false,
        direct_rtt_ms: None,
        direct_loss_pct: None,
        platform_ready: true,
        platform_tcp: false,
        platform_rtt_ms: Some(120.0),
        platform_loss_pct: Some(0.0),
        quic: None,
    }];
    mgr_a.tick(t0 + Duration::from_millis(1600), &inputs, &[]);
    assert!(mgr_a.has_active_peer_relay(*nid(&node_b).as_bytes()));
    // A wake response must not turn into a probe timeout after selection.
    mgr_a.tick(t0 + Duration::from_secs(3), &inputs, &[]);
    let active = mgr_a
        .active_path_info(*nid(&node_b).as_bytes())
        .expect("peer relay must be selected over 120ms platform relay");
    assert_eq!(active.kind, PathKind::PeerRelay(peer_relay_id(nid(&relay))));

    let second = nid(&kp(35));
    mgr_a.known_peers.push(second);
    sort_node_ids(&mut mgr_a.known_peers);
    let actions = mgr_a.tick(
        t0 + Duration::from_secs(3),
        &[inputs[0], PeerEvalInput::new(second)],
        &[],
    );
    assert!(actions.iter().any(|a| matches!(a, ClientAction::ControlWake { relay: r, peer, .. } if *r == nid(&relay) && *peer == second)));

    let peer = *nid(&node_b).as_bytes();
    let last_ack = t0 + Duration::from_millis(3100);
    mgr_a.send_quic(peer, &[0x40; 64], last_ack).unwrap();
    mgr_a.on_flow_idle(nid(&node_b));
    let resumed = last_ack + Duration::from_secs(3);
    mgr_a.tick(resumed, &inputs, &[]);
    assert!(mgr_a.has_active_peer_relay(peer));
    mgr_a.send_quic(peer, &[0x40; 64], resumed).unwrap();
    mgr_a.tick(resumed + Duration::from_secs(2), &inputs, &[]);
    assert!(mgr_a.in_failover_dual_send(peer, resumed + Duration::from_secs(2)));

    // The relay, or the peer, repeats one probe: only the burst is answered.
    let t_flood = t0 + Duration::from_secs(60);
    let Some(ClientAction::SendUdp { bytes, .. }) =
        mgr_a.send_relayed_ping(nid(&relay), nid(&node_b), t_flood)
    else {
        panic!("expected UDP probe");
    };
    let (_, _, payload) = RelaySend::decode_parts(&bytes).unwrap();
    let repeated = RelayMessage::Recv(latchet_proto::relay::Recv {
        src: nid(&node_a),
        payload: payload.to_vec(),
    })
    .encode()
    .unwrap();
    let answered: usize = (0..200)
        .map(|_| {
            mgr_b
                .on_udp_message(nid(&relay), addr, &repeated, t_flood)
                .len()
        })
        .sum();
    assert_eq!(answered, 20);
}

#[test]
fn reauth_retries_and_recovers_after_dropped_packet() {
    let server = kp(41);
    let node_a = kp(42);
    let relay = kp(43);
    let net = NetworkId::from_bytes([0xDD; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr = PeerRelayManager::new(nid(&node_a), &[42u8; 32], trust);
    mgr.local_net = Some(net);
    let addr: SocketAddr = "203.0.113.41:50000".parse().unwrap();
    let now_unix = unix_secs();
    let new_exp = now_unix + 1800;
    mgr.apply_peer_relays(PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: vec![PeerRelayCandidate {
            id: peer_relay_id(nid(&relay)),
            key: nid(&relay),
            udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
            home_relay: None,
            peers: vec![],
            ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), new_exp),
        }],
    });

    let t0 = Instant::now();
    mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
        transport: LinkTransport::Direct(addr),
        keepalive: Duration::from_secs(30),
        last_rx: t0,
        last_keepalive_sent: None,
        keepalive_nonce: None,
        missed_keepalives: 0,
        session_ticket_exp: now_unix + 300,
        last_used: t0,
    });

    // Initial re-auth HELLO emitted.
    let a0 = mgr.tick(t0, &[], &[]);
    assert_eq!(a0.len(), 1);
    let Some(Handshake {
        stage: HsStage::ReauthHello,
        nonce: first_nonce,
        ..
    }) = mgr.relay(&nid(&relay)).unwrap().hs
    else {
        panic!("reauth_hello set");
    };

    // Dropped HELLO must be retried after HANDSHAKE_RETRY (250 ms).
    let a1 = mgr.tick(t0 + Duration::from_millis(300), &[], &[]);
    assert_eq!(a1.len(), 1, "reauth HELLO must retry on packet loss");

    // After 3s timeout, stale reauth_hello is cleared and a fresh HELLO starts.
    let a2 = mgr.tick(t0 + Duration::from_secs(4), &[], &[]);
    assert_eq!(a2.len(), 1, "timed-out reauth must start a fresh HELLO");
    let Some(Handshake {
        stage: HsStage::ReauthHello,
        nonce: second_nonce,
        ..
    }) = mgr.relay(&nid(&relay)).unwrap().hs
    else {
        panic!("fresh reauth_hello set");
    };
    assert_ne!(first_nonce, second_nonce);

    // Deliver CHALLENGE -> moves to reauth_cookie and emits AUTH.
    let ch = RelayMessage::Challenge(latchet_proto::relay::Challenge {
        nonce: second_nonce,
        cookie: [0x55; COOKIE_LEN],
        observed_addr: EndpointAddr::from_socket_addr(addr).unwrap(),
    })
    .encode()
    .unwrap();
    let a3 = mgr.on_udp_message(nid(&relay), addr, &ch, t0 + Duration::from_secs(4));
    assert_eq!(a3.len(), 1);
    assert!(matches!(
        mgr.relay(&nid(&relay)).unwrap().hs,
        Some(Handshake {
            stage: HsStage::Auth { .. },
            ..
        })
    ));

    // Dropped AUTH must also retry after HANDSHAKE_RETRY.
    let a4 = mgr.tick(t0 + Duration::from_millis(4300), &[], &[]);
    assert_eq!(a4.len(), 1, "reauth AUTH must retry on packet loss");

    // Timeout clears stuck reauth_cookie so renewal never wedges permanently.
    let a5 = mgr.tick(t0 + Duration::from_secs(8), &[], &[]);
    assert_eq!(
        a5.len(),
        1,
        "timed-out reauth AUTH must recover with new HELLO"
    );
    assert!(matches!(
        mgr.relay(&nid(&relay)).unwrap().hs,
        Some(Handshake {
            stage: HsStage::ReauthHello,
            ..
        })
    ));
}

#[test]
fn high_loss_direct_or_platform_triggers_peer_relay_activation_and_switch() {
    let server = kp(51);
    let node_a = kp(52);
    let peer_b = kp(53);
    let relay = kp(54);
    let net = NetworkId::from_bytes([0xEE; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr = PeerRelayManager::new(nid(&node_a), &[52u8; 32], trust);
    mgr.local_net = Some(net);
    mgr.known_peers.push(nid(&peer_b));
    let addr: SocketAddr = "203.0.113.51:50000".parse().unwrap();
    mgr.apply_peer_relays(PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: vec![PeerRelayCandidate {
            id: peer_relay_id(nid(&relay)),
            key: nid(&relay),
            udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
            home_relay: None,
            peers: vec![],
            ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), unix_secs() + 1800),
        }],
    });

    let t0 = Instant::now();
    // Baseline direct QUIC stats: healthy direct path does NOT activate idle peer relay.
    let base_in = vec![PeerEvalInput {
        peer: nid(&peer_b),
        direct_ready: true,
        direct_rtt_ms: Some(15.0),
        direct_loss_pct: None,
        platform_ready: true,
        platform_tcp: false,
        platform_rtt_ms: Some(200.0),
        platform_loss_pct: None,
        quic: Some(PeerQuicStats {
            rtt_us: 15_000,
            sent_packets: 100,
            lost_packets: 0,
            acks_rx: 50,
        }),
    }];
    let a0 = mgr.tick(t0, &base_in, &[]);
    assert!(a0.is_empty(), "healthy direct path must stay lazy");
    assert!(mgr.relay(&nid(&relay)).unwrap().is_idle());

    // Now direct path suffers 30% QUIC loss over 40 sent packets (>= 20 threshold).
    let lossy_in = vec![PeerEvalInput {
        quic: Some(PeerQuicStats {
            rtt_us: 15_000,
            sent_packets: 140,
            lost_packets: 12,
            acks_rx: 60,
        }),
        ..base_in[0]
    }];
    let a1 = mgr.tick(t0 + Duration::from_secs(1), &lossy_in, &[]);
    assert!(
        !a1.is_empty(),
        "degraded (>=20% loss) direct path must activate peer relay"
    );
    assert!(matches!(
        mgr.relay(&nid(&relay)).unwrap().hs,
        Some(Handshake {
            stage: HsStage::DirectHello { .. },
            ..
        })
    ));

    // Once the peer relay is Ready and measured clean, degraded direct switches to peer relay.
    let entry = mgr.relay_mut(&nid(&relay)).unwrap();
    entry.hs = None;
    entry.ready = Some(ReadySession {
        transport: LinkTransport::Direct(addr),
        keepalive: Duration::from_secs(10),
        last_rx: t0 + Duration::from_secs(2),
        last_keepalive_sent: None,
        keepalive_nonce: None,
        missed_keepalives: 0,
        session_ticket_exp: unix_secs() + 1800,
        last_used: t0 + Duration::from_secs(2),
    });
    let m = metrics_entry(&mut mgr.metrics, (nid(&relay), nid(&peer_b)));
    m.record_probe_rtt(20.0);
    m.record_probe_rtt(20.0);
    m.record_probe_rtt(20.0);
    mgr.tick(t0 + Duration::from_secs(2), &lossy_in, &[]);
    assert!(
        mgr.active_path_info(*nid(&peer_b).as_bytes()).is_some(),
        "clean peer relay must take over from >=20% loss direct path"
    );

    // The peer is still visible, but the last QUIC connection has closed.
    let idle = t0 + Duration::from_secs(62);
    assert!(mgr.tick(idle, &[], &[]).is_empty());
    assert!(!mgr.has_live_work());
}

#[test]
fn chained_session_clears_active_peer_on_platform_removal_and_network_change() {
    use latchet_proto::identity::NodeName;
    use latchet_proto::netmap::{Network, Peer, Relay, SelfNode};
    use latchet_proto::policy::AllowList;
    let server = kp(61);
    let node_a = kp(62);
    let peer_b = kp(63);
    let relay = kp(64);
    let plat_key = kp(65);
    let net = NetworkId::from_bytes([0xEF; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr = PeerRelayManager::new(nid(&node_a), &[62u8; 32], trust);

    let r1 = RelayId::parse("r1").unwrap();
    let make_netmap = |with_r1: bool| Netmap {
        version: 1,
        network: Network {
            id: net,
            suffix: "example.internal".to_owned(),
        },
        self_node: SelfNode {
            key: nid(&node_a),
            name: NodeName::parse("a").unwrap(),
            tags: vec![],
            ip6: latchet_proto::names::node_ip6(&net, &nid(&node_a)),
            expires_at: None,
            routes_out: None,
            routes_in: None,
        },
        peers: vec![Peer {
            key: nid(&peer_b),
            name: NodeName::parse("b").unwrap(),
            tags: vec![],
            ip6: latchet_proto::names::node_ip6(&net, &nid(&peer_b)),
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            offers: Default::default(),
            online: true,
            paused: false,
            allow_in: AllowList::default(),
            allow_out: AllowList::default(),
            lock: None,
            shared: false,
        }],
        relays: if with_r1 {
            vec![Relay {
                id: r1.clone(),
                key: nid(&plat_key),
                udp: vec![],
                tcp: vec![],
                region: "default".to_owned(),
                shared: false,
            }]
        } else {
            vec![]
        },
        relay_ticket: RelayTicket {
            payload: "e30".to_owned(),
            sig: "AA".to_owned(),
        },
        endpoints: vec![],
        server_time: 1,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    };

    mgr.on_netmap(&make_netmap(true));
    let addr: SocketAddr = "203.0.113.61:50000".parse().unwrap();
    mgr.apply_peer_relays(PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: vec![PeerRelayCandidate {
            id: peer_relay_id(nid(&relay)),
            key: nid(&relay),
            udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
            home_relay: Some(r1.clone()),
            peers: vec![],
            ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), unix_secs() + 1800),
        }],
    });

    let t0 = Instant::now();
    let pidx = mgr.platform_idx(&r1).unwrap();
    mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
        transport: LinkTransport::Chained(pidx),
        keepalive: Duration::from_secs(10),
        last_rx: t0,
        last_keepalive_sent: None,
        keepalive_nonce: None,
        missed_keepalives: 0,
        session_ticket_exp: unix_secs() + 1800,
        last_used: t0,
    });
    mgr.peer_state_mut(nid(&peer_b)).active = Some(ActivePeerRelay::new(nid(&relay), true, t0));
    assert!(mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));

    // Removing r1 invalidates the chained session and MUST clear active peer routing.
    mgr.on_netmap(&make_netmap(false));
    assert!(!mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
    assert!(!mgr.relay(&nid(&relay)).unwrap().is_ready());

    // Host network change resets ready sessions and MUST also clear active peer routing.
    mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
        transport: LinkTransport::Direct(addr),
        keepalive: Duration::from_secs(10),
        last_rx: t0,
        last_keepalive_sent: None,
        keepalive_nonce: None,
        missed_keepalives: 0,
        session_ticket_exp: unix_secs() + 1800,
        last_used: t0,
    });
    mgr.peer_state_mut(nid(&peer_b)).active = Some(ActivePeerRelay::new(nid(&relay), false, t0));
    assert!(mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
    mgr.on_network_change();
    assert!(!mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
    assert!(!mgr.relay(&nid(&relay)).unwrap().is_ready());
}

/// Linux release microbenchmark. Run in separate processes with PROBE_COUNT=0 and 8.
#[test]
#[ignore]
fn measure_candidate_probes() {
    let count: u8 = std::env::var("PROBE_COUNT").unwrap().parse().unwrap();
    let server = kp(31);
    let node_a = kp(32);
    let node_b = kp(33);
    let net = NetworkId::from_bytes([0xCC; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr_a = PeerRelayManager::new(nid(&node_a), &[32u8; 32], trust.clone());
    let mut mgr_b = PeerRelayManager::new(nid(&node_b), &[33u8; 32], trust);
    mgr_a.local_net = Some(net);
    mgr_b.local_net = Some(net);
    mgr_a.known_peers.push(nid(&node_b));
    mgr_b.known_peers.push(nid(&node_a));

    let keys: Vec<_> = (0..count).map(|i| nid(&kp(40 + i))).collect();
    let make_ev = |client| PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: keys
            .iter()
            .enumerate()
            .map(|(i, &key)| PeerRelayCandidate {
                id: peer_relay_id(key),
                key,
                udp: vec![EndpointAddr::from_socket_addr(SocketAddr::from((
                    [203, 0, 113, 19],
                    50000 + i as u16,
                )))
                .unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, client, net, key, unix_secs() + 1800),
            })
            .collect(),
    };
    let t0 = Instant::now();
    for (mgr, client) in [(&mut mgr_a, nid(&node_a)), (&mut mgr_b, nid(&node_b))] {
        let mut event = make_ev(client);
        event.relays.sort_by_key(|r| r.key);
        assert_eq!(mgr.apply_peer_relays(event), Some(false));
        for (i, key) in keys.iter().enumerate() {
            let addr = SocketAddr::from(([203, 0, 113, 19], 50000 + i as u16));
            mgr.relay_mut(key).unwrap().ready = Some(ReadySession {
                transport: LinkTransport::Direct(addr),
                keepalive: Duration::from_secs(10),
                last_rx: t0,
                last_keepalive_sent: None,
                keepalive_nonce: None,
                missed_keepalives: 0,
                session_ticket_exp: unix_secs() + 1800,
                last_used: t0,
            });
        }
    }
    let cpu = || {
        let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
        stat.rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .skip(11)
            .take(2)
            .map(|x| x.parse::<u64>().unwrap())
            .sum::<u64>()
    };
    let rss = || {
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .unwrap()
            .to_owned()
    };
    let before = cpu();
    let rounds = 2000;
    for round in 0..rounds {
        let t_send = t0 + Duration::from_secs(round * 2);
        for (i, &key) in keys.iter().enumerate() {
            let addr = SocketAddr::from(([203, 0, 113, 19], 50000 + i as u16));
            let ping_action = mgr_a
                .send_relayed_ping(key, nid(&node_b), t_send)
                .expect("relayed ping");
            let ClientAction::SendUdp { bytes: send_a, .. } = ping_action else {
                panic!("expected SendUdp");
            };
            let (_, _, ping_payload) = RelaySend::decode_parts(&send_a).unwrap();
            let recv_at_b = RelayMessage::Recv(latchet_proto::relay::Recv {
                src: nid(&node_a),
                payload: ping_payload.to_vec(),
            })
            .encode()
            .unwrap();
            let b_actions = mgr_b.on_udp_message(key, addr, &recv_at_b, t_send);
            assert_eq!(b_actions.len(), 1, "B must reply with a valid PONG");
            let ClientAction::SendUdp { bytes: send_b, .. } = &b_actions[0] else {
                panic!("expected SendUdp PONG");
            };
            let (_, _, pong_payload) = RelaySend::decode_parts(send_b).unwrap();
            let recv_at_a = RelayMessage::Recv(latchet_proto::relay::Recv {
                src: nid(&node_b),
                payload: pong_payload.to_vec(),
            })
            .encode()
            .unwrap();
            mgr_a.on_udp_message(key, addr, &recv_at_a, t_send + Duration::from_millis(1));
        }
    }
    println!(
        "probe pair: candidates={count} simulated_seconds={} thread_ticks={} {}",
        rounds * 2,
        cpu() - before,
        rss()
    );
}

fn synth_node_id(index: usize) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
    bytes[31] = 0x5A;
    NodeId::from_bytes(bytes)
}

fn setup_scaled_manager(
    peer_count: usize,
    relay_count: usize,
    t0: Instant,
) -> (PeerRelayManager, Vec<NodeId>, Vec<(NodeId, SocketAddr)>) {
    let server = kp(71);
    let local = kp(72);
    let net = NetworkId::from_bytes([0xAB; 16]);
    let trust = ServerKeyTrust::new(nid(&server), None);
    let mut mgr = PeerRelayManager::new(nid(&local), &[72u8; 32], trust);
    mgr.local_net = Some(net);

    let peers: Vec<NodeId> = (0..peer_count).map(synth_node_id).collect();
    mgr.known_peers = peers.clone();
    mgr.known_peers.sort_unstable_by_key(|k| *k.as_bytes());

    let relays: Vec<(NodeId, SocketAddr)> = (0..relay_count)
        .map(|i| {
            let key = nid(&kp(80 + i as u8));
            let addr = SocketAddr::from(([203, 0, 113, 90], 51000 + i as u16));
            (key, addr)
        })
        .collect();

    let ev = PeerRelaysEvent {
        version: 1,
        host_allowed: false,
        relays: relays
            .iter()
            .map(|&(key, addr)| PeerRelayCandidate {
                id: peer_relay_id(key),
                key,
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, nid(&local), net, key, unix_secs() + 1800),
            })
            .collect(),
    };
    assert_eq!(mgr.apply_peer_relays(ev), Some(false));

    for &(relay_key, addr) in &relays {
        mgr.relay_mut(&relay_key).unwrap().ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(30),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        });
    }

    for (pi, &peer) in peers.iter().enumerate() {
        let best_relay_idx = pi % relay_count;
        for (ri, &(relay_key, _)) in relays.iter().enumerate() {
            let m = metrics_entry(&mut mgr.metrics, (relay_key, peer));
            let rtt = if ri == best_relay_idx {
                15.0
            } else {
                40.0 + ri as f64 * 5.0
            };
            m.record_probe_rtt(rtt);
            m.record_probe_rtt(rtt);
            m.record_probe_rtt(rtt);
            m.last_probe_sent = Some(t0);
        }
        let best_relay = relays[best_relay_idx].0;
        mgr.peer_state_mut(peer).active = Some(ActivePeerRelay::new(best_relay, false, t0));
    }

    (mgr, peers, relays)
}

#[test]
fn try_send_quic_distinguishes_inactive_oversized_and_valid() {
    let t0 = Instant::now();
    let (mut mgr, peers, _relays) = setup_scaled_manager(2, 1, t0);
    let active_peer = peers[0];
    let inactive_peer = peers[1];
    mgr.peer_state_mut(inactive_peer).active = None;

    assert!(matches!(
        mgr.try_send_quic(*inactive_peer.as_bytes(), &[0x40; 64], t0),
        PeerRelaySend::NotActive
    ));

    let oversized = vec![0x40u8; MAX_PEER_RELAY_PAYLOAD + 1];
    assert!(matches!(
        mgr.try_send_quic(*active_peer.as_bytes(), &oversized, t0),
        PeerRelaySend::Dropped
    ));
    assert!(mgr
        .peer_state(active_peer)
        .and_then(|p| p.active)
        .and_then(|a| a.oversized_drop_until)
        .is_some());

    assert!(matches!(
        mgr.try_send_quic(*active_peer.as_bytes(), &[0x40; 64], t0),
        PeerRelaySend::Send { .. }
    ));
    assert_eq!(
        mgr.peer_state(active_peer)
            .and_then(|p| p.active)
            .and_then(|a| a.tx_without_rx_since),
        Some(t0)
    );
}

#[test]
fn sparse_maps_shrink_after_netmap_and_relay_pruning() {
    use latchet_proto::identity::NodeName;
    use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};
    use latchet_proto::policy::AllowList;

    let t0 = Instant::now();
    let (mut mgr, peers, _relays) = setup_scaled_manager(256, 4, t0);
    let net = mgr.local_net.unwrap();
    let kept = peers[0];
    let peers_cap_before = mgr.peers.capacity();
    let metrics_cap_before = mgr.metrics.capacity();
    assert!(peers_cap_before >= 256);
    assert!(metrics_cap_before >= 1024);

    let netmap = Netmap {
        version: 2,
        network: Network {
            id: net,
            suffix: "example.internal".to_owned(),
        },
        self_node: SelfNode {
            key: mgr.local,
            name: NodeName::parse("self").unwrap(),
            tags: vec![],
            ip6: latchet_proto::names::node_ip6(&net, &mgr.local),
            expires_at: None,
            routes_out: None,
            routes_in: None,
        },
        peers: vec![Peer {
            key: kept,
            name: NodeName::parse("kept").unwrap(),
            tags: vec![],
            ip6: latchet_proto::names::node_ip6(&net, &kept),
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            offers: Default::default(),
            online: true,
            paused: false,
            allow_in: AllowList::default(),
            allow_out: AllowList::default(),
            lock: None,
            shared: false,
        }],
        relays: vec![],
        relay_ticket: RelayTicket {
            payload: "e30".to_owned(),
            sig: "AA".to_owned(),
        },
        endpoints: vec![],
        server_time: 2,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    };

    mgr.on_netmap(&netmap);
    assert_eq!(mgr.peers.len(), 1);
    assert_eq!(mgr.metrics.len(), 4);
    assert!(mgr.peers.capacity() < peers_cap_before);
    assert!(mgr.metrics.capacity() < metrics_cap_before);

    assert_eq!(
        mgr.apply_peer_relays(PeerRelaysEvent {
            version: 2,
            host_allowed: false,
            relays: vec![],
        }),
        Some(false)
    );
    assert!(mgr.metrics.is_empty());
    assert_eq!(mgr.metrics.capacity(), 0);
}

#[test]
fn scaling_1000_peers_8_relays_stays_bounded() {
    let t0 = Instant::now();
    let (mut mgr, peers, relays) = setup_scaled_manager(1_000, 8, t0);
    let inputs: Vec<PeerEvalInput> = peers
        .iter()
        .map(|&peer| PeerEvalInput {
            peer,
            direct_ready: false,
            direct_rtt_ms: None,
            direct_loss_pct: None,
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(120.0),
            platform_loss_pct: Some(0.0),
            quic: Some(PeerQuicStats {
                rtt_us: 15_000,
                sent_packets: 100,
                lost_packets: 0,
                acks_rx: 50,
            }),
        })
        .collect();

    let t1 = t0 + Duration::from_millis(250);
    let start = Instant::now();
    let _actions = mgr.tick(t1, &inputs, &[]);
    let tick_elapsed = start.elapsed();

    assert!(
        tick_elapsed < crate::path::multihop::EVAL_INTERVAL,
        "1000-peer/8-relay tick took {tick_elapsed:?}, exceeding EVAL_INTERVAL"
    );
    for &peer in &peers {
        assert!(mgr.has_active_peer_relay(*peer.as_bytes()));
    }

    // Verify outbound send_quic and inbound Recv on the last peer.
    let last_peer = *peers.last().unwrap();
    let (relay_key, relay_addr) = relays[(peers.len() - 1) % relays.len()];
    assert!(mgr
        .send_quic(*last_peer.as_bytes(), &[0x40; 64], t1)
        .is_some());
    let recv_frame = RelayMessage::Recv(latchet_proto::relay::Recv {
        src: last_peer,
        payload: vec![0x40; 64],
    })
    .encode()
    .unwrap();
    let rx_actions = mgr.on_udp_message(relay_key, relay_addr, &recv_frame, t1);
    assert_eq!(rx_actions.len(), 1);
    assert!(mgr
        .peer_state(last_peer)
        .and_then(|p| p.active)
        .is_some_and(|a| a.established && a.tx_without_rx_since.is_none()));

    // Dropping active_peers clears all active routes and expires idle relays after timeout.
    mgr.tick(t1 + IDLE_SESSION_TIMEOUT, &[], &[]);
    assert!(!mgr.has_active_or_dual());
    assert!(!mgr.has_live_work());
}

/// Release scaling benchmark across 50, 200, 500, and 1,000 peers with 8 relays.
#[test]
#[ignore]
fn measure_peer_relay_scaling() {
    for peer_count in [50usize, 200, 500, 1_000] {
        let t0 = Instant::now();
        let (mut mgr, peers, relays) = setup_scaled_manager(peer_count, 8, t0);
        let inputs: Vec<PeerEvalInput> = peers
            .iter()
            .map(|&peer| PeerEvalInput {
                peer,
                direct_ready: false,
                direct_rtt_ms: None,
                direct_loss_pct: None,
                platform_ready: true,
                platform_tcp: false,
                platform_rtt_ms: Some(120.0),
                platform_loss_pct: Some(0.0),
                quic: Some(PeerQuicStats {
                    rtt_us: 15_000,
                    sent_packets: 100,
                    lost_packets: 0,
                    acks_rx: 50,
                }),
            })
            .collect();

        // Warm up once, then average 20 ticks.
        let t_tick = t0 + Duration::from_millis(250);
        let _ = mgr.tick(t_tick, &inputs, &[]);
        let tick_iters = 20u32;
        let tick_start = Instant::now();
        for _ in 0..tick_iters {
            let _ = mgr.tick(t_tick, &inputs, &[]);
        }
        let tick_ms = tick_start.elapsed().as_secs_f64() * 1000.0 / f64::from(tick_iters);

        // Measure outbound try_send_quic / send_quic on the last peer.
        let target_peer = *peers.last().unwrap();
        let target_key = *target_peer.as_bytes();
        let payload = [0x40u8; 64];
        let send_iters = 10_000u32;
        let send_start = Instant::now();
        for _ in 0..send_iters {
            let res = mgr.try_send_quic(target_key, &payload, t_tick);
            assert!(matches!(res, PeerRelaySend::Send { .. }));
        }
        let send_ns = send_start.elapsed().as_nanos() as f64 / f64::from(send_iters);

        // Measure inbound Recv on the last peer.
        let (relay_key, relay_addr) = relays[(peer_count - 1) % relays.len()];
        let recv_frame = RelayMessage::Recv(latchet_proto::relay::Recv {
            src: target_peer,
            payload: payload.to_vec(),
        })
        .encode()
        .unwrap();
        let recv_iters = 10_000u32;
        let recv_start = Instant::now();
        for _ in 0..recv_iters {
            let actions = mgr.on_udp_message(relay_key, relay_addr, &recv_frame, t_tick);
            assert_eq!(actions.len(), 1);
        }
        let recv_ns = recv_start.elapsed().as_nanos() as f64 / f64::from(recv_iters);

        println!(
            "peers={peer_count:4} relays=8 tick={tick_ms:6.3} ms send_quic={send_ns:7.1} ns inbound_recv={recv_ns:7.1} ns"
        );
    }
}
