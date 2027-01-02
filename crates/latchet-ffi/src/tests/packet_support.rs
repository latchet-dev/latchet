//! Test support for packet-mode FFI tests: in-process QUIC fake routers,
//! a minimal control server, and IPv4/TCP/UDP packet builders.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latchet::{ErrorCode, Node};
use latchet_proto::errors::ErrorObject;
use latchet_proto::identity::NodeId as ProtoNodeId;
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteOut;
use latchet_tun::{Stack, TcpFlow};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::interface_addresses;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouterBehavior {
    Echo,
    Refuse,
    Hold,
}

/// What a router says to a name lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LookupMode {
    /// Every name has this address.
    Answer(Ipv4Addr),
    /// Its own DNS server gives it none.
    Broken,
    /// An older version, which does not know the request.
    Old,
    /// No answer at all.
    Silent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RecordedDial {
    pub(super) router: ProtoNodeId,
    pub(super) kind: &'static str,
    pub(super) target: String,
    pub(super) port: u16,
}

#[derive(Debug)]
struct AllowAnyPeer;

impl latchet_core::tls::PeerFilter for AllowAnyPeer {
    fn allows(&self, _key: &latchet_core::tls::NodeKey) -> bool {
        true
    }
}

pub(super) struct FakeRouter {
    pub(super) key: ProtoNodeId,
    pub(super) addr: SocketAddr,
    behavior: Arc<Mutex<RouterBehavior>>,
    pub(super) lookups: Arc<Mutex<LookupMode>>,
    pub(super) release_hold: Arc<tokio::sync::Notify>,
    dials: Arc<Mutex<Vec<RecordedDial>>>,
    pub(super) tcp_resets: Arc<AtomicUsize>,
    pub(super) tcp_fins: Arc<AtomicUsize>,
    pub(super) tcp_bytes: Arc<Mutex<Vec<u8>>>,
    pub(super) udp_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    endpoint: quinn::Endpoint,
    proxy_task: JoinHandle<()>,
    task: JoinHandle<()>,
}

impl FakeRouter {
    pub(super) async fn start(dials: Arc<Mutex<Vec<RecordedDial>>>) -> Self {
        let identity = Arc::new(latchet_core::tls::Identity::generate().expect("identity"));
        let key = ProtoNodeId::from_bytes(identity.node_key());
        let signer = Arc::new(
            ring::signature::Ed25519KeyPair::from_pkcs8(&identity.to_pkcs8()).expect("signer"),
        );
        let tls_cfg = latchet_core::tls::server_config(&identity, Arc::new(AllowAnyPeer))
            .expect("tls server config");
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("quic tls"),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65536));
        transport.datagram_send_buffer_size(65536);
        server_config.transport_config(Arc::new(transport));

        let mut ep_cfg = quinn::EndpointConfig::default();
        ep_cfg.grease_quic_bit(false);
        let quic_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind quic udp");
        let quic_addr = quic_sock.local_addr().expect("quic addr");
        let endpoint = quinn::Endpoint::new(
            ep_cfg,
            Some(server_config),
            quic_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("quinn endpoint");

        // Front UDP socket on a non-loopback host IPv4 (direct path ignores
        // loopback candidates) that answers Latchet path PING probes with a
        // signed PONG and forwards QUIC packets to/from the quinn endpoint.
        let bind_ip = interface_addresses()
            .into_iter()
            .find(|(_, ip)| !ip.is_loopback() && !ip.is_link_local())
            .map(|(_, ip)| ip)
            .unwrap_or(Ipv4Addr::LOCALHOST);
        let front = tokio::net::UdpSocket::bind((bind_ip, 0))
            .await
            .expect("bind front udp");
        let addr = front.local_addr().expect("front addr");
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind back udp");
        let proxy_task = tokio::spawn(async move {
            let mut fbuf = [0u8; 2048];
            let mut bbuf = [0u8; 2048];
            let mut peer_addr: Option<SocketAddr> = None;
            loop {
                tokio::select! {
                    res = front.recv_from(&mut fbuf) => {
                        let Ok((n, from)) = res else { break };
                        let pkt = &fbuf[..n];
                        if let Ok(ping) = latchet_proto::path::Ping::decode(pkt) {
                            let obs = latchet_proto::ip::EndpointAddr::parse(&from.to_string())
                                .expect("obs addr");
                            let mut pong = latchet_proto::path::Pong::new(
                                ping.tx_id,
                                key,
                                ping.from,
                                obs,
                            );
                            let sig = signer.sign(&pong.signing_bytes());
                            pong.sig.copy_from_slice(sig.as_ref());
                            let _ = front.send_to(&pong.encode(), from).await;
                        } else {
                            peer_addr = Some(from);
                            let _ = back.send_to(pkt, quic_addr).await;
                        }
                    }
                    res = back.recv_from(&mut bbuf) => {
                        let Ok((n, _)) = res else { break };
                        if let Some(to) = peer_addr {
                            let _ = front.send_to(&bbuf[..n], to).await;
                        }
                    }
                }
            }
        });

        let behavior = Arc::new(Mutex::new(RouterBehavior::Echo));
        let release_hold = Arc::new(tokio::sync::Notify::new());
        let lookups = Arc::new(Mutex::new(LookupMode::Answer(Ipv4Addr::new(192, 0, 2, 1))));
        let lookup_mode = Arc::clone(&lookups);
        let tcp_resets = Arc::new(AtomicUsize::new(0));
        let tcp_fins = Arc::new(AtomicUsize::new(0));
        let tcp_bytes = Arc::new(Mutex::new(Vec::new()));
        let udp_datagrams = Arc::new(Mutex::new(Vec::new()));

        let ep = endpoint.clone();
        let b = Arc::clone(&behavior);
        let hold = Arc::clone(&release_hold);
        let rec = Arc::clone(&dials);
        let resets = Arc::clone(&tcp_resets);
        let fins = Arc::clone(&tcp_fins);
        let bytes = Arc::clone(&tcp_bytes);
        let dgrams = Arc::clone(&udp_datagrams);
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let b = Arc::clone(&b);
                let hold = Arc::clone(&hold);
                let rec = Arc::clone(&rec);
                let resets = Arc::clone(&resets);
                let fins = Arc::clone(&fins);
                let bytes = Arc::clone(&bytes);
                let dgrams = Arc::clone(&dgrams);
                let lookup_mode = Arc::clone(&lookup_mode);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let conn_d = conn.clone();
                    let dgrams_rx = Arc::clone(&dgrams);
                    tokio::spawn(async move {
                        while let Ok(raw) = conn_d.read_datagram().await {
                            if !raw.is_empty() {
                                dgrams_rx.lock().unwrap().push(raw.to_vec());
                                let _ = conn_d.send_datagram(raw);
                            }
                        }
                    });
                    let next_flow = Arc::new(AtomicUsize::new(1));
                    loop {
                        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                            break;
                        };
                        let b = Arc::clone(&b);
                        let hold = Arc::clone(&hold);
                        let rec = Arc::clone(&rec);
                        let resets = Arc::clone(&resets);
                        let fins = Arc::clone(&fins);
                        let bytes = Arc::clone(&bytes);
                        let next_flow = Arc::clone(&next_flow);
                        let lookup_mode = Arc::clone(&lookup_mode);
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 300];
                            if recv.read_exact(&mut hdr[..1]).await.is_err() {
                                return;
                            }
                            let used = match hdr[0] {
                                latchet_proto::session::STREAM_TCP_CONNECT_VIA
                                | latchet_proto::session::STREAM_UDP_ASSOC_VIA => {
                                    if recv.read_exact(&mut hdr[1..4]).await.is_err() {
                                        return;
                                    }
                                    let len = hdr[3] as usize;
                                    if recv.read_exact(&mut hdr[4..4 + len]).await.is_err() {
                                        return;
                                    }
                                    4 + len
                                }
                                latchet_proto::session::STREAM_ICMP_ECHO_VIA => {
                                    if recv.read_exact(&mut hdr[1..2]).await.is_err() {
                                        return;
                                    }
                                    let len = hdr[1] as usize;
                                    if recv.read_exact(&mut hdr[2..2 + len]).await.is_err() {
                                        return;
                                    }
                                    2 + len
                                }
                                latchet_proto::session::STREAM_PING => {
                                    if recv.read_exact(&mut hdr[1..9]).await.is_err() {
                                        return;
                                    }
                                    let _ = send.write_all(&hdr[1..9]).await;
                                    let _ = send.finish();
                                    return;
                                }
                                latchet_proto::session::STREAM_LOOKUP => {
                                    use latchet_proto::session::{LookupReply, StreamStatus};
                                    let mode = *lookup_mode.lock().unwrap();
                                    let reply = match mode {
                                        LookupMode::Answer(address) => {
                                            LookupReply::Found(vec![address])
                                        }
                                        LookupMode::Broken => LookupReply::Refused {
                                            status: StreamStatus::TargetUnreachable,
                                        },
                                        LookupMode::Old => {
                                            let code =
                                                latchet_proto::session::STREAM_ERROR_UNKNOWN_STREAM_TYPE;
                                            let _ = send.reset(code.into());
                                            return;
                                        }
                                        LookupMode::Silent => {
                                            let _ = send.stopped().await;
                                            return;
                                        }
                                    };
                                    let _ = recv.read_to_end(300).await;
                                    let _ = send.write_all(&reply.encode().expect("reply")).await;
                                    let _ = send.finish();
                                    return;
                                }
                                _ => return,
                            };
                            let Ok((parsed, _)) =
                                latchet_proto::session::StreamHeader::decode(&hdr[..used])
                            else {
                                return;
                            };
                            let (kind, target, port) = match parsed {
                                latchet_proto::session::StreamHeader::TcpConnectVia {
                                    port,
                                    target,
                                } => ("tcp", target.to_string(), port),
                                latchet_proto::session::StreamHeader::UdpAssocVia {
                                    port,
                                    target,
                                } => ("udp", target.to_string(), port),
                                latchet_proto::session::StreamHeader::IcmpEchoVia { target } => {
                                    ("icmp", target.to_string(), 0)
                                }
                                _ => return,
                            };
                            rec.lock().unwrap().push(RecordedDial {
                                router: key,
                                kind,
                                target,
                                port,
                            });
                            let mode = *b.lock().unwrap();
                            match mode {
                                RouterBehavior::Refuse => {
                                    let _ = send
                                        .write_all(&[
                                            latchet_proto::session::StreamStatus::PortNotPublished
                                                as u8,
                                        ])
                                        .await;
                                    let _ = send.finish();
                                    return;
                                }
                                RouterBehavior::Hold => {
                                    hold.notified().await;
                                    return;
                                }
                                RouterBehavior::Echo => {}
                            }
                            match kind {
                                "tcp" => {
                                    let _ = send
                                        .write_all(&[
                                            latchet_proto::session::StreamStatus::Success as u8
                                        ])
                                        .await;
                                    let mut buf = [0u8; 1024];
                                    loop {
                                        match recv.read(&mut buf).await {
                                            Ok(Some(n)) => {
                                                bytes.lock().unwrap().extend_from_slice(&buf[..n]);
                                                let _ = send.write_all(&buf[..n]).await;
                                            }
                                            Ok(None) => {
                                                fins.fetch_add(1, Ordering::SeqCst);
                                                let _ = send.finish();
                                                break;
                                            }
                                            Err(quinn::ReadError::Reset(_)) => {
                                                resets.fetch_add(1, Ordering::SeqCst);
                                                break;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                                "udp" => {
                                    let flow_id = next_flow.fetch_add(1, Ordering::SeqCst) as u64;
                                    let reply =
                                        latchet_proto::session::UdpAssocReply::Accepted { flow_id }
                                            .encode()
                                            .expect("encode udp reply");
                                    let _ = send.write_all(&reply).await;
                                    let _ = recv.read_to_end(16).await;
                                }
                                "icmp" => {
                                    let mut prefix = [0u8; 7];
                                    if recv.read_exact(&mut prefix).await.is_err() {
                                        return;
                                    }
                                    let plen = u16::from_be_bytes([prefix[5], prefix[6]]) as usize;
                                    let mut raw = vec![0u8; 7 + plen];
                                    raw[..7].copy_from_slice(&prefix);
                                    if plen > 0 && recv.read_exact(&mut raw[7..]).await.is_err() {
                                        return;
                                    }
                                    let Ok(req) =
                                        latchet_proto::session::IcmpEchoRequest::decode(&raw)
                                    else {
                                        return;
                                    };
                                    let reply = latchet_proto::session::IcmpEchoReply::Reply {
                                        rtt_us: 100,
                                        payload: req.payload,
                                    }
                                    .encode()
                                    .expect("encode icmp reply");
                                    let _ = send.write_all(&reply).await;
                                    let _ = send.finish();
                                }
                                _ => {}
                            }
                        });
                    }
                });
            }
        });

        Self {
            key,
            addr,
            behavior,
            lookups,
            release_hold,
            dials,
            tcp_resets,
            tcp_fins,
            tcp_bytes,
            udp_datagrams,
            endpoint,
            proxy_task,
            task,
        }
    }

    pub(super) fn set_behavior(&self, mode: RouterBehavior) {
        *self.behavior.lock().unwrap() = mode;
    }

    pub(super) fn clear_dials(&self) {
        self.dials.lock().unwrap().clear();
    }
}

impl Drop for FakeRouter {
    fn drop(&mut self) {
        self.release_hold.notify_waiters();
        self.proxy_task.abort();
        self.task.abort();
        self.endpoint.close(0u32.into(), b"");
    }
}

#[derive(Clone)]
pub(super) struct TestControlHandler {
    pub(super) over: Arc<Mutex<Over>>,
    signer: Arc<ring::signature::Ed25519KeyPair>,
    state: Arc<Mutex<TestControlState>>,
    notify: watch::Sender<u64>,
}

/// What the control server says from the next registration or map on.
#[derive(Clone)]
pub(super) struct Over {
    pub(super) network: latchet_proto::netmap::Network,
    pub(super) map_suffix: Option<String>,
    pub(super) control: Option<Vec<String>>,
    pub(super) names: Vec<String>,
}

struct TestControlState {
    version: u64,
    client_key: Option<ProtoNodeId>,
    primary_key: ProtoNodeId,
    primary_addr: SocketAddr,
    primary_name: String,
    standby_key: ProtoNodeId,
    standby_addr: SocketAddr,
    standby_name: String,
    routes: Vec<RouteOut>,
}

fn default_test_routes(primary: ProtoNodeId, standby: ProtoNodeId) -> Vec<RouteOut> {
    let host_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"host","via":"{}","targets":["93.184.216.34"],"ports":["tcp:443"]}}"#,
            primary.to_hex()
        )
        .as_bytes(),
    )
    .expect("host route");
    let exit_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"exit","via":"{}","standby":["{}"],"targets":["0.0.0.0/0"],"ports":["tcp:80","tcp:443","udp:53","icmp"]}}"#,
            primary.to_hex(),
            standby.to_hex()
        )
        .as_bytes(),
    )
    .expect("exit route");
    let mut routes = vec![exit_route, host_route];
    routes.sort_by(|a, b| a.name.cmp(&b.name));
    routes
}

impl TestControlHandler {
    pub(super) fn new(
        identity: &latchet_core::tls::Identity,
        primary: &FakeRouter,
        standby: &FakeRouter,
        network: latchet_proto::netmap::Network,
    ) -> Self {
        let (notify, _) = watch::channel(1u64);
        let signer =
            ring::signature::Ed25519KeyPair::from_pkcs8(&identity.to_pkcs8()).expect("ed25519");
        let routes = default_test_routes(primary.key, standby.key);
        Self {
            over: Arc::new(Mutex::new(Over {
                network,
                map_suffix: None,
                control: None,
                names: vec![],
            })),
            signer: Arc::new(signer),
            state: Arc::new(Mutex::new(TestControlState {
                version: 1,
                client_key: None,
                primary_key: primary.key,
                primary_addr: primary.addr,
                primary_name: "exit-a".to_owned(),
                standby_key: standby.key,
                standby_addr: standby.addr,
                standby_name: "exit-b".to_owned(),
                routes,
            })),
            notify,
        }
    }

    pub(super) fn swap_router_names(&self) -> u64 {
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        std::mem::swap(&mut st.primary_name, &mut st.standby_name);
        st.version += 1;
        let v = st.version;
        drop(guard);
        let _ = self.notify.send(v);
        v
    }

    pub(super) fn set_routes(&self, mut routes: Vec<RouteOut>) -> u64 {
        routes.sort_by(|a, b| a.name.cmp(&b.name));
        let mut guard = self.state.lock().unwrap();
        guard.routes = routes;
        guard.version += 1;
        let v = guard.version;
        drop(guard);
        let _ = self.notify.send(v);
        v
    }
}

impl latchet_control::Handler for TestControlHandler {
    async fn register(
        &self,
        key: latchet_core::tls::NodeKey,
        params: latchet_proto::control::RegisterParams,
        _peer: SocketAddr,
    ) -> Result<latchet_proto::control::RegisterResult, ErrorObject> {
        let id = ProtoNodeId::from_bytes(key);
        let over = self.over.lock().unwrap().clone();
        let name = params
            .name
            .unwrap_or_else(|| latchet_proto::identity::NodeName::parse("client").unwrap());
        {
            let mut st = self.state.lock().unwrap();
            st.client_key = Some(id);
            st.version += 1;
            let _ = self.notify.send(st.version);
        }
        Ok(latchet_proto::control::RegisterResult {
            name,
            tags: Vec::new(),
            network: over.network,
            expires_at: None,
            notice: None,
            control_endpoints: over.control,
            network_name: Some("pkt-test".to_owned()),
            latest_version: None,
        })
    }

    async fn set_endpoints(
        &self,
        _key: latchet_core::tls::NodeKey,
        _params: latchet_proto::control::SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn set_services(
        &self,
        _key: latchet_core::tls::NodeKey,
        _params: latchet_proto::control::SetServicesParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn report_events(
        &self,
        _key: latchet_core::tls::NodeKey,
        _params: latchet_proto::control::ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn logout(&self, _key: latchet_core::tls::NodeKey) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn mint_child_key(
        &self,
        _key: latchet_core::tls::NodeKey,
        _params: latchet_proto::control::MintChildKeyParams,
    ) -> Result<latchet_proto::control::MintChildKeyResult, ErrorObject> {
        Err(ErrorObject::from_code(ErrorCode::UnknownMethod))
    }

    fn subscribe(&self, _network: &latchet_proto::identity::NetworkId) -> watch::Receiver<u64> {
        self.notify.subscribe()
    }

    async fn netmap_for(
        &self,
        _network: &latchet_proto::identity::NetworkId,
        key: latchet_core::tls::NodeKey,
        request: latchet_control::NetmapRequest,
    ) -> Result<Option<latchet_control::NetmapPush>, ErrorObject> {
        let self_id = ProtoNodeId::from_bytes(key);
        let over = self.over.lock().unwrap().clone();
        let mut network = over.network.clone();
        if let Some(suffix) = &over.map_suffix {
            network.suffix = suffix.clone();
        }
        let st = self.state.lock().unwrap();
        if !request.force_full && request.last_version >= st.version {
            return Ok(None);
        }
        let allow_all =
            latchet_proto::policy::AllowList::parse(vec![latchet_proto::policy::PortSpec::parse(
                "*",
            )
            .unwrap()])
            .unwrap();
        let make_peer =
            |pkey: ProtoNodeId, pname: &str, addr: SocketAddr| latchet_proto::netmap::Peer {
                key: pkey,
                name: latchet_proto::identity::NodeName::parse(pname).unwrap(),
                ip6: latchet_proto::names::node_ip6(&network.id, &pkey),
                tags: Vec::new(),
                online: true,
                endpoints: vec![latchet_proto::netmap::Endpoint {
                    addr: latchet_proto::ip::EndpointAddr::parse(&addr.to_string())
                        .expect("endpoint addr"),
                    kind: latchet_proto::netmap::EndpointKind::Host,
                }],
                home_relay: None,
                services: Vec::new(),
                allow_in: allow_all.clone(),
                allow_out: allow_all.clone(),
                lock: None,
                offers: latchet_proto::netmap::Offers::with_router(true),
                paused: false,
                shared: false,
            };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload =
            latchet_proto::netmap::RelayTicketPayload::new(self_id, network.id, now + 3600)
                .encode()
                .expect("ticket");
        let sig_in = latchet_proto::sign::relay_ticket_signing_input(&payload);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(self.signer.sign(&sig_in).as_ref());
        let mut peers = vec![
            make_peer(st.primary_key, &st.primary_name, st.primary_addr),
            make_peer(st.standby_key, &st.standby_name, st.standby_addr),
        ];
        peers.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let routes = st.routes.clone();
        let netmap = Netmap {
            version: st.version,
            network: network.clone(),
            self_node: latchet_proto::netmap::SelfNode {
                key: self_id,
                name: latchet_proto::identity::NodeName::parse("client").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network.id, &self_id),
                tags: Vec::new(),
                expires_at: None,
                routes_out: Some(routes),
                routes_in: None,
            },
            peers,
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket::from_raw(&payload, &sig),
            endpoints: Vec::new(),
            server_time: now,
            server_key_next: None,
            lock_policy: None,
            names: (!over.names.is_empty()).then(|| {
                let target = serde_json::json!({"kind": "node", "key": st.primary_key.to_hex()});
                let name = |name: &String| {
                    serde_json::from_value(serde_json::json!({"name": name, "targets": [target]}))
                        .unwrap()
                };
                over.names.iter().map(name).collect()
            }),
            multihop_offers: None,
        };
        drop(st);
        netmap.validate().expect("valid netmap");
        let push = latchet_control::netmap::push_map(&netmap)?;
        Ok(Some(push))
    }

    async fn disconnected(&self, _key: latchet_core::tls::NodeKey, _counted: bool) {}
}

pub(super) fn ipv4(protocol: u8, destination: Ipv4Addr, source: Ipv4Addr, body: &[u8]) -> Vec<u8> {
    fn checksum(bytes: &[u8]) -> [u8; 2] {
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (!(sum as u16)).to_be_bytes()
    }
    let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
    packet[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
    packet.extend(source.octets());
    packet.extend(destination.octets());
    let header = checksum(&packet);
    packet[10..12].copy_from_slice(&header);
    let mut body = body.to_vec();
    if protocol == 1 {
        let sum = checksum(&body);
        body[2..4].copy_from_slice(&sum);
    }
    packet.extend(body);
    packet
}

pub(super) fn tcp_packet_with_payload(
    (src, src_port): (Ipv4Addr, u16),
    (dst, dst_port): (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    ipv4(6, dst, src, &tcp)
}

pub(super) fn open_tcp_flow_with_data(
    stack: &mut Stack,
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> TcpFlow {
    let client_seq = 1u32;
    stack.ingest(
        &tcp_packet_with_payload((src, src_port), (dst, dst_port), client_seq, 0, 0x02, &[]),
        0,
    );
    let mut syn_ack = None;
    stack.poll(0, &mut |pkt| {
        if pkt.len() >= 40
            && pkt[9] == 6
            && u16::from_be_bytes([pkt[20], pkt[21]]) == dst_port
            && u16::from_be_bytes([pkt[22], pkt[23]]) == src_port
            && (pkt[33] & 0x12) == 0x12
        {
            syn_ack = Some(pkt.to_vec());
        }
    });
    let syn_ack = syn_ack.expect("SYN-ACK from stack");
    let server_seq = u32::from_be_bytes(syn_ack[24..28].try_into().expect("seq"));
    stack.ingest(
        &tcp_packet_with_payload(
            (src, src_port),
            (dst, dst_port),
            client_seq + 1,
            server_seq.wrapping_add(1),
            0x10,
            &[],
        ),
        1,
    );
    stack.poll(1, &mut |_| {});
    let flow = stack.take_tcp_flow().expect("established tcp flow");
    if !data.is_empty() {
        stack.ingest(
            &tcp_packet_with_payload(
                (src, src_port),
                (dst, dst_port),
                client_seq + 1,
                server_seq.wrapping_add(1),
                0x18,
                data,
            ),
            2,
        );
        stack.poll(2, &mut |_| {});
    }
    flow
}

pub(super) fn udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    ipv4(17, dst, src, &udp)
}

pub(super) async fn wait_for_map_version(node: &Node, target_ver: u64) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while node.status().map_version < target_ver {
        assert!(
            Instant::now() < deadline,
            "netmap version {target_ver} not applied"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

pub(super) struct PacketTestEnv {
    pub(super) node: Arc<Node>,
    pub(super) handler: Arc<TestControlHandler>,
    pub(super) primary: FakeRouter,
    pub(super) standby: FakeRouter,
    pub(super) dials: Arc<Mutex<Vec<RecordedDial>>>,
    shutdown_tx: watch::Sender<bool>,
    control_task: JoinHandle<()>,
}

impl PacketTestEnv {
    pub(super) async fn start() -> Self {
        Self::start_in("u7Ql2mYb9Xe4Tz1pRc3aBw", "pkt-test.internal").await
    }

    pub(super) async fn start_in(id: &str, suffix: &str) -> Self {
        Self::start_at(id, suffix, None).await
    }

    /// With `dir`, the node keeps its state there.
    pub(super) async fn start_at(id: &str, suffix: &str, dir: Option<&std::path::Path>) -> Self {
        let network = latchet_proto::netmap::Network {
            id: latchet_proto::identity::NetworkId::parse(id).expect("net id"),
            suffix: suffix.to_owned(),
        };
        let dials = Arc::new(Mutex::new(Vec::new()));
        let primary = FakeRouter::start(Arc::clone(&dials)).await;
        let standby = FakeRouter::start(Arc::clone(&dials)).await;
        let identity = Arc::new(latchet_core::tls::Identity::generate().expect("server identity"));
        let server_key = ProtoNodeId::from_bytes(identity.node_key());
        let handler = Arc::new(TestControlHandler::new(
            &identity, &primary, &standby, network,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind control");
        let control_addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = Arc::new(latchet_control::ControlServer::new(
            move || Arc::clone(&identity),
            Arc::clone(&handler),
            latchet_control::Config::default(),
        ));
        let control_task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });

        let endpoint =
            latchet_proto::identity::ControlEndpoint::parse(&control_addr.to_string()).unwrap();
        let secret =
            latchet_proto::identity::JoinSecret::parse("42424242424242424242424242424242").unwrap();
        let token = latchet_proto::identity::JoinToken::new(endpoint, server_key, secret).encode();
        let builder = Node::builder().join_token(&token).name("client");
        let builder = match dir {
            Some(dir) => builder.state_dir(dir),
            None => builder.ephemeral(),
        };
        let node = tokio::time::timeout(Duration::from_secs(5), builder.build())
            .await
            .expect("node build timeout")
            .expect("node build");
        let deadline = Instant::now() + Duration::from_secs(5);
        while node.runtime_unstable().routes().is_empty() {
            assert!(Instant::now() < deadline, "timed out waiting for routes");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            node: Arc::new(node),
            handler,
            primary,
            standby,
            dials,
            shutdown_tx,
            control_task,
        }
    }

    pub(super) async fn try_restart(
        &mut self,
        dir: &std::path::Path,
    ) -> Result<(), latchet::Error> {
        let _ = self.node.shutdown().await;
        let start = Node::builder().state_dir(dir).build();
        let started = tokio::time::timeout(Duration::from_secs(8), start).await;
        self.node = Arc::new(started.expect("the start ends")?);
        Ok(())
    }

    /// The same device starts its node again from what it saved.
    pub(super) async fn restart(&mut self, dir: &std::path::Path) {
        self.try_restart(dir).await.expect("the node starts again");
    }

    pub(super) async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.control_task.abort();
        let _ = self.node.shutdown().await;
    }
}
