// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Live end-to-end FFI tests exercising `latchet_routes_json`,
//! `latchet_dial_udp_via`, live `latchet_events_subscribe` / `latchet_events_next`,
//! and event-stream termination on `latchet_shutdown` and `latchet_node_free`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_control::{Config as ControlConfig, ControlServer, Handler, NetmapPush, NetmapRequest};
use latchet_core::tls::{Identity, NodeKey};
use latchet_ffi::{
    latchet_dial_udp_via, latchet_dial_via, latchet_events_free, latchet_events_next,
    latchet_events_subscribe, latchet_is_router, latchet_listen, latchet_listener_free,
    latchet_mint_child_key, latchet_mint_join_token, latchet_node_free, latchet_revoke_child_key,
    latchet_routes_json, latchet_set_router, latchet_shutdown, latchet_stream_free,
    latchet_string_free, latchet_udp_recv, latchet_udp_send, latchet_udp_socket_free, latchet_up,
    LatchetEventStream, LatchetListener, LatchetNode, LatchetOptions, LatchetStream,
    LatchetUdpSocket,
};
#[cfg(feature = "packet")]
use latchet_ffi::{
    latchet_packet_attach, latchet_packet_config_json, latchet_packet_detach, latchet_packet_input,
    latchet_packet_set_exit, latchet_packet_wait, LatchetPacket,
};
use latchet_proto::control::{
    MintChildKeyParams, MintChildKeyResult, RegisterParams, RegisterResult, ReportEventsParams,
    RevokeChildKeyParams, SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName,
};
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{
    Endpoint, Netmap, Network, Peer, RelayTicket, RelayTicketPayload, SelfNode, Service,
};
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{RouteIn, RouteOut, RouteTarget};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

const STATUS_OK: i32 = 0;
const STATUS_ERROR: i32 = 1;
const STATUS_TIMEOUT: i32 = 3;
#[cfg(not(feature = "router"))]
const STATUS_UNSUPPORTED: i32 = 4;
const FLAG_EPHEMERAL: u32 = 0x1;
#[cfg(feature = "router")]
const FLAG_ROUTER: u32 = 0x4;

#[derive(Clone)]
struct RegisteredNode {
    key: NodeId,
    name: NodeName,
    endpoints: Vec<Endpoint>,
    services: Vec<Service>,
    is_router: bool,
}

struct MiniChildKey {
    parent: NodeId,
    revoked: bool,
}

struct MiniState {
    nodes: HashMap<NodeId, RegisteredNode>,
    child_keys: HashMap<u64, MiniChildKey>,
    next_child_key: u64,
    version: u64,
}

#[derive(Clone)]
struct MiniControlHandler {
    network: Network,
    route_port: u16,
    tcp_route_port: Option<u16>,
    signer: Arc<ring::signature::Ed25519KeyPair>,
    state: Arc<Mutex<MiniState>>,
    notify: watch::Sender<u64>,
}

impl MiniControlHandler {
    fn new(route_port: u16, identity: &Identity) -> Self {
        let (notify, _) = watch::channel(0u64);
        let signer = ring::signature::Ed25519KeyPair::from_pkcs8(&identity.to_pkcs8())
            .expect("ed25519 keypair from server identity");
        Self {
            network: Network {
                id: NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network id"),
                suffix: "ffi-live.internal".to_owned(),
            },
            route_port,
            tcp_route_port: None,
            signer: Arc::new(signer),
            state: Arc::new(Mutex::new(MiniState {
                nodes: HashMap::new(),
                child_keys: HashMap::new(),
                next_child_key: 1,
                version: 1,
            })),
            notify,
        }
    }

    fn with_tcp_route_port(mut self, port: u16) -> Self {
        self.tcp_route_port = Some(port);
        self
    }

    fn bump(&self) {
        let mut st = self.state.lock().unwrap();
        st.version += 1;
        let v = st.version;
        drop(st);
        let _ = self.notify.send(v);
    }
}

impl Handler for MiniControlHandler {
    async fn register(
        &self,
        key: NodeKey,
        params: RegisterParams,
        _peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let name = params
            .name
            .unwrap_or_else(|| NodeName::parse("node").expect("default node name"));
        let is_router = name.as_str() == "router";
        {
            let mut st = self.state.lock().unwrap();
            st.nodes.insert(
                node_id,
                RegisteredNode {
                    key: node_id,
                    name: name.clone(),
                    endpoints: Vec::new(),
                    services: Vec::new(),
                    is_router,
                },
            );
            st.version += 1;
            let _ = self.notify.send(st.version);
        }
        Ok(RegisterResult {
            name,
            tags: Vec::new(),
            network: self.network.clone(),
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: Some("ffi-live".to_owned()),
            latest_version: None,
        })
    }

    async fn set_endpoints(
        &self,
        key: NodeKey,
        params: SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let mut endpoints = params.candidates;
        endpoints.sort_by_key(|e| (e.kind.rank(), e.addr));
        endpoints.dedup_by_key(|e| (e.kind.rank(), e.addr));
        {
            let mut st = self.state.lock().unwrap();
            if let Some(node) = st.nodes.get_mut(&node_id) {
                node.endpoints = endpoints;
            }
        }
        self.bump();
        Ok(())
    }

    async fn set_services(
        &self,
        key: NodeKey,
        params: SetServicesParams,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let mut services = params.services;
        services.sort_by_key(|s| (s.proto, s.port));
        services.dedup_by_key(|s| (s.proto, s.port));
        {
            let mut st = self.state.lock().unwrap();
            if let Some(node) = st.nodes.get_mut(&node_id) {
                node.services = services;
            }
        }
        self.bump();
        Ok(())
    }

    async fn report_events(
        &self,
        _key: NodeKey,
        _params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn logout(&self, key: NodeKey) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        {
            let mut st = self.state.lock().unwrap();
            st.nodes.remove(&node_id);
        }
        self.bump();
        Ok(())
    }

    async fn mint_child_key(
        &self,
        key: NodeKey,
        params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        let parent = NodeId::from_bytes(key);
        let mut st = self.state.lock().unwrap();
        let active = st
            .child_keys
            .values()
            .filter(|entry| entry.parent == parent && !entry.revoked)
            .count();
        if active >= 1 {
            return Err(ErrorObject::from_code(ErrorCode::DelegationLimit));
        }
        let id = st.next_child_key;
        st.next_child_key += 1;
        st.child_keys.insert(
            id,
            MiniChildKey {
                parent,
                revoked: false,
            },
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Ok(MintChildKeyResult {
            token: format!("latchet1.live-child-{id}"),
            expires_at: Some(now + params.ttl),
            key_id: Some(format!("k{id}")),
        })
    }

    async fn revoke_child_key(
        &self,
        key: NodeKey,
        params: RevokeChildKeyParams,
    ) -> Result<(), ErrorObject> {
        let id = params.parse_id()?;
        let parent = NodeId::from_bytes(key);
        let mut st = self.state.lock().unwrap();
        let Some(entry) = st.child_keys.get_mut(&id) else {
            return Err(ErrorObject::from_code(ErrorCode::NotFound));
        };
        if entry.parent != parent {
            return Err(ErrorObject::from_code(ErrorCode::NotFound));
        }
        entry.revoked = true;
        Ok(())
    }

    fn subscribe(&self, _network: &NetworkId) -> watch::Receiver<u64> {
        self.notify.subscribe()
    }

    async fn netmap_for(
        &self,
        _network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let self_id = NodeId::from_bytes(key);
        let st = self.state.lock().unwrap();
        if !request.force_full && request.last_version >= st.version {
            return Ok(None);
        }
        let Some(me) = st.nodes.get(&self_id) else {
            return Err(ErrorObject::from_code(ErrorCode::NodeRemoved));
        };

        let router_id = st.nodes.values().find(|n| n.is_router).map(|n| n.key);
        let allow_all = AllowList::parse(vec![PortSpec::parse("*").unwrap()]).unwrap();
        let mut peers: Vec<Peer> = st
            .nodes
            .values()
            .filter(|n| n.key != self_id)
            .map(|n| Peer {
                key: n.key,
                name: n.name.clone(),
                ip6: node_ip6(&self.network.id, &n.key),
                tags: Vec::new(),
                online: true,
                endpoints: n.endpoints.clone(),
                home_relay: None,
                services: n.services.clone(),
                allow_in: allow_all.clone(),
                allow_out: allow_all.clone(),
                lock: None,
                offers: Default::default(),
                paused: false,
                shared: false,
            })
            .collect();
        peers.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));

        let target = RouteTarget::parse("127.0.0.1/32").expect("route target");
        let mut specs =
            vec![PortSpec::parse(&format!("udp:{}", self.route_port)).expect("port spec")];
        if let Some(tcp_port) = self.tcp_route_port {
            specs.push(PortSpec::parse(&format!("tcp:{tcp_port}")).expect("tcp port spec"));
        }
        specs.sort();
        let ports = AllowList::parse(specs).expect("allow list");

        let routes_out = if !me.is_router {
            router_id.map(|via| {
                vec![RouteOut {
                    name: "echo-udp".to_owned(),
                    via,
                    targets: vec![target.clone()],
                    ports: ports.clone(),
                    standby: Vec::new(),
                }]
            })
        } else {
            None
        };

        let routes_in = if me.is_router {
            let mut src: Vec<NodeId> = st
                .nodes
                .values()
                .filter(|n| !n.is_router)
                .map(|n| n.key)
                .collect();
            src.sort();
            if src.is_empty() {
                None
            } else {
                Some(vec![RouteIn {
                    name: "echo-udp".to_owned(),
                    src,
                    targets: vec![target],
                    ports,
                }])
            }
        } else {
            None
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let netmap = Netmap {
            version: st.version,
            network: self.network.clone(),
            self_node: SelfNode {
                key: me.key,
                name: me.name.clone(),
                ip6: node_ip6(&self.network.id, &me.key),
                tags: Vec::new(),
                expires_at: None,
                routes_out,
                routes_in,
            },
            peers,
            relays: Vec::new(),
            relay_ticket: {
                let payload = RelayTicketPayload::new(me.key, self.network.id, now + 3600)
                    .encode()
                    .expect("encode ticket payload");
                let signing_input = latchet_proto::sign::relay_ticket_signing_input(&payload);
                let mut sig = [0u8; 64];
                sig.copy_from_slice(self.signer.sign(&signing_input).as_ref());
                RelayTicket::from_raw(&payload, &sig)
            },
            endpoints: Vec::new(),
            server_time: now,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        drop(st);
        netmap.validate().expect("valid netmap");
        let push = latchet_control::netmap::push_map(&netmap)?;
        Ok(Some(push))
    }

    async fn disconnected(&self, _key: NodeKey, _counted: bool) {}
}

fn take_c_string(ptr: *mut std::ffi::c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null C string");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { latchet_string_free(ptr) };
    text
}

fn take_opt_error(ptr: *mut std::ffi::c_char) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        Some(take_c_string(ptr))
    }
}

fn ffi_up(join_token: &str, name: &str) -> LatchetNode {
    ffi_up_with_flags(join_token, name, FLAG_EPHEMERAL)
}

fn ffi_up_with_flags(join_token: &str, name: &str, flags: u32) -> LatchetNode {
    let token_c = CString::new(join_token).unwrap();
    let name_c = CString::new(name).unwrap();
    let opts = LatchetOptions {
        size: std::mem::size_of::<LatchetOptions>() as u32,
        join_token: token_c.as_ptr(),
        state_dir: ptr::null(),
        name: name_c.as_ptr(),
        flags,
        timeout_ms: 15_000,
        shutdown_timeout_ms: 2_000,
    };
    let mut node = LatchetNode::from_raw(0);
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    let status = unsafe { latchet_up(&opts, &mut node, &mut err) };
    let err_text = take_opt_error(err);
    assert_eq!(
        status, STATUS_OK,
        "latchet_up failed for {name}: {err_text:?}"
    );
    assert_ne!(node, LatchetNode::from_raw(0));
    node
}

#[test]
fn ffi_live_routes_dial_udp_via_events_and_shutdown_end() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    // 1. Start a local UDP echo backend on 127.0.0.1:0.
    let (echo_port, echo_task) = rt.block_on(async {
        let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind udp echo");
        let port = sock.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        (port, task)
    });

    // 2. Start an in-process control server with a route to 127.0.0.1:<echo_port>.
    let (join_token, shutdown_tx, control_task, router_node) = rt.block_on(async {
        let identity = Arc::new(Identity::generate().expect("server identity"));
        let server_key = NodeId::from_bytes(identity.node_key());
        let handler = Arc::new(MiniControlHandler::new(echo_port, &identity));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind control");
        let control_addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = Arc::new(ControlServer::new(
            move || Arc::clone(&identity),
            handler,
            ControlConfig::default(),
        ));
        let control_task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });

        let endpoint = ControlEndpoint::parse(&control_addr.to_string()).unwrap();
        let secret = JoinSecret::parse("42424242424242424242424242424242").unwrap();
        let token = JoinToken::new(endpoint, server_key, secret).encode();

        // Start a live Rust router node.
        let router = tokio::time::timeout(
            Duration::from_secs(5),
            latchet::Node::builder()
                .join_token(&token)
                .ephemeral()
                .name("router")
                .router(true)
                .build(),
        )
        .await
        .expect("router build timed out")
        .expect("start router node");

        (token, shutdown_tx, control_task, router)
    });

    // 3. Start a live FFI client node and subscribe to its event stream.
    let client = ffi_up(&join_token, "fficlient");
    let mut events_handle = LatchetEventStream::from_raw(0);
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe { latchet_events_subscribe(client, &mut events_handle, &mut err) },
        STATUS_OK,
        "subscribe failed: {:?}",
        take_opt_error(err)
    );

    // 4. Verify latchet_routes_json returns the configured route.
    let deadline = Instant::now() + Duration::from_secs(10);
    let routes: Vec<serde_json::Value> = loop {
        let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_routes_json(client, &mut json_ptr, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_routes_json failed: {:?}",
            take_opt_error(err)
        );
        let text = take_c_string(json_ptr);
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&text).expect("valid routes json");
        if !parsed.is_empty() {
            break parsed;
        }
        assert!(Instant::now() < deadline, "timed out waiting for routes");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["name"], "echo-udp");
    assert_eq!(routes[0]["targets"][0], "127.0.0.1/32");

    // 5. Dial the external 127.0.0.1:<echo_port> UDP echo backend through the router via FFI.
    let router_c = CString::new("router").unwrap();
    let target_c = CString::new("127.0.0.1").unwrap();
    let udp_sock: LatchetUdpSocket = {
        let dial_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let mut sock = LatchetUdpSocket::from_raw(0);
            let mut err: *mut std::ffi::c_char = ptr::null_mut();
            let status = unsafe {
                latchet_dial_udp_via(
                    client,
                    router_c.as_ptr(),
                    target_c.as_ptr(),
                    echo_port,
                    5_000,
                    &mut sock,
                    &mut err,
                )
            };
            if status == STATUS_OK {
                break sock;
            }
            let msg = take_opt_error(err);
            if Instant::now() >= dial_deadline {
                panic!("latchet_dial_udp_via failed after retries: {msg:?}");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };

    let payload = b"routed-udp-echo-through-ffi";
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe { latchet_udp_send(udp_sock, payload.as_ptr(), payload.len(), &mut err) },
        STATUS_OK,
        "latchet_udp_send failed: {:?}",
        take_opt_error(err)
    );

    let mut recv_buf = [0u8; 256];
    let mut recv_len = 0usize;
    let mut closed_flag = 0i32;
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            latchet_udp_recv(
                udp_sock,
                recv_buf.as_mut_ptr(),
                recv_buf.len(),
                5_000,
                &mut recv_len,
                &mut closed_flag,
                &mut err,
            )
        },
        STATUS_OK,
        "latchet_udp_recv failed: {:?}",
        take_opt_error(err)
    );
    assert_eq!(closed_flag, 0);
    assert_eq!(&recv_buf[..recv_len], payload);
    unsafe { latchet_udp_socket_free(udp_sock) };

    // 6. Shut down the client node and verify latchet_events_next drains live events,
    // receives control:stopped, and ends with out_ended == 1 (never timing out).
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe { latchet_shutdown(client, 5_000, &mut err) },
        STATUS_OK,
        "latchet_shutdown failed: {:?}",
        take_opt_error(err)
    );

    let mut seen_kinds = Vec::new();
    let mut saw_stopped = false;
    let mut ended = false;
    for _ in 0..128 {
        let mut ev_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let mut out_ended = 0i32;
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe {
            latchet_events_next(events_handle, 2_000, &mut ev_ptr, &mut out_ended, &mut err)
        };
        assert_ne!(
            status, STATUS_TIMEOUT,
            "latchet_events_next must end after shutdown instead of timing out"
        );
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_events_next failed: {:?}",
            take_opt_error(err)
        );
        if out_ended != 0 {
            assert!(ev_ptr.is_null());
            ended = true;
            break;
        }
        let text = take_c_string(ev_ptr);
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid event json");
        let kind = parsed["kind"].as_str().unwrap_or_default().to_owned();
        if kind == "control" && parsed["state"] == "stopped" {
            saw_stopped = true;
        }
        seen_kinds.push(kind);
    }
    assert!(ended, "event stream must end after latchet_shutdown");
    assert!(
        saw_stopped,
        "expected control:stopped event before end, saw: {seen_kinds:?}"
    );
    assert!(
        seen_kinds
            .iter()
            .any(|k| k == "path" || k == "netmap" || k == "connection"),
        "expected at least one live node event, saw: {seen_kinds:?}"
    );

    #[cfg(feature = "packet")]
    {
        // After shutdown, latchet_packet_wait must return a non-zero error
        // status rather than STATUS_OK so a caller loop exits instead of spinning.
        let status = latchet_packet_wait(client, 0);
        assert_ne!(
            status, STATUS_OK,
            "latchet_packet_wait must not return STATUS_OK after shutdown"
        );
    }

    unsafe {
        latchet_events_free(events_handle);
        latchet_node_free(client);
    }

    // 7. Verify latchet_node_free ends the event stream even when a listener is still open.
    let client2 = ffi_up(&join_token, "ffilistener");
    let mut events2 = LatchetEventStream::from_raw(0);
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe { latchet_events_subscribe(client2, &mut events2, &mut err) },
        STATUS_OK,
        "subscribe client2 failed: {:?}",
        take_opt_error(err)
    );
    let mut listener = LatchetListener::from_raw(0);
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe { latchet_listen(client2, 9123, 5_000, &mut listener, &mut err) },
        STATUS_OK,
        "listen client2 failed: {:?}",
        take_opt_error(err)
    );
    // Free the node while the listener is still alive (holding an Arc<Node>).
    unsafe { latchet_node_free(client2) };

    let mut ended2 = false;
    for _ in 0..64 {
        let mut ev_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let mut out_ended = 0i32;
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status =
            unsafe { latchet_events_next(events2, 2_000, &mut ev_ptr, &mut out_ended, &mut err) };
        assert_ne!(
            status, STATUS_TIMEOUT,
            "latchet_events_next must end after latchet_node_free even while a listener is open"
        );
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_events_next failed after node_free: {:?}",
            take_opt_error(err)
        );
        if out_ended != 0 {
            ended2 = true;
            break;
        }
        let _ = take_c_string(ev_ptr);
    }
    assert!(
        ended2,
        "event stream must end after latchet_node_free even while a listener is still open"
    );

    unsafe {
        latchet_events_free(events2);
        latchet_listener_free(listener);
    }

    // 8. Verify live latchet_mint_child_key, latchet_revoke_child_key (idempotent +
    //    parent-scoped + slot reclamation), and latchet_mint_join_token.
    let parent_a = ffi_up(&join_token, "parenta");
    let parent_b = ffi_up(&join_token, "parentb");
    let tags = CString::new("[\"agent\"]").unwrap();

    let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            latchet_mint_child_key(
                parent_a,
                tags.as_ptr(),
                300,
                1,
                5_000,
                &mut json_ptr,
                &mut err,
            )
        },
        STATUS_OK,
        "latchet_mint_child_key failed: {:?}",
        take_opt_error(err)
    );
    let minted: serde_json::Value =
        serde_json::from_str(&take_c_string(json_ptr)).expect("child key JSON");
    assert_eq!(minted["token"], "latchet1.live-child-1");
    let key_id = minted["key_id"].as_str().expect("key_id").to_owned();
    assert_eq!(key_id, "k1");
    assert!(minted["expires_at"].as_u64().is_some());

    // Slot is full until revoked.
    let mut second_ptr: *mut std::ffi::c_char = ptr::null_mut();
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    let status = unsafe {
        latchet_mint_child_key(
            parent_a,
            tags.as_ptr(),
            300,
            1,
            5_000,
            &mut second_ptr,
            &mut err,
        )
    };
    assert_ne!(status, STATUS_OK);
    let err_json: serde_json::Value =
        serde_json::from_str(&take_opt_error(err).expect("error")).unwrap();
    assert_eq!(err_json["code"], "delegation_limit");

    // Malformed key_id is rejected by latchet-core with invalid_argument.
    for bad_id in ["", "42", "k-1", "k18446744073709551616"] {
        let bad_c = CString::new(bad_id).unwrap();
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_revoke_child_key(parent_a, bad_c.as_ptr(), 5_000, &mut err) };
        assert_ne!(status, STATUS_OK, "bad key_id {bad_id:?} should fail");
        let err_json: serde_json::Value =
            serde_json::from_str(&take_opt_error(err).expect("error")).unwrap();
        assert_eq!(err_json["code"], "invalid_argument", "key_id {bad_id:?}");
    }

    // Another parent cannot revoke parent_a's key.
    let key_id_c = CString::new(key_id.as_str()).unwrap();
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    let status = unsafe { latchet_revoke_child_key(parent_b, key_id_c.as_ptr(), 5_000, &mut err) };
    assert_ne!(status, STATUS_OK);
    let err_json: serde_json::Value =
        serde_json::from_str(&take_opt_error(err).expect("error")).unwrap();
    assert_eq!(err_json["code"], "not_found");

    // Parent revokes idempotently (twice) and frees its slot.
    for _ in 0..2 {
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { latchet_revoke_child_key(parent_a, key_id_c.as_ptr(), 5_000, &mut err) },
            STATUS_OK,
            "latchet_revoke_child_key failed: {:?}",
            take_opt_error(err)
        );
    }

    // Legacy latchet_mint_join_token succeeds now that the slot is free.
    let mut tok_ptr: *mut std::ffi::c_char = ptr::null_mut();
    let mut err: *mut std::ffi::c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            latchet_mint_join_token(
                parent_a,
                tags.as_ptr(),
                300,
                1,
                5_000,
                &mut tok_ptr,
                &mut err,
            )
        },
        STATUS_OK,
        "latchet_mint_join_token failed: {:?}",
        take_opt_error(err)
    );
    assert_eq!(take_c_string(tok_ptr), "latchet1.live-child-2");

    unsafe {
        latchet_node_free(parent_a);
        latchet_node_free(parent_b);
    }

    // 8. Clean up router, control server, and UDP echo task.
    rt.block_on(async {
        let _ = router_node.shutdown().await;
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
        echo_task.abort();
    });
}

#[cfg(feature = "packet")]
mod packet_ipv6_tests {
    use super::*;
    use std::ffi::c_void;
    use std::net::Ipv6Addr;
    use std::sync::mpsc as sync_mpsc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn ipv6_transport_checksum(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        payload: &[u8],
    ) -> [u8; 2] {
        let mut sum: u32 = 0;
        let add_bytes = |sum: &mut u32, bytes: &[u8]| {
            for chunk in bytes.chunks(2) {
                let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
                *sum += u32::from(word);
            }
        };
        add_bytes(&mut sum, &src.octets());
        add_bytes(&mut sum, &dst.octets());
        add_bytes(&mut sum, &(payload.len() as u32).to_be_bytes());
        add_bytes(&mut sum, &[0, 0, 0, next_header]);
        add_bytes(&mut sum, payload);
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let mut result = !(sum as u16);
        if next_header == 17 && result == 0 {
            result = 0xffff;
        }
        result.to_be_bytes()
    }

    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(40 + payload.len());
        packet.extend_from_slice(&[0x60, 0, 0, 0]);
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.push(next_header);
        packet.push(64);
        packet.extend_from_slice(&src.octets());
        packet.extend_from_slice(&dst.octets());
        packet.extend_from_slice(payload);
        packet
    }

    fn ipv6_udp_packet(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let len = (8 + body.len()) as u16;
        let mut udp = Vec::with_capacity(len as usize);
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(body);
        let csum = ipv6_transport_checksum(src, dst, 17, &udp);
        udp[6..8].copy_from_slice(&csum);
        ipv6_packet(src, dst, 17, &udp)
    }

    #[allow(clippy::too_many_arguments)]
    fn ipv6_tcp_packet(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + body.len());
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(0x50); // data offset = 5 (20 bytes)
        tcp.push(flags);
        tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
        tcp.extend_from_slice(&[0, 0]); // checksum
        tcp.extend_from_slice(&[0, 0]); // urgent pointer
        tcp.extend_from_slice(body);
        let csum = ipv6_transport_checksum(src, dst, 6, &tcp);
        tcp[16..18].copy_from_slice(&csum);
        ipv6_packet(src, dst, 6, &tcp)
    }

    unsafe extern "C" fn capture_write(context: *mut c_void, packet: *const u8, len: usize) -> i32 {
        let sender = &*(context as *const sync_mpsc::Sender<Vec<u8>>);
        let bytes = std::slice::from_raw_parts(packet, len).to_vec();
        let _ = sender.send(bytes);
        0
    }

    fn feed_packet(handle: LatchetPacket, packet: &[u8]) {
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status =
            unsafe { latchet_packet_input(handle, packet.as_ptr(), packet.len(), &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_packet_input failed: {:?}",
            take_opt_error(err)
        );
    }

    fn recv_matching(
        rx: &sync_mpsc::Receiver<Vec<u8>>,
        timeout: Duration,
        predicate: impl Fn(&[u8]) -> bool,
    ) -> Vec<u8> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for expected outbound IPv6 packet"
            );
            let packet = rx
                .recv_timeout(remaining)
                .expect("timed out waiting for outbound IPv6 packet");
            if predicate(&packet) {
                return packet;
            }
        }
    }

    #[test]
    fn ffi_packet_mode_routes_overlay_ipv6_tcp_and_udp() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let tcp_port = 18080u16;
        let udp_port = 18081u16;

        let (join_token, shutdown_tx, control_task, peer_node, peer_ip6, tcp_task, udp_task) = rt
            .block_on(async {
                let identity = Arc::new(Identity::generate().expect("server identity"));
                let server_key = NodeId::from_bytes(identity.node_key());
                let handler = Arc::new(MiniControlHandler::new(udp_port, &identity));
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind control");
                let control_addr = listener.local_addr().unwrap();
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let server = Arc::new(ControlServer::new(
                    move || Arc::clone(&identity),
                    handler,
                    ControlConfig::default(),
                ));
                let control_task = tokio::spawn(async move {
                    let _ = server.serve(listener, shutdown_rx).await;
                });

                let endpoint = ControlEndpoint::parse(&control_addr.to_string()).unwrap();
                let secret = JoinSecret::parse("42424242424242424242424242424242").unwrap();
                let token = JoinToken::new(endpoint, server_key, secret).encode();

                let peer = tokio::time::timeout(
                    Duration::from_secs(5),
                    latchet::Node::builder()
                        .join_token(&token)
                        .ephemeral()
                        .name("v6peer")
                        .build(),
                )
                .await
                .expect("peer build timed out")
                .expect("start peer node");

                let peer_ip6 = loop {
                    if let Some(ip6) = peer.status().ip6 {
                        break ip6;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                };
                let mut tcp_listener = peer.listen(tcp_port).await.expect("listen tcp");
                let tcp_task = tokio::spawn(async move {
                    while let Ok((mut stream, _)) = tcp_listener.accept().await {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 1024];
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                });

                let udp_listener = peer.bind_udp(udp_port).await.expect("bind udp");
                let udp_task = tokio::spawn(async move {
                    while let Ok(datagram) = udp_listener.recv_from().await {
                        let _ = udp_listener.send_to(datagram.peer.key, &datagram.data);
                    }
                });

                (
                    token,
                    shutdown_tx,
                    control_task,
                    peer,
                    peer_ip6,
                    tcp_task,
                    udp_task,
                )
            });

        let client = ffi_up(&join_token, "v6client");

        let (tx, rx) = sync_mpsc::channel::<Vec<u8>>();
        let tx_box = Box::new(tx);
        let tx_ptr = Box::into_raw(tx_box);

        let mut packet_handle = LatchetPacket::from_raw(0);
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                latchet_packet_attach(
                    client,
                    Some(capture_write),
                    tx_ptr as *mut c_void,
                    &mut packet_handle,
                    &mut err,
                )
            },
            STATUS_OK,
            "latchet_packet_attach failed: {:?}",
            take_opt_error(err)
        );

        // 1. Verify packet config JSON exposes address_v6 and overlay_v6.
        let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { latchet_packet_config_json(client, &mut json_ptr, &mut err) },
            STATUS_OK,
            "latchet_packet_config_json failed: {:?}",
            take_opt_error(err)
        );
        let config_json: serde_json::Value =
            serde_json::from_str(&take_c_string(json_ptr)).expect("valid packet config json");
        let client_ip6: Ipv6Addr = config_json["address_v6"]
            .as_str()
            .expect("address_v6 present")
            .parse()
            .expect("valid ipv6 address");
        let overlay_v6 = config_json["overlay_v6"]
            .as_str()
            .expect("overlay_v6 present");
        assert!(
            overlay_v6.ends_with("/48"),
            "expected /48 overlay_v6, got {overlay_v6}"
        );
        assert_eq!(client_ip6.octets()[..6], peer_ip6.octets()[..6]);

        // 2. UDP flow to known peer IPv6 address echoes payload.
        let udp_payload = b"hello-over-ipv6-udp";
        let udp_pkt = ipv6_udp_packet(client_ip6, peer_ip6, 40001, udp_port, udp_payload);
        feed_packet(packet_handle, &udp_pkt);
        let udp_reply = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() >= 48
                && (pkt[0] >> 4) == 6
                && pkt[6] == 17
                && pkt[8..24] == peer_ip6.octets()
                && pkt[24..40] == client_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == udp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == 40001
        });
        assert_eq!(&udp_reply[48..], udp_payload);

        // 3. TCP flow to known peer IPv6 address performs handshake and echoes payload.
        let client_isn = 1000u32;
        let tcp_src_port = 40002u16;
        let syn = ipv6_tcp_packet(
            client_ip6,
            peer_ip6,
            tcp_src_port,
            tcp_port,
            client_isn,
            0,
            0x02, // SYN
            &[],
        );
        feed_packet(packet_handle, &syn);
        let syn_ack = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() >= 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == peer_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == tcp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == tcp_src_port
                && (pkt[53] & 0x12) == 0x12 // SYN+ACK
        });
        let server_isn = u32::from_be_bytes([syn_ack[44], syn_ack[45], syn_ack[46], syn_ack[47]]);
        let tcp_payload = b"hello-over-ipv6-tcp";
        let ack_data = ipv6_tcp_packet(
            client_ip6,
            peer_ip6,
            tcp_src_port,
            tcp_port,
            client_isn + 1,
            server_isn + 1,
            0x18, // PSH+ACK
            tcp_payload,
        );
        feed_packet(packet_handle, &ack_data);
        let tcp_reply = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() > 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == peer_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == tcp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == tcp_src_port
        });
        let data_offset = ((tcp_reply[52] >> 4) as usize) * 4;
        assert_eq!(&tcp_reply[40 + data_offset..], tcp_payload);

        // 3b. Choosing an unknown exit key must not disturb existing or new IPv6 peer flows.
        let unknown_exit = CString::new("ff".repeat(32)).unwrap();
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { latchet_packet_set_exit(packet_handle, unknown_exit.as_ptr(), &mut err) },
            STATUS_OK,
            "latchet_packet_set_exit failed: {:?}",
            take_opt_error(err)
        );

        // Existing IPv6 UDP flow still echoes.
        let udp_after_exit = b"existing-ipv6-udp-after-exit";
        let udp_pkt_after = ipv6_udp_packet(client_ip6, peer_ip6, 40001, udp_port, udp_after_exit);
        feed_packet(packet_handle, &udp_pkt_after);
        let udp_reply_after = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() >= 48
                && (pkt[0] >> 4) == 6
                && pkt[6] == 17
                && pkt[8..24] == peer_ip6.octets()
                && pkt[24..40] == client_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == udp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == 40001
                && &pkt[48..] == udp_after_exit
        });
        assert_eq!(&udp_reply_after[48..], udp_after_exit);

        // Existing IPv6 TCP flow still echoes.
        let tcp_after_exit = b"existing-ipv6-tcp-after-exit";
        let ack_data_after = ipv6_tcp_packet(
            client_ip6,
            peer_ip6,
            tcp_src_port,
            tcp_port,
            client_isn + 1 + tcp_payload.len() as u32,
            server_isn + 1 + tcp_payload.len() as u32,
            0x18, // PSH+ACK
            tcp_after_exit,
        );
        feed_packet(packet_handle, &ack_data_after);
        let tcp_reply_after = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            if pkt.len() <= 60
                || (pkt[0] >> 4) != 6
                || pkt[6] != 6
                || pkt[8..24] != peer_ip6.octets()
                || u16::from_be_bytes([pkt[40], pkt[41]]) != tcp_port
                || u16::from_be_bytes([pkt[42], pkt[43]]) != tcp_src_port
            {
                return false;
            }
            let offset = ((pkt[52] >> 4) as usize) * 4;
            pkt.len() >= 40 + offset && &pkt[40 + offset..] == tcp_after_exit
        });
        let data_offset_after = ((tcp_reply_after[52] >> 4) as usize) * 4;
        assert_eq!(&tcp_reply_after[40 + data_offset_after..], tcp_after_exit);

        // New IPv6 UDP flow still echoes.
        let new_udp_payload = b"new-ipv6-udp-after-exit";
        let new_udp_pkt = ipv6_udp_packet(client_ip6, peer_ip6, 40006, udp_port, new_udp_payload);
        feed_packet(packet_handle, &new_udp_pkt);
        let new_udp_reply = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() >= 48
                && (pkt[0] >> 4) == 6
                && pkt[6] == 17
                && pkt[8..24] == peer_ip6.octets()
                && pkt[24..40] == client_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == udp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == 40006
        });
        assert_eq!(&new_udp_reply[48..], new_udp_payload);

        // New IPv6 TCP flow still connects and echoes.
        let new_client_isn = 3000u32;
        let new_tcp_src_port = 40007u16;
        let new_syn = ipv6_tcp_packet(
            client_ip6,
            peer_ip6,
            new_tcp_src_port,
            tcp_port,
            new_client_isn,
            0,
            0x02, // SYN
            &[],
        );
        feed_packet(packet_handle, &new_syn);
        let new_syn_ack = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() >= 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == peer_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == tcp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == new_tcp_src_port
                && (pkt[53] & 0x12) == 0x12 // SYN+ACK
        });
        let new_server_isn = u32::from_be_bytes([
            new_syn_ack[44],
            new_syn_ack[45],
            new_syn_ack[46],
            new_syn_ack[47],
        ]);
        let new_tcp_payload = b"new-ipv6-tcp-after-exit";
        let new_ack_data = ipv6_tcp_packet(
            client_ip6,
            peer_ip6,
            new_tcp_src_port,
            tcp_port,
            new_client_isn + 1,
            new_server_isn + 1,
            0x18, // PSH+ACK
            new_tcp_payload,
        );
        feed_packet(packet_handle, &new_ack_data);
        let new_tcp_reply = recv_matching(&rx, Duration::from_secs(10), |pkt| {
            pkt.len() > 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == peer_ip6.octets()
                && u16::from_be_bytes([pkt[40], pkt[41]]) == tcp_port
                && u16::from_be_bytes([pkt[42], pkt[43]]) == new_tcp_src_port
        });
        let new_data_offset = ((new_tcp_reply[52] >> 4) as usize) * 4;
        assert_eq!(&new_tcp_reply[40 + new_data_offset..], new_tcp_payload);

        // 4. Unknown fd... address in the same /48 fails cleanly (TCP RST, no panic).
        let mut unknown_octets = peer_ip6.octets();
        unknown_octets[15] ^= 0xff;
        let unknown_ip6 = Ipv6Addr::from(unknown_octets);
        assert_ne!(unknown_ip6, peer_ip6);
        assert_ne!(unknown_ip6, client_ip6);

        // UDP to unknown fd... is dropped cleanly without panic.
        let unknown_udp = ipv6_udp_packet(client_ip6, unknown_ip6, 40003, udp_port, b"drop-me");
        feed_packet(packet_handle, &unknown_udp);

        // TCP to unknown fd... completes local SYN-ACK then aborts with RST when peer lookup fails.
        let unknown_syn = ipv6_tcp_packet(
            client_ip6,
            unknown_ip6,
            40004,
            tcp_port,
            2000,
            0,
            0x02, // SYN
            &[],
        );
        feed_packet(packet_handle, &unknown_syn);
        let unknown_syn_ack = recv_matching(&rx, Duration::from_secs(5), |pkt| {
            pkt.len() >= 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == unknown_ip6.octets()
                && u16::from_be_bytes([pkt[42], pkt[43]]) == 40004
                && (pkt[53] & 0x12) == 0x12
        });
        let unknown_server_isn = u32::from_be_bytes([
            unknown_syn_ack[44],
            unknown_syn_ack[45],
            unknown_syn_ack[46],
            unknown_syn_ack[47],
        ]);
        let unknown_ack = ipv6_tcp_packet(
            client_ip6,
            unknown_ip6,
            40004,
            tcp_port,
            2001,
            unknown_server_isn + 1,
            0x10, // ACK
            &[],
        );
        feed_packet(packet_handle, &unknown_ack);
        let _rst = recv_matching(&rx, Duration::from_secs(5), |pkt| {
            pkt.len() >= 60
                && (pkt[0] >> 4) == 6
                && pkt[6] == 6
                && pkt[8..24] == unknown_ip6.octets()
                && u16::from_be_bytes([pkt[42], pkt[43]]) == 40004
                && (pkt[53] & 0x04) != 0 // RST
        });

        // 5. Public non-0xfd IPv6 packet receives immediate ICMPv6 administratively prohibited (type 1, code 1).
        let public_ip6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let public_udp = ipv6_udp_packet(client_ip6, public_ip6, 40005, 443, b"no-leak");
        feed_packet(packet_handle, &public_udp);
        let icmpv6 = recv_matching(&rx, Duration::from_secs(5), |pkt| {
            pkt.len() >= 48
                && (pkt[0] >> 4) == 6
                && pkt[6] == 58 // ICMPv6
                && pkt[40] == 1 // Destination Unreachable
                && pkt[41] == 1 // Administratively Prohibited
        });
        assert_eq!(icmpv6[24..40], client_ip6.octets());

        // Detach before freeing callback context.
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { latchet_packet_detach(packet_handle, &mut err) },
            STATUS_OK,
            "latchet_packet_detach failed: {:?}",
            take_opt_error(err)
        );
        unsafe { drop(Box::from_raw(tx_ptr)) };

        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { latchet_shutdown(client, 5_000, &mut err) },
            STATUS_OK,
            "latchet_shutdown failed: {:?}",
            take_opt_error(err)
        );
        unsafe { latchet_node_free(client) };

        rt.block_on(async {
            tcp_task.abort();
            udp_task.abort();
            let _ = peer_node.shutdown().await;
            let _ = shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
        });
    }
}

#[cfg(unix)]
#[test]
fn ffi_router_role_default_deny_and_runtime_toggle() {
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Start local UDP and TCP echo targets on loopback.
    let (udp_port, udp_task, tcp_port, tcp_task) = rt.block_on(async {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_sock.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                let _ = udp_sock.send_to(&buf[..n], src).await;
            }
        });

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();
        let tcp_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut stream, _)) = tcp_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        (udp_port, udp_task, tcp_port, tcp_task)
    });

    // 2. Start in-process control server allowing both UDP and TCP echo targets.
    let (token, shutdown_tx, control_task) = rt.block_on(async {
        let identity = Arc::new(Identity::generate().expect("server identity"));
        let server_key = NodeId::from_bytes(identity.node_key());
        let handler =
            Arc::new(MiniControlHandler::new(udp_port, &identity).with_tcp_route_port(tcp_port));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let server = Arc::new(ControlServer::new(
            move || Arc::clone(&identity),
            handler,
            ControlConfig::default(),
        ));
        let task = tokio::spawn(async move {
            let _ = server.serve(listener, rx).await;
        });
        let endpoint = ControlEndpoint::parse(&control_addr.to_string()).unwrap();
        let secret = JoinSecret::parse("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a").unwrap();
        let token = JoinToken::new(endpoint, server_key, secret).encode();
        (token, tx, task)
    });

    // 3. Start a default-configured node named "router" (no LATCHET_FLAG_ROUTER).
    let router_node = ffi_up(&token, "router");
    let client_node = ffi_up(&token, "client");

    let is_router = |node: LatchetNode| -> bool {
        let mut enabled: i32 = -1;
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_is_router(node, &mut enabled, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_is_router failed: {:?}",
            take_opt_error(err)
        );
        enabled != 0
    };

    assert!(!is_router(router_node), "router must default to false");

    // Wait for client to receive the route through "router".
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_routes_json(client_node, &mut json_ptr, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_routes_json failed: {:?}",
            take_opt_error(err)
        );
        let text = take_c_string(json_ptr);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        if parsed.as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for route");
        std::thread::sleep(Duration::from_millis(50));
    }

    let router_c = CString::new("router").unwrap();
    let target_c = CString::new("127.0.0.1").unwrap();

    // Helper: attempt routed TCP dial.
    let dial_tcp = |client: LatchetNode| -> Result<String, serde_json::Value> {
        let mut fd: i32 = -1;
        let mut stream = LatchetStream::from_raw(0);
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe {
            latchet_dial_via(
                client,
                router_c.as_ptr(),
                target_c.as_ptr(),
                tcp_port,
                10_000,
                &mut stream,
                &mut fd,
                &mut err,
            )
        };
        if status != STATUS_OK {
            assert_eq!(status, STATUS_ERROR);
            return Err(serde_json::from_str(&take_c_string(err)).unwrap());
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(b"tcp-via-ping").unwrap();
        let mut buf = [0u8; 12];
        file.read_exact(&mut buf).unwrap();
        drop(file);
        unsafe { latchet_stream_free(stream) };
        Ok(String::from_utf8(buf.to_vec()).unwrap())
    };

    // Helper: attempt routed UDP dial.
    let dial_udp = |client: LatchetNode| -> Result<String, serde_json::Value> {
        let mut sock = LatchetUdpSocket::from_raw(0);
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe {
            latchet_dial_udp_via(
                client,
                router_c.as_ptr(),
                target_c.as_ptr(),
                udp_port,
                10_000,
                &mut sock,
                &mut err,
            )
        };
        if status != STATUS_OK {
            assert_eq!(status, STATUS_ERROR);
            return Err(serde_json::from_str(&take_c_string(err)).unwrap());
        }
        let payload = b"udp-via-ping";
        let status = unsafe { latchet_udp_send(sock, payload.as_ptr(), payload.len(), &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_udp_send failed: {:?}",
            take_opt_error(err)
        );
        let mut reply = [0u8; 64];
        let mut reply_len: usize = 0;
        let mut closed: i32 = 0;
        let status = unsafe {
            latchet_udp_recv(
                sock,
                reply.as_mut_ptr(),
                reply.len(),
                5_000,
                &mut reply_len,
                &mut closed,
                &mut err,
            )
        };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_udp_recv failed: {:?}",
            take_opt_error(err)
        );
        assert_eq!(closed, 0, "unexpected UDP socket close");
        unsafe { latchet_udp_socket_free(sock) };
        Ok(String::from_utf8(reply[..reply_len].to_vec()).unwrap())
    };

    // 4. Default-deny: router=false refuses inbound VIA TCP and UDP with port_not_published.
    let tcp_denied = dial_tcp(client_node).expect_err("default router=false must refuse TCP VIA");
    assert_eq!(tcp_denied["code"], "port_not_published");
    let udp_denied = dial_udp(client_node).expect_err("default router=false must refuse UDP VIA");
    assert_eq!(udp_denied["code"], "port_not_published");

    #[cfg(not(feature = "router"))]
    {
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_set_router(router_node, 1, &mut err) };
        assert_eq!(status, STATUS_UNSUPPORTED);
        let parsed: serde_json::Value = serde_json::from_str(&take_c_string(err)).unwrap();
        assert_eq!(parsed["code"], "unsupported");

        let status = unsafe { latchet_set_router(router_node, 0, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "disabling router without feature failed: {:?}",
            take_opt_error(err)
        );
        assert!(!is_router(router_node));
    }

    #[cfg(feature = "router")]
    {
        // 5. Enable router at runtime: TCP and UDP VIA now succeed.
        let mut err: *mut std::ffi::c_char = ptr::null_mut();
        let status = unsafe { latchet_set_router(router_node, 1, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_set_router(1) failed: {:?}",
            take_opt_error(err)
        );
        assert!(is_router(router_node));

        assert_eq!(
            dial_tcp(client_node).expect("routed TCP echo"),
            "tcp-via-ping"
        );
        assert_eq!(
            dial_udp(client_node).expect("routed UDP echo"),
            "udp-via-ping"
        );

        // 6. Disable router at runtime: new VIA requests are refused immediately.
        let status = unsafe { latchet_set_router(router_node, 0, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_set_router(0) failed: {:?}",
            take_opt_error(err)
        );
        assert!(!is_router(router_node));

        let tcp_off = dial_tcp(client_node).expect_err("set_router(0) must refuse TCP VIA");
        assert_eq!(tcp_off["code"], "port_not_published");
        let udp_off = dial_udp(client_node).expect_err("set_router(0) must refuse UDP VIA");
        assert_eq!(udp_off["code"], "port_not_published");

        // 7. Re-enable at runtime and also test starting directly with LATCHET_FLAG_ROUTER.
        let status = unsafe { latchet_set_router(router_node, 1, &mut err) };
        assert_eq!(
            status,
            STATUS_OK,
            "latchet_set_router(1) failed: {:?}",
            take_opt_error(err)
        );
        assert!(is_router(router_node));
        assert_eq!(
            dial_tcp(client_node).expect("routed TCP echo after re-enable"),
            "tcp-via-ping"
        );

        let flag_router = ffi_up_with_flags(&token, "router-startup", FLAG_EPHEMERAL | FLAG_ROUTER);
        assert!(
            is_router(flag_router),
            "LATCHET_FLAG_ROUTER must enable router at startup"
        );
        unsafe { latchet_node_free(flag_router) };
    }

    unsafe {
        latchet_node_free(client_node);
        latchet_node_free(router_node);
    }

    rt.block_on(async {
        tcp_task.abort();
        udp_task.abort();
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
    });
}
