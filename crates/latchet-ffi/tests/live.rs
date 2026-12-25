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
#[cfg(feature = "packet")]
use latchet_ffi::latchet_packet_wait;
use latchet_ffi::{
    latchet_dial_udp_via, latchet_events_free, latchet_events_next, latchet_events_subscribe,
    latchet_listen, latchet_listener_free, latchet_node_free, latchet_routes_json,
    latchet_shutdown, latchet_string_free, latchet_udp_recv, latchet_udp_send,
    latchet_udp_socket_free, latchet_up, LatchetEventStream, LatchetListener, LatchetNode,
    LatchetOptions, LatchetUdpSocket,
};
use latchet_proto::control::{
    MintChildKeyParams, MintChildKeyResult, RegisterParams, RegisterResult, ReportEventsParams,
    SetEndpointsParams, SetServicesParams,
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
const STATUS_TIMEOUT: i32 = 3;
const FLAG_EPHEMERAL: u32 = 0x1;

#[derive(Clone)]
struct RegisteredNode {
    key: NodeId,
    name: NodeName,
    endpoints: Vec<Endpoint>,
    services: Vec<Service>,
    is_router: bool,
}

struct MiniState {
    nodes: HashMap<NodeId, RegisteredNode>,
    version: u64,
}

#[derive(Clone)]
struct MiniControlHandler {
    network: Network,
    route_port: u16,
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
            signer: Arc::new(signer),
            state: Arc::new(Mutex::new(MiniState {
                nodes: HashMap::new(),
                version: 1,
            })),
            notify,
        }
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
        _key: NodeKey,
        _params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        Err(ErrorObject::from_code(ErrorCode::UnknownMethod))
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
        let ports = AllowList::parse(vec![
            PortSpec::parse(&format!("udp:{}", self.route_port)).expect("port spec")
        ])
        .expect("allow list");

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
            network: std::sync::Arc::new(self.network.clone()),
            self_node: std::sync::Arc::new(SelfNode {
                key: me.key,
                name: me.name.clone(),
                ip6: node_ip6(&self.network.id, &me.key),
                tags: Vec::new(),
                expires_at: None,
                routes_out,
                routes_in,
            }),
            peers: peers.into_iter().map(std::sync::Arc::new).collect(),
            relays: std::sync::Arc::new(Vec::new()),
            relay_ticket: std::sync::Arc::new({
                let payload = RelayTicketPayload::new(me.key, self.network.id, now + 3600)
                    .encode()
                    .expect("encode ticket payload");
                let signing_input = latchet_proto::sign::relay_ticket_signing_input(&payload);
                let mut sig = [0u8; 64];
                sig.copy_from_slice(self.signer.sign(&signing_input).as_ref());
                RelayTicket::from_raw(&payload, &sig)
            }),
            endpoints: std::sync::Arc::new(Vec::new()),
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
    let token_c = CString::new(join_token).unwrap();
    let name_c = CString::new(name).unwrap();
    let opts = LatchetOptions {
        size: std::mem::size_of::<LatchetOptions>() as u32,
        join_token: token_c.as_ptr(),
        state_dir: ptr::null(),
        name: name_c.as_ptr(),
        flags: FLAG_EPHEMERAL,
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

    // 8. Clean up router, control server, and UDP echo task.
    rt.block_on(async {
        let _ = router_node.shutdown().await;
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
        echo_task.abort();
    });
}
