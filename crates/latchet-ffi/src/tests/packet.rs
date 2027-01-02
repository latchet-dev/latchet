use super::test_support::{
    ipv4, open_tcp_flow_with_data, tcp_packet_with_payload, udp_packet, wait_for_map_version,
    LookupMode, PacketTestEnv, RouterBehavior,
};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc as sync_mpsc;
use std::time::Duration;

/// Registers an attached interface whose one task behaves like the packet
/// loop: it runs `body` over and over, the way the loop calls the write
/// callback, and can only be stopped between two runs.
fn attached_with(body: impl Fn() + Send + 'static) -> (LatchetPacket, Arc<PacketState>) {
    attached_with_node(u64::MAX - 1, body)
}

fn attached_with_node(
    node_handle: u64,
    body: impl Fn() + Send + 'static,
) -> (LatchetPacket, Arc<PacketState>) {
    let runtime = runtime().expect("the runtime starts");
    let (inbound, _receiver) = mpsc::channel(1);
    let state = Arc::new(PacketState::reserved(
        inbound,
        vec![Slot::new(node_handle, None, None)],
    ));
    let started = state.start(|| {
        vec![runtime.spawn(async move {
            loop {
                body();
                tokio::task::yield_now().await;
            }
        })]
    });
    assert!(started);
    let identifier = registry().insert(Entry::Packet(Arc::clone(&state)));
    (LatchetPacket::from_raw(identifier), state)
}

fn detach(handle: LatchetPacket) -> i32 {
    // SAFETY: the handle is a value from the registry or an invalid one,
    // and a null out_error is allowed.
    unsafe { latchet_packet_detach(handle, std::ptr::null_mut()) }
}

/// Detach releases the registry lock before it stops the packet loop. A
/// callback that calls latchet_packet_input needs the registry, and a
/// detach that held it while waiting for the loop would deadlock the two
/// against each other.
#[test]
fn detach_does_not_deadlock_when_a_callback_reaches_the_registry() {
    let (handle, _state) = attached_with(|| {
        // Exactly what latchet_packet_input does from a callback.
        let _ = registry().packet(u64::MAX);
    });
    // Let the task reach the registry once, so the race below is about the
    // lock and not about who runs first.
    std::thread::sleep(Duration::from_millis(50));
    let (sender, receiver) = sync_mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(detach(handle));
    });
    assert_eq!(
        receiver.recv_timeout(Duration::from_secs(3)),
        Ok(crate::error::STATUS_OK),
        "detach deadlocked while a callback reached the registry"
    );
    // SAFETY: the handle was just detached, and an invalid handle is refused
    // before the packet bytes are read.
    let status =
        unsafe { latchet_packet_input(handle, [0u8; 20].as_ptr(), 20, std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
}

/// Two threads detach the same interface while its callback is still
/// running. The second one used to find the handle already removed and
/// return at once, so its caller could free the callback's context while
/// the first detach was still waiting for the callback to return. Both
/// must return only after the callback has ended.
#[test]
fn a_concurrent_detach_waits_until_the_callback_has_ended() {
    // Its own, because the other tests share this registry.
    const NODE: u64 = u64::MAX - 2;
    let in_callback = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let callback_ended = Arc::new(AtomicBool::new(false));
    let (handle, state) = {
        let in_callback = Arc::clone(&in_callback);
        let release = Arc::clone(&release);
        let callback_ended = Arc::clone(&callback_ended);
        attached_with_node(NODE, move || {
            // A callback that takes a while, as a host's write can.
            in_callback.store(true, Ordering::SeqCst);
            while !release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            callback_ended.store(true, Ordering::SeqCst);
        })
    };
    while !in_callback.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }

    let returned = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let returned = Arc::clone(&returned);
            let callback_ended = Arc::clone(&callback_ended);
            std::thread::spawn(move || {
                let status = detach(handle);
                // What the caller is allowed to assume the moment detach
                // returns: the callback is over.
                let ended = callback_ended.load(Ordering::SeqCst);
                returned.fetch_add(1, Ordering::SeqCst);
                (status, ended)
            })
        })
        .collect();

    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        returned.load(Ordering::SeqCst),
        0,
        "a detach returned while the callback was still running"
    );
    // The interface is detaching: it takes no input, and the node still
    // counts as having an interface.
    assert!(!state.accepts_input());
    assert!(registry().packet_for(NODE).is_some());

    release.store(true, Ordering::SeqCst);
    for thread in threads {
        let (status, ended) = thread.join().expect("the detach thread");
        assert_eq!(status, crate::error::STATUS_OK);
        assert!(ended, "detach returned before the callback had ended");
    }
    assert!(registry().packet_for(NODE).is_none());
    // A detach after the end is a no-op that still reports success.
    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

/// An interface whose slot is reserved but whose loop never started (the
/// attach lost a race or failed) starts nothing later: once it has been
/// detached, a late start is refused, so no callback can run for it.
#[test]
fn a_reserved_interface_that_was_detached_never_starts() {
    let (inbound, _receiver) = mpsc::channel(1);
    let state = PacketState::reserved(inbound, Vec::new());
    assert!(!state.accepts_input());
    state.detach().expect("detach");
    let spawned = AtomicBool::new(false);
    let started = state.start(|| {
        spawned.store(true, Ordering::SeqCst);
        Vec::new()
    });
    assert!(!started);
    assert!(!spawned.load(Ordering::SeqCst));
}

/// Detach waits for the runtime's threads, so calling it from one of them
/// (which is where the write callback runs) is refused instead of blocking
/// the thread on itself.
#[test]
fn detach_from_a_runtime_thread_is_refused() {
    let (handle, state) = attached_with(|| {});
    let runtime = runtime().expect("the runtime starts");
    let status = runtime.block_on(async move {
        tokio::spawn(async move { detach(handle) })
            .await
            .expect("the task")
    });
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    assert!(state.accepts_input(), "the interface stays attached");
    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

fn names_for(block: LocalBlock, peers: &[&str]) -> Names {
    let table = LocalNames::new(block, [7; 16], &StateLocation::Memory, false);
    table.pinned_for_test().sync(peers.iter().copied());
    Names {
        block,
        mapping: Arc::new(MappingTable::new(block.dynamic(), 8, 60_000)),
        table: Arc::new(table),
    }
}

/// The exit choice as a new flow gets it: what was chosen before is known.
fn chosen(exit: &watch::Receiver<Option<ProtoNodeId>>) -> watch::Receiver<Option<ProtoNodeId>> {
    let mut exit = exit.clone();
    exit.mark_unchanged();
    exit
}

#[test]
fn publishing_a_new_zone_also_changes_the_live_answerer() {
    let (block, _, mut map) = latchet_tun::dns::block_fixture();
    let custom = map.names.take();
    let _runtime = runtime().expect("the runtime starts").enter();
    let responder = Arc::new(Mutex::new(Responder::for_block(block, 8, 60_000)));
    let networks = Networks::new(Vec::new(), None);
    let device = Device::new(networks, responder, names_for(block, &[]));
    let read = |map: &Netmap| {
        let view = Arc::new(View::of(map));
        device.publish(&view);
        packet_config(block, &view, live_domains(&device), false).unwrap()
    };
    let before = read(&map);
    assert!(!lock_responder(&device.responder).owns("api.example.com"));
    map.version += 1;
    map.names = custom;
    let after = read(&map);
    if cfg!(feature = "packet-extension") {
        assert_ne!(before, after);
    } else {
        assert_eq!(before, after);
    }
    let resolver = lock_responder(&device.responder);
    assert!(resolver.owns("api.example.com"));
    assert!(!resolver.owns("other.api.example.com"));
}

/// The host routes the one local block and the routed targets. A peer adds
/// no route, so a phone with many peers still installs a handful of routes
/// and takes nothing else from the other apps and tunnels on the device.
#[test]
fn the_config_carries_one_block_route_and_no_peer_routes() {
    let block = LocalBlock::candidates()[0];
    let routes = config_routes(
        block,
        &[
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::UNSPECIFIED, 0),
        ],
    );
    assert_eq!(routes, ["100.127.0.0/16", "198.51.100.0/24"]);
    assert_eq!(config_routes(block, &[]), ["100.127.0.0/16"]);
}

/// Carriers hand out addresses in 100.64.0.0/10 to phones, so the first
/// candidate inside that range is skipped; the tunnel's own address on the
/// device does not count against its block.
#[test]
fn a_cellular_cgnat_address_moves_the_tunnel_off_100_127() {
    let candidates = LocalBlock::candidates();
    let wifi = ("en0".to_owned(), Ipv4Addr::new(192, 168, 1, 20));
    let facts = host_facts(std::slice::from_ref(&wifi), &[]);
    assert_eq!(pick_block(None, &facts).expect("block"), candidates[0]);

    let cellular = ("pdp_ip0".to_owned(), Ipv4Addr::new(100, 80, 3, 9));
    let facts = host_facts(&[wifi.clone(), cellular], &[]);
    assert_eq!(pick_block(None, &facts).expect("block"), candidates[1]);

    // A block stored while the phone was on wifi gives way to a new one.
    let stored = Some(candidates[0].network());
    let cellular = ("pdp_ip0".to_owned(), Ipv4Addr::new(100, 80, 3, 9));
    let facts = host_facts(&[cellular], &[]);
    assert_eq!(pick_block(stored, &facts).expect("block"), candidates[1]);

    // The address the host configured on the tunnel itself is not a rival.
    let own = ("utun4".to_owned(), candidates[0].self_addr());
    let facts = host_facts(&[wifi, own], &[]);
    assert_eq!(pick_block(stored, &facts).expect("block"), candidates[0]);

    // A routed target that overlaps a candidate moves the tunnel as well.
    let facts = host_facts(&[], &[(Ipv4Addr::new(198, 19, 4, 0), 24)]);
    assert_eq!(pick_block(None, &facts).expect("block"), candidates[0]);
    let facts = host_facts(&[], &[(Ipv4Addr::new(100, 127, 4, 0), 24)]);
    assert_eq!(pick_block(None, &facts).expect("block"), candidates[1]);
}

/// An address inside the block resolves through the pinned table by name;
/// one the table never handed out is refused instead of being dialled as a
/// literal address, and an address outside the block is a routed target.
#[test]
fn a_dial_target_inside_the_block_must_be_a_pinned_name() {
    let block = LocalBlock::candidates()[0];
    let names = names_for(block, &["db.corp.test"]);
    let pinned = names
        .table
        .address_of("db.corp.test")
        .expect("pinned address");
    assert!(block.pinned().contains(pinned));
    assert_eq!(
        names.destination(pinned, 0).expect("a node"),
        Destination::Node("db.corp.test".to_owned())
    );
    let unpinned = Ipv4Addr::from(u32::from(block.pinned().network()) + 20_000);
    assert!(names.destination(unpinned, 0).is_err());
    assert!(names.destination(block.self_addr(), 0).is_err());
    assert_eq!(
        names
            .destination(Ipv4Addr::new(10, 20, 0, 6), 0)
            .expect("outside"),
        Destination::Outside
    );
    let mapped = names.mapping.bind("http.corp.internal", 0).expect("mapped");
    assert_eq!(
        names.destination(mapped, 0).expect("mapped"),
        Destination::Mapped("http.corp.internal".to_owned())
    );
}

/// While an interface is attached the configuration describes its block,
/// whatever a new choice would give now (a phone that moved to a carrier
/// network would choose another one); the choice is made only without an
/// interface, and again after detach.
#[test]
fn the_config_keeps_the_attached_block() {
    let node_handle = u64::MAX - 3;
    let candidates = LocalBlock::candidates();
    let attached = LocalAddresses {
        block: candidates[0],
        seed: [1; 16],
    };
    let moved = LocalAddresses {
        block: candidates[1],
        seed: [1; 16],
    };
    assert_eq!(
        config_block(node_handle, || Ok(moved)).expect("chosen"),
        candidates[1]
    );
    let (inbound, _receiver) = mpsc::channel(1);
    let state = Arc::new(PacketState::reserved(
        inbound,
        vec![Slot::new(node_handle, None, None)],
    ));
    state.set_addresses(attached);
    let identifier = registry().insert(Entry::Packet(Arc::clone(&state)));
    for _ in 0..2 {
        let block = config_block(node_handle, || -> Result<LocalAddresses, FfiError> {
            panic!("an attached interface must not choose again")
        })
        .expect("attached");
        assert_eq!(block, candidates[0]);
    }
    state.detach().expect("detach");
    drop(registry().take_packet(identifier));
    assert_eq!(
        config_block(node_handle, || Ok(moved)).expect("chosen"),
        candidates[1]
    );
}

fn exit_map() -> (LocalBlock, Netmap) {
    let (block, _, mut map) = latchet_tun::dns::block_fixture();
    let route = |name: &str, via: u8, target: &str, ports: &str| {
        let via = format!("{via:02x}").repeat(32);
        let text = format!(
            r#"{{"name":"{name}","via":"{via}","targets":["{target}"],"ports":[{ports}]}}"#
        );
        latchet_proto::json::from_slice::<RouteOut>(text.as_bytes()).expect("route")
    };
    map.self_node.routes_out = Some(vec![
        route("lan", 3, "10.20.0.0/24", r#""tcp:22","icmp""#),
        route("out", 2, "0.0.0.0/0", r#""tcp:443","udp:53","icmp""#),
    ]);
    (block, map)
}

/// The exit route is reported by router name and changes no route: a host
/// that does not know the field captures exactly what it did before.
#[test]
fn an_approved_exit_route_is_offered_and_not_installed() {
    let (block, mut map) = exit_map();
    let read = |map: &Netmap| -> serde_json::Value {
        serde_json::from_str(&packet_config(block, &View::of(map), None, false).expect("config"))
            .expect("json")
    };
    let config = read(&map);
    assert_eq!(config["exit"], serde_json::json!({"via": ["db"]}));
    assert_eq!(
        config["routes"],
        serde_json::json!([block.cidr().to_string(), "10.20.0.0/24"])
    );
    map.self_node.routes_out.as_mut().expect("routes").pop();
    assert_eq!(read(&map)["exit"], serde_json::Value::Null);
}

/// With the default route on the interface, what a phone sends to public
/// addresses leaves the stack as flows and echo requests for the exit
/// router. Nothing is answered locally except names.
#[tokio::test]
async fn public_packets_are_handed_on_for_routing() {
    let (block, _) = exit_map();
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    stack.set_defer_routed_icmp(true);
    let app = block.self_addr();
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let mut written = Vec::new();

    let udp = [0x9c, 0x40, 0, 53, 0, 9, 0, 0, 1];
    stack.ingest(&ipv4(17, public, app, &udp), 0);
    let flow = stack.take_udp_flow().expect("a UDP flow");
    assert_eq!(flow.remote_addr(), std::net::SocketAddr::from((public, 53)));
    let names = names_for(block, &[]);
    assert_eq!(
        names.destination(public, 0).expect("outside"),
        Destination::Outside
    );

    // Type 8, code 0, identifier 7, sequence 9.
    let echo = [8, 0, 0, 0, 0, 7, 0, 9, 42];
    stack.ingest(&ipv4(1, public, app, &echo), 0);
    stack.poll(1, &mut |packet| written.push(packet.to_vec()));
    assert!(written.is_empty(), "a public address was answered locally");
    let (destination, _, request) = stack.take_icmp_event().expect("an echo request");
    assert_eq!(destination, std::net::IpAddr::V4(public));
    assert_eq!(echo_request(&request), Some((7, 9, &[42u8][..])));

    // The interface's own address is still answered in the stack.
    stack.ingest(&ipv4(1, app, app, &echo), 2);
    stack.poll(3, &mut |packet| written.push(packet.to_vec()));
    assert_eq!(written.len(), 1);
    assert!(stack.take_icmp_event().is_none());
}

#[test]
fn public_echo_goes_to_the_exit_router_only_when_the_route_allows_it() {
    let (_, mut map) = exit_map();
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let mut routes = map.self_node.routes_out.take().expect("routes");
    let echo = |routes: &[RouteOut], address| {
        decide_outside_route(None, routes, address, FlowKind::Icmp, None)
    };
    assert_eq!(
        echo(&routes, public),
        Some(OutsideRoute::Exit(vec![routes[1].via]))
    );
    // Private addresses are not reachable through an exit route.
    assert_eq!(echo(&routes, Ipv4Addr::new(192, 168, 1, 1)), None);
    routes.pop();
    assert_eq!(echo(&routes, public), None);
}

#[test]
fn set_exit_updates_and_clears_pinned_router() {
    let (handle, state) = attached_with_node(u64::MAX - 10, || {});
    let _keep_alive = state.pinned_exit.subscribe();
    assert_eq!(state.pinned_exit(), None);

    let key = ProtoNodeId::from_bytes([0xab; 32]);
    let router = std::ffi::CString::new(key.to_hex()).expect("cstr");
    // SAFETY: handle is attached and router is a valid NUL-terminated string.
    let status = unsafe { latchet_packet_set_exit(handle, router.as_ptr(), std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_OK);
    assert_eq!(state.pinned_exit(), Some(key));

    // Empty string clears the pin back to automatic selection.
    let empty = std::ffi::CString::new("").expect("cstr");
    // SAFETY: handle is attached and empty is a valid NUL-terminated string.
    let status = unsafe { latchet_packet_set_exit(handle, empty.as_ptr(), std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_OK);
    assert_eq!(state.pinned_exit(), None);

    // Setting again, then clearing with NULL.
    // SAFETY: handle is attached and router is a valid NUL-terminated string.
    let status = unsafe { latchet_packet_set_exit(handle, router.as_ptr(), std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_OK);
    assert_eq!(state.pinned_exit(), Some(key));
    // SAFETY: handle is attached and NULL is explicitly allowed to clear the pin.
    let status = unsafe { latchet_packet_set_exit(handle, std::ptr::null(), std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_OK);
    assert_eq!(state.pinned_exit(), None);

    assert_eq!(detach(handle), crate::error::STATUS_OK);
    // Detached handle is rejected.
    // SAFETY: invalid/detached handle is rejected before dereferencing router.
    let status = unsafe { latchet_packet_set_exit(handle, std::ptr::null(), std::ptr::null_mut()) };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
}

#[test]
fn decide_outside_route_matches_protocol_port_and_node_key() {
    let (_, mut map) = exit_map();
    let primary_key = map
        .peers
        .iter()
        .find(|p| p.name.as_str() == "db")
        .expect("db")
        .key;
    let standby_key = map
        .peers
        .iter()
        .find(|p| p.name.as_str() == "web")
        .expect("web")
        .key;
    let primary = primary_key.to_hex();
    let standby = standby_key.to_hex();
    let multi_exit: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"out","via":"{primary}","standby":["{standby}"],"targets":["0.0.0.0/0"],"ports":["tcp:80","tcp:443","udp:53","icmp"]}}"#
        )
        .as_bytes(),
    )
    .expect("exit route");
    let specific_host: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"host","via":"{primary}","targets":["93.184.216.34"],"ports":["tcp:443"]}}"#
        )
        .as_bytes(),
    )
    .expect("host route");
    let lan = map.self_node.routes_out.as_ref().expect("routes")[0].clone();
    let routes = vec![lan, specific_host, multi_exit];
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let lan_ip = Ipv4Addr::new(10, 20, 0, 5);
    let host_ip = Ipv4Addr::new(93, 184, 216, 34);

    // With no exit chosen, default-route traffic may use every exit router in
    // order, and a narrower route keeps to its own.
    assert_eq!(
        decide_outside_route(Some(&map), &routes, public, FlowKind::Tcp(443), None),
        Some(OutsideRoute::Exit(vec![primary_key, standby_key]))
    );
    assert_eq!(
        decide_outside_route(Some(&map), &routes, host_ip, FlowKind::Tcp(443), None),
        Some(OutsideRoute::Specific(vec![primary_key]))
    );
    assert_eq!(
        decide_outside_route(Some(&map), &routes, host_ip, FlowKind::Tcp(80), None),
        Some(OutsideRoute::Exit(vec![primary_key, standby_key]))
    );

    // Pinning standby by node key selects it for default-route traffic.
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            public,
            FlowKind::Tcp(443),
            Some(standby_key)
        ),
        Some(OutsideRoute::Exit(vec![standby_key]))
    );

    // Narrower host route matches tcp:443 ONLY and carries only its own router
    // (never the default route's standby).
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            host_ip,
            FlowKind::Tcp(443),
            Some(standby_key)
        ),
        Some(OutsideRoute::Specific(vec![primary_key]))
    );
    // Same host on port 80, UDP 53, or ICMP is NOT allowed by the host route,
    // so it uses the chosen exit router instead of falling back to automatic selection.
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            host_ip,
            FlowKind::Tcp(80),
            Some(standby_key)
        ),
        Some(OutsideRoute::Exit(vec![standby_key]))
    );
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            host_ip,
            FlowKind::Udp(53),
            Some(standby_key)
        ),
        Some(OutsideRoute::Exit(vec![standby_key]))
    );
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            host_ip,
            FlowKind::Icmp,
            Some(standby_key)
        ),
        Some(OutsideRoute::Exit(vec![standby_key]))
    );

    // Narrower LAN route for tcp:22 skips the chosen exit; disallowed port on LAN fails closed.
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            lan_ip,
            FlowKind::Tcp(22),
            Some(primary_key)
        ),
        Some(OutsideRoute::Specific(vec![standby_key]))
    );
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            lan_ip,
            FlowKind::Tcp(443),
            Some(primary_key)
        ),
        None
    );

    // Unknown node key blocks default-route traffic while narrower routes still work.
    let unknown_key = ProtoNodeId::from_bytes([0xee; 32]);
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            public,
            FlowKind::Tcp(443),
            Some(unknown_key)
        ),
        None
    );
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            host_ip,
            FlowKind::Tcp(443),
            Some(unknown_key)
        ),
        Some(OutsideRoute::Specific(vec![primary_key]))
    );

    // Offline chosen router fails closed even when another exit router is online.
    map.peers
        .iter_mut()
        .find(|p| p.key == standby_key)
        .expect("web")
        .online = false;
    assert_eq!(
        decide_outside_route(
            Some(&map),
            &routes,
            public,
            FlowKind::Tcp(443),
            Some(standby_key)
        ),
        None
    );
}

#[test]
fn set_exit_reports_failures_to_caller() {
    let take_error = |ptr: *mut c_char| -> String {
        assert!(!ptr.is_null(), "expected out_error to be populated");
        // SAFETY: latchet_packet_set_exit allocated this NUL-terminated error string.
        let text = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: pointer came from the FFI library's out_error parameter.
        unsafe { crate::latchet_string_free(ptr) };
        text
    };

    // Invalid handle reports STATUS_INVALID_ARGUMENT and populates out_error.
    let mut err = std::ptr::null_mut();
    // SAFETY: invalid handle is rejected before dereferencing router; err is writable.
    let status =
        unsafe { latchet_packet_set_exit(LatchetPacket::from_raw(0), std::ptr::null(), &mut err) };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    let json = take_error(err);
    assert!(
        json.contains("invalid_argument"),
        "unexpected error: {json}"
    );

    // Invalid UTF-8 reports STATUS_INVALID_ARGUMENT and populates out_error.
    let (handle, state) = attached_with_node(u64::MAX - 11, || {});
    let keep_alive = state.pinned_exit.subscribe();
    let bad_utf8 = [0xffu8, 0xfe, 0x00];
    let mut err = std::ptr::null_mut();
    // SAFETY: handle is attached, bad_utf8 is NUL-terminated, err is writable.
    let status =
        unsafe { latchet_packet_set_exit(handle, bad_utf8.as_ptr().cast::<c_char>(), &mut err) };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    let json = take_error(err);
    assert!(
        json.contains("invalid_argument"),
        "unexpected error: {json}"
    );

    // A peer name (not a 64-char lowercase hex node key) is rejected.
    let name = std::ffi::CString::new("eu-central-1").expect("cstr");
    let mut err = std::ptr::null_mut();
    // SAFETY: handle is attached, name is NUL-terminated, err is writable.
    let status = unsafe { latchet_packet_set_exit(handle, name.as_ptr(), &mut err) };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    let json = take_error(err);
    assert!(
        json.contains("invalid_argument"),
        "unexpected error: {json}"
    );

    // When the flow pump has stopped (all exit receivers dropped), set_exit
    // fails and reports the error to the caller.
    drop(keep_alive);
    let key = ProtoNodeId::from_bytes([0x11; 32]).to_hex();
    let router = std::ffi::CString::new(key).expect("cstr");
    let mut err = std::ptr::null_mut();
    // SAFETY: handle is attached, router is NUL-terminated, err is writable.
    let status = unsafe { latchet_packet_set_exit(handle, router.as_ptr(), &mut err) };
    assert_eq!(status, crate::error::STATUS_ERROR);
    let json = take_error(err);
    assert!(json.contains("cancelled"), "unexpected error: {json}");

    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

#[tokio::test]
async fn packet_path_pinned_exit_dials_chosen_router_for_tcp_udp_and_ping_without_failover() {
    let env = PacketTestEnv::start().await;
    let (node, handler, primary, standby, dials) = (
        Arc::clone(&env.node),
        Arc::clone(&env.handler),
        &env.primary,
        &env.standby,
        Arc::clone(&env.dials),
    );
    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    stack.set_defer_routed_icmp(true);
    let app = block.self_addr();
    let names = names_for(block, &[]);
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let host_ip = Ipv4Addr::new(93, 184, 216, 34);
    let (exit_tx, exit_rx) = watch::channel::<Option<ProtoNodeId>>(None);
    let (updates_tx, mut updates_rx) = mpsc::channel(16);

    // 1. Choose standby by node key: TCP, UDP, and ICMP to default route all dial standby ONLY.
    exit_tx.send_replace(Some(standby.key));
    primary.clear_dials();

    let tcp_flow = open_tcp_flow_with_data(&mut stack, app, 41001, public, 443, b"hi");
    let tcp_task = tokio::spawn(serve_tcp(
        tcp_flow,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials
        .lock()
        .unwrap()
        .iter()
        .all(|d| d.kind != "tcp" || d.target != "1.1.1.1")
    {
        assert!(Instant::now() < deadline, "TCP dial not observed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tcp_task.abort();

    stack.ingest(&udp_packet(app, 41002, public, 53, b"dns"), 0);
    let udp_flow = stack.take_udp_flow().expect("udp flow");
    let udp_task = tokio::spawn(serve_udp(
        udp_flow,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials.lock().unwrap().iter().all(|d| d.kind != "udp") {
        assert!(Instant::now() < deadline, "UDP dial not observed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    udp_task.abort();

    let echo = [8, 0, 0, 0, 0, 7, 0, 1, 0xaa, 0xbb];
    let icmp_pkt = ipv4(1, public, app, &echo);
    serve_ping(
        public,
        icmp_pkt.clone(),
        &node,
        &names,
        &updates_tx,
        chosen(&exit_rx),
    )
    .await;
    let reply = updates_rx.try_recv().expect("ICMP reply from chosen exit");
    assert!(matches!(reply, StackUpdate::Packet(_)));

    {
        let recorded = dials.lock().unwrap();
        assert!(
            recorded.iter().all(|d| d.router == standby.key),
            "expected all default-route dials to hit standby, got: {recorded:?}"
        );
        assert!(recorded.iter().any(|d| d.kind == "tcp"));
        assert!(recorded.iter().any(|d| d.kind == "udp"));
        assert!(recorded.iter().any(|d| d.kind == "icmp"));
    }

    // 2. Narrower host route allows ONLY tcp:443 (via primary).
    //    - tcp:80 to host_ip must use chosen exit (standby).
    //    - tcp:443 to host_ip must use narrower route (primary).
    primary.clear_dials();
    let host_80 = open_tcp_flow_with_data(&mut stack, app, 41003, host_ip, 80, b"x");
    let t80 = tokio::spawn(serve_tcp(
        host_80,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials.lock().unwrap().iter().all(|d| d.port != 80) {
        assert!(Instant::now() < deadline, "host:80 dial not observed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    t80.abort();
    assert_eq!(
        dials.lock().unwrap().last().map(|d| d.router),
        Some(standby.key),
        "disallowed port on narrower host route must use chosen exit"
    );

    primary.clear_dials();
    let host_443 = open_tcp_flow_with_data(&mut stack, app, 41004, host_ip, 443, b"y");
    let t443 = tokio::spawn(serve_tcp(
        host_443,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials.lock().unwrap().iter().all(|d| d.port != 443) {
        assert!(Instant::now() < deadline, "host:443 dial not observed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    t443.abort();
    assert_eq!(
        dials.lock().unwrap().last().map(|d| d.router),
        Some(primary.key),
        "allowed port on narrower host route must use narrower route"
    );

    // 3. When primary refuses, narrower host route (tcp:443) MUST NOT fail over
    //    to the default route's standby.
    primary.set_behavior(RouterBehavior::Refuse);
    primary.clear_dials();
    let host_443_fail = open_tcp_flow_with_data(&mut stack, app, 41005, host_ip, 443, b"z");
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_tcp(
            host_443_fail,
            Arc::clone(&node),
            names.clone(),
            chosen(&exit_rx),
        ),
    )
    .await
    .expect("narrower host route must fail rather than failover to standby");
    {
        let recorded = dials.lock().unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "expected only primary dial: {recorded:?}"
        );
        assert_eq!(recorded[0].router, primary.key);
    }

    // 4. Pin primary while primary refuses and standby is healthy:
    //    TCP, UDP, and ICMP MUST dial primary ONLY and fail without failing over to standby.
    exit_tx.send_replace(Some(primary.key));
    primary.clear_dials();
    let fail_tcp = open_tcp_flow_with_data(&mut stack, app, 41006, public, 443, b"a");
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_tcp(fail_tcp, Arc::clone(&node), names.clone(), chosen(&exit_rx)),
    )
    .await
    .expect("pinned TCP must fail rather than failover to standby");

    stack.ingest(&udp_packet(app, 41007, public, 53, b"b"), 0);
    stack.poll(0, &mut |_| {});
    let fail_udp = stack.take_udp_flow().expect("fail udp");
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_udp(fail_udp, Arc::clone(&node), names.clone(), chosen(&exit_rx)),
    )
    .await
    .expect("pinned UDP must fail rather than failover to standby");

    serve_ping(
        public,
        icmp_pkt.clone(),
        &node,
        &names,
        &updates_tx,
        chosen(&exit_rx),
    )
    .await;
    assert!(
        updates_rx.try_recv().is_err(),
        "refused ping must not reply"
    );
    {
        let recorded = dials.lock().unwrap();
        assert!(
            recorded.iter().all(|d| d.router == primary.key),
            "pinned primary failed over to standby: {recorded:?}"
        );
        assert!(recorded.iter().any(|d| d.kind == "tcp"));
        assert!(recorded.iter().any(|d| d.kind == "udp"));
        assert!(recorded.iter().any(|d| d.kind == "icmp"));
    }

    // 5. Unknown valid key blocks all default-route dials.
    exit_tx.send_replace(Some(ProtoNodeId::from_bytes([0xfe; 32])));
    primary.clear_dials();
    let blocked_tcp = open_tcp_flow_with_data(&mut stack, app, 41008, public, 443, b"c");
    serve_tcp(
        blocked_tcp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    )
    .await;
    serve_ping(
        public,
        icmp_pkt,
        &node,
        &names,
        &updates_tx,
        chosen(&exit_rx),
    )
    .await;
    assert!(
        dials.lock().unwrap().is_empty(),
        "unknown key must not dial any router"
    );

    // 6. Renaming peers does not move a key-pinned exit to another device.
    primary.set_behavior(RouterBehavior::Echo);
    exit_tx.send_replace(Some(standby.key));
    let target_ver = handler.swap_router_names();
    wait_for_map_version(&node, target_ver).await;
    primary.clear_dials();
    let mut stack2 = Stack::new(StackConfig::for_block(block)).expect("stack2");
    let renamed_tcp = open_tcp_flow_with_data(&mut stack2, app, 41009, public, 443, b"r");
    let t_ren = tokio::spawn(serve_tcp(
        renamed_tcp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "renamed dial not observed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    t_ren.abort();
    assert_eq!(
        dials.lock().unwrap()[0].router,
        standby.key,
        "rename moved key-pinned exit to another router"
    );

    env.shutdown().await;
}

#[tokio::test]
async fn packet_path_exit_change_cancels_inflight_dials_resets_tcp_and_stops_old_flows() {
    let env = PacketTestEnv::start().await;
    let (node, primary, standby, dials) = (
        Arc::clone(&env.node),
        &env.primary,
        &env.standby,
        Arc::clone(&env.dials),
    );
    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    stack.set_defer_routed_icmp(true);
    let app = block.self_addr();
    let names = names_for(block, &[]);
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let host_ip = Ipv4Addr::new(93, 184, 216, 34);
    let (exit_tx, exit_rx) = watch::channel::<Option<ProtoNodeId>>(Some(primary.key));
    let (updates_tx, _updates_rx) = mpsc::channel(16);

    // 1. In-flight TCP, UDP, and ICMP dials are cancelled immediately on exit change.
    primary.set_behavior(RouterBehavior::Hold);
    primary.clear_dials();

    let inflight_tcp = open_tcp_flow_with_data(&mut stack, app, 42001, public, 443, b"");
    let tcp_dial = tokio::spawn(serve_tcp(
        inflight_tcp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));

    stack.ingest(&udp_packet(app, 42002, public, 53, b"q"), 0);
    let inflight_udp = stack.take_udp_flow().expect("inflight udp");
    let udp_dial = tokio::spawn(serve_udp(
        inflight_udp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));

    let echo = [8, 0, 0, 0, 0, 9, 0, 1, 1, 2, 3];
    let icmp_pkt = ipv4(1, public, app, &echo);
    let node_ping = Arc::clone(&node);
    let names_ping = names.clone();
    let updates_ping = updates_tx.clone();
    let rx_ping = chosen(&exit_rx);
    let ping_dial = tokio::spawn(async move {
        serve_ping(
            public,
            icmp_pkt,
            &node_ping,
            &names_ping,
            &updates_ping,
            rx_ping,
        )
        .await;
    });

    // Wait until primary has received all 3 in-flight dials.
    let deadline = Instant::now() + Duration::from_secs(3);
    while dials.lock().unwrap().len() < 3 {
        assert!(Instant::now() < deadline, "in-flight dials did not arrive");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Change exit while dials are held: all 3 must cancel promptly.
    exit_tx.send_replace(Some(standby.key));
    tokio::time::timeout(Duration::from_millis(500), tcp_dial)
        .await
        .expect("TCP dial did not cancel on exit change")
        .expect("tcp join");
    tokio::time::timeout(Duration::from_millis(500), udp_dial)
        .await
        .expect("UDP dial did not cancel on exit change")
        .expect("udp join");
    tokio::time::timeout(Duration::from_millis(500), ping_dial)
        .await
        .expect("ICMP dial did not cancel on exit change")
        .expect("ping join");
    primary.release_hold.notify_waiters();
    primary.set_behavior(RouterBehavior::Echo);

    // 2. Active exit TCP stream is RESET (not FINished) on exit change, active exit UDP
    //    closes, and a narrower-route TCP flow stays open.
    let exit_tcp = open_tcp_flow_with_data(&mut stack, app, 42003, public, 443, b"upload");
    let exit_tcp_task = tokio::spawn(serve_tcp(
        exit_tcp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let host_tcp = open_tcp_flow_with_data(&mut stack, app, 42004, host_ip, 443, b"keep");
    let host_tcp_task = tokio::spawn(serve_tcp(
        host_tcp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));
    stack.ingest(&udp_packet(app, 42005, public, 53, b"u1"), 0);
    stack.poll(0, &mut |_| {});
    let exit_udp = stack.take_udp_flow().expect("active exit udp");
    let exit_udp_task = tokio::spawn(serve_udp(
        exit_udp,
        Arc::clone(&node),
        names.clone(),
        chosen(&exit_rx),
    ));

    let deadline = Instant::now() + Duration::from_secs(3);
    while standby.tcp_bytes.lock().unwrap().is_empty()
        || primary.tcp_bytes.lock().unwrap().is_empty()
        || standby.udp_datagrams.lock().unwrap().is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "active flows did not establish (standby_tcp={}, primary_tcp={}, standby_udp={})",
            standby.tcp_bytes.lock().unwrap().len(),
            primary.tcp_bytes.lock().unwrap().len(),
            standby.udp_datagrams.lock().unwrap().len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Change exit to Auto: exit TCP resets, exit UDP closes, narrower-route TCP stays open.
    exit_tx.send_replace(None);
    tokio::time::timeout(Duration::from_secs(2), exit_tcp_task)
        .await
        .expect("exit TCP did not close")
        .expect("exit tcp join");
    tokio::time::timeout(Duration::from_secs(2), exit_udp_task)
        .await
        .expect("exit UDP did not close")
        .expect("exit udp join");
    let deadline = Instant::now() + Duration::from_secs(2);
    while standby.tcp_resets.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "expected QUIC reset on cut exit TCP stream (fins={})",
            standby.tcp_fins.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        standby.tcp_fins.load(Ordering::SeqCst),
        0,
        "cut exit TCP stream must be reset, not finished with FIN"
    );
    assert!(
        !host_tcp_task.is_finished(),
        "narrower-route TCP flow must stay open across exit change"
    );
    host_tcp_task.abort();

    // 3. Biased select: a ready UDP datagram or TCP payload MUST NOT be sent after an
    //    exit change, and bridge_udp exits when the watch channel closes.
    standby.udp_datagrams.lock().unwrap().clear();
    let udp_sock = node
        .runtime_unstable()
        .dial_udp_via_routers(&[standby.key], "1.1.1.1", 53)
        .await
        .expect("udp sock");
    stack.ingest(&udp_packet(app, 42006, public, 53, b"stale"), 0);
    stack.poll(0, &mut |_| {});
    let stale_udp = stack.take_udp_flow().expect("stale udp");
    let (stale_tx, mut stale_rx) = watch::channel(Some(standby.key));
    let _ = stale_rx.borrow_and_update();
    stale_tx.send_replace(None);
    bridge_udp(stale_udp, udp_sock, true, stale_rx).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        standby.udp_datagrams.lock().unwrap().is_empty(),
        "biased select must not send datagrams after exit change"
    );

    standby.tcp_bytes.lock().unwrap().clear();
    let tcp_stream = node
        .runtime_unstable()
        .dial_tcp_via_routers(&[standby.key], "1.1.1.1", 443)
        .await
        .expect("tcp stream");
    let stale_tcp = open_tcp_flow_with_data(&mut stack, app, 42008, public, 443, b"stale-tcp");
    let (stale_tcp_tx, mut stale_tcp_rx) = watch::channel(Some(standby.key));
    let _ = stale_tcp_rx.borrow_and_update();
    stale_tcp_tx.send_replace(None);
    bridge_tcp(stale_tcp, tcp_stream, true, stale_tcp_rx).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        standby.tcp_bytes.lock().unwrap().is_empty(),
        "biased select must not send TCP data after exit change"
    );

    let udp_sock2 = node
        .runtime_unstable()
        .dial_udp_via_routers(&[standby.key], "1.1.1.1", 53)
        .await
        .expect("udp sock 2");
    stack.ingest(&udp_packet(app, 42007, public, 53, b"w"), 0);
    stack.poll(0, &mut |_| {});
    let close_udp = stack.take_udp_flow().expect("close udp");
    let (close_tx, mut close_rx) = watch::channel(Some(standby.key));
    let _ = close_rx.borrow_and_update();
    drop(close_tx);
    tokio::time::timeout(
        Duration::from_secs(1),
        bridge_udp(close_udp, udp_sock2, true, close_rx),
    )
    .await
    .expect("bridge_udp must break when watch channel closes");

    env.shutdown().await;
}

#[tokio::test]
async fn packet_path_hostname_route_does_not_failover_to_default_standby() {
    let env = PacketTestEnv::start().await;
    let primary = &env.primary;
    let standby = &env.standby;
    let host_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"db","via":"{}","targets":["db.example.com"],"ports":["tcp:443","udp:53","icmp"]}}"#,
            primary.key.to_hex()
        )
        .as_bytes(),
    )
    .expect("hostname route");
    let exit_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"exit","via":"{}","standby":["{}"],"targets":["0.0.0.0/0"],"ports":["tcp:443","udp:53","icmp"]}}"#,
            primary.key.to_hex(),
            standby.key.to_hex()
        )
        .as_bytes(),
    )
    .expect("exit route");
    let ver = env.handler.set_routes(vec![host_route, exit_route]);
    wait_for_map_version(&env.node, ver).await;

    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    stack.set_defer_routed_icmp(true);
    let app = block.self_addr();
    let names = names_for(block, &[]);
    let mapped = names
        .mapping
        .bind("db.example.com", latchet_tun::now_ms())
        .expect("mapped ip");
    let (_exit_tx, exit_rx) = watch::channel(Some(primary.key));
    let (updates_tx, mut updates_rx) = mpsc::channel(8);

    primary.set_behavior(RouterBehavior::Refuse);
    primary.clear_dials();

    let tcp_flow = open_tcp_flow_with_data(&mut stack, app, 43001, mapped, 443, b"q");
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_tcp(
            tcp_flow,
            Arc::clone(&env.node),
            names.clone(),
            chosen(&exit_rx),
        ),
    )
    .await
    .expect("refused hostname TCP must fail without failing over to default standby");

    stack.ingest(&udp_packet(app, 43002, mapped, 53, b"q"), 0);
    stack.poll(0, &mut |_| {});
    let udp_flow = stack.take_udp_flow().expect("udp flow");
    tokio::time::timeout(
        Duration::from_secs(2),
        serve_udp(
            udp_flow,
            Arc::clone(&env.node),
            names.clone(),
            chosen(&exit_rx),
        ),
    )
    .await
    .expect("refused hostname UDP must fail without failing over to default standby");

    let echo = [8, 0, 0, 0, 0, 11, 0, 1, 9, 8];
    let icmp_pkt = ipv4(1, mapped, app, &echo);
    serve_ping(
        mapped,
        icmp_pkt,
        &env.node,
        &names,
        &updates_tx,
        chosen(&exit_rx),
    )
    .await;
    assert!(
        updates_rx.try_recv().is_err(),
        "refused hostname ping must not reply via default standby"
    );

    {
        let recorded = env.dials.lock().unwrap();
        assert!(
            recorded.iter().all(|d| d.router == primary.key),
            "hostname route leaked to default standby: {recorded:?}"
        );
        assert!(recorded
            .iter()
            .any(|d| d.kind == "tcp" && d.target == "db.example.com"));
        assert!(recorded
            .iter()
            .any(|d| d.kind == "udp" && d.target == "db.example.com"));
        assert!(recorded
            .iter()
            .any(|d| d.kind == "icmp" && d.target == "db.example.com"));
    }

    env.shutdown().await;
}

#[tokio::test]
async fn packet_path_specific_route_uses_via_failover_timeout_and_failure_memory() {
    let env = PacketTestEnv::start().await;
    let primary = &env.primary;
    let standby = &env.standby;
    let host_ip = Ipv4Addr::new(93, 184, 216, 34);
    let host_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"host","via":"{}","standby":["{}"],"targets":["93.184.216.34"],"ports":["tcp:443","udp:53","icmp"]}}"#,
            primary.key.to_hex(),
            standby.key.to_hex()
        )
        .as_bytes(),
    )
    .expect("host route");
    let exit_route: RouteOut = latchet_proto::json::from_slice(
        format!(
            r#"{{"name":"exit","via":"{}","standby":["{}"],"targets":["0.0.0.0/0"],"ports":["tcp:443","udp:53","icmp"]}}"#,
            primary.key.to_hex(),
            standby.key.to_hex()
        )
        .as_bytes(),
    )
    .expect("exit route");
    let ver = env.handler.set_routes(vec![host_route, exit_route]);
    wait_for_map_version(&env.node, ver).await;

    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    stack.set_defer_routed_icmp(true);
    let app = block.self_addr();
    let names = names_for(block, &[]);
    let (_exit_tx, exit_rx) = watch::channel(Some(primary.key));
    let (updates_tx, mut updates_rx) = mpsc::channel(8);

    // Primary accepts the stream and never answers; standby answers normally.
    primary.set_behavior(RouterBehavior::Hold);
    primary.clear_dials();

    // 1st connection: hits primary, times out at 2s (VIA_ATTEMPT_TIMEOUT),
    // then succeeds on standby and records primary as failed.
    let started = Instant::now();
    let first_tcp = open_tcp_flow_with_data(&mut stack, app, 44001, host_ip, 443, b"first");
    let t1 = tokio::spawn(serve_tcp(
        first_tcp,
        Arc::clone(&env.node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    while standby.tcp_bytes.lock().unwrap().is_empty() {
        assert!(
            Instant::now() < deadline,
            "first Specific dial did not fail over to standby within 5s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let first_elapsed = started.elapsed();
    t1.abort();
    assert!(
        first_elapsed < Duration::from_secs(5),
        "first Specific dial took too long: {first_elapsed:?}"
    );
    assert!(
        env.node.runtime_unstable().router_failed(primary.key),
        "via_failover must remember failed primary router"
    );
    {
        let recorded = env.dials.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "expected primary then standby: {recorded:?}"
        );
        assert_eq!(recorded[0].router, primary.key);
        assert_eq!(recorded[1].router, standby.key);
    }

    // 2nd connection: primary is remembered as failed, so TCP, UDP, and ICMP
    // go straight to standby without waiting another 2s on primary.
    primary.clear_dials();
    standby.tcp_bytes.lock().unwrap().clear();
    let second_started = Instant::now();
    let second_tcp = open_tcp_flow_with_data(&mut stack, app, 44002, host_ip, 443, b"second");
    let t2 = tokio::spawn(serve_tcp(
        second_tcp,
        Arc::clone(&env.node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_millis(500);
    while standby.tcp_bytes.lock().unwrap().is_empty() {
        assert!(
            Instant::now() < deadline,
            "second Specific TCP dial did not skip failed primary immediately"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second_elapsed = second_started.elapsed();
    t2.abort();
    assert!(
        second_elapsed < Duration::from_millis(500),
        "second Specific TCP dial waited on failed primary: {second_elapsed:?}"
    );

    stack.ingest(&udp_packet(app, 44003, host_ip, 53, b"u"), 0);
    stack.poll(0, &mut |_| {});
    let udp_flow = stack.take_udp_flow().expect("udp flow");
    let tu = tokio::spawn(serve_udp(
        udp_flow,
        Arc::clone(&env.node),
        names.clone(),
        chosen(&exit_rx),
    ));
    let deadline = Instant::now() + Duration::from_millis(500);
    while env.dials.lock().unwrap().iter().all(|d| d.kind != "udp") {
        assert!(
            Instant::now() < deadline,
            "Specific UDP dial did not skip failed primary immediately"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tu.abort();

    let echo = [8, 0, 0, 0, 0, 12, 0, 1, 7, 7];
    let icmp_pkt = ipv4(1, host_ip, app, &echo);
    tokio::time::timeout(
        Duration::from_millis(500),
        serve_ping(
            host_ip,
            icmp_pkt,
            &env.node,
            &names,
            &updates_tx,
            chosen(&exit_rx),
        ),
    )
    .await
    .expect("Specific ICMP did not skip failed primary immediately");
    assert!(updates_rx.try_recv().is_ok());

    {
        let recorded = env.dials.lock().unwrap();
        assert!(
            recorded.iter().all(|d| d.router == standby.key),
            "expected remembered failure to route directly to standby: {recorded:?}"
        );
    }

    primary.release_hold.notify_waiters();
    env.shutdown().await;
}

#[tokio::test]
async fn packet_path_without_a_chosen_exit_tries_separate_exit_routes_in_order() {
    let env = PacketTestEnv::start().await;
    let (primary, standby) = (&env.primary, &env.standby);
    let route = |name: &str, via: ProtoNodeId, target: &str| -> RouteOut {
        latchet_proto::json::from_slice(
            format!(
                r#"{{"name":"{name}","via":"{}","targets":["{target}"],"ports":["tcp:443","udp:53","icmp"]}}"#,
                via.to_hex()
            )
            .as_bytes(),
        )
        .expect("route")
    };
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let host_ip = Ipv4Addr::new(93, 184, 216, 34);
    let shared_ip = Ipv4Addr::new(93, 184, 216, 35);
    let version = env.handler.set_routes(vec![
        route("exit-a", primary.key, "0.0.0.0/0"),
        route("exit-b", standby.key, "0.0.0.0/0"),
        route("host", standby.key, "93.184.216.34"),
        route("shared-a", primary.key, "93.184.216.35"),
        route("shared-b", standby.key, "93.184.216.35"),
    ]);
    wait_for_map_version(&env.node, version).await;
    let names = names_for(LocalBlock::candidates()[0], &[]);
    let decide = |address, kind| decide_flow(&env.node, &names, address, kind, None);
    let dialed = || -> Vec<ProtoNodeId> {
        let recorded = std::mem::take(&mut *env.dials.lock().unwrap());
        recorded.into_iter().map(|dial| dial.router).collect()
    };
    primary.clear_dials();

    // Both exits answer: the first one the network lists carries everything.
    let decision = decide(public, FlowKind::Tcp(443)).expect("exit");
    assert!(decision.is_exit());
    dial(&env.node, decision, public, 443).await.expect("tcp");
    let decision = decide(public, FlowKind::Udp(53)).expect("exit");
    dial_udp(&env.node, decision, public, 53)
        .await
        .expect("udp");
    let decision = decide(public, FlowKind::Icmp).expect("exit");
    send_ping(&env.node, decision, public, 7, 1, vec![1])
        .await
        .expect("ping");
    assert_eq!(dialed(), vec![primary.key; 3]);

    // A narrower route wins over both exits and is not an exit flow.
    let decision = decide(host_ip, FlowKind::Tcp(443)).expect("narrower route");
    assert!(!decision.is_exit());
    dial(&env.node, decision, host_ip, 443).await.expect("tcp");
    assert_eq!(dialed(), vec![standby.key]);

    // Two narrower routes may lead to different networks, so none is guessed.
    for kind in [FlowKind::Tcp(443), FlowKind::Udp(53), FlowKind::Icmp] {
        assert_eq!(decide(shared_ip, kind), None);
    }

    // The first exit does not answer: the next one carries the flow.
    primary.set_behavior(RouterBehavior::Hold);
    let decision = decide(public, FlowKind::Tcp(443)).expect("exit");
    dial(&env.node, decision, public, 443).await.expect("tcp");
    assert_eq!(dialed().last(), Some(&standby.key));

    primary.release_hold.notify_waiters();
    env.shutdown().await;
}

#[test]
fn latchet_packet_set_exit_drives_running_flow_pump() {
    let rt = runtime().expect("ffi runtime");
    let env = rt.block_on(PacketTestEnv::start());

    let node_id = registry().insert(Entry::Node(Arc::clone(&env.node)));
    let node_handle = LatchetNode::from_raw(node_id);

    let outbound: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let ctx_box = Box::new(Arc::clone(&outbound));
    let ctx_ptr = Box::into_raw(ctx_box).cast::<c_void>();

    unsafe extern "C" fn capture_write(context: *mut c_void, packet: *const u8, len: usize) -> i32 {
        // SAFETY: context points to Box<Arc<Mutex<Vec<Vec<u8>>>>> kept alive until after detach.
        let out = unsafe { &*(context.cast::<Arc<Mutex<Vec<Vec<u8>>>>>()) };
        // SAFETY: packet is readable for len bytes for the duration of this callback.
        let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
        out.lock().unwrap().push(bytes.to_vec());
        0
    }

    let mut packet_handle = LatchetPacket::from_raw(0);
    // SAFETY: node_handle is registered, capture_write is valid, ctx_ptr outlives detach.
    let status = unsafe {
        latchet_packet_attach(
            node_handle,
            Some(capture_write),
            ctx_ptr,
            &mut packet_handle,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, crate::error::STATUS_OK);

    let app = registry()
        .packet(packet_handle.raw())
        .expect("attached packet")
        .addresses()
        .expect("local addresses")
        .block
        .self_addr();
    let public = Ipv4Addr::new(1, 1, 1, 1);

    // Choose standby via the FFI function while pump_flows is running.
    let standby_hex = std::ffi::CString::new(env.standby.key.to_hex()).expect("cstr");
    // SAFETY: packet_handle is attached and standby_hex is a valid C string.
    let status = unsafe {
        latchet_packet_set_exit(packet_handle, standby_hex.as_ptr(), std::ptr::null_mut())
    };
    assert_eq!(status, crate::error::STATUS_OK);
    env.primary.clear_dials();

    // Feed UDP, TCP, and ICMP packets through latchet_packet_input into the live pump.
    let feed = |pkt: &[u8]| {
        // SAFETY: packet_handle is attached and pkt is readable for pkt.len() bytes.
        let st = unsafe {
            latchet_packet_input(packet_handle, pkt.as_ptr(), pkt.len(), std::ptr::null_mut())
        };
        assert_eq!(st, crate::error::STATUS_OK);
    };

    feed(&udp_packet(app, 45001, public, 53, b"dns"));
    let deadline = Instant::now() + Duration::from_secs(3);
    while env.dials.lock().unwrap().iter().all(|d| d.kind != "udp") {
        assert!(Instant::now() < deadline, "live pump UDP dial not observed");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Complete TCP handshake through the live packet stack.
    let src_port = 45002u16;
    let client_seq = 100u32;
    feed(&tcp_packet_with_payload(
        (app, src_port),
        (public, 443),
        client_seq,
        0,
        0x02,
        &[],
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    let syn_ack = loop {
        if let Some(pkt) = outbound.lock().unwrap().iter().find(|pkt| {
            pkt.len() >= 40
                && pkt[9] == 6
                && u16::from_be_bytes([pkt[20], pkt[21]]) == 443
                && u16::from_be_bytes([pkt[22], pkt[23]]) == src_port
                && (pkt[33] & 0x12) == 0x12
        }) {
            break pkt.clone();
        }
        assert!(
            Instant::now() < deadline,
            "SYN-ACK not emitted by live stack"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let server_seq = u32::from_be_bytes(syn_ack[24..28].try_into().expect("seq"));
    feed(&tcp_packet_with_payload(
        (app, src_port),
        (public, 443),
        client_seq + 1,
        server_seq.wrapping_add(1),
        0x18,
        b"hi",
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    while env.dials.lock().unwrap().iter().all(|d| d.kind != "tcp") {
        assert!(Instant::now() < deadline, "live pump TCP dial not observed");
        std::thread::sleep(Duration::from_millis(10));
    }

    let echo = [8, 0, 0, 0, 0, 14, 0, 1, 0xca, 0xfe];
    feed(&ipv4(1, public, app, &echo));
    let deadline = Instant::now() + Duration::from_secs(3);
    while env.dials.lock().unwrap().iter().all(|d| d.kind != "icmp") {
        assert!(
            Instant::now() < deadline,
            "live pump ICMP dial not observed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    {
        let recorded = env.dials.lock().unwrap();
        assert!(
            recorded.iter().all(|d| d.router == env.standby.key),
            "live pump did not dial standby after latchet_packet_set_exit: {recorded:?}"
        );
        assert!(recorded.iter().any(|d| d.kind == "udp"));
        assert!(recorded.iter().any(|d| d.kind == "tcp"));
        assert!(recorded.iter().any(|d| d.kind == "icmp"));
    }

    // Switch exit to primary via latchet_packet_set_exit and verify new flow dials primary.
    let primary_hex = std::ffi::CString::new(env.primary.key.to_hex()).expect("cstr");
    // SAFETY: packet_handle is attached and primary_hex is a valid C string.
    let status = unsafe {
        latchet_packet_set_exit(packet_handle, primary_hex.as_ptr(), std::ptr::null_mut())
    };
    assert_eq!(status, crate::error::STATUS_OK);
    env.primary.clear_dials();

    feed(&udp_packet(app, 45003, public, 53, b"dns2"));
    let deadline = Instant::now() + Duration::from_secs(3);
    while env.dials.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "switched UDP dial not observed");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        env.dials.lock().unwrap()[0].router,
        env.primary.key,
        "live pump did not switch to primary after latchet_packet_set_exit"
    );

    assert_eq!(detach(packet_handle), crate::error::STATUS_OK);
    // SAFETY: packet_handle is detached so capture_write cannot run again.
    drop(unsafe { Box::from_raw(ctx_ptr.cast::<Arc<Mutex<Vec<Vec<u8>>>>>()) });
    drop(registry().take_node(node_id));
    rt.block_on(env.shutdown());
}

#[test]
fn packet_config_and_stack_config_enable_overlay_v6() {
    let (block, _, map) = latchet_tun::dns::block_fixture();
    let expected_addr = map.self_node.ip6;
    let expected_net = overlay_v6_network(expected_addr).expect("overlay /48 network");

    assert!(Stack::new(stack_config(block)).is_ok());

    let config_json: serde_json::Value =
        serde_json::from_str(&packet_config(block, &View::of(&map), None, false).expect("config"))
            .expect("json");
    assert_eq!(config_json["address"], block.self_addr().to_string());
    assert_eq!(
        config_json["routes"],
        serde_json::json!([block.cidr().to_string()])
    );
    assert_eq!(config_json["address_v6"], expected_addr.to_string());
    assert_eq!(
        config_json["overlay_v6"],
        format!("{expected_net}/{OVERLAY_V6_PREFIX}")
    );

    // Without a netmap, optional IPv6 fields are omitted.
    let no_map_json: serde_json::Value =
        serde_json::from_str(&packet_config(block, &View::default(), None, false).expect("config"))
            .expect("json");
    assert!(no_map_json.get("address_v6").is_none());
    assert!(no_map_json.get("overlay_v6").is_none());

    // Non-0xfd addresses never become an overlay_v6 prefix.
    assert_eq!(
        overlay_v6_network("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        None
    );
    assert_eq!(overlay_v6_network(Ipv6Addr::UNSPECIFIED), None);
}

/// A transfer cut short by taking its network off must not look complete.
#[tokio::test]
async fn a_connection_of_a_network_taken_off_is_reset() {
    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let flow = open_tcp_flow_with_data(&mut stack, block.self_addr(), 42001, public, 443, b"x");
    let (network, on) = watch::channel(());
    let end = flow.aborter();
    let task = tokio::spawn(while_on(on, end, async move {
        let _flow = flow;
        std::future::pending::<()>().await;
    }));
    drop(network);
    task.await.expect("flow");
    let mut flags = Vec::new();
    stack.poll(0, &mut |packet| flags.push(packet[33]));
    assert!(flags.iter().any(|flags| flags & 0x04 != 0), "{flags:?}");
}

/// One interface carries two networks: each flow goes to the network that has
/// its destination, the exit is the chosen network's, and taking one network
/// off ends its flows and leaves those of the other alone.
#[test]
fn one_interface_carries_several_networks() {
    unsafe extern "C" fn discard(_: *mut c_void, _: *const u8, _: usize) -> i32 {
        0
    }
    const OK: i32 = crate::error::STATUS_OK;
    let none: *mut *mut c_char = std::ptr::null_mut();
    let rt = runtime().expect("ffi runtime");
    let root = std::env::temp_dir().join(format!("latchet-several-{}", std::process::id()));
    let start = |id: &str, suffix: &str, name: &str| {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        rt.block_on(PacketTestEnv::start_at(id, suffix, Some(&dir)))
    };
    let first = start("u7Ql2mYb9Xe4Tz1pRc3aBw", "alpha.internal", "1");
    let second = start("v8Rm3nZc1Yf5Ua2qSd4bCw", "beta.internal", "2");
    let register = |env: &PacketTestEnv| registry().insert(Entry::Node(Arc::clone(&env.node)));
    let handles = [register(&first), register(&second)];
    let [a, b] = handles.map(LatchetNode::from_raw);

    let mut packet = LatchetPacket::from_raw(0);
    // SAFETY: every pointer is null where that is allowed or points at a local.
    let opened = unsafe {
        latchet_packet_open(
            std::ptr::null(),
            Some(discard),
            none.cast(),
            &mut packet,
            none,
        )
    };
    assert_eq!(opened, OK);
    let describe = || -> serde_json::Value {
        let mut json = std::ptr::null_mut();
        // SAFETY: `json` is writable, and holds a string of the library after.
        unsafe {
            assert_eq!(latchet_packet_describe(packet, &mut json, none), OK);
            let text = std::ffi::CStr::from_ptr(json).to_str().unwrap().to_owned();
            crate::latchet_string_free(json);
            serde_json::from_str(&text).unwrap()
        }
    };
    let changed = |version: &mut u64| {
        // SAFETY: `version` is a local number.
        unsafe { latchet_packet_changed(packet, version, none) }
    };
    // SAFETY: a null out_error is allowed.
    let add = |node| unsafe { latchet_packet_add(packet, node, none) };
    // SAFETY: as above.
    let remove = |node| unsafe { latchet_packet_remove(packet, node, none) };
    let dir = |env: &PacketTestEnv| {
        let dir = env.node.runtime_unstable().state_dir().unwrap();
        std::ffi::CString::new(dir.to_str().unwrap()).unwrap()
    };
    let dirs = [dir(&first), dir(&second)];
    let exit = |dir: Option<&std::ffi::CStr>| {
        let dir = dir.map_or(std::ptr::null(), std::ffi::CStr::as_ptr);
        // SAFETY: as above, and a null router chooses none.
        unsafe { latchet_packet_choose_exit(packet, dir, std::ptr::null(), none) }
    };

    let block = describe()["routes"].clone();
    assert_eq!(describe()["networks"], serde_json::json!([]));
    let mut version = 0;
    assert_eq!(add(a), OK);
    assert_eq!(changed(&mut version), OK);
    let one = version;
    assert_eq!(add(b), OK);
    assert_eq!(changed(&mut version), OK);
    assert_ne!(version, one, "the second network was not noticed");
    // A node is on one interface only, and only once.
    assert_eq!(add(b), crate::error::STATUS_INVALID_ARGUMENT);

    // Both networks route the same address: the first one has it.
    let config = describe();
    let networks = config["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 2);
    assert_eq!(networks[0]["suffix"], "alpha.internal");
    assert_eq!(networks[1]["suffix"], "beta.internal");
    assert_eq!(networks[0]["refused"], serde_json::json!([]));
    assert_eq!(
        networks[1]["refused"],
        serde_json::json!([{
            "kind": "route", "value": "93.184.216.34/32", "owner": networks[0]["id"],
        }])
    );
    assert_eq!(
        config["routes"],
        serde_json::json!([block[0], "93.184.216.34/32"])
    );

    let state = registry().packet(packet.raw()).expect("open");
    let app = state.addresses().expect("addresses").block.self_addr();
    let shared = Ipv4Addr::new(93, 184, 216, 34);
    let public = Ipv4Addr::new(1, 1, 1, 1);
    let send = |port: u16, to: Ipv4Addr| {
        let bytes = udp_packet(app, port, to, 53, b"dns");
        // SAFETY: the packet is readable for its length.
        let status = unsafe { latchet_packet_input(packet, bytes.as_ptr(), bytes.len(), none) };
        assert_eq!(status, OK);
    };
    let dialed = |env: &PacketTestEnv, to: Ipv4Addr| {
        let to = to.to_string();
        let dials = env.dials.lock().unwrap();
        dials.iter().filter(|dial| dial.target == to).count()
    };
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    send(46001, shared);
    send(46002, public);
    wait("the first network serves both", &|| {
        dialed(&first, shared) == 1 && dialed(&first, public) == 1
    });
    assert_eq!(exit(Some(&dirs[1])), OK);
    // While it is on, the first network gives no route to a public address.
    let refused = &describe()["networks"][0]["refused"];
    assert_eq!(refused[0]["value"], "93.184.216.34/32");
    assert_eq!(refused[0]["reason"], "exit");
    send(46003, public);
    wait("the chosen network is the exit", &|| {
        dialed(&second, public) == 1
    });
    assert_eq!(dialed(&first, public), 1);

    // Taking the first one off ends its flows and frees what it had.
    let on = state.slots()[1].on.clone();
    assert_eq!(remove(a), OK);
    assert!(on.has_changed().is_ok(), "the other network was cut off");
    assert_eq!(changed(&mut version), OK);
    let config = describe();
    assert_eq!(config["networks"].as_array().unwrap().len(), 1);
    assert_eq!(config["networks"][0]["refused"], serde_json::json!([]));
    // The same application socket: its old flow must be gone for this to be
    // a new one.
    wait("the route went over", &|| {
        send(46001, shared);
        dialed(&second, shared) == 1
    });
    assert_eq!(dialed(&first, shared), 1);

    // Added again it comes after the one that stayed.
    assert_eq!(add(a), OK);
    let config = describe();
    assert_eq!(config["networks"][1]["suffix"], "alpha.internal");
    assert_eq!(
        config["networks"][1]["refused"][0]["owner"],
        config["networks"][0]["id"]
    );

    // The exit is not handed to another network, neither as a whole nor in
    // parts: a route to a public address would be one. Off is something else.
    let hold = |env: &PacketTestEnv, port: u16| {
        let before = (dialed(env, public), dialed(env, shared));
        send(port, public);
        send(port + 1, shared);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!((dialed(env, public), dialed(env, shared)), before);
    };
    assert_eq!(remove(b), OK);
    hold(&first, 46010);
    assert_eq!(exit(None), OK);
    let before = dialed(&first, public);
    send(46012, public);
    send(46013, shared);
    wait("the rest works again", &|| dialed(&first, shared) == 2);
    assert_eq!(dialed(&first, public), before);

    assert_eq!(remove(a), OK);
    assert_eq!(describe()["routes"], block);

    // The directory of no network on the interface holds everything too, and
    // so does a chosen network once it is gone.
    assert_eq!(add(b), OK);
    assert_eq!(exit(Some(&dirs[0])), OK);
    hold(&second, 46020);
    assert_eq!(add(a), OK);
    assert_eq!(exit(Some(&dirs[1])), OK);
    send(46022, shared);
    wait("the exit network has it", &|| dialed(&second, shared) == 2);
    assert_eq!(remove(a), OK);
    assert_eq!(remove(b), OK);
    drop(state);
    assert_eq!(detach(packet), OK);
    assert_ne!(changed(&mut version), OK);
    for handle in handles {
        drop(registry().take_node(handle));
    }
    rt.block_on(first.shutdown());
    rt.block_on(second.shutdown());
    let _ = std::fs::remove_dir_all(&root);
}

/// The host sends everything here while the user has an exit node on. When the
/// network stops offering one, no other network gets that traffic.
#[test]
fn the_traffic_of_a_withdrawn_exit_reaches_no_other_network() {
    unsafe extern "C" fn discard(_: *mut c_void, _: *const u8, _: usize) -> i32 {
        0
    }
    let none: *mut *mut c_char = std::ptr::null_mut();
    let rt = runtime().expect("ffi runtime");
    let root = std::env::temp_dir().join(format!("latchet-withdrawn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let start = |id: &str, suffix: &str, name: &str| {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        rt.block_on(PacketTestEnv::start_at(id, suffix, Some(&dir)))
    };
    let first = start("u7Ql2mYb9Xe4Tz1pRc3aBw", "alpha.internal", "1");
    let second = start("v8Rm3nZc1Yf5Ua2qSd4bCw", "beta.internal", "2");
    let route = |env: &PacketTestEnv, targets: &str| -> RouteOut {
        let key = env.primary.key.to_hex();
        let text =
            format!(r#"{{"name":"r","via":"{key}","targets":[{targets}],"ports":["udp:53"]}}"#);
        latchet_proto::json::from_slice(text.as_bytes()).expect("route")
    };
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let register = |env: &PacketTestEnv| registry().insert(Entry::Node(Arc::clone(&env.node)));
    let handles = [register(&first), register(&second)];
    let [a, b] = handles.map(LatchetNode::from_raw);
    let mut packet = LatchetPacket::from_raw(0);
    let dir = first.node.runtime_unstable().state_dir().unwrap();
    let dir = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
    // SAFETY: every pointer is null where that is allowed or points at a local.
    unsafe {
        let opened = latchet_packet_open(
            std::ptr::null(),
            Some(discard),
            none.cast(),
            &mut packet,
            none,
        );
        assert_eq!(opened, 0);
        assert_eq!(latchet_packet_add(packet, a, none), 0);
        assert_eq!(latchet_packet_add(packet, b, none), 0);
        let chosen = latchet_packet_choose_exit(packet, dir.as_ptr(), std::ptr::null(), none);
        assert_eq!(chosen, 0);
    }
    let public = Ipv4Addr::new(8, 8, 8, 8);
    let view = || {
        let state = registry().packet(packet.raw()).unwrap();
        let device = Arc::clone(state.device().unwrap());
        device.refresh(false)
    };
    let state = registry().packet(packet.raw()).unwrap();
    let app = state.addresses().unwrap().block.self_addr();
    drop(state);
    let send = |port: u16| {
        let bytes = udp_packet(app, port, public, 53, b"dns");
        // SAFETY: the packet is readable for its length.
        let sent = unsafe { latchet_packet_input(packet, bytes.as_ptr(), bytes.len(), none) };
        assert_eq!(sent, 0);
    };
    let dialed = |env: &PacketTestEnv| {
        let dials = env.dials.lock().unwrap();
        dials.iter().filter(|dial| dial.target == "8.8.8.8").count()
    };

    let wide = r#""8.0.0.0/7","128.0.0.0/1""#;
    second.handler.set_routes(vec![route(&second, wide)]);
    let has_wide = || {
        let map = second.node.runtime_unstable().netmap().unwrap();
        let routes = serde_json::to_string(&map.self_node.routes_out).unwrap();
        routes.contains("8.0.0.0/7")
    };
    until("the second network has its routes", &has_wide);
    send(47001);
    until("the exit node carries it", &|| dialed(&first) == 1);

    let inner = r#""10.9.0.0/16""#;
    first.handler.set_routes(vec![route(&first, inner)]);
    until("the exit is withdrawn", &|| !view().exit_offered());
    assert_eq!(view().ownership().network_of_ipv4(public), None);
    send(47002);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((dialed(&first), dialed(&second)), (1, 0));

    // Switched off, the routes of the second network are in force again.
    // SAFETY: null stands for no exit node.
    let off =
        unsafe { latchet_packet_choose_exit(packet, std::ptr::null(), std::ptr::null(), none) };
    assert_eq!(off, 0);
    assert_eq!(view().ownership().network_of_ipv4(public), Some(1));
    // SAFETY: the handle is open.
    assert_eq!(unsafe { latchet_packet_detach(packet, none) }, 0);
    for handle in handles {
        drop(registry().take_node(handle));
    }
    rt.block_on(first.shutdown());
    rt.block_on(second.shutdown());
    let _ = std::fs::remove_dir_all(&root);
}

/// A network that is reserved keeps its names, routes and place while its node
/// is not there, whichever node comes up first.
#[test]
fn a_reserved_network_keeps_its_place_without_a_node() {
    unsafe extern "C" fn discard(_: *mut c_void, _: *const u8, _: usize) -> i32 {
        0
    }
    const OK: i32 = crate::error::STATUS_OK;
    const INVALID: i32 = crate::error::STATUS_INVALID_ARGUMENT;
    let none: *mut *mut c_char = std::ptr::null_mut();
    let rt = runtime().expect("ffi runtime");
    let root = std::env::temp_dir().join(format!("latchet-reserve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dirs = ["1", "2"].map(|name| root.join(name));
    let start = |id: &str, suffix: &str, dir: &Path| {
        std::fs::create_dir_all(dir).unwrap();
        rt.block_on(PacketTestEnv::start_at(id, suffix, Some(dir)))
    };
    let first = start("u7Ql2mYb9Xe4Tz1pRc3aBw", "alpha.internal", &dirs[0]);
    let second = start("v8Rm3nZc1Yf5Ua2qSd4bCw", "beta.internal", &dirs[1]);
    let register = |env: &PacketTestEnv| registry().insert(Entry::Node(Arc::clone(&env.node)));
    let handles = [register(&first), register(&second)];
    let [a, b] = handles.map(LatchetNode::from_raw);

    let open = || {
        let mut packet = LatchetPacket::from_raw(0);
        // SAFETY: every pointer is null where that is allowed or points at a local.
        let opened = unsafe {
            latchet_packet_open(
                std::ptr::null(),
                Some(discard),
                none.cast(),
                &mut packet,
                none,
            )
        };
        assert_eq!(opened, OK);
        packet
    };
    let path = |dir: &Path| std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
    // SAFETY: the path is a string that lives through the call.
    let reserve =
        |packet, dir: &Path| unsafe { latchet_packet_reserve(packet, path(dir).as_ptr(), none) };
    // SAFETY: as above.
    let release =
        |packet, dir: &Path| unsafe { latchet_packet_release(packet, path(dir).as_ptr(), none) };
    // SAFETY: a null out_error is allowed.
    let add = |packet, node| unsafe { latchet_packet_add(packet, node, none) };
    // SAFETY: as above.
    let remove = |packet, node| unsafe { latchet_packet_remove(packet, node, none) };
    let view = |packet: LatchetPacket| {
        let state = registry().packet(packet.raw()).unwrap();
        let device = Arc::clone(state.device().unwrap());
        device.refresh(false)
    };
    let shared = Ipv4Addr::new(93, 184, 216, 34);
    let owner = |packet, address: Ipv4Addr| view(packet).ownership().network_of_ipv4(address);
    let named = |packet, name: &str| view(packet).ownership().network_of_name(name);

    // Both networks were online together once, which saves what they have.
    let packet = open();
    assert_eq!(add(packet, a), OK);
    assert_eq!(add(packet, b), OK);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dirs[0].join("claims.json").exists() {
        assert!(Instant::now() < deadline, "the claims were not saved");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(detach(packet), OK);

    // The first network is away at this start, and the second one comes up.
    let packet = open();
    assert_eq!(reserve(packet, &root), INVALID, "nothing was joined there");
    assert_eq!(reserve(packet, &dirs[0]), OK);
    assert_eq!(reserve(packet, &dirs[1]), OK);
    assert_eq!(reserve(packet, &dirs[1]), OK, "it is reserved already");
    assert_eq!(add(packet, b), OK);
    let now = view(packet);
    assert_eq!(now.networks().count(), 2);
    assert_eq!(now.ownership().network_of_ipv4(shared), Some(0));
    assert_eq!(named(packet, "db.alpha.internal"), Some(0));
    let state = registry().packet(packet.raw()).unwrap();
    let device = Arc::clone(state.device().unwrap());
    assert!(!device.may_forward("db.alpha.internal"));
    assert!(device.may_forward("example.org"));
    let config = packet_config(device.names.block, &now, live_domains(&device), true).unwrap();
    let config: serde_json::Value = serde_json::from_str(&config).unwrap();
    assert_eq!(config["routes"][1], "93.184.216.34/32");
    // The one that is away has no address, but its range stays on the interface.
    let map = second.node.runtime_unstable().netmap().unwrap();
    let own = map.self_node.ip6;
    let range = |id: NetworkId| {
        let mut octets = [0u8; 16];
        octets[..6].copy_from_slice(&latchet_proto::names::network_prefix(&id));
        format!("{}/48", Ipv6Addr::from(octets))
    };
    let ids: Vec<NetworkId> = now.networks().collect();
    let networks = &config["networks"];
    assert_eq!(networks[0]["overlay_v6"], range(ids[0]));
    assert!(networks[0].get("address_v6").is_none());
    assert_eq!(networks[1]["overlay_v6"], range(ids[1]));
    assert_eq!(networks[1]["address_v6"], own.to_string());
    let app = device.names.block.self_addr();
    let bytes = udp_packet(app, 47001, shared, 53, b"dns");
    // SAFETY: the packet is readable for its length.
    let status = unsafe { latchet_packet_input(packet, bytes.as_ptr(), bytes.len(), none) };
    assert_eq!(status, OK);
    std::thread::sleep(Duration::from_millis(200));
    assert!(second.dials.lock().unwrap().is_empty(), "it went to beta");

    // Its node takes the place, and gives it back when it is taken off.
    let alpha = view(packet).first();
    for _ in 0..2 {
        assert_eq!(add(packet, a), OK);
        assert_eq!(view(packet).first(), alpha);
        assert_eq!(owner(packet, shared), Some(0));
        assert_eq!(remove(packet, a), OK);
        assert_eq!(view(packet).first(), alpha);
        assert_eq!(owner(packet, shared), Some(0));
    }

    // A second identity in a network that is reserved is not let on.
    let twin = root.join("twin");
    let extra = start("u7Ql2mYb9Xe4Tz1pRc3aBw", "alpha.internal", &twin);
    let twin_handle = register(&extra);
    assert_eq!(add(packet, LatchetNode::from_raw(twin_handle)), INVALID);
    assert_eq!(reserve(packet, &twin), INVALID);

    // Leaving the network frees what it had, also without its directory.
    std::fs::remove_dir_all(&dirs[0]).unwrap();
    assert_eq!(release(packet, &dirs[0]), OK);
    assert_eq!(release(packet, &dirs[0]), OK, "it is released already");
    assert_eq!(view(packet).networks().count(), 1);
    assert_eq!(owner(packet, shared), Some(0));
    assert_ne!(view(packet).first(), alpha);

    // A node taken off stays open, and nothing of the interface follows it.
    let tasks = || rt.metrics().num_alive_tasks();
    let before = tasks();
    for _ in 0..300 {
        assert_eq!(remove(packet, b), OK);
        assert_eq!(add(packet, b), OK);
    }
    std::thread::sleep(Duration::from_millis(200));
    // Other tests run on the same runtime, so the count moves a little.
    assert!(tasks() < before + 150, "{before} tasks became {}", tasks());

    drop((state, device));
    assert_eq!(detach(packet), OK);
    for handle in handles.into_iter().chain([twin_handle]) {
        drop(registry().take_node(handle));
    }
    for env in [first, second, extra] {
        rt.block_on(env.shutdown());
    }
    std::fs::remove_dir_all(&root).unwrap();
}

unsafe extern "C" fn no_output(_: *mut c_void, _: *const u8, _: usize) -> i32 {
    0
}

/// Two networks on one device, each with a directory of its own.
struct TwoNetworks {
    root: std::path::PathBuf,
    dirs: [std::path::PathBuf; 2],
}

impl TwoNetworks {
    fn new(test: &str) -> Self {
        let root = std::env::temp_dir().join(format!("latchet-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dirs = ["1", "2"].map(|name| root.join(name));
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
        }
        Self { root, dirs }
    }

    fn start(&self, place: usize, id: &str, suffix: &str) -> PacketTestEnv {
        let runtime = runtime().expect("ffi runtime");
        runtime.block_on(PacketTestEnv::start_at(id, suffix, Some(&self.dirs[place])))
    }

    /// An interface with a place for each network that was joined.
    fn open(&self) -> (LatchetPacket, Arc<Device>) {
        let none: *mut *mut c_char = std::ptr::null_mut();
        let mut packet = LatchetPacket::from_raw(0);
        // SAFETY: every pointer is null where that is allowed or points at a local.
        let opened = unsafe {
            latchet_packet_open(
                std::ptr::null(),
                Some(no_output),
                none.cast(),
                &mut packet,
                none,
            )
        };
        assert_eq!(opened, crate::error::STATUS_OK);
        for dir in self
            .dirs
            .iter()
            .filter(|dir| dir.join("state.json").exists())
        {
            let dir = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
            // SAFETY: the path is a string that lives through the call.
            let status = unsafe { latchet_packet_reserve(packet, dir.as_ptr(), none) };
            assert_eq!(status, crate::error::STATUS_OK);
        }
        let state = registry().packet(packet.raw()).unwrap();
        let device = Arc::clone(state.device().unwrap());
        (packet, device)
    }

    /// Puts a node on the interface and returns its handle.
    fn add(&self, packet: LatchetPacket, env: &PacketTestEnv) -> u64 {
        let handle = registry().insert(Entry::Node(Arc::clone(&env.node)));
        // SAFETY: a null out_error is allowed.
        let status = unsafe {
            latchet_packet_add(packet, LatchetNode::from_raw(handle), std::ptr::null_mut())
        };
        assert_eq!(status, crate::error::STATUS_OK);
        handle
    }

    fn end(self, packet: LatchetPacket, nodes: &[u64], envs: Vec<PacketTestEnv>) {
        assert_eq!(detach(packet), crate::error::STATUS_OK);
        for node in nodes {
            drop(registry().take_node(*node));
        }
        for env in envs {
            runtime().unwrap().block_on(env.shutdown());
        }
        // The last claims can still be on their way to the disk.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const ALPHA: (&str, &str) = ("u7Ql2mYb9Xe4Tz1pRc3aBw", "alpha.internal");
const BETA: (&str, &str) = ("v8Rm3nZc1Yf5Ua2qSd4bCw", "beta.internal");

#[test]
fn a_node_that_starts_again_stays_in_its_network() {
    let rt = runtime().expect("ffi runtime");
    let on = TwoNetworks::new("other-network");
    let mut first = on.start(0, BETA.0, BETA.1);
    let second = on.start(1, ALPHA.0, ALPHA.1);
    // The server of the first network answers with the second one.
    first.handler.over.lock().unwrap().network = second.node.runtime_unstable().network().unwrap();
    let error = rt.block_on(first.try_restart(&on.dirs[0])).unwrap_err();
    assert_eq!(error.code, latchet::ErrorCode::NetmapInvalid);
    let (packet, device) = on.open();
    let place = |name| device.refresh(false).ownership().network_of_name(name);
    assert_eq!(place("db.beta.internal"), Some(0));
    assert_eq!(place("db.alpha.internal"), Some(1));
    drop(device);
    on.end(packet, &[], vec![first, second]);
}

#[test]
fn a_listed_control_server_never_counts_as_the_one_that_was_reached() {
    let rt = runtime().expect("ffi runtime");
    let on = TwoNetworks::new("listed-control");
    let mut first = on.start(0, ALPHA.0, ALPHA.1);
    let mut second = on.start(1, BETA.0, BETA.1);
    first.handler.over.lock().unwrap().names = vec!["crm.corp.example".into()];
    rt.block_on(first.restart(&on.dirs[0]));
    let reached = joined::control_host(&on.dirs[1]);
    {
        let mut over = second.handler.over.lock().unwrap();
        over.control = Some(vec!["crm.corp.example:7300".into()]);
        // The suffix changed in between, which saves the state once more.
        over.map_suffix = Some("beta2.internal".into());
    }
    rt.block_on(second.restart(&on.dirs[1]));
    let saved = std::fs::read_to_string(on.dirs[1].join("state.json")).unwrap();
    assert!(saved.contains("beta2.internal") && saved.contains("crm.corp.example"));
    assert_eq!(joined::control_host(&on.dirs[1]), reached);

    let (packet, device) = on.open();
    let nodes = [on.add(packet, &first), on.add(packet, &second)];
    let view = device.refresh(false);
    assert_eq!(
        view.ownership().network_of_name("crm.corp.example"),
        Some(0)
    );
    drop((view, device));
    on.end(packet, &nodes, vec![first, second]);
}

#[test]
fn the_only_network_keeps_what_it_has_for_the_next_start() {
    let on = TwoNetworks::new("only-network");
    let first = on.start(0, ALPHA.0, ALPHA.1);
    let (packet, device) = on.open();
    let node = on.add(packet, &first);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !on.dirs[0].join("claims.json").exists() {
        assert!(Instant::now() < deadline, "nothing was saved");
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(device);
    assert_eq!(detach(packet), crate::error::STATUS_OK);

    // It cannot be reached at the next starts, and the network joined
    // meanwhile asks for the same suffix and addresses. An earlier release
    // left no record of what the first one had but its suffix.
    let second = on.start(1, BETA.0, ALPHA.1);
    let shared = Ipv4Addr::new(93, 184, 216, 34);
    for recorded in [true, false] {
        if !recorded {
            std::fs::remove_file(on.dirs[0].join("claims.json")).unwrap();
        }
        let (packet, device) = on.open();
        // The resolver of the device serves every app, connected or not.
        assert!(device.may_forward("example.org"));
        assert!(!device.may_forward("db.alpha.internal"));
        let other = on.add(packet, &second);
        let view = device.refresh(false);
        let owner = view.ownership();
        assert_eq!(owner.network_of_name("db.alpha.internal"), Some(0));
        if recorded {
            assert_eq!(owner.network_of_ipv4(shared), Some(0));
        }
        assert!(!device.may_forward("db.alpha.internal"));
        // It has the name again once it is back.
        let back = on.add(packet, &first);
        let view = device.refresh(false);
        assert_eq!(
            view.ownership().network_of_name("db.alpha.internal"),
            Some(0)
        );
        drop((view, device));
        assert_eq!(detach(packet), crate::error::STATUS_OK);
        for node in [other, back] {
            drop(registry().take_node(node));
        }
    }
    let (packet, device) = on.open();
    drop(device);
    on.end(packet, &[node], vec![first, second]);
}

#[test]
fn a_network_that_sends_maps_all_the_time_does_not_stop_other_names() {
    let on = TwoNetworks::new("many-maps");
    let first = on.start(0, ALPHA.0, ALPHA.1);
    let second = on.start(1, BETA.0, BETA.1);
    let (packet, device) = on.open();
    let nodes = [on.add(packet, &first), on.add(packet, &second)];
    let version = || device.networks.map_versions();
    // A map that is not in force yet.
    let before = version();
    let applied = device.applied.lock().unwrap().clone();
    second.handler.over.lock().unwrap().names = vec!["new.corp.example".into()];
    second.handler.swap_router_names();
    let deadline = Instant::now() + Duration::from_secs(5);
    while version() == before {
        assert!(Instant::now() < deadline, "the map did not arrive");
        std::thread::sleep(Duration::from_millis(5));
    }
    *device.applied.lock().unwrap() = applied;
    assert!(device.may_forward("example.org"));
    assert!(!device.may_forward("new.corp.example"));
    assert!(!device.may_forward("new"), "it may be a node of that map");
    drop(device);
    on.end(packet, &nodes, vec![first, second]);
}

fn tcp_v4_flags(packet: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, u8, u32)> {
    if packet.len() < 40 || (packet[0] >> 4) != 4 || packet[9] != 6 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if packet.len() < ihl + 20 {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let seq = u32::from_be_bytes([
        packet[ihl + 4],
        packet[ihl + 5],
        packet[ihl + 6],
        packet[ihl + 7],
    ]);
    let flags = packet[ihl + 13];
    Some((src, src_port, dst, dst_port, flags, seq))
}

fn ipv6_tcp_syn(src: Ipv6Addr, src_port: u16, dst: Ipv6Addr, dst_port: u16, seq: u32) -> Vec<u8> {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());

    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += (tcp.len() as u32) + 6u32;
    for chunk in tcp.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());

    let mut pkt = Vec::with_capacity(40 + tcp.len());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pkt.push(6); // TCP
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&tcp);
    pkt
}

fn tcp_v6_flags(packet: &[u8]) -> Option<(Ipv6Addr, u16, Ipv6Addr, u16, u8)> {
    if packet.len() < 60 || (packet[0] >> 4) != 6 || packet[6] != 6 {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    let src_port = u16::from_be_bytes([packet[40], packet[41]]);
    let dst_port = u16::from_be_bytes([packet[42], packet[43]]);
    let flags = packet[53];
    Some((src, src_port, dst, dst_port, flags))
}

struct CapturedPackets {
    packets: Mutex<Vec<Vec<u8>>>,
    /// When set, the write callback attempts to invoke the reset functions on
    /// this handle and records the returned status codes.
    reenter_handle: Mutex<Option<LatchetPacket>>,
    reenter_results: Mutex<Vec<i32>>,
}

unsafe extern "C" fn capture_write(context: *mut c_void, packet: *const u8, len: usize) -> i32 {
    // SAFETY: tests keep `CapturedPackets` alive until after `latchet_packet_detach`.
    let captured = unsafe { &*(context as *const CapturedPackets) };
    // SAFETY: the stack passes a valid packet slice of `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(packet, len) }.to_vec();
    captured.packets.lock().unwrap().push(bytes);
    let reenter = captured.reenter_handle.lock().unwrap().take();
    if let Some(handle) = reenter {
        let route = std::ffi::CString::new("10.0.0.0/8").unwrap();
        let ptrs = [route.as_ptr()];
        // SAFETY: `ptrs` points to one valid C string and `out_error` may be null.
        let r1 = unsafe {
            latchet_packet_reset_routes(handle, ptrs.as_ptr(), ptrs.len(), std::ptr::null_mut())
        };
        // SAFETY: `out_error` may be null.
        let r2 = unsafe { latchet_packet_reset_all(handle, std::ptr::null_mut()) };
        let mut results = captured.reenter_results.lock().unwrap();
        results.push(r1);
        results.push(r2);
    }
    0
}

fn spawn_stack_for_reset_tests(
    defer_tcp: bool,
    captured: &Arc<CapturedPackets>,
) -> (
    LatchetPacket,
    LocalBlock,
    mpsc::Receiver<Event>,
    mpsc::Sender<StackUpdate>,
) {
    let block = LocalBlock::candidates()[0];
    let mut stack = Stack::new(stack_config(block)).expect("stack");
    stack.set_defer_tcp(defer_tcp);
    let resets = stack.resets();
    let (inbound_tx, inbound_rx) = mpsc::channel(PACKET_QUEUE);
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let (updates_tx, updates_rx) = mpsc::channel(16);
    let state = Arc::new(PacketState::reserved(inbound_tx, Vec::new()));
    let _ = state.resets.set(resets);
    let write = WriteHandle::new(capture_write, Arc::as_ptr(captured) as *mut c_void);
    let io = PacketIo {
        inbound: inbound_rx,
        write,
    };
    let rt = runtime().expect("ffi runtime");
    let started = state.start(|| {
        vec![rt.spawn(async move {
            let _ = run_controlled(stack, io, events_tx, updates_rx).await;
        })]
    });
    assert!(started);
    let id = registry().insert(Entry::Packet(state));
    (LatchetPacket::from_raw(id), block, events_rx, updates_tx)
}

fn wait_for_syn_ack(
    captured: &CapturedPackets,
    remote: Ipv4Addr,
    remote_port: u16,
    app_port: u16,
) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        {
            let packets = captured.packets.lock().unwrap();
            for pkt in packets.iter() {
                if let Some((src, sport, _, dport, flags, seq)) = tcp_v4_flags(pkt) {
                    if src == remote
                        && sport == remote_port
                        && dport == app_port
                        && (flags & 0x12) == 0x12
                    {
                        return seq;
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SYN-ACK from {remote}:{remote_port}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn has_v4_rst(
    captured: &CapturedPackets,
    remote: Ipv4Addr,
    remote_port: u16,
    app_port: u16,
) -> bool {
    captured.packets.lock().unwrap().iter().any(|pkt| {
        matches!(
            tcp_v4_flags(pkt),
            Some((src, sport, _, dport, flags, _))
                if src == remote && sport == remote_port && dport == app_port && (flags & 0x04) != 0
        )
    })
}

fn has_v6_rst(
    captured: &CapturedPackets,
    remote: Ipv6Addr,
    remote_port: u16,
    app_port: u16,
) -> bool {
    captured.packets.lock().unwrap().iter().any(|pkt| {
        matches!(
            tcp_v6_flags(pkt),
            Some((src, sport, _, dport, flags))
                if src == remote && sport == remote_port && dport == app_port && (flags & 0x04) != 0
        )
    })
}

fn reset_routes_ffi(handle: LatchetPacket, cidrs: &[&str]) -> i32 {
    let cstrings: Vec<std::ffi::CString> = cidrs
        .iter()
        .map(|s| std::ffi::CString::new(*s).expect("cstr"))
        .collect();
    let ptrs: Vec<*const c_char> = cstrings.iter().map(|s| s.as_ptr()).collect();
    // SAFETY: `ptrs` points to `ptrs.len()` valid NUL-terminated C strings.
    unsafe { latchet_packet_reset_routes(handle, ptrs.as_ptr(), ptrs.len(), std::ptr::null_mut()) }
}

#[test]
fn reset_routes_resets_matching_active_pending_and_deferred_flows_and_keeps_others_open() {
    let captured = Arc::new(CapturedPackets {
        packets: Mutex::new(Vec::new()),
        reenter_handle: Mutex::new(None),
        reenter_results: Mutex::new(Vec::new()),
    });
    let (handle, block, mut events_rx, updates_tx) = spawn_stack_for_reset_tests(true, &captured);
    let app = block.self_addr();
    let withdrawn_active = Ipv4Addr::new(10, 20, 1, 10);
    let withdrawn_pending = Ipv4Addr::new(10, 20, 2, 20);
    let withdrawn_deferred = Ipv4Addr::new(10, 20, 3, 30);
    let kept_active = Ipv4Addr::new(10, 30, 1, 10);
    let withdrawn_v6: Ipv6Addr = "fd12:3456:789a::5".parse().unwrap();

    let feed = |pkt: &[u8]| {
        // SAFETY: `pkt` is readable for `pkt.len()` bytes.
        let status =
            unsafe { latchet_packet_input(handle, pkt.as_ptr(), pkt.len(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_OK);
    };

    // 1. Send SYNs for all flows; with defer_tcp=true they start in deferred_syn.
    feed(&tcp_packet_with_payload(
        (app, 51001),
        (withdrawn_active, 443),
        1000,
        0,
        0x02,
        &[],
    ));
    feed(&tcp_packet_with_payload(
        (app, 51002),
        (withdrawn_pending, 443),
        2000,
        0,
        0x02,
        &[],
    ));
    feed(&tcp_packet_with_payload(
        (app, 51003),
        (withdrawn_deferred, 443),
        3000,
        0,
        0x02,
        &[],
    ));
    feed(&tcp_packet_with_payload(
        (app, 51004),
        (kept_active, 443),
        4000,
        0,
        0x02,
        &[],
    ));
    feed(&ipv6_tcp_syn(
        LOCAL_DEVICE_IPV6,
        51005,
        withdrawn_v6,
        443,
        5000,
    ));

    // Wait until all 5 TcpConnect events have been emitted by the stack.
    let rt = runtime().expect("ffi runtime");
    rt.block_on(async {
        let mut seen = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while seen < 5 {
            let ev = tokio::time::timeout_at(deadline, events_rx.recv())
                .await
                .expect("timed out waiting for TcpConnect events")
                .expect("events channel open");
            if matches!(ev, Event::TcpConnect { .. }) {
                seen += 1;
            }
        }
    });

    // Admit active, pending, and kept flows so they transition out of deferred_syn.
    // Leave withdrawn_deferred and withdrawn_v6 in deferred_syn!
    for (port, remote) in [
        (51001, withdrawn_active),
        (51002, withdrawn_pending),
        (51004, kept_active),
    ] {
        updates_tx
            .blocking_send(StackUpdate::TcpReady {
                app: std::net::SocketAddr::new(IpAddr::V4(app), port),
                remote: std::net::SocketAddr::new(IpAddr::V4(remote), 443),
            })
            .expect("send TcpReady");
    }

    // Complete 3-way handshake for withdrawn_active and kept_active; leave withdrawn_pending in SYN-RECEIVED.
    let seq_wa = wait_for_syn_ack(&captured, withdrawn_active, 443, 51001);
    let _seq_wp = wait_for_syn_ack(&captured, withdrawn_pending, 443, 51002);
    let seq_ka = wait_for_syn_ack(&captured, kept_active, 443, 51004);

    feed(&tcp_packet_with_payload(
        (app, 51001),
        (withdrawn_active, 443),
        1001,
        seq_wa.wrapping_add(1),
        0x10,
        &[],
    ));
    feed(&tcp_packet_with_payload(
        (app, 51004),
        (kept_active, 443),
        4001,
        seq_ka.wrapping_add(1),
        0x10,
        &[],
    ));

    // Wait for both established Event::Tcp flows so they are in `stack.connections`.
    let _flows: Vec<TcpFlow> = rt.block_on(async {
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while out.len() < 2 {
            let ev = tokio::time::timeout_at(deadline, events_rx.recv())
                .await
                .expect("timed out waiting for Tcp flows")
                .expect("events channel open");
            if let Event::Tcp(flow) = ev {
                out.push(flow);
            }
        }
        out
    });

    // Clear captured packets before invoking synchronous route reset.
    captured.packets.lock().unwrap().clear();

    // Reset 10.20.0.0/16 and fd12:3456:789a::/48 synchronously.
    assert_eq!(
        reset_routes_ffi(handle, &["10.20.0.0/16", "fd12:3456:789a::/48"]),
        crate::error::STATUS_OK
    );

    // Because reset_routes is synchronous, RSTs must ALREADY be written on return.
    assert!(
        has_v4_rst(&captured, withdrawn_active, 443, 51001),
        "expected TCP RST for active flow on withdrawn route"
    );
    assert!(
        has_v4_rst(&captured, withdrawn_pending, 443, 51002),
        "expected TCP RST for pending handshake flow on withdrawn route"
    );
    assert!(
        has_v4_rst(&captured, withdrawn_deferred, 443, 51003),
        "expected TCP RST for deferred-SYN flow on withdrawn route"
    );
    assert!(
        has_v6_rst(&captured, withdrawn_v6, 443, 51005),
        "expected TCP RST for IPv6 deferred-SYN flow on withdrawn route"
    );
    assert!(
        !has_v4_rst(&captured, kept_active, 443, 51004),
        "unaffected route must not receive TCP RST"
    );

    // Now invoke reset_all and verify the remaining kept flow receives a TCP RST immediately.
    captured.packets.lock().unwrap().clear();
    // SAFETY: `out_error` may be null.
    assert_eq!(
        unsafe { latchet_packet_reset_all(handle, std::ptr::null_mut()) },
        crate::error::STATUS_OK
    );
    assert!(
        has_v4_rst(&captured, kept_active, 443, 51004),
        "expected TCP RST for remaining flow on reset_all"
    );

    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

#[test]
fn reset_entrypoints_reject_calls_from_write_callback_and_invalid_arguments() {
    let captured = Arc::new(CapturedPackets {
        packets: Mutex::new(Vec::new()),
        reenter_handle: Mutex::new(None),
        reenter_results: Mutex::new(Vec::new()),
    });
    let (handle, block, _events_rx, _updates_tx) = spawn_stack_for_reset_tests(false, &captured);
    let app = block.self_addr();
    let remote = Ipv4Addr::new(10, 40, 0, 1);

    // Arm re-entrant call from inside the write callback and trigger a SYN-ACK write.
    *captured.reenter_handle.lock().unwrap() = Some(handle);
    let syn = tcp_packet_with_payload((app, 52001), (remote, 80), 100, 0, 0x02, &[]);
    // SAFETY: `syn` is readable for `syn.len()` bytes.
    assert_eq!(
        unsafe { latchet_packet_input(handle, syn.as_ptr(), syn.len(), std::ptr::null_mut()) },
        crate::error::STATUS_OK
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while captured.reenter_results.lock().unwrap().len() < 2 {
        assert!(
            Instant::now() < deadline,
            "write callback did not run or deadlocked"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        *captured.reenter_results.lock().unwrap(),
        vec![
            crate::error::STATUS_INVALID_ARGUMENT,
            crate::error::STATUS_INVALID_ARGUMENT
        ],
        "reset functions called from inside write callback must return invalid argument without blocking"
    );

    // count == 0 with null routes pointer succeeds on a live handle.
    // SAFETY: null `routes` is allowed when `count == 0`.
    assert_eq!(
        unsafe { latchet_packet_reset_routes(handle, std::ptr::null(), 0, std::ptr::null_mut()) },
        crate::error::STATUS_OK
    );

    // count > 0 with null routes pointer fails with invalid argument.
    // SAFETY: testing null pointer validation.
    assert_eq!(
        unsafe { latchet_packet_reset_routes(handle, std::ptr::null(), 1, std::ptr::null_mut()) },
        crate::error::STATUS_INVALID_ARGUMENT
    );

    // Malformed CIDRs are rejected with invalid argument.
    assert_eq!(
        reset_routes_ffi(handle, &["not-a-cidr"]),
        crate::error::STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        reset_routes_ffi(handle, &["10.0.0.0/33"]),
        crate::error::STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        reset_routes_ffi(handle, &["fd00::/129"]),
        crate::error::STATUS_INVALID_ARGUMENT
    );

    // Unknown/detached handles are rejected.
    assert_eq!(detach(handle), crate::error::STATUS_OK);
    assert_eq!(
        reset_routes_ffi(handle, &["10.0.0.0/8"]),
        crate::error::STATUS_INVALID_ARGUMENT
    );
    // SAFETY: `out_error` may be null.
    assert_eq!(
        unsafe { latchet_packet_reset_all(handle, std::ptr::null_mut()) },
        crate::error::STATUS_INVALID_ARGUMENT
    );
}

#[test]
fn reset_on_opened_interface_flushes_rst_through_start_interface() {
    let captured = Arc::new(CapturedPackets {
        packets: Mutex::new(Vec::new()),
        reenter_handle: Mutex::new(None),
        reenter_results: Mutex::new(Vec::new()),
    });
    let mut handle = LatchetPacket::from_raw(0);
    // SAFETY: null state_dir is allowed, `capture_write` and `captured` stay
    // valid until after `latchet_packet_detach`, and `handle` is writable.
    let status = unsafe {
        latchet_packet_open(
            std::ptr::null(),
            Some(capture_write),
            Arc::as_ptr(&captured) as *mut c_void,
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, crate::error::STATUS_OK);

    let state = packet_of(handle).expect("opened handle");
    let app = state.addresses().expect("addresses").block.self_addr();
    let remote = Ipv4Addr::new(10, 55, 0, 1);
    let syn = tcp_packet_with_payload((app, 53001), (remote, 443), 700, 0, 0x02, &[]);
    // SAFETY: `syn` is readable for `syn.len()` bytes.
    assert_eq!(
        unsafe { latchet_packet_input(handle, syn.as_ptr(), syn.len(), std::ptr::null_mut()) },
        crate::error::STATUS_OK
    );
    let _seq = wait_for_syn_ack(&captured, remote, 443, 53001);
    captured.packets.lock().unwrap().clear();

    assert_eq!(
        reset_routes_ffi(handle, &["10.55.0.0/16"]),
        crate::error::STATUS_OK
    );
    assert!(
        has_v4_rst(&captured, remote, 443, 53001),
        "expected TCP RST via latchet_packet_open wired stack.resets()"
    );
    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

#[test]
fn latchet_packet_input_rejects_when_queue_is_full_and_recovers_after_draining() {
    let (inbound, mut receiver) = mpsc::channel(PACKET_QUEUE);
    let state = Arc::new(PacketState::reserved(inbound, Vec::new()));
    assert!(state.start(Vec::new));
    let identifier = registry().insert(Entry::Packet(Arc::clone(&state)));
    let handle = LatchetPacket::from_raw(identifier);

    for seq in 0..PACKET_QUEUE {
        let packet = [seq as u8; 20];
        // SAFETY: `packet` is readable for `packet.len()` bytes.
        let status = unsafe {
            latchet_packet_input(handle, packet.as_ptr(), packet.len(), std::ptr::null_mut())
        };
        assert_eq!(
            status,
            crate::error::STATUS_OK,
            "packet {seq} should fit in the {PACKET_QUEUE}-slot queue"
        );
    }

    let overflow = [0xffu8; 20];
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    // SAFETY: `overflow` is readable for `overflow.len()` bytes and `err_ptr` is writable.
    let status =
        unsafe { latchet_packet_input(handle, overflow.as_ptr(), overflow.len(), &mut err_ptr) };
    assert_eq!(status, crate::error::STATUS_ERROR);
    assert!(!err_ptr.is_null(), "full queue should report an error JSON");
    // SAFETY: `err_ptr` was allocated by `latchet_packet_input` and is freed below.
    let err_json = unsafe { std::ffi::CStr::from_ptr(err_ptr) }
        .to_str()
        .expect("error JSON is valid UTF-8")
        .to_owned();
    // SAFETY: `err_ptr` was returned by an FFI call.
    unsafe { crate::latchet_string_free(err_ptr) };
    assert!(
        err_json.contains("resource_limit"),
        "expected resource_limit error, got: {err_json}"
    );

    // Draining one packet frees a slot so the next input succeeds.
    let first = receiver
        .try_recv()
        .expect("first queued packet should be present");
    assert_eq!(first, vec![0u8; 20]);

    let recovered = [0xabu8; 20];
    // SAFETY: `recovered` is readable for `recovered.len()` bytes.
    let status = unsafe {
        latchet_packet_input(
            handle,
            recovered.as_ptr(),
            recovered.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, crate::error::STATUS_OK);

    let mut drained = Vec::new();
    while let Ok(pkt) = receiver.try_recv() {
        drained.push(pkt);
    }
    assert_eq!(drained.len(), PACKET_QUEUE);
    assert_eq!(
        drained.last().map(Vec::as_slice),
        Some(recovered.as_slice())
    );

    // Once the receiver is dropped, input reports an unknown/closed interface.
    drop(receiver);
    // SAFETY: `recovered` is readable for `recovered.len()` bytes.
    let status = unsafe {
        latchet_packet_input(
            handle,
            recovered.as_ptr(),
            recovered.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);

    assert_eq!(detach(handle), crate::error::STATUS_OK);
}

/// A DNS question as a program on the device asks it, through the interface,
/// and the code and address of the answer.
fn resolve_through(
    packet: LatchetPacket,
    written: &Arc<Mutex<Vec<Vec<u8>>>>,
    name: &str,
    port: u16,
) -> (u8, Option<Ipv4Addr>) {
    let block = registry()
        .packet(packet.raw())
        .unwrap()
        .addresses()
        .unwrap()
        .block;
    let mut message = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    let query = udp_packet(block.self_addr(), port, block.dns(), 53, &message);
    // SAFETY: the packet is readable for its length.
    let sent =
        unsafe { latchet_packet_input(packet, query.as_ptr(), query.len(), std::ptr::null_mut()) };
    assert_eq!(sent, crate::error::STATUS_OK);
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let reply = written.lock().unwrap().iter().find_map(|bytes| {
            let ours = bytes.len() > 40
                && bytes[9] == 17
                && u16::from_be_bytes([bytes[22], bytes[23]]) == port;
            ours.then(|| bytes[28..].to_vec())
        });
        if let Some(reply) = reply {
            let address = (reply[7] > 0).then(|| {
                let last: [u8; 4] = reply[reply.len() - 4..].try_into().unwrap();
                Ipv4Addr::from(last)
            });
            return (reply[3] & 15, address);
        }
        assert!(Instant::now() < deadline, "no answer for {name}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_resolver_of_the_interface_has_the_exit_node_look_names_up() {
    use latchet_tun::exit_names::{Failure, Standing, Why};
    const SERVFAIL: u8 = 2;
    const REFUSED: u8 = 5;
    unsafe extern "C" fn capture_write(context: *mut c_void, packet: *const u8, len: usize) -> i32 {
        // SAFETY: the context outlives the interface.
        let out = unsafe { &*(context.cast::<Arc<Mutex<Vec<Vec<u8>>>>>()) };
        // SAFETY: the packet is readable for its length during the call.
        let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
        out.lock().unwrap().push(bytes.to_vec());
        0
    }
    let none: *mut *mut c_char = std::ptr::null_mut();
    let rt = runtime().expect("ffi runtime");
    let root = std::env::temp_dir().join(format!("latchet-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for older in [false, true] {
        let dir = root.join(older.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let env = rt.block_on(PacketTestEnv::start_at(ALPHA.0, ALPHA.1, Some(&dir)));
        let written: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let context = Box::into_raw(Box::new(Arc::clone(&written)));
        let handle = registry().insert(Entry::Node(Arc::clone(&env.node)));
        let mut packet = LatchetPacket::from_raw(0);
        // SAFETY: every pointer is null where that is allowed or points at a local.
        unsafe {
            let opened = latchet_packet_open(
                std::ptr::null(),
                Some(capture_write),
                context.cast(),
                &mut packet,
                none,
            );
            assert_eq!(opened, 0);
            assert_eq!(
                latchet_packet_add(packet, LatchetNode::from_raw(handle), none),
                0
            );
        }
        let state = registry().packet(packet.raw()).unwrap();
        let device = Arc::clone(state.device().unwrap());
        drop(state);
        let standing = |what: &str, done: &dyn Fn(Standing) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done(device.exit_names.standing()) {
                let now = device.exit_names.standing();
                assert!(Instant::now() < deadline, "{what}: {now:?}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let mut port = 48000;
        let mut resolve = || {
            port += 1;
            resolve_through(packet, &written, "site.example", port)
        };
        let path = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let on = || {
            // SAFETY: the path is a string that lives through the call.
            let chosen = unsafe {
                latchet_packet_choose_exit(packet, path.as_ptr(), std::ptr::null(), none)
            };
            assert_eq!(chosen, 0);
        };
        let off = || {
            // SAFETY: null stands for no exit node.
            let chosen = unsafe {
                latchet_packet_choose_exit(packet, std::ptr::null(), std::ptr::null(), none)
            };
            assert_eq!(chosen, 0);
        };
        let set = |mode| {
            *env.primary.lookups.lock().unwrap() = mode;
            *env.standby.lookups.lock().unwrap() = mode;
        };
        let address = Ipv4Addr::new(192, 0, 2, 9);
        assert_eq!(resolve(), (REFUSED, None), "no exit node");
        if older {
            set(LookupMode::Old);
            on();
            standing("an older exit node", &|now| {
                matches!(now, Standing::Own(Why::Old(_)))
            });
            assert_eq!(resolve(), (REFUSED, None), "as without an exit node");
        } else {
            set(LookupMode::Answer(address));
            on();
            standing("the exit node looks up", &|now| {
                matches!(now, Standing::Exit(_))
            });
            assert_eq!(resolve(), (0, Some(address)));

            set(LookupMode::Broken);
            assert_eq!(resolve(), (SERVFAIL, None));
            standing("its name server is dead", &|now| {
                matches!(now, Standing::Failing(_, Failure::Resolver))
            });
            set(LookupMode::Silent);
            let started = Instant::now();
            assert_eq!(resolve(), (SERVFAIL, None));
            assert!(started.elapsed() < Duration::from_secs(6));
            set(LookupMode::Answer(address));
            assert_eq!(resolve(), (0, Some(address)), "it is back");
        }
        off();
        assert_eq!(resolve(), (REFUSED, None), "the exit node is off");
        assert_eq!(detach(packet), crate::error::STATUS_OK);
        drop(registry().take_node(handle));
        // SAFETY: the interface is gone, so nothing writes any more.
        drop(unsafe { Box::from_raw(context) });
        rt.block_on(env.shutdown());
    }
    let _ = std::fs::remove_dir_all(&root);
}
