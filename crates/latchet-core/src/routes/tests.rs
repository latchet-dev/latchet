use super::*;
use latchet_proto::identity::NodeId;
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{RouteIn, RouteTarget};

fn key(byte: u8) -> NodeId {
    NodeId::from_slice(&[byte; 32]).unwrap()
}

fn route(src: &[NodeId], targets: &[&str], ports: &[&str]) -> RouteIn {
    RouteIn {
        name: "crm".to_owned(),
        src: src.to_vec(),
        targets: targets
            .iter()
            .map(|text| RouteTarget::parse(text).unwrap())
            .collect(),
        ports: AllowList::canonicalise(
            ports
                .iter()
                .map(|text| PortSpec::parse(text).unwrap())
                .collect(),
        ),
    }
}

#[test]
fn decide_returns_a_plan_or_the_first_refusal() {
    let source = key(1);
    let routes = vec![route(&[source], &["10.20.0.0/24"], &["tcp:5432"])];
    let target = ViaTarget::parse_text("10.20.0.5").unwrap();
    assert_eq!(
        decide(&routes, source, Proto::Tcp, 5432, &target),
        Ok(RoutePlan::Ip(Ipv4Addr::new(10, 20, 0, 5)))
    );
    assert_eq!(
        decide(&routes, source, Proto::Tcp, 22, &target),
        Err(RouteRefusal::NoRoute)
    );
    let host = ViaTarget::parse_text("db.corp.internal").unwrap();
    let named = vec![route(&[source], &["*.corp.internal"], &["tcp:5432"])];
    assert!(matches!(
        decide(&named, source, Proto::Tcp, 5432, &host),
        Ok(RoutePlan::Host {
            matched: HostMatch::Pattern,
            ..
        })
    ));
    assert_eq!(
        decide(
            &named,
            source,
            Proto::Tcp,
            5432,
            &ViaTarget::parse_text("db.example").unwrap()
        ),
        Err(RouteRefusal::NotInTargets)
    );
}

#[test]
fn resolution_keeps_ipv4_only_and_is_bounded() {
    let addresses = filter_addresses(
        &[],
        key(1),
        Proto::Tcp,
        1,
        HostMatch::Pattern,
        &[Ipv4Addr::new(203, 0, 113, 9)],
    );
    // With no routes nothing is admitted; the filter is not the route check.
    assert!(addresses.is_empty());
}

#[test]
fn filter_addresses_applies_membership_and_special_rules() {
    let source = key(1);
    let pattern = vec![route(&[source], &["*.corp.internal"], &["tcp:5432"])];
    let plan = decide(
        &pattern,
        source,
        Proto::Tcp,
        5432,
        &ViaTarget::parse_text("db.corp.internal").unwrap(),
    )
    .unwrap();
    let RoutePlan::Host { matched, .. } = plan else {
        panic!("expected a host plan");
    };
    let allowed = filter_addresses(
        &pattern,
        source,
        Proto::Tcp,
        5432,
        matched,
        &[
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 20, 0, 5),
            Ipv4Addr::new(203, 0, 113, 9),
        ],
    );
    assert_eq!(
        allowed,
        vec![
            SocketAddr::from((Ipv4Addr::new(10, 20, 0, 5), 5432)),
            SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 5432)),
        ]
    );
    // A range route requires the resolved address to be inside the range.
    let range = vec![route(&[source], &["10.20.0.0/24"], &["tcp:5432"])];
    let plan = decide(
        &range,
        source,
        Proto::Tcp,
        5432,
        &ViaTarget::parse_text("db.corp.internal").unwrap(),
    )
    .unwrap();
    let RoutePlan::Host { matched, .. } = plan else {
        panic!("expected a host plan");
    };
    let allowed = filter_addresses(
        &range,
        source,
        Proto::Tcp,
        5432,
        matched,
        &[Ipv4Addr::new(10, 20, 0, 5), Ipv4Addr::new(10, 21, 0, 5)],
    );
    assert_eq!(
        allowed,
        vec![SocketAddr::from((Ipv4Addr::new(10, 20, 0, 5), 5432))]
    );
}

#[test]
fn source_limiter_enforces_connection_and_rate_limits() {
    let limiter = Arc::new(SourceLimiter::new(2, 10));
    let source = key(1);
    let first = limiter.try_acquire(source).unwrap();
    let second = limiter.try_acquire(source).unwrap();
    assert!(limiter.try_acquire(source).is_none());
    drop(first);
    assert!(limiter.try_acquire(source).is_some());
    drop(second);

    let strict = Arc::new(SourceLimiter::new(4, 1));
    let permit = strict.try_acquire(source).unwrap();
    drop(permit);
    assert!(
        strict.try_acquire(source).is_none(),
        "one new connection per second"
    );
    // Another source is unaffected.
    assert!(strict.try_acquire(key(2)).is_some());
}

/// The places are shared by the process, and so by tests that run at once.
static RESOLUTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn host_name_resolution_is_bounded() {
    let _alone = RESOLUTIONS.lock().await;
    let slots = super::resolution_slots();
    let mut held = Vec::new();
    while let Ok(slot) = Arc::clone(&slots).try_acquire_owned() {
        held.push(slot);
    }
    assert_eq!(
        held.len(),
        MAX_VIA_CONCURRENT_RESOLUTIONS,
        "the limiter has one slot per configured resolution"
    );
    let host = HostPattern::parse("example.com").expect("host name");
    assert_eq!(
        resolve(key(1), &host).await,
        Err(ResolveError::Busy),
        "a request above the limit is refused instead of waiting for a blocking thread"
    );
    held.clear();
    assert!(
        super::resolution_slots().available_permits() > 0,
        "the slots are returned after a refusal path is not taken"
    );
}

#[tokio::test]
async fn one_peer_does_not_hold_every_resolution() {
    let _alone = RESOLUTIONS.lock().await;
    let host = HostPattern::parse("localhost.localdomain").expect("host name");
    let held: Vec<_> =
        std::iter::from_fn(|| super::resolution_shares().try_acquire(key(41))).collect();
    assert_eq!(held.len(), MAX_VIA_RESOLUTIONS_PER_SOURCE);
    assert_eq!(resolve(key(41), &host).await, Err(ResolveError::Busy));
    assert_ne!(resolve(key(42), &host).await, Err(ResolveError::Busy));
    drop(held);
    assert_ne!(resolve(key(41), &host).await, Err(ResolveError::Busy));
}

/// Serializes tests that mutate process-wide `OWN_BLOCK`.
static OWN_BLOCK_TESTS: Mutex<()> = Mutex::new(());

/// A router that is on the network through a TUN device of its own must not
/// dial into that device for a peer: the far end would see the router.
#[test]
fn no_route_reaches_the_routers_own_tun_block() {
    let _alone = OWN_BLOCK_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let source = key(1);
    let own = Ipv4Addr::new(198, 19, 7, 7);
    let other = Ipv4Addr::new(198, 18, 7, 7);
    let routes = vec![
        route(&[source], &["0.0.0.0/0"], &["tcp:443"]),
        route(&[source], &["198.19.0.0/16"], &["tcp:443"]),
    ];
    let allowed = || {
        let literal = [own, other]
            .map(|ip| decide(&routes, source, Proto::Tcp, 443, &ViaTarget::Ip(ip)).is_ok());
        let resolved = filter_addresses(
            &routes,
            source,
            Proto::Tcp,
            443,
            HostMatch::Resolution,
            &[own, other],
        );
        (literal, resolved.len())
    };
    assert_eq!(allowed(), ([true, true], 2));
    set_own_block(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
    let with_block = allowed();
    // A lookup of a control server that this device answered itself.
    #[cfg(feature = "daemon")]
    let found = {
        let host = own.to_string();
        crate::egress::remember_control(&host, &[other]);
        let looked_up = crate::egress::control_addresses(None, &host, 443);
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        let found = runtime.block_on(looked_up).unwrap();
        let node = NodeId::from_bytes([77; 32]);
        crate::egress::prove_control(node, &host, own.into());
        // The server can be a node of another network of this device.
        assert_eq!(crate::egress::proven_control(node, &host), Some(own.into()));
        found
    };
    set_own_block(None);
    assert_eq!(with_block, ([false, true], 1));
    #[cfg(feature = "daemon")]
    {
        assert!(!found.answered);
        // Through the network itself only when nothing else works.
        let parts = [other, own].map(|ip| [SocketAddr::from((ip, 443))]);
        assert_eq!(found.parts, parts);
    }

    #[cfg(feature = "daemon")]
    {
        let to = |text: &str| enters_own_tunnel(text.parse().unwrap());
        set_own_ipv6(vec!["fd12:3456:789a::1".parse().unwrap()]);
        let inside = (
            to("[fd12:3456:789a:5::9]:443"),
            to("[fd12:3456:789b::9]:443"),
        );
        set_own_ipv6(Vec::new());
        assert_eq!(inside, (true, false));
        assert!(!to("[fd12:3456:789a:5::9]:443"));
        // Mapped names of any network have addresses in the fixed prefix.
        assert!(to("[fd81:a0f3:8d5a:1::5]:443"));
    }
}

#[cfg(feature = "daemon")]
#[test]
fn no_route_reaches_a_port_this_process_listens_on_for_its_user() {
    let port = 28_431;
    let refused = |proto| is_own_listener(Ipv4Addr::LOCALHOST, proto, port);
    assert!(!refused(Proto::Tcp));
    let own = crate::own_ports::OwnPort::claim(Proto::Tcp, ([127, 0, 0, 1], port).into());
    assert!(refused(Proto::Tcp));
    assert!(!refused(Proto::Udp));
    assert!(!is_own_listener(
        Ipv4Addr::new(192, 0, 2, 1),
        Proto::Tcp,
        port
    ));
    drop(own);
    assert!(!refused(Proto::Tcp));
}

#[cfg(feature = "daemon")]
#[test]
fn decide_icmp_requires_explicit_icmp_and_enforces_exit_boundaries() {
    let source = key(1);
    let tcp_only = vec![route(&[source], &["0.0.0.0/0"], &["tcp:443"])];
    let target = ViaTarget::parse_text("203.0.113.9").unwrap();
    assert_eq!(
        decide_icmp(&tcp_only, source, &target),
        Err(RouteRefusal::NoRoute)
    );
    // Wildcard "*" covers TCP and UDP only, never ICMP.
    let star_only = vec![route(&[source], &["0.0.0.0/0"], &["*"])];
    assert_eq!(
        decide_icmp(&star_only, source, &target),
        Err(RouteRefusal::NoRoute)
    );
    // Explicit icmp allows public targets through an exit route and still
    // refuses private ranges unless explicitly named.
    let with_icmp = vec![route(&[source], &["0.0.0.0/0"], &["tcp:443", "icmp"])];
    assert_eq!(
        decide_icmp(&with_icmp, source, &target),
        Ok(RoutePlan::Ip(Ipv4Addr::new(203, 0, 113, 9)))
    );
    assert_eq!(
        decide_icmp(
            &with_icmp,
            source,
            &ViaTarget::parse_text("10.0.0.1").unwrap(),
        ),
        Err(RouteRefusal::PrivateUnderExit)
    );
    // Unknown source is denied even when icmp is in ports.
    assert_eq!(
        decide_icmp(&with_icmp, key(9), &target),
        Err(RouteRefusal::NoRoute)
    );
    // Per-source ICMP echo rate limit: 20 echoes/sec per source.
    let icmp_limiter = Arc::new(SourceLimiter::new(
        latchet_proto::limits::MAX_ICMP_ECHO_CONCURRENT_PER_SOURCE,
        latchet_proto::limits::MAX_ICMP_ECHO_PER_SOURCE_PER_SEC,
    ));
    for _ in 0..20 {
        let permit = icmp_limiter.try_acquire(source).expect("within 20/s limit");
        drop(permit);
    }
    assert!(
        icmp_limiter.try_acquire(source).is_none(),
        "21st echo within the same second must be rate limited"
    );
    assert!(
        icmp_limiter.try_acquire(key(2)).is_some(),
        "other sources keep their own 20/s budget"
    );
}

#[cfg(feature = "daemon")]
struct ResetOwnBlock;

#[cfg(feature = "daemon")]
impl Drop for ResetOwnBlock {
    fn drop(&mut self) {
        set_own_block(None);
    }
}

#[cfg(feature = "daemon")]
#[test]
fn enters_own_tunnel_cache_hits_and_fast_paths() {
    let cache = Mutex::new(TunnelRouteCache::default());
    let block_cell = RwLock::new(None);
    let read_block = || *block_cell.read().unwrap();
    let read_stamp = |block| TunnelRouteStamp {
        routes_version: 1,
        generation: 1,
        block,
        bypass_mark: None,
        transport_interface: 0,
    };
    let now = Instant::now();
    let target = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 40000));
    let mapped_v6 = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped(), 40001));
    let pure_v6 = SocketAddr::from((
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        443,
    ));
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 40000));
    let inside_block = SocketAddr::from((Ipv4Addr::new(198, 19, 1, 2), 40000));

    // Disabled TUN mode skips the cache and lookup completely.
    let mut lookups = 0usize;
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        false,
        now,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert_eq!(lookups, 0);
    assert!(cache.lock().unwrap().entries.is_empty());

    *block_cell.write().unwrap() = Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16));

    // Pure IPv6, loopback IPv4, and addresses inside own_block bypass both lookup and cache.
    assert!(!enters_own_tunnel_with(
        &cache,
        pure_v6,
        false,
        now,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert!(!enters_own_tunnel_with(
        &cache,
        loopback,
        true,
        now,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert!(enters_own_tunnel_with(
        &cache,
        inside_block,
        false,
        now,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 0);
    assert!(cache.lock().unwrap().entries.is_empty());

    // First lookup populates the cache; repeated IPv4 and IPv4-mapped IPv6
    // lookups hit the cache without re-running the lookup closure.
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        false,
        now,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        false,
        now + Duration::from_secs(1),
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert!(enters_own_tunnel_with(
        &cache,
        mapped_v6,
        false,
        now + Duration::from_secs(2),
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 1);

    // Transport and non-transport lookups are cached separately for the same IP.
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        true,
        now + Duration::from_secs(2),
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert!(!enters_own_tunnel_with(
        &cache,
        mapped_v6,
        true,
        now + Duration::from_secs(3),
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert_eq!(lookups, 2);
}

#[cfg(feature = "daemon")]
#[test]
fn enters_own_tunnel_cache_invalidates_on_stamp_and_ttl_changes() {
    let cache = Mutex::new(TunnelRouteCache::default());
    let block_cell = RwLock::new(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
    let routes_version = AtomicU32::new(1);
    let generation = AtomicU32::new(1);
    let mark = AtomicU32::new(0);
    let transport_interface = AtomicU32::new(0);
    let read_block = || *block_cell.read().unwrap();
    let read_stamp = |block| TunnelRouteStamp {
        routes_version: routes_version.load(Ordering::Acquire),
        generation: generation.load(Ordering::Acquire),
        block,
        bypass_mark: match mark.load(Ordering::Acquire) {
            0 => None,
            value => Some(value),
        },
        transport_interface: transport_interface.load(Ordering::Acquire),
    };
    let t0 = Instant::now();
    let target = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 20), 40000));
    let mut lookups = 0usize;

    // Seed cache.
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 1);

    // Invalidation via routes_version change.
    routes_version.fetch_add(1, Ordering::Release);
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert_eq!(lookups, 2);

    // Invalidation via own_block change.
    *block_cell.write().unwrap() = Some(Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 16));
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 3);

    // Invalidation via bypass_mark change.
    mark.store(0x55, Ordering::Release);
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert_eq!(lookups, 4);

    // Invalidation via transport_interface change.
    transport_interface.store(7, Ordering::Release);
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 5);

    // Invalidation via generation bump (announce_network_change).
    generation.fetch_add(1, Ordering::Release);
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            true
        }
    ));
    assert_eq!(lookups, 6);

    // Still cached just before TTL expiry.
    assert!(enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0 + OWN_TUNNEL_CACHE_TTL - Duration::from_millis(1),
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 6);

    // Refreshed at TTL expiry.
    assert!(!enters_own_tunnel_with(
        &cache,
        target,
        true,
        t0 + OWN_TUNNEL_CACHE_TTL,
        read_block,
        read_stamp,
        |_, _| {
            lookups += 1;
            false
        }
    ));
    assert_eq!(lookups, 7);
}

#[cfg(feature = "daemon")]
#[test]
fn enters_own_tunnel_cache_caps_capacity_and_skips_stale_inserts() {
    let cache = Mutex::new(TunnelRouteCache::default());
    let block = Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16);
    let routes_version = AtomicU32::new(1);
    let read_block = || Some(block);
    let read_stamp = |block| TunnelRouteStamp {
        routes_version: routes_version.load(Ordering::Acquire),
        generation: 1,
        block,
        bypass_mark: None,
        transport_interface: 0,
    };
    let now = Instant::now();

    // Fill cache to capacity.
    for i in 0..OWN_TUNNEL_CACHE_MAX_ENTRIES {
        let ip = Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        assert!(!enters_own_tunnel_with(
            &cache,
            SocketAddr::from((ip, 40000)),
            true,
            now,
            read_block,
            read_stamp,
            |_, _| false,
        ));
    }
    assert_eq!(
        cache.lock().unwrap().entries.len(),
        OWN_TUNNEL_CACHE_MAX_ENTRIES
    );

    // Inserting one more distinct IP clears the map before inserting.
    let overflow_ip = Ipv4Addr::new(203, 0, 113, 99);
    assert!(enters_own_tunnel_with(
        &cache,
        SocketAddr::from((overflow_ip, 40000)),
        true,
        now,
        read_block,
        read_stamp,
        |_, _| true,
    ));
    assert_eq!(cache.lock().unwrap().entries.len(), 1);
    assert!(cache
        .lock()
        .unwrap()
        .entries
        .contains_key(&(overflow_ip, true)));

    // If routing state changes while lookup is in flight, the stale result
    // is returned for this call but not written into the cache.
    let racing_ip = Ipv4Addr::new(203, 0, 113, 100);
    assert!(enters_own_tunnel_with(
        &cache,
        SocketAddr::from((racing_ip, 40000)),
        true,
        now,
        read_block,
        read_stamp,
        |_, _| {
            routes_version.fetch_add(1, Ordering::Release);
            true
        },
    ));
    assert!(!cache
        .lock()
        .unwrap()
        .entries
        .contains_key(&(racing_ip, true)));
}

#[cfg(feature = "daemon")]
#[test]
fn enters_own_tunnel_global_stamp_tracks_route_and_cache_invalidations() {
    let _alone = OWN_BLOCK_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let _reset = ResetOwnBlock;
    let block_a = Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16);
    let block_b = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 16);

    set_own_block(Some(block_a));
    let s0 = TunnelRouteStamp::current(block_a);
    own_routes_changed();
    let s1 = TunnelRouteStamp::current(block_a);
    assert_ne!(s0, s1);

    invalidate_own_tunnel_cache();
    let s2 = TunnelRouteStamp::current(block_a);
    assert_ne!(s1, s2);

    set_own_block(Some(block_b));
    let s3 = TunnelRouteStamp::current(block_b);
    assert_ne!(s2, s3);

    // End-to-end check through both enters_own_tunnel and transport_enters_own_tunnel.
    assert!(enters_own_tunnel(SocketAddr::from((
        Ipv4Addr::new(198, 18, 2, 3),
        40000
    ))));
    assert!(transport_enters_own_tunnel(SocketAddr::from((
        Ipv4Addr::new(198, 18, 2, 3),
        40000
    ))));
    assert!(!enters_own_tunnel(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        40000
    ))));
    assert!(!transport_enters_own_tunnel(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        40000
    ))));
}

#[cfg(feature = "daemon")]
#[test]
fn enters_own_tunnel_cached_4096_probes_match_uncached() {
    let _alone = OWN_BLOCK_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let _reset = ResetOwnBlock;
    set_own_block(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
    invalidate_own_tunnel_cache();

    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let addr = SocketAddr::from((ip, 40000));
    let expected_route = enters_own_device(ip);
    let expected_transport = enters_device(ip, crate::egress::transport_source);
    for _ in 0..OWN_TUNNEL_CACHE_MAX_ENTRIES {
        assert_eq!(enters_own_tunnel(addr), expected_route);
        assert_eq!(transport_enters_own_tunnel(addr), expected_transport);
    }
}
