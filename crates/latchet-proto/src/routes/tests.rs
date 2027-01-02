use super::*;
use crate::policy::PortSpec;

fn key(byte: u8) -> NodeId {
    NodeId::from_slice(&[byte; 32]).unwrap()
}

fn parse_targets(items: &[&str]) -> Vec<RouteTarget> {
    items
        .iter()
        .map(|text| RouteTarget::parse(text).unwrap())
        .collect()
}

fn route_in(name: &str, src: u8, targets: &[&str], ports: &[&str]) -> RouteIn {
    RouteIn {
        name: name.to_owned(),
        src: vec![key(src)],
        targets: parse_targets(targets),
        ports: AllowList::canonicalise(
            ports
                .iter()
                .map(|text| PortSpec::parse(text).unwrap())
                .collect(),
        ),
    }
}

#[test]
fn targets_parse_and_match_their_forms() {
    let ip = RouteTarget::parse("10.20.0.5").unwrap();
    assert_eq!(ip, RouteTarget::Ip(Ipv4Addr::new(10, 20, 0, 5)));
    assert!(ip.contains_ip(Ipv4Addr::new(10, 20, 0, 5)));
    assert!(!ip.contains_ip(Ipv4Addr::new(10, 20, 0, 6)));

    let cidr = RouteTarget::parse("10.20.0.0/24").unwrap();
    assert!(cidr.contains_ip(Ipv4Addr::new(10, 20, 0, 200)));
    assert!(!cidr.contains_ip(Ipv4Addr::new(10, 20, 1, 1)));

    let host = RouteTarget::parse("*.corp.internal").unwrap();
    assert_eq!(host.to_string(), "*.corp.internal");
    assert!(host.covers(&RouteTarget::parse("*.db.corp.internal").unwrap()));
    assert!(host.covers(&RouteTarget::parse("db.corp.internal").unwrap()));
    assert!(!host.covers(&RouteTarget::parse("corp.internal").unwrap()));
    assert!(!host.covers(&RouteTarget::parse("*.other.internal").unwrap()));
}

#[test]
fn target_parsing_rejects_ambiguous_and_invalid_forms() {
    for bad in [
        "",
        "10.0.0.999",
        "10.0.0.0/33",
        "10.0.0.5/24",
        "a..b",
        "-a.b",
        "a.b-",
        "*.a.*.b",
        "a.*.b",
        "*",
        "*.corp/internal",
    ] {
        assert!(RouteTarget::parse(bad).is_err(), "{bad} must be rejected");
    }
    // Text made only of digits and dots is an address typo, not a name.
    assert_eq!(
        RouteTarget::parse("10.0.0").unwrap_err(),
        RouteTargetError::Address
    );
}

#[test]
fn host_patterns_normalise_case_and_match_below_the_suffix() {
    let pattern = HostPattern::parse("Corp.Internal").unwrap();
    assert_eq!(pattern.as_str(), "corp.internal");
    assert!(pattern.matches("CORP.internal"));
    assert!(!pattern.matches("x.corp.internal"));
    let wildcard = HostPattern::parse("*.Corp.Internal").unwrap();
    assert!(wildcard.matches("db.corp.internal"));
    assert!(wildcard.matches("a.b.corp.internal"));
    assert!(!wildcard.matches("corp.internal"));
    assert!(!wildcard.matches("notcorp.internal"));
}

#[test]
fn via_targets_carry_addresses_and_names_only() {
    assert_eq!(
        ViaTarget::parse_text("10.0.0.1").unwrap(),
        ViaTarget::Ip(Ipv4Addr::new(10, 0, 0, 1))
    );
    assert_eq!(
        ViaTarget::parse_text("db.corp.internal")
            .unwrap()
            .to_string(),
        "db.corp.internal"
    );
    assert!(ViaTarget::parse_text("*.corp.internal").is_err());
    assert!(ViaTarget::parse_text("10.0.0.0/24").is_err());
    assert!(ViaTarget::parse_wire(&[0xff, 0xfe]).is_err());
    assert!(ViaTarget::parse_wire(&[b'a', 0x00]).is_err());
    assert!(ViaTarget::parse_wire(&[]).is_err());
    let long = vec![b'a'; MAX_VIA_TARGET_LEN + 1];
    assert!(ViaTarget::parse_wire(&long).is_err());
    assert_eq!(
        ViaTarget::parse_wire(b"10.0.0.1").unwrap(),
        ViaTarget::Ip(Ipv4Addr::new(10, 0, 0, 1))
    );
}

#[test]
fn address_classes_cover_the_documented_ranges() {
    for ip in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(100, 64, 1, 1),
        Ipv4Addr::new(240, 0, 0, 1),
    ] {
        assert!(is_special(ip), "{ip} must be special");
    }
    for ip in [
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(100, 64, 0, 1),
    ] {
        assert!(is_private(ip), "{ip} must be private");
    }
    assert!(!is_private(Ipv4Addr::new(203, 0, 113, 9)));
    assert!(!is_special(Ipv4Addr::new(203, 0, 113, 9)));
    assert!(is_shared_address_space(Ipv4Addr::new(100, 64, 0, 7)));
}

#[test]
fn ip_checks_follow_targets_special_addresses_and_exit_routes() {
    let src = key(1);
    let route = route_in("crm", 1, &["10.20.0.0/24", "10.30.0.5"], &["tcp:5432"]);
    let routes = vec![route];
    assert_eq!(
        check_ip_target(&routes, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 5432),
        Ok(())
    );
    assert_eq!(
        check_ip_target(&routes, src, Ipv4Addr::new(10, 21, 0, 5), Proto::Tcp, 5432),
        Err(RouteRefusal::NotInTargets)
    );
    // Port and source are the first check.
    assert_eq!(
        check_ip_target(&routes, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 22),
        Err(RouteRefusal::NoRoute)
    );
    assert_eq!(
        check_ip_target(
            &routes,
            key(2),
            Ipv4Addr::new(10, 20, 0, 5),
            Proto::Tcp,
            5432
        ),
        Err(RouteRefusal::NoRoute)
    );
    // A wide target never makes a special address reachable.
    let exit = vec![route_in("exit", 1, &["0.0.0.0/0"], &["*"])];
    assert_eq!(
        check_ip_target(&exit, src, Ipv4Addr::new(127, 0, 0, 1), Proto::Tcp, 80),
        Err(RouteRefusal::SpecialAddress)
    );
    assert_eq!(
        check_ip_target(
            &exit,
            src,
            Ipv4Addr::new(169, 254, 169, 254),
            Proto::Tcp,
            80
        ),
        Err(RouteRefusal::SpecialAddress)
    );
    // An explicit range inside the special range is allowed.
    let loopback = vec![route_in("local", 1, &["127.0.0.0/8"], &["*"])];
    assert_eq!(
        check_ip_target(&loopback, src, Ipv4Addr::new(127, 0, 0, 1), Proto::Tcp, 80),
        Ok(())
    );
    // Private targets: fine through a specific route, refused under exit.
    assert_eq!(
        check_ip_target(&exit, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
        Err(RouteRefusal::PrivateUnderExit)
    );
    assert_eq!(
        check_ip_target(&exit, src, Ipv4Addr::new(203, 0, 113, 9), Proto::Tcp, 80),
        Ok(())
    );
    // Another route that names the private range lifts the exit refusal.
    let both = vec![
        route_in("exit", 1, &["0.0.0.0/0"], &["*"]),
        route_in("crm", 1, &["10.20.0.0/16"], &["tcp:5432"]),
    ];
    assert_eq!(
        check_ip_target(&both, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 5432),
        Ok(())
    );
    assert_eq!(
        check_ip_target(&both, src, Ipv4Addr::new(10, 21, 0, 5), Proto::Tcp, 5432),
        Err(RouteRefusal::PrivateUnderExit)
    );
}

#[test]
fn host_checks_match_patterns_and_leave_ranges_to_resolution() {
    let src = key(1);
    let routes = vec![route_in("crm", 1, &["*.corp.internal"], &["tcp:5432"])];
    let name = HostPattern::parse("db.corp.internal").unwrap();
    assert_eq!(
        check_host_target(&routes, src, &name, Proto::Tcp, 5432),
        Ok(HostMatch::Pattern)
    );
    let other = HostPattern::parse("db.example").unwrap();
    assert_eq!(
        check_host_target(&routes, src, &other, Proto::Tcp, 5432),
        Err(RouteRefusal::NotInTargets)
    );
    let by_range = vec![route_in("crm", 1, &["10.20.0.0/24"], &["tcp:5432"])];
    assert_eq!(
        check_host_target(&by_range, src, &other, Proto::Tcp, 5432),
        Ok(HostMatch::Resolution)
    );
    // A matched name that resolves to a special address is refused; one that
    // resolves to the customer's private address is fine.
    assert_eq!(
        check_resolved_address(
            &routes,
            src,
            Ipv4Addr::new(169, 254, 169, 254),
            Proto::Tcp,
            5432,
            HostMatch::Pattern
        ),
        Err(RouteRefusal::SpecialAddress)
    );
    assert_eq!(
        check_resolved_address(
            &routes,
            src,
            Ipv4Addr::new(10, 20, 0, 5),
            Proto::Tcp,
            5432,
            HostMatch::Pattern
        ),
        Ok(())
    );
    let exit = vec![route_in("exit", 1, &["0.0.0.0/0"], &["*"])];
    assert_eq!(
        check_resolved_address(
            &exit,
            src,
            Ipv4Addr::new(10, 20, 0, 5),
            Proto::Tcp,
            80,
            HostMatch::Resolution
        ),
        Err(RouteRefusal::PrivateUnderExit)
    );
    // A second route for the same port that has nothing to do with the
    // address does not lift the refusal; one that covers it does.
    for (second, answer) in [
        ("203.0.113.0/24", Err(RouteRefusal::PrivateUnderExit)),
        ("10.20.0.0/24", Ok(())),
    ] {
        let both = vec![
            route_in("exit", 1, &["0.0.0.0/0"], &["*"]),
            route_in("other", 1, &[second], &["tcp:80"]),
        ];
        let ip = Ipv4Addr::new(10, 20, 0, 5);
        assert_eq!(
            check_resolved_address(&both, src, ip, Proto::Tcp, 80, HostMatch::Resolution),
            answer,
            "{second}"
        );
        assert_eq!(
            check_ip_target(&both, src, ip, Proto::Tcp, 80),
            answer,
            "{second}"
        );
    }
    assert!(resolved_in_range(
        &exit,
        src,
        Ipv4Addr::new(10, 20, 0, 5),
        Proto::Tcp,
        80
    ));
}

#[test]
fn compiled_routes_validate_and_reject_unknown_via_and_bad_order() {
    let peer = key(2);
    let route = RouteOut {
        name: "crm".to_owned(),
        via: peer,
        targets: parse_targets(&["10.20.0.0/24", "*.corp.internal"]),
        ports: AllowList::canonicalise(vec![PortSpec::tcp(5432)]),
        standby: Vec::new(),
    };
    route.validate_against(&[peer]).unwrap();
    // Standby routers must be visible, distinct and few.
    let standby = key(3);
    let mut backed = route.clone();
    backed.standby = vec![standby];
    backed.validate_against(&[peer, standby]).unwrap();
    assert_eq!(
        backed.routers().collect::<Vec<_>>(),
        vec![peer, standby],
        "the preferred router comes first"
    );
    assert!(backed.served_by(standby) && !route.served_by(standby));
    assert!(matches!(
        backed.validate_against(&[peer]),
        Err(RouteError::UnknownVia { .. })
    ));
    backed.standby = vec![peer];
    assert!(matches!(
        backed.validate_against(&[peer]),
        Err(RouteError::Standby { .. })
    ));
    backed.standby = (10..18).map(key).collect();
    let mut visible: Vec<NodeId> = backed.standby.clone();
    visible.push(peer);
    assert!(matches!(
        backed.validate_against(&visible),
        Err(RouteError::Standby { .. })
    ));
    // A map without the member parses as before, and the member is left
    // out again when it is empty.
    let text = serde_json::to_string(&route).unwrap();
    assert!(!text.contains("standby"));
    let mut one = route.clone();
    one.standby = vec![standby];
    let text = serde_json::to_string(&one).unwrap();
    assert_eq!(serde_json::from_str::<RouteOut>(&text).unwrap(), one);
    let mut bad = route.clone();
    bad.name = "Bad".to_owned();
    assert_eq!(bad.validate_against(&[peer]), Err(RouteError::Name));
    let mut bad = route.clone();
    bad.via = key(3);
    assert_eq!(
        bad.validate_against(&[peer]),
        Err(RouteError::UnknownVia {
            name: "crm".to_owned()
        })
    );
    let mut bad = route.clone();
    bad.targets.reverse();
    assert_eq!(
        bad.validate_against(&[peer]),
        Err(RouteError::TargetsNotSorted)
    );
    let mut bad = route.clone();
    bad.ports = AllowList::empty();
    assert_eq!(
        bad.validate_against(&[peer]),
        Err(RouteError::EmptyPorts {
            name: "crm".to_owned()
        })
    );
    let route_in = RouteIn {
        name: "crm".to_owned(),
        src: vec![key(1), key(2)],
        targets: route.targets.clone(),
        ports: route.ports.clone(),
    };
    route_in.validate().unwrap();
    let mut bad = route_in.clone();
    bad.src = vec![key(2), key(1)];
    assert_eq!(bad.validate(), Err(RouteError::SourcesNotSorted));
    let list = vec![
        route.clone(),
        RouteOut {
            name: "aaa".to_owned(),
            ..route
        },
    ];
    assert_eq!(
        validate_route_list(&list, 8),
        Err(RouteError::RoutesNotSorted)
    );
}

#[test]
fn half_space_routes_count_as_exit_routes() {
    let src = key(1);
    // Two /1 prefixes together cover the whole IPv4 space; a lone /1 already
    // contains every RFC1918 range. Both are exit routes, so a private
    // address under them must be refused even though no target is 0.0.0.0/0.
    let split = vec![
        route_in("half-a", 1, &["0.0.0.0/1"], &["*"]),
        route_in("half-b", 1, &["128.0.0.0/1"], &["*"]),
    ];
    assert!(is_exit_route(&split[0].targets));
    assert!(is_exit_route(&split[1].targets));
    assert_eq!(
        check_ip_target(&split, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
        Err(RouteRefusal::PrivateUnderExit)
    );
    let one = [route_in("half", 1, &["0.0.0.0/1"], &["*"])];
    assert!(is_exit_route(&one[0].targets));
    assert_eq!(
        check_ip_target(&one, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
        Err(RouteRefusal::PrivateUnderExit)
    );
    // A route below half the space is not an exit route: one /2 prefix
    // covers a quarter of the addresses.
    let narrow = [route_in("narrow", 1, &["0.0.0.0/2"], &["*"])];
    assert!(!is_exit_route(&narrow[0].targets));
}

#[test]
fn decide_outside_route_handles_auto_precedence_ambiguity_and_pinning() {
    let gw_a = key(1);
    let gw_b = key(2);
    let corp_gw = key(3);
    let other_corp_gw = key(4);

    let route_out =
        |name: &str, via: NodeId, standby: Vec<NodeId>, targets: &[&str], ports: &[&str]| {
            RouteOut {
                name: name.to_owned(),
                via,
                standby,
                targets: parse_targets(targets),
                ports: AllowList::parse(
                    ports.iter().map(|p| PortSpec::parse(p).unwrap()).collect(),
                )
                .unwrap(),
            }
        };

    let routes = vec![
        route_out(
            "exit-a",
            gw_a,
            vec![],
            &["0.0.0.0/0"],
            &["tcp:443", "udp:53", "icmp"],
        ),
        route_out(
            "exit-b",
            gw_b,
            vec![],
            &["0.0.0.0/0"],
            &["tcp:443", "udp:53", "icmp"],
        ),
        route_out("corp", corp_gw, vec![], &["10.20.0.0/16"], &["tcp:5432"]),
        route_out(
            "public-override",
            corp_gw,
            vec![],
            &["198.51.100.0/24"],
            &["tcp:443"],
        ),
    ];

    let public = Ipv4Addr::new(1, 1, 1, 1);
    let corp = Ipv4Addr::new(10, 20, 1, 5);
    let override_ip = Ipv4Addr::new(198, 51, 100, 10);

    // Automatic mode: multiple 0.0.0.0/0 routes try routers in policy order.
    assert_eq!(
        decide_outside_route(None, &routes, public, FlowKind::Tcp(443), None),
        Some(OutsideRoute::Exit(vec![gw_a, gw_b]))
    );
    // Automatic mode: narrower route wins over 0.0.0.0/0 without failover to exit routers.
    assert_eq!(
        decide_outside_route(None, &routes, override_ip, FlowKind::Tcp(443), None),
        Some(OutsideRoute::Specific(vec![corp_gw]))
    );
    assert_eq!(
        decide_outside_route(None, &routes, corp, FlowKind::Tcp(5432), None),
        Some(OutsideRoute::Specific(vec![corp_gw]))
    );
    // Overlapping narrower routes through different routers remain ambiguous (None).
    let mut ambiguous_routes = routes.clone();
    ambiguous_routes.push(route_out(
        "corp-dup",
        other_corp_gw,
        vec![],
        &["10.20.1.0/24"],
        &["tcp:5432"],
    ));
    assert_eq!(
        decide_outside_route(None, &ambiguous_routes, corp, FlowKind::Tcp(5432), None),
        None
    );
}

#[cfg(feature = "daemon")]
#[test]
fn only_public_addresses_cross_an_exit_node() {
    let address = |text: &str| text.parse::<Ipv4Addr>().unwrap();
    let own = Ipv4Cidr::new(address("198.19.0.0"), 16);
    for dropped in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "10.1.2.3",
        "172.31.0.1",
        concat!("192", ".168.1.1"),
        "100.100.1.1",
        "198.19.0.5",
    ] {
        assert!(
            public_addresses(&[address(dropped)], Some(own), |_| false).is_empty(),
            "{dropped}"
        );
    }
    let mixed = ["192.0.2.7", "10.0.0.1", "198.18.0.5", "192.0.2.7"].map(address);
    assert_eq!(
        public_addresses(&mixed, Some(own), |_| false),
        ["192.0.2.7", "198.18.0.5"].map(address)
    );
    // A subnet route leads to one of them, and the exit route to none.
    let targets = ["0.0.0.0/0", "10.0.0.0/24"].map(|target| RouteTarget::parse(target).unwrap());
    let routed = |ip| is_private_target(&targets, ip);
    let found = ["10.0.0.1", "10.0.1.1", "127.0.0.1"].map(address);
    assert_eq!(
        public_addresses(&found, Some(own), routed),
        [address("10.0.0.1")]
    );
    for exit in [&["0.0.0.0/0"][..], &["128.0.0.0/1"], &["0.0.0.0/1"]] {
        let targets: Vec<_> = exit
            .iter()
            .map(|t| RouteTarget::parse(t).unwrap())
            .collect();
        for private in [[10, 0, 0, 1], [192, 168, 0, 1]] {
            assert!(!is_private_target(&targets, private.into()), "{exit:?}");
        }
    }
}
