// Tests for the destination rule and for the exact text of every document.

use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::names::{NameEntry, NameTarget};
use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};
use latchet_proto::policy::AllowList;
use latchet_proto::routes::{RouteOut, RouteTarget};

use super::*;

fn peer(name: &str, last: u8) -> Peer {
    Peer {
        key: NodeId::from_bytes([last; 32]),
        name: NodeName::parse(name).expect("name"),
        ip6: latchet_proto::names::node_ip6(
            &NetworkId::from_bytes([7; 16]),
            &NodeId::from_bytes([last; 32]),
        ),
        tags: Vec::new(),
        online: true,
        paused: false,
        home_relay: None,
        endpoints: Vec::new(),
        services: Vec::new(),
        allow_in: AllowList::default(),
        allow_out: AllowList::default(),
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn route(name: &str, targets: &[&str]) -> RouteOut {
    RouteOut {
        name: name.to_owned(),
        via: NodeId::from_bytes([9; 32]),
        targets: targets
            .iter()
            .map(|target| RouteTarget::parse(target).expect("target"))
            .collect(),
        ports: AllowList::default(),
        standby: Vec::new(),
    }
}

/// A network `acme.latchet` with nodes me, db and wiki, a custom wildcard, a
/// custom exact name and routes of every target kind, including an exit route.
fn map() -> Netmap {
    Netmap {
        version: 1,
        network: Network {
            id: NetworkId::from_bytes([7; 16]),
            suffix: String::from("acme.latchet"),
        },
        self_node: SelfNode {
            key: NodeId::from_bytes([1; 32]),
            name: NodeName::parse("me").expect("name"),
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::from_bytes([7; 16]),
                &NodeId::from_bytes([1; 32]),
            ),
            tags: Vec::new(),
            expires_at: None,
            routes_out: Some(vec![
                route(
                    "corp",
                    &["*.corp.example", "intranet.example", "10.8.0.0/16"],
                ),
                route("one", &["192.0.2.7"]),
                route("exit", &["0.0.0.0/0"]),
            ]),
            routes_in: None,
        },
        peers: vec![peer("db", 2), peer("wiki", 3)],
        relays: Vec::new(),
        relay_ticket: RelayTicket {
            payload: String::new(),
            sig: String::new(),
        },
        server_time: 1_700_000_000,
        endpoints: Vec::new(),
        lock_policy: None,
        server_key_next: None,
        names: Some(vec![
            NameEntry {
                name: String::from("*.apps.example.org"),
                targets: vec![NameTarget::Node {
                    key: NodeId::from_bytes([2; 32]),
                }],
            },
            NameEntry {
                name: String::from("git.example.org"),
                targets: vec![NameTarget::Node {
                    key: NodeId::from_bytes([3; 32]),
                }],
            },
        ]),
        multihop_offers: None,
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:7378".parse().expect("address")
}

#[test]
fn short_service_names_stay_inside_the_proxy() {
    let mut map = map();
    map.names.as_mut().unwrap()[1].name = "web.acme.latchet".into();
    assert!(is_private(&map, "web"));
    assert!(PrivateNames::from_netmap(&map)
        .exact
        .iter()
        .any(|name| name == "web"));
}

/// Another network chooses that name, and it may be one of a real host.
#[test]
fn a_name_from_another_network_is_not_private() {
    let mut map = map();
    let mut foreign = peer("intranet-prod", 4);
    foreign.shared = true;
    map.peers.push(foreign);
    let listed = |map: &Netmap| {
        PrivateNames::from_netmap(map)
            .exact
            .contains(&"intranet-prod".to_owned())
    };
    assert!(!is_private(&map, "intranet-prod") && !listed(&map));
    // This node may connect to it as well.
    map.peers[2].allow_out =
        AllowList::canonicalise(vec![latchet_proto::policy::PortSpec::tcp(22)]);
    assert!(is_private(&map, "intranet-prod") && listed(&map));
}

#[test]
fn private_names_are_private() {
    let map = map();
    for host in [
        "db",
        "DB",
        "db.acme.latchet",
        "db.acme.latchet.",
        "me",
        "wiki.acme.latchet",
        // a name under the suffix that is no node: the network refuses it
        "nobody.acme.latchet",
        "acme.latchet",
        "x.apps.example.org",
        "a.b.apps.example.org",
        "git.example.org",
        "x.corp.example",
        "intranet.example",
    ] {
        assert!(is_private(&map, host), "{host} is private");
    }
}

#[test]
fn a_suffix_that_is_not_a_domain_never_reaches_the_rule_files() {
    let mut forged = map();
    forged.network.suffix = String::from("x.example\n  - DOMAIN-SUFFIX,evil.test,DIRECT");
    let names = PrivateNames::from_netmap(&forged);
    assert!(names.suffixes.is_empty(), "{:?}", names.suffixes);
    for path in ["/latchet/rules/clash.yaml", "/latchet/dns/surge.conf"] {
        let text = render(path, &names, local()).expect("known path");
        assert!(!text.contains("evil.test"), "{path}");
    }
}

#[test]
fn routed_addresses_are_private() {
    let map = map();
    for host in ["10.8.1.2", "192.0.2.7"] {
        assert!(is_private(&map, host), "{host} is private");
    }
}

#[test]
fn everything_else_is_public() {
    let map = map();
    for host in [
        // the public internet, by name and by address
        "example.com",
        "www.example.org",
        "apps.example.org",
        "corp.example",
        "8.8.8.8",
        // an exit route does not make the proxy an open one
        "93.184.216.34",
        "192.0.2.8",
        // this machine and its own network
        "localhost",
        "127.0.0.1",
        "10.1.2.3",
        "10.0.0.1",
        "169.254.169.254",
        // names that look like nodes but are not
        "other",
        "db.other.latchet",
        "db.acme.latchet.evil.example",
        "evil-db.acme.latchet.com",
        // forms the overlay cannot address
        "::1",
        "[::1]",
        "db:80",
        "",
        "100.64.0.2.evil.example",
        // the shared range: a node's address is never a way in, and other
        // overlay tools and carrier grade NAT live there
        "100.64.0.1",
        "100.64.0.2",
        "100.64.0.3",
        "100.64.0.9",
        "100.100.100.200",
        "100.127.255.1",
    ] {
        assert!(!is_private(&map, host), "{host} is not private");
    }
    assert!(!is_private(&map, &"a".repeat(300)));
}

#[test]
fn localhost_stays_this_machine_when_a_node_has_that_name() {
    let mut map = map();
    map.peers[0].name = latchet_proto::identity::NodeName::parse("localhost").expect("name");
    let full = map.peers[0].name.with_suffix(&map.network.suffix);
    assert!(!is_private(&map, "localhost"));
    assert!(!is_private(&map, "LocalHost."));
    assert!(is_private(&map, &full));
    let names = PrivateNames::from_netmap(&map);
    assert!(!names.exact.iter().any(|name| name == "localhost"));
}

#[test]
fn a_map_without_routes_or_names_names_only_nodes() {
    let mut map = map();
    map.self_node.routes_out = None;
    map.names = None;
    assert!(is_private(&map, "db"));
    assert!(!is_private(&map, "100.64.0.3"));
    assert!(!is_private(&map, "100.80.1.1"));
    assert!(!is_private(&map, "x.corp.example"));
    assert!(!is_private(&map, "10.8.1.2"));
    assert!(!is_private(&map, "git.example.org"));
}

#[test]
fn the_names_are_sorted_and_the_exit_route_is_left_out() {
    let names = PrivateNames::from_netmap(&map());
    assert_eq!(names.suffixes, ["acme.latchet"]);
    assert_eq!(
        names.exact,
        ["db", "git.example.org", "intranet.example", "me", "wiki"]
    );
    assert_eq!(names.wildcards, ["apps.example.org", "corp.example"]);
    assert_eq!(names.cidrs, ["10.8.0.0/16", "192.0.2.7/32"]);
}

fn doc(path: &str) -> String {
    render(path, &PrivateNames::from_netmap(&map()), local()).expect("known path")
}

#[test]
fn every_listed_endpoint_renders_and_an_unknown_path_does_not() {
    let names = PrivateNames::from_netmap(&map());
    for (key, path, _) in ENDPOINTS {
        assert!(render(path, &names, local()).is_some(), "{key}");
    }
    assert!(render("/latchet/nothing", &names, local()).is_none());
    assert!(render("/", &names, local()).is_none());
    let mut paths: Vec<_> = ENDPOINTS.iter().map(|(_, path, _)| *path).collect();
    paths.sort_unstable();
    paths.dedup();
    assert_eq!(paths.len(), ENDPOINTS.len());
}

#[test]
fn the_clash_rule_set_is_a_classical_payload() {
    assert_eq!(
        doc("/latchet/rules/clash.yaml"),
        "payload:\n  - \"DOMAIN-SUFFIX,acme.latchet\"\n  - \"DOMAIN,db\"\n  - \"DOMAIN,git.example.org\"\n  - \"DOMAIN,intranet.example\"\n  - \"DOMAIN,me\"\n  - \"DOMAIN,wiki\"\n  - \"DOMAIN-WILDCARD,*.apps.example.org\"\n  - \"DOMAIN-WILDCARD,*.corp.example\"\n  - \"IP-CIDR,10.8.0.0/16,no-resolve\"\n  - \"IP-CIDR,192.0.2.7/32,no-resolve\"\n"
    );
    let empty = render(
        "/latchet/rules/clash.yaml",
        &PrivateNames::default(),
        local(),
    );
    assert_eq!(empty.as_deref(), Some("payload: []\n"));
}

#[test]
fn the_dns_sets_carry_names_and_no_networks() {
    let clash = doc("/latchet/dns/clash.yaml");
    assert!(clash.contains("DOMAIN-SUFFIX,acme.latchet"));
    assert!(!clash.contains("IP-CIDR"));
    let sing_box: serde_json::Value =
        serde_json::from_str(&doc("/latchet/dns/sing-box.json")).expect("json");
    assert!(sing_box["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .all(|rule| rule.get("ip_cidr").is_none()));
    assert_eq!(
        doc("/latchet/dns/surge.conf"),
        "*.acme.latchet = server:127.0.0.1:7378\ndb = server:127.0.0.1:7378\ngit.example.org = server:127.0.0.1:7378\nintranet.example = server:127.0.0.1:7378\nme = server:127.0.0.1:7378\nwiki = server:127.0.0.1:7378\n*.apps.example.org = server:127.0.0.1:7378\n*.corp.example = server:127.0.0.1:7378\n"
    );
}

#[test]
fn the_sing_box_rule_set_keeps_names_and_networks_in_separate_rules() {
    let value: serde_json::Value =
        serde_json::from_str(&doc("/latchet/rules/sing-box.json")).expect("json");
    assert_eq!(value["version"], 1);
    let rules = value["rules"].as_array().expect("rules");
    assert_eq!(rules.len(), 2, "fields of one rule are combined with AND");
    assert_eq!(
        rules[0]["domain_suffix"],
        serde_json::json!(["acme.latchet"])
    );
    assert_eq!(
        rules[0]["domain"],
        serde_json::json!(["db", "git.example.org", "intranet.example", "me", "wiki"])
    );
    assert_eq!(
        rules[0]["domain_regex"],
        serde_json::json!(["^.+\\.apps\\.example\\.org$", "^.+\\.corp\\.example$"])
    );
    assert_eq!(
        rules[1]["ip_cidr"],
        serde_json::json!(["10.8.0.0/16", "192.0.2.7/32"])
    );
    // the regular expressions match what a wildcard matches
    assert!(rules[0].get("ip_cidr").is_none());
}

#[test]
fn the_surge_list_and_the_plain_list() {
    assert_eq!(
        doc("/latchet/rules/surge.list"),
        "DOMAIN-SUFFIX,acme.latchet\nDOMAIN,db\nDOMAIN,git.example.org\nDOMAIN,intranet.example\nDOMAIN,me\nDOMAIN,wiki\nDOMAIN-WILDCARD,*.apps.example.org\nDOMAIN-WILDCARD,*.corp.example\nIP-CIDR,10.8.0.0/16,no-resolve\nIP-CIDR,192.0.2.7/32,no-resolve\n"
    );
    assert_eq!(
        doc("/latchet/rules/domains.txt"),
        "*.acme.latchet\ndb\ngit.example.org\nintranet.example\nme\nwiki\n*.apps.example.org\n*.corp.example\n"
    );
}

#[test]
fn the_proxy_providers_name_the_local_proxy() {
    assert_eq!(
        doc("/latchet/providers/clash.yaml"),
        "proxies:\n  - name: Latchet\n    type: http\n    server: 127.0.0.1\n    port: 7378\n"
    );
    assert_eq!(
        doc("/latchet/providers/surge.list"),
        "Latchet = http, 127.0.0.1, 7378\n"
    );
}

#[test]
fn the_pac_sends_private_names_to_the_proxy_and_the_rest_direct() {
    let pac = doc("/latchet/proxy.pac");
    assert!(pac.contains("var proxy = \"PROXY 127.0.0.1:7378\";"));
    assert!(pac.contains("var network = [\"acme.latchet\"];"));
    assert!(pac.contains(
        "var exact = [\"db\",\"git.example.org\",\"intranet.example\",\"me\",\"wiki\"];"
    ));
    assert!(pac.contains("var below = [\"apps.example.org\",\"corp.example\"];"));
    assert!(pac.contains("[\"10.8.0.0/255.255.0.0\",\"192.0.2.7/255.255.255.255\"]"));
    assert!(pac.contains("return \"DIRECT\";"));
    // a fully qualified name is the same name
    assert!(pac.contains(r#"host.toLowerCase().replace(/\.+$/, "")"#));
    assert!(pac.contains("function FindProxyForURL(url, host)"));
    // no unfilled placeholder is left behind
    assert!(!pac.contains("{suffixes}") && !pac.contains("{exact}") && !pac.contains("{{"));
}

#[test]
fn a_node_with_no_map_serves_valid_empty_documents() {
    let names = PrivateNames::default();
    for (_, path, _) in ENDPOINTS {
        let body = render(path, &names, local()).expect("renders");
        if path.ends_with(".json") {
            serde_json::from_str::<serde_json::Value>(&body).expect("json");
        }
    }
}

/// Every name goes to the network that owns it, short names to the first one,
/// and the rule documents list nothing that is not in force.
#[test]
fn a_second_network_is_reached_by_its_full_names() {
    let first = map();
    let mut second = map();
    second.network.id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
    second.network.suffix = String::from("beta-owl");
    second.names = None;
    second.self_node.routes_out = Some(vec![route(
        "lab",
        &["*.apps.beta.example", "10.99.0.0/16", "lab.beta.example"],
    )]);
    let view = View::of_all(&[&first, &second]);
    let peer = first.peers[0].name.as_str();
    let of = |host: &str| private_network(&view, host);

    assert_eq!(of(peer), Some(0), "a short name");
    assert_eq!(of(&format!("{peer}.{}", first.network.suffix)), Some(0));
    assert_eq!(of(&format!("{peer}.beta-owl")), Some(1));
    // A name the second network does not have is still its own to refuse.
    assert_eq!(of("nobody.beta-owl"), Some(1));
    assert_eq!(of("lab.beta.example"), Some(1));
    assert_eq!(of("my_app.apps.beta.example"), Some(1));
    assert_eq!(of("10.99.1.2"), Some(1));
    assert_eq!(of("www.example.net"), None);
    assert_eq!(of("localhost"), None);

    // What is this machine stays here, whatever the second network routes.
    let mut greedy = second.clone();
    greedy.self_node.routes_out = Some(vec![route("lab", &["127.0.0.0/8", "10.99.0.0/16"])]);
    let view_greedy = View::of_all(&[&first, &greedy]);
    assert_eq!(private_network(&view_greedy, "127.0.0.1"), None);
    assert_eq!(private_network(&view_greedy, "10.99.1.2"), Some(1));

    // The addresses of the first network's nodes on this device are in the
    // local block, which a route of the second one covers.
    let block = latchet_tun::LocalBlock::candidates()[0].cidr();
    let local = std::net::Ipv4Addr::from(u32::from(block.network()) + 700);
    let mut over = second.clone();
    over.self_node.routes_out = Some(vec![route("lab", &[&block.to_string(), "10.99.0.0/16"])]);
    let view_over = View::of_all(&[&first, &over]);
    latchet_core::routes::set_own_block(Some(block));
    let found = [&local.to_string(), "10.99.1.2"].map(|host| private_network(&view_over, host));
    latchet_core::routes::set_own_block(None);
    assert_eq!(found, [None, Some(1)]);

    let one = PrivateNames::from_view(&View::of(&first));
    assert_eq!(
        one,
        PrivateNames::from_netmap(&first),
        "one network is unchanged"
    );
    let both = PrivateNames::from_view(&view);
    assert!(both.suffixes.contains(&String::from("beta-owl")));
    assert!(both.cidrs.contains(&String::from("10.99.0.0/16")));
    assert!(both.exact.contains(&String::from("lab.beta.example")));

    // The second network's copy of the first one's suffix is not in force.
    second.network.suffix = first.network.suffix.clone();
    let view = View::of_all(&[&first, &second]);
    assert_eq!(
        PrivateNames::from_view(&view).suffixes,
        std::slice::from_ref(&first.network.suffix)
    );
}

/// Before the server of a network answers, its names are not looked up in
/// public.
#[test]
fn the_names_of_a_network_that_is_away_stay_private() {
    use latchet_proto::identity::NetworkId;
    use latchet_proto::ip::Ipv4Cidr;
    use latchet_tun::ownership::Claims;

    let mut second = latchet_tun::dns::block_fixture().2;
    second.network.suffix = String::from("beta-owl");
    let had = Claims {
        suffix: String::from("alpha-fox"),
        held_suffix: true,
        names: vec![
            String::from("wiki.corp.example"),
            String::from("*.lab.example"),
        ],
        nodes: vec![String::from("db")],
        routes: vec![Ipv4Cidr::parse("10.9.0.0/16").unwrap()],
        ..Claims::default()
    };
    // Its own server has to be found, by a browser too.
    let server = "vpn.lab.example";
    let below = View::of_parts(&[(
        NetworkId::from_bytes([1; 16]),
        server,
        None,
        Some(Claims {
            control_host: server.into(),
            ..had.clone()
        }),
    )]);
    assert_eq!(private_network(&below, server), None);
    assert_eq!(private_network(&below, "a.lab.example"), Some(0));

    let away = View::of_parts(&[
        (NetworkId::from_bytes([1; 16]), "", None, Some(had)),
        (NetworkId::from_bytes([2; 16]), "", Some(&second), None),
    ]);
    for host in [
        "db",
        "DB.",
        "db.alpha-fox",
        "wiki.corp.example",
        "a.lab.example",
        "my_app.lab.example",
        "10.9.1.2",
    ] {
        assert_eq!(private_network(&away, host), Some(0), "{host}");
    }
    for host in ["www.example.net", "nas"] {
        assert_eq!(private_network(&away, host), None, "{host}");
    }
    let names = PrivateNames::from_view(&away);
    assert!(names.suffixes.contains(&String::from("alpha-fox")));
    assert!(names.exact.contains(&String::from("wiki.corp.example")));
    assert!(names.exact.contains(&String::from("db")));
    assert!(names.wildcards.contains(&String::from("lab.example")));
    assert!(names.cidrs.contains(&String::from("10.9.0.0/16")));
}
