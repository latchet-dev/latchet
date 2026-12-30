use super::*;

/// A network without a node: away until it is given a map.
struct Fixture {
    member: Member,
    map: Netmap,
}

fn fixture(byte: u8, suffix: &str, dir: Option<&Path>) -> Fixture {
    let mut map = crate::dns::block_fixture().2;
    map.network.id = NetworkId::from_bytes([byte; 16]);
    map.network.suffix = suffix.to_owned();
    let member = Member {
        node_id: None,
        node: None,
        id: map.network.id,
        control_host: String::new(),
        dir: dir.map(Path::to_path_buf),
        saved: dir
            .and_then(|dir| claims::load(dir, map.network.id, ""))
            .map(Arc::new),
        without_ipv6: false,
    };
    Fixture { member, map }
}

fn view(networks: &[(&Fixture, bool)], exit: Option<NetworkId>) -> View {
    let entries = networks
        .iter()
        .map(|(network, reached)| Entry {
            member: network.member.clone(),
            held_suffix: false,
            map: reached.then(|| Arc::new(network.map.clone())),
        })
        .collect();
    View::new(entries, exit, ExitUse::Off)
}

#[test]
fn a_network_that_is_away_keeps_its_names() {
    let dir = std::env::temp_dir().join(format!("latchet-claims-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let name = "db.home.example";
    let first = fixture(1, "home.example", Some(&dir));
    let second = fixture(2, "home.example", None);

    // Nothing is known about the first one yet.
    let unknown = view(&[(&first, false), (&second, true)], None);
    assert_eq!(unknown.ownership().network_of_name(name), Some(1));

    let both = view(&[(&first, true), (&second, true)], None);
    assert_eq!(both.ownership().network_of_name(name), Some(0));
    let had = Claims {
        held_suffix: true,
        served: crate::ownership::Served {
            names: vec![String::from("db.corp.example")],
            routes: vec![latchet_proto::ip::Ipv4Cidr::parse("10.4.0.0/16").unwrap()],
            exit: true,
        },
        servers: vec!["192.0.2.7".parse().unwrap()],
        ..both.entries[0].claims()
    };
    claims::save(&dir, first.member.id, &had).unwrap();

    let first = fixture(1, "home.example", Some(&dir));
    assert_eq!(first.member.saved.as_deref(), Some(&had));
    let away = view(&[(&first, false), (&second, true)], None);
    assert_eq!(away.ownership().network_of_name(name), Some(0));
    assert_eq!(away.held_suffix(first.member.id), Some("home.example"));

    // The exit node it offered is remembered too.
    assert!(away.exit_held(false).is_none() && !both.exit_offered());
    // A chosen one holds the traffic also after the network withdrew it.
    assert!(away.exit_held(true).is_some());
    let offered = Claims { exit: true, ..had };
    claims::save(&dir, first.member.id, &offered).unwrap();
    let mut first = fixture(1, "home.example", Some(&dir));
    first.member.control_host = String::from("control.example");
    let networks = [(&first, false), (&second, true)];
    assert_eq!(
        view(&networks, None).exit_held(false),
        Some("control.example")
    );
    assert!(view(&networks, Some(second.member.id))
        .exit_held(true)
        .is_none());
    assert!(view(&[(&first, true)], None).exit_held(true).is_none());

    // The file of another network says nothing about this one.
    assert_eq!(claims::load(&dir, second.member.id, ""), None);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn only_the_chosen_network_carries_the_other_traffic() {
    let (first, second) = (fixture(1, "a.example", None), fixture(2, "b.example", None));
    let networks = [(&first, true), (&second, true)];
    assert_eq!(view(&networks, None).exit, 0);
    assert_eq!(view(&networks, Some(second.member.id)).exit, 1);
    // One that was left hands its place to no other.
    let gone = view(&networks, Some(NetworkId::from_bytes([9; 16])));
    assert!(gone.node(gone.exit).is_none() && !gone.exit_offered());
}

#[test]
fn a_network_without_ipv6_leaves_that_of_the_others() {
    let mut first = fixture(1, "alpha-fox", None);
    let second = fixture(2, "beta-owl", None);
    let networks = |first: &Fixture| {
        view(&[(first, true), (&second, true)], None)
            .ipv6()
            .map(|(network, _, _)| network)
            .collect::<Vec<_>>()
    };
    assert_eq!(networks(&first), [first.member.id, second.member.id]);
    first.member.without_ipv6 = true;
    assert_eq!(networks(&first), [second.member.id]);
}

#[test]
fn names_and_routes_of_a_network_that_is_away_stay_on_the_device() {
    use crate::dns::{Records, Responder, TYPE_A};

    let cidr = |text: &str| -> Ipv4Cidr { text.parse().unwrap() };
    let mut first = fixture(1, "home.example", None);
    first.member.control_host = "control.wide.example".to_owned();
    first.member.saved = Some(Arc::new(Claims {
        control_host: "control.wide.example".to_owned(),
        suffix: "home.example".to_owned(),
        held_suffix: true,
        names: vec![
            "db.corp.example".to_owned(),
            "*.apps.example".to_owned(),
            "*.wide.example".to_owned(),
        ],
        nodes: vec!["db".to_owned()],
        routes: vec![cidr("10.9.0.0/16")],
        exit: false,
        served: Default::default(),
        overlay_v6: Some([0xfd, 1, 2, 3, 4, 5]),
        servers: Vec::new(),
    }));
    let second = fixture(2, "office.example", None);
    let view = view(&[(&first, false), (&second, true)], None);

    let route = Target {
        cidr: cidr("10.9.0.0/16"),
        network: 0,
    };
    assert!(view.targets().contains(&route));
    assert!(view.is_away(0) && !view.is_away(1));

    let block = crate::dns::block_fixture().0;
    let records = Records::join(Vec::new(), view.ownership()).with_away(view.away_names());
    let domains = records.domains().route;
    for domain in ["home.example", "db.corp.example", "apps.example"] {
        assert!(domains.iter().any(|it| it == domain), "{domain}");
    }
    // The way back to its own control plane stays open.
    assert!(!domains.iter().any(|it| it == "wide.example"));

    let mut responder = Responder::for_block(block, 8, 1000);
    responder.set_records(records);
    let code_and_count = |name: &str| {
        let answer = responder.answer(&crate::dns::tests::query(1, name, TYPE_A), 0);
        let answer = answer.unwrap();
        (answer[3] & 15, answer[7])
    };
    for name in [
        "home.example",
        "nas.home.example",
        "db.corp.example",
        "x.apps.example",
    ] {
        // Any error code would send a resolver to the next server.
        assert_eq!(code_and_count(name), (0, 0), "{name}");
    }
    // A wildcard does not have the name it is under.
    for name in [
        "corp.example",
        "apps.example",
        "control.wide.example",
        "example.com",
    ] {
        assert_eq!(code_and_count(name), (5, 0), "{name}");
    }
    for name in ["nas.home.example", "db.corp.example", "x.apps.example"] {
        assert!(responder.owns(name), "{name}");
    }
}

/// Whoever looks at the networks without the device must not change what the
/// device goes by: its tables still have the addresses of the old owner.
#[tokio::test]
async fn a_new_decision_is_in_force_only_when_it_is_put_there() {
    let network = fixture(1, "alpha-fox", None);
    let id = network.member.id;
    let networks = Networks::new(vec![network.member], None);
    assert_eq!(networks.view().first(), Some(id));
    networks.remove(id);
    assert_eq!(networks.current().first(), None);
    let next = networks.refresh();
    assert_eq!(networks.view().first(), Some(id));
    networks.put_in_force(&next);
    assert_eq!(networks.view().first(), None);
}

/// Its short names exist without an address, so nobody else is asked for them.
#[test]
fn short_names_of_a_first_network_that_is_away_are_not_asked_elsewhere() {
    use crate::dns::{Records, Responder, TYPE_A};

    let mut first = fixture(1, "home.example", None);
    let had = view(&[(&first, true)], None).entries[0].claims();
    assert!(had
        .nodes
        .contains(&first.map.peers[0].name.as_str().to_owned()));
    first.member.saved = Some(Arc::new(Claims {
        held_suffix: true,
        nodes: vec!["db".to_owned(), "localhost".to_owned()],
        names: vec![
            "api.home.example".to_owned(),
            "wiki.corp.example".to_owned(),
        ],
        ..had
    }));
    let second = fixture(2, "office.example", None);
    let away = view(&[(&first, false), (&second, true)], None);
    assert_eq!(away.away_short_names(), ["db", "api"]);
    assert_eq!(away.away_ipv6().len(), 1);
    let here = view(&[(&first, true), (&second, true)], None);
    assert!(here.away_short_names().is_empty() && here.away_ipv6().is_empty());
    // Only the first network has short names.
    let later = view(&[(&second, true), (&first, false)], None);
    assert!(later.away_short_names().is_empty());

    let records = Records::join(Vec::new(), away.ownership())
        .with_away(away.away_names())
        .with_away_short(&away.away_short_names());
    let mut responder = Responder::for_block(crate::dns::block_fixture().0, 8, 1000);
    responder.set_records(records);
    let code = |name: &str| {
        let answer = responder.answer(&crate::dns::tests::query(1, name, TYPE_A), 0);
        answer.unwrap()[3] & 0x0f
    };
    assert_eq!((code("db"), code("api")), (0, 0));
    assert!(responder.owns("db") && !responder.owns("nas"));
    // Another machine of the local network is still found.
    assert_eq!(code("nas"), 5);
}

/// The switch alone carries nothing: a network that offers no exit node must
/// not leave the public addresses of the others without a way.
#[test]
fn an_exit_node_that_is_not_offered_takes_no_routes() {
    let mut second = fixture(2, "office.example", None);
    let route = |name: &str, target: &str| RouteOut {
        name: name.to_owned(),
        via: second.map.peers[0].key,
        targets: vec![latchet_proto::routes::RouteTarget::parse(target).unwrap()],
        ports: latchet_proto::policy::AllowList::canonicalise(Vec::new()),
        standby: Vec::new(),
    };
    let (public, exit) = (route("shop", "203.0.113.0/24"), route("exit", "0.0.0.0/0"));
    second.map.self_node.routes_out = Some(vec![public]);
    let mut first = fixture(1, "home.example", None);
    let count = |first: &Fixture, exit_on| {
        let networks = [(first, true), (&second, true)];
        let entries = networks
            .iter()
            .map(|(network, _)| Entry {
                member: network.member.clone(),
                held_suffix: false,
                map: Some(Arc::new(network.map.clone())),
            })
            .collect();
        View::new(entries, None, exit_on).targets().len()
    };
    let targets = |first: &Fixture| count(first, ExitUse::Offered);
    assert_eq!(targets(&first), 1);
    // Where everything enters the interface all the same, they stay out.
    assert_eq!(count(&first, ExitUse::Always), 0);
    first.map.self_node.routes_out = Some(vec![exit]);
    assert_eq!(targets(&first), 0);
}
