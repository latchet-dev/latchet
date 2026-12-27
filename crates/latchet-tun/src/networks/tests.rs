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
    View::new(entries, exit, false)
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
        ..both.entries[0].claims()
    };
    claims::save(&dir, first.member.id, &had).unwrap();

    let first = fixture(1, "home.example", Some(&dir));
    assert_eq!(first.member.saved.as_deref(), Some(&had));
    let away = view(&[(&first, false), (&second, true)], None);
    assert_eq!(away.ownership().network_of_name(name), Some(0));
    assert_eq!(away.held_suffix(first.member.id), Some("home.example"));

    // The exit node it offered is remembered too.
    assert!(away.exit_held().is_none() && !both.exit_offered());
    let offered = Claims { exit: true, ..had };
    claims::save(&dir, first.member.id, &offered).unwrap();
    let mut first = fixture(1, "home.example", Some(&dir));
    first.member.control_host = String::from("control.example");
    let networks = [(&first, false), (&second, true)];
    assert_eq!(view(&networks, None).exit_held(), Some("control.example"));
    assert!(view(&networks, Some(second.member.id))
        .exit_held()
        .is_none());
    assert!(view(&[(&first, true)], None).exit_held().is_none());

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
        routes: vec![cidr("10.9.0.0/16")],
        exit: false,
        overlay_v6: None,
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
    for name in ["nas.home.example", "db.corp.example", "x.apps.example"] {
        // Any error code would send a resolver to the next server.
        assert_eq!(code_and_count(name), (0, 0), "{name}");
    }
    for name in ["corp.example", "control.wide.example", "example.com"] {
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
