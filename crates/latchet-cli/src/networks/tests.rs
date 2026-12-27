use super::*;
use latchet_proto::routes::RouteTarget;

/// A network without a node: away until it is given a map.
struct Fixture {
    member: Member,
    map: Netmap,
}

fn fixture(byte: u8, suffix: &str, dir: Option<&Path>) -> Fixture {
    let mut map = latchet_tun::dns::block_fixture().2;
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
    View::new(entries, exit)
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

/// Before the server of a network answers, its names are not looked up in
/// public.
#[test]
fn the_names_of_a_network_that_is_away_stay_private() {
    use crate::daemon::local_proxy::{private_network, PrivateNames};
    let mut first = fixture(1, "alpha-fox", None);
    let second = fixture(2, "beta-owl", None);
    first.member.saved = Some(Arc::new(Claims {
        suffix: String::from("alpha-fox"),
        held_suffix: true,
        names: vec![
            String::from("wiki.corp.example"),
            String::from("*.lab.example"),
        ],
        routes: vec![Ipv4Cidr::parse("10.9.0.0/16").unwrap()],
        ..Claims::default()
    }));
    let away = view(&[(&first, false), (&second, true)], None);
    for host in [
        "db.alpha-fox",
        "wiki.corp.example",
        "a.lab.example",
        "10.9.1.2",
    ] {
        assert_eq!(private_network(&away, host), Some(0), "{host}");
    }
    assert_eq!(private_network(&away, "www.example.net"), None);
    let names = PrivateNames::from_view(&away);
    assert!(names.suffixes.contains(&String::from("alpha-fox")));
    assert!(names.exact.contains(&String::from("wiki.corp.example")));
    assert!(names.wildcards.contains(&String::from("lab.example")));
    assert!(names.cidrs.contains(&String::from("10.9.0.0/16")));
}

#[test]
fn a_route_is_judged_again_when_a_control_server_is_found() {
    let mut first = fixture(1, "a.example", None);
    first.member.control_host = String::from("control.test");
    let mut second = fixture(2, "b.example", None);
    let route = &mut second.map.self_node.routes_out.as_mut().unwrap()[0];
    route.targets = vec![RouteTarget::parse("203.0.113.0/24").unwrap()];
    let both = view(&[(&first, true), (&second, true)], None);
    let guard = crate::tun_guard::TunGuard::bare_for_test();
    let unknown = guard.target_inputs(&both);
    let server = [203, 0, 113, 9].into();
    guard.find_control(&[("control.test", server)]);
    let known = guard.target_inputs(&both);
    assert_ne!(known, unknown);
    // The later network's route has to leave out the server of the first.
    assert_eq!(known.1[1].1, [server]);
}
