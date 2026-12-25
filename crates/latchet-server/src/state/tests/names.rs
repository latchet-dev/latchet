// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
use super::*;

use latchet_proto::names::{node_ip6, NameTarget};

/// Three nodes where only 1 and 2 may talk, so 3 sees nobody.
fn split_server(name: &str) -> (PathBuf, Arc<Server>, String) {
    let (directory, report) = initialized(name);
    let secret = secret_from_token(&report.token);
    let server = Server::open(&directory).expect("open");
    register_fixture_batch(
        &server,
        (1..=3u32).map(|index| Registration {
            key: node_key(index),
            params: registration(
                Some(&format!("node-{index:05}")),
                Some(secret.as_str()),
                "host",
            ),
        }),
    );
    apply_test_policy(
        &server,
        r#"{"rules":[{"src":["node:node-00001"],"dst":["node:node-00002"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#,
    );
    (directory, server, secret.as_str().to_owned())
}

fn names_of(server: &Server, index: u32) -> Vec<(String, Vec<NodeId>)> {
    server
        .netmap_for(node_key(index))
        .expect("map")
        .names
        .map(std::sync::Arc::unwrap_or_clone)
        .unwrap_or_default()
        .into_iter()
        .map(|entry| {
            (
                entry.name,
                entry.targets.iter().map(NameTarget::node).collect(),
            )
        })
        .collect()
}

fn id(index: u32) -> NodeId {
    NodeId::from_bytes(node_key(index))
}

fn node(name: &str) -> NodeName {
    NodeName::parse(name).expect("node name")
}

#[test]
fn a_name_reaches_only_the_nodes_that_can_see_a_target() {
    let (directory, server, _) = split_server("names-visible");
    server
        .name_add("api.example.com", &[node("node-00002")], &[])
        .expect("add");
    assert_eq!(
        names_of(&server, 1),
        vec![("api.example.com".to_owned(), vec![id(2)])]
    );
    // The target sees the node that may reach it, and itself behind the name.
    assert_eq!(
        names_of(&server, 2),
        vec![("api.example.com".to_owned(), vec![id(2)])]
    );
    // A node that sees nobody never learns the name exists.
    assert!(names_of(&server, 3).is_empty());
    assert!(server.netmap_for(node_key(3)).expect("map").names.is_none());
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn a_tag_expands_to_the_visible_nodes_only() {
    let (directory, server, _) = split_server("names-tag");
    {
        let mut guard = server.lock();
        guard.nodes[1].tags = vec![tag("ci")];
        guard.nodes[2].tags = vec![tag("ci")];
        guard.selector_generation += 1;
    }
    server
        .name_add("runner.example.com", &[], &[tag("ci")])
        .expect("add");
    // Node 3 carries the tag too, but node 1 cannot see it.
    assert_eq!(
        names_of(&server, 1),
        vec![("runner.example.com".to_owned(), vec![id(2)])]
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn the_ipv6_address_in_the_map_is_the_derived_one() {
    let (directory, server, _) = split_server("names-ip6");
    let map = server.netmap_for(node_key(1)).expect("map");
    let network = map.network.id;
    assert_eq!(map.self_node.ip6, node_ip6(&network, &id(1)));
    assert_eq!(map.peers.len(), 1);
    assert_eq!(map.peers[0].ip6, node_ip6(&network, &id(2)));
    // A server that attached the address of another key would be rejected.
    let mut forged = map.clone();
    std::sync::Arc::make_mut(&mut forged.peers[0]).ip6 = node_ip6(&network, &id(3));
    assert_eq!(
        forged.validate(),
        Err(latchet_proto::netmap::NetmapError::Ip6)
    );
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn name_rules_are_enforced_on_the_admin_side() {
    let (directory, server, _) = split_server("names-rules");
    let add = |name: &str| server.name_add(name, &[node("node-00002")], &[]);
    add("api.example.com").expect("first add");
    assert!(add("api.example.com").is_err(), "no duplicates");
    assert!(add("db").is_err(), "one label");
    assert!(add("*.com").is_err(), "too broad");
    assert!(add("latchet.internal").is_err(), "the suffix itself");
    assert!(add("*.latchet.internal").is_err(), "the whole suffix");
    assert!(
        add("node-00001.latchet.internal").is_err(),
        "a node already has the name"
    );
    assert!(server
        .name_add("x.example.com", &[node("nobody")], &[])
        .is_err());
    assert!(server.name_add("x.example.com", &[], &[]).is_err());
    let warnings = add("example.org").expect("two labels");
    assert_eq!(warnings.len(), 1, "a two label name warns");
    assert!(server.name_remove("api.example.com").is_ok());
    assert!(server.name_remove("api.example.com").is_err());
    let nodes: Vec<NodeName> = (0..9).map(|n| node(&format!("n{n}"))).collect();
    assert!(server.name_add("many.example.com", &nodes, &[]).is_err());
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn a_service_name_keeps_its_first_label_from_a_new_node() {
    let (directory, server, secret) = split_server("names-service");
    server
        .name_add("postgres.latchet.internal", &[node("node-00002")], &[])
        .expect("add");
    let joined = server
        .register(
            node_key(9),
            registration(Some("postgres"), Some(&secret), "host"),
            "127.0.0.1:1000".parse().expect("address"),
        )
        .expect("register");
    assert_eq!(joined.name.as_str(), "postgres-2");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn the_suffix_is_a_network_setting_with_two_labels_or_one_that_no_domain_can_be() {
    let (directory, server, _) = split_server("names-suffix");
    assert!(server.set_suffix("internal").is_err());
    server
        .set_suffix("acme-net")
        .expect("a single label with a hyphen");
    server.set_suffix("int.example.com").expect("set");
    let map = server.netmap_for(node_key(1)).expect("map");
    assert_eq!(map.network.suffix, "int.example.com");
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn names_survive_a_restart() {
    let (directory, server, _) = split_server("names-persist");
    server
        .name_add("api.example.com", &[node("node-00002")], &[])
        .expect("add");
    server.flush().expect("flush");
    drop(server);
    let server = Server::open(&directory).expect("reopen");
    assert_eq!(server.name_list().len(), 1);
    let _ = fs::remove_dir_all(&directory);
}
