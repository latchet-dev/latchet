use super::*;
use latchet_proto::identity::NodeId;

fn directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "latchet-node-state-{name}-{}-{}",
        std::process::id(),
        crate::server_key::unix_now()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("temp directory");
    directory
}

fn key(byte: u8) -> NodeId {
    NodeId::from_slice(&[byte; 32]).expect("node id")
}

fn sample_state() -> NodeState {
    NodeState {
        version: STATE_VERSION,
        node_id: key(1),
        name: NodeName::parse("laptop").expect("name"),
        control: "control.example:7000".to_owned(),
        control_fallbacks: vec!["198.51.100.7:7000".to_owned()],
        control_primary: Some("198.51.100.7:7000".to_owned()),
        control_reached: None,
        control_address: None,
        server_key: key(2),
        former_server_keys: vec![key(4)],
        network: Network {
            id: latchet_proto::identity::NetworkId::from_bytes([3; 16]),
            suffix: "latchet.internal".to_owned(),
        },
        lock_required: true,
    }
}

/// Every member name of a JSON document, nested ones as `parent.child`.
fn member_names(prefix: &str, value: &serde_json::Value, names: &mut Vec<String>) {
    if let serde_json::Value::Object(members) = value {
        for (name, inner) in members {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            member_names(&path, inner, names);
            names.push(path);
        }
    }
}

/// The layout of `state.json` for each format version. A change to
/// [`NodeState`] fails this test until the layout is recorded here, so it is
/// never a surprise. A new member must be optional and read in place; only
/// a change that cannot be read that way raises [`STATE_VERSION`].
const STATE_LAYOUTS: &[(u32, &str)] = &[(
    1,
    "control control_fallbacks control_primary former_server_keys lock_required name network network.id network.suffix node_id server_key version",
)];

#[test]
fn a_changed_state_layout_needs_a_new_state_version() {
    let document = serde_json::to_value(sample_state()).expect("encode");
    let mut names = Vec::new();
    member_names("", &document, &mut names);
    names.sort_unstable();
    let layout = names.join(" ");
    let recorded = STATE_LAYOUTS
        .iter()
        .find(|(version, _)| *version == STATE_VERSION)
        .unwrap_or_else(|| {
            panic!("STATE_VERSION {STATE_VERSION} has no recorded layout; add `({STATE_VERSION}, \"{layout}\")` to STATE_LAYOUTS")
        });
    assert_eq!(
        recorded.1, layout,
        "the layout of state.json changed: record the new layout in STATE_LAYOUTS (and raise STATE_VERSION only if an old file cannot be read in place)"
    );
}

#[test]
fn a_state_file_from_a_newer_release_with_more_members_still_loads() {
    let path = directory("newer-state");
    let location = StateLocation::directory(&path);
    save(&location, &sample_state()).expect("save");
    let mut newer: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
    newer["added_later"] = serde_json::json!({"anything": [1, 2]});
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&newer).expect("encode"),
    )
    .expect("write");
    assert_eq!(load(&location).expect("load"), Some(sample_state()));
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_state_file_from_0_1_1_loads_and_drops_the_address() {
    let path = directory("from-0-1-1");
    let location = StateLocation::directory(&path);
    save(&location, &sample_state()).expect("save");
    let mut old: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
    old["ip"] = "100.64.0.2".into();
    old["network"]["range"] = "100.64.0.0/10".into();
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&old).expect("encode"),
    )
    .expect("write");
    let loaded = load(&location).expect("load").expect("state");
    assert_eq!(loaded, sample_state());
    save(&location, &loaded).expect("save again");
    let text = fs::read_to_string(path.join(STATE_FILE)).expect("read");
    assert!(!text.contains("\"ip\""), "{text}");
    assert!(!text.contains("range"), "{text}");
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_state_file_without_a_range_loads() {
    let path = directory("no-range");
    let location = StateLocation::directory(&path);
    save(&location, &sample_state()).expect("save");
    let old: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
    assert!(old["network"].get("range").is_none());
    assert_eq!(load(&location).expect("load"), Some(sample_state()));
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_state_file_with_only_one_control_endpoint_still_loads() {
    let path = directory("single-control");
    let location = StateLocation::directory(&path);
    save(&location, &sample_state()).expect("save");
    let mut old: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
    old.as_object_mut()
        .expect("object")
        .remove("control_fallbacks");
    old.as_object_mut()
        .expect("object")
        .remove("control_primary");
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&old).expect("encode"),
    )
    .expect("write");
    let loaded = load(&location).expect("load").expect("state");
    assert!(loaded.control_fallbacks.is_empty());
    assert!(loaded.control_primary.is_none());
    let endpoints = loaded.endpoints().expect("endpoints");
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].to_string(), "control.example:7000");
    assert_eq!(
        loaded.primary_endpoint().expect("primary").to_string(),
        "control.example:7000"
    );
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn the_endpoint_list_keeps_its_order_and_its_bound() {
    let state = sample_state();
    let all = state.endpoints().expect("endpoints");
    assert_eq!(
        all.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["control.example:7000", "198.51.100.7:7000"]
    );
    let mut too_many = state.clone();
    too_many.control_fallbacks = vec!["198.51.100.7:7000".to_owned(); MAX_JOIN_TOKEN_ENDPOINTS + 1];
    assert_eq!(
        too_many.endpoints().unwrap_err().code,
        ErrorCode::StateCorrupt
    );
    let mut bad = state;
    bad.control_fallbacks = vec!["not an endpoint".to_owned()];
    assert_eq!(bad.endpoints().unwrap_err().code, ErrorCode::StateCorrupt);
}

#[test]
fn a_state_file_from_another_release_is_not_reported_as_damaged() {
    let path = directory("old-state");
    let location = StateLocation::directory(&path);
    save(&location, &sample_state()).expect("save");
    assert!(load(&location).expect("load").is_some());

    // A format older than the first one this release reads.
    let mut old: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
    old["version"] = 0.into();
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&old).expect("encode"),
    )
    .expect("write");
    let error = load(&location).expect_err("an older file");
    assert_eq!(error.code, ErrorCode::StateOld);
    assert!(
        error.message.contains("written by an older Latchet"),
        "{}",
        error.message
    );
    assert!(
        !error.message.contains("missing field"),
        "{}",
        error.message
    );

    old["version"] = 99.into();
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&old).expect("encode"),
    )
    .expect("write");
    let error = load(&location).expect_err("a newer file");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
    assert!(error.message.contains("unsupported schema version 99"));

    // Real damage stays damage: broken JSON, a wrong member type under the
    // current version, a file with no version at all.
    fs::write(path.join(STATE_FILE), b"{ not json").expect("write");
    assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
    old["version"] = STATE_VERSION.into();
    old["name"] = 7.into();
    fs::write(
        path.join(STATE_FILE),
        serde_json::to_vec(&old).expect("encode"),
    )
    .expect("write");
    assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
    fs::write(path.join(STATE_FILE), b"{\"name\":\"x\"}").expect("write");
    assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn the_node_preferences_default_off_round_trip_and_reject_damage() {
    let path = directory("preferences");
    let location = StateLocation::directory(&path);
    assert_eq!(
        load_preferences(&location).expect("missing file"),
        NodePreferences::default()
    );
    save_preferences(
        &location,
        &NodePreferences {
            router: true,
            ..NodePreferences::default()
        },
    )
    .expect("save");
    assert!(load_preferences(&location).expect("load").router);
    let every = NodePreferences {
        router: true,
        tun: true,
        gateway: true,
        local_proxy: Some("127.0.0.1:7378".parse().expect("addr")),
        local_block: Some("198.19.0.0".parse().expect("block")),
        local_addr_seed: Some([0xab; 16]),
        relay: Some(false),
        exit_node: true,
        exit_node_peer: None,
        cross_org: true,
    };
    save_preferences(&location, &every).expect("save every setting");
    assert_eq!(load_preferences(&location).expect("load every"), every);
    assert!(!load_preferences(&location)
        .expect("load every")
        .relay_enabled());
    // A new registration of the same key keeps the choice; logging out forgets it.
    clear_registration(&location).expect("logout");
    assert!(!load_preferences(&location).expect("after logout").router);
    assert!(load_preferences(&location)
        .expect("after logout")
        .relay_enabled());
    // A member this release does not know came from a newer one: a rollback
    // still reads the file and ignores it.
    fs::write(path.join(NODE_CONFIG_FILE), b"{\"router\":true,\"x\":1}").expect("write");
    assert!(load_preferences(&location).expect("newer file").router);
    fs::write(path.join(NODE_CONFIG_FILE), b"{\"router\":\"yes\"}").expect("write");
    assert_eq!(
        load_preferences(&location).unwrap_err().code,
        ErrorCode::StateCorrupt
    );
    fs::write(path.join(NODE_CONFIG_FILE), vec![b' '; 1024]).expect("write");
    assert_eq!(
        load_preferences(&location).unwrap_err().code,
        ErrorCode::StateCorrupt
    );
    // Memory-only nodes keep nothing.
    let memory = StateLocation::memory();
    save_preferences(
        &memory,
        &NodePreferences {
            router: true,
            ..NodePreferences::default()
        },
    )
    .expect("memory save");
    assert!(!load_preferences(&memory).expect("memory load").router);
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn exit_node_preference_keeps_boolean_format_for_downgrade_compatibility() {
    let auto: NodePreferences = serde_json::from_str(r#"{"exit_node":true}"#).expect("legacy true");
    assert_eq!(auto.exit_node_preference(), ExitNodePreference::Auto);
    assert!(auto.exit_node);
    assert_eq!(auto.exit_node_peer, None);
    let auto_json: serde_json::Value = serde_json::to_value(auto).expect("encode auto as json");
    assert_eq!(auto_json["exit_node"], serde_json::json!(true));
    assert!(auto_json.get("exit_node_peer").is_none());

    let off: NodePreferences =
        serde_json::from_str(r#"{"exit_node":false}"#).expect("legacy false");
    assert_eq!(off.exit_node_preference(), ExitNodePreference::Off);
    let encoded_off = serde_json::to_string(&off).expect("encode off");
    assert!(!encoded_off.contains("exit_node"), "{encoded_off}");

    let key = NodeId::from_bytes([0x42; 32]);
    let mut pinned = NodePreferences::default();
    pinned.set_exit_node_preference(ExitNodePreference::Pinned(key));
    assert!(pinned.exit_node);
    assert_eq!(pinned.exit_node_peer, Some(key));
    assert_eq!(
        pinned.exit_node_preference(),
        ExitNodePreference::Pinned(key)
    );

    let encoded = serde_json::to_string(&pinned).expect("encode pinned");
    let parsed_val: serde_json::Value = serde_json::from_str(&encoded).expect("json value");
    // Older daemons expect `exit_node` to be a boolean and ignore `exit_node_peer`.
    assert_eq!(parsed_val["exit_node"], serde_json::json!(true));
    assert_eq!(
        parsed_val["exit_node_peer"],
        serde_json::json!(key.to_hex())
    );
    let decoded: NodePreferences = serde_json::from_str(&encoded).expect("decode pinned");
    assert_eq!(decoded, pinned);

    // Turning exit_node off clears exit_node_peer, and a file with
    // exit_node=false + stale exit_node_peer is still treated as Off.
    let stale_off: NodePreferences = serde_json::from_str(&format!(
        r#"{{"exit_node":false,"exit_node_peer":"{}"}}"#,
        key.to_hex()
    ))
    .expect("stale off");
    assert_eq!(stale_off.exit_node_preference(), ExitNodePreference::Off);

    pinned.set_exit_node_preference(ExitNodePreference::Off);
    assert!(!pinned.exit_node);
    assert_eq!(pinned.exit_node_peer, None);

    assert!(serde_json::from_str::<NodePreferences>(
        r#"{"exit_node":true,"exit_node_peer":"bad"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<NodePreferences>(r#"{"exit_node":"auto"}"#).is_err());
}

#[test]
fn preferences_keep_the_block_and_seed_and_old_files_still_load() {
    let path = directory("block-seed");
    let location = StateLocation::directory(&path);
    let seed: [u8; 16] = std::array::from_fn(|index| index as u8 * 17);
    let chosen = NodePreferences {
        local_block: Some("10.213.0.0".parse().expect("block")),
        local_addr_seed: Some(seed),
        ..NodePreferences::default()
    };
    save_preferences(&location, &chosen).expect("save");
    assert_eq!(load_preferences(&location).expect("load"), chosen);
    // The file spells the block in dotted form and the seed as 32 hex digits.
    let text = fs::read_to_string(path.join(NODE_CONFIG_FILE)).expect("read");
    assert!(text.contains("\"local_block\":\"10.213.0.0\""), "{text}");
    assert!(
        text.contains("\"local_addr_seed\":\"00112233445566778899aabbccddeeff\""),
        "{text}"
    );
    // Unset fields are not written.
    save_preferences(&location, &NodePreferences::default()).expect("save default");
    let text = fs::read_to_string(path.join(NODE_CONFIG_FILE)).expect("read");
    assert!(!text.contains("local_"), "{text}");
    // A file from before these fields reads with both empty.
    fs::write(
        path.join(NODE_CONFIG_FILE),
        b"{\"router\":true,\"tun\":true,\"local_proxy\":\"127.0.0.1:7378\"}",
    )
    .expect("write");
    let old = load_preferences(&location).expect("old file");
    assert!(old.router && old.tun);
    assert_eq!((old.local_block, old.local_addr_seed), (None, None));
    // A seed of the wrong length or alphabet is damage, not a short seed.
    for bad in ["\"00ff\"", "\"zz112233445566778899aabbccddeeff\""] {
        fs::write(
            path.join(NODE_CONFIG_FILE),
            format!("{{\"local_addr_seed\":{bad}}}"),
        )
        .expect("write");
        assert_eq!(
            load_preferences(&location).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
    }
    // A local proxy on an address other machines reach is refused.
    fs::write(
        path.join(NODE_CONFIG_FILE),
        b"{\"local_proxy\":\"0.0.0.0:7378\"}",
    )
    .expect("write");
    assert_eq!(
        load_preferences(&location).unwrap_err().code,
        ErrorCode::StateCorrupt
    );
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn the_announced_next_key_round_trips() {
    let path = directory("next-key");
    let location = StateLocation::directory(&path);
    assert_eq!(load_server_key_next(&location).expect("load"), None);
    let record = ServerKeyNextRecord {
        key: key(9),
        at: 1_760_003_600,
    };
    save_server_key_next(&location, &record).expect("save");
    assert_eq!(load_server_key_next(&location).expect("load"), Some(record));
    // The file is owner only, like the other state material.
    if let Some(mode) = sys::file_mode(&path.join(SERVER_KEY_NEXT_FILE)).expect("permissions") {
        assert_eq!(mode, 0o600);
    }
    clear_server_key_next(&location).expect("clear");
    assert_eq!(load_server_key_next(&location).expect("load"), None);
    // Clearing twice is not an error.
    clear_server_key_next(&location).expect("clear again");
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn another_networks_announced_key_is_not_trusted() {
    let path = directory("next-key-moved");
    let location = StateLocation::directory(&path);
    let record = ServerKeyNextRecord {
        key: key(9),
        at: 1_760_003_600,
    };
    let load = |registered_with, pinned| {
        server_key_next_for(&location, registered_with, pinned).expect("load")
    };
    save_server_key_next(&location, &record).expect("save");
    assert_eq!(load(Some(key(1)), key(1)), Some(record));
    assert_eq!(load(Some(key(1)), key(2)), None);
    // Forgotten for good: the next start pins the new network's key.
    assert_eq!(load(Some(key(2)), key(2)), None);
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_damaged_announced_key_is_reported() {
    let path = directory("next-key-damaged");
    let location = StateLocation::directory(&path);
    fs::write(path.join(SERVER_KEY_NEXT_FILE), b"not json").expect("write");
    let error = load_server_key_next(&location).expect_err("damaged file");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
    // A zero switch time is not an announcement either.
    fs::write(
        path.join(SERVER_KEY_NEXT_FILE),
        format!(r#"{{"key":"{}","at":0}}"#, key(1).to_hex()),
    )
    .expect("write");
    assert_eq!(
        load_server_key_next(&location)
            .expect_err("zero switch time")
            .code,
        ErrorCode::StateCorrupt
    );
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_memory_only_node_keeps_the_announcement_in_memory() {
    let location = StateLocation::Memory;
    let record = ServerKeyNextRecord {
        key: key(3),
        at: 1_760_003_600,
    };
    save_server_key_next(&location, &record).expect("save is a no-op");
    assert_eq!(load_server_key_next(&location).expect("load"), None);
    clear_server_key_next(&location).expect("clear is a no-op");
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
#[test]
fn the_local_address_seed_is_random_and_kept() {
    let path = directory("local-seed");
    let location = StateLocation::directory(&path);
    let block: Ipv4Addr = "100.127.0.0".parse().expect("block");
    let first = keep_local_block(&location, block).expect("seed");
    assert!(first.not_kept.is_none());
    assert_ne!(first.seed, [0; 16]);
    let saved = load_preferences(&location).expect("preferences");
    assert_eq!(saved.local_block, Some(block));
    assert_eq!(saved.local_addr_seed, Some(first.seed));
    // Another block keeps the seed; only the block changes.
    let other: Ipv4Addr = "198.19.0.0".parse().expect("block");
    let second = keep_local_block(&location, other).expect("seed");
    assert_eq!(second.seed, first.seed);
    assert_eq!(
        load_preferences(&location)
            .expect("preferences")
            .local_block,
        Some(other)
    );
    // Two directories get two seeds.
    let elsewhere = directory("local-seed-other");
    let third = keep_local_block(&StateLocation::directory(&elsewhere), block).expect("seed");
    assert_ne!(third.seed, first.seed);
    let _ = fs::remove_dir_all(&path);
    let _ = fs::remove_dir_all(&elsewhere);
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
#[test]
fn reading_the_seed_writes_nothing_until_the_block_is_kept() {
    let path = directory("local-seed-read");
    let location = StateLocation::directory(&path);
    let block: Ipv4Addr = "198.19.0.0".parse().expect("block");
    let read = local_addr_seed(&location).expect("seed");
    assert!(read.not_kept.is_none());
    assert!(!path.join(NODE_CONFIG_FILE).exists());
    assert!(save_local_block(&location, block, read.seed).is_none());
    let saved = load_preferences(&location).expect("preferences");
    assert_eq!(saved.local_block, Some(block));
    assert_eq!(saved.local_addr_seed, Some(read.seed));
    assert_eq!(local_addr_seed(&location).expect("seed").seed, read.seed);
    assert!(save_local_block(&StateLocation::Memory, block, read.seed).is_none());
    let _ = fs::remove_dir_all(&path);
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
#[test]
fn a_damaged_preferences_file_is_not_written_over_for_the_seed() {
    let path = directory("local-seed-damaged");
    let location = StateLocation::directory(&path);
    fs::write(path.join(NODE_CONFIG_FILE), b"{not json").expect("write");
    let block: Ipv4Addr = "100.127.0.0".parse().expect("block");
    let result = keep_local_block(&location, block).expect("seed");
    assert!(result.not_kept.is_some());
    assert_eq!(
        fs::read(path.join(NODE_CONFIG_FILE)).expect("read"),
        b"{not json"
    );
    let memory = keep_local_block(&StateLocation::Memory, block).expect("seed");
    assert!(memory.not_kept.is_none());
    assert_ne!(memory.seed, result.seed);
    let _ = fs::remove_dir_all(&path);
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
#[test]
fn the_local_names_file_is_bounded_and_cleared_on_logout() {
    let path = directory("local-names");
    let location = StateLocation::directory(&path);
    assert_eq!(load_local_names(&location).expect("load"), None);
    save_local_names(&location, b"table").expect("save");
    assert_eq!(
        load_local_names(&location).expect("load").as_deref(),
        Some(&b"table"[..])
    );
    fs::write(
        path.join(LOCAL_NAMES_FILE),
        vec![b'x'; MAX_LOCAL_NAMES_BYTES + 1],
    )
    .expect("write");
    assert_eq!(
        load_local_names(&location).expect_err("too large").code,
        ErrorCode::StateCorrupt
    );
    assert!(save_local_names(&location, &vec![b'x'; MAX_LOCAL_NAMES_BYTES + 1]).is_err());
    clear_registration(&location).expect("clear");
    assert!(!path.join(LOCAL_NAMES_FILE).exists());
    assert_eq!(
        load_local_names(&StateLocation::Memory).expect("load"),
        None
    );
    assert!(LocalNamesWriter::start(&StateLocation::Memory).is_none());
    let _ = fs::remove_dir_all(&path);
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
#[test]
fn the_local_names_writer_leaves_the_latest_table_on_disk() {
    let path = directory("local-names-writer");
    let location = StateLocation::directory(&path);
    let writer = LocalNamesWriter::start(&location).expect("a writer");
    for round in 0..50 {
        writer.save(format!("table {round}").into_bytes());
    }
    drop(writer);
    assert_eq!(
        load_local_names(&location).expect("load").as_deref(),
        Some(&b"table 49"[..])
    );
    let _ = fs::remove_dir_all(&path);
}

#[cfg(feature = "daemon")]
#[test]
fn clear_identity_if_matches_only_removes_matching_identity_and_keeps_preferences() {
    let path = directory("clear-identity-match");
    let location = StateLocation::directory(&path);
    let identity = load_or_create_identity(&location).expect("identity");
    let node_id = NodeId::from_bytes(identity.node_key());
    let mut saved = sample_state();
    saved.node_id = node_id;
    save(&location, &saved).expect("save state");
    save_preferences(
        &location,
        &NodePreferences {
            router: true,
            ..NodePreferences::default()
        },
    )
    .expect("save prefs");

    let other = NodeId::from_bytes([0xEE; 32]);
    assert!(!clear_identity_if_matches(&location, other).expect("mismatch"));
    assert!(path.join(STATE_FILE).exists());
    assert!(path.join(NODE_KEY_FILE).exists());

    assert!(clear_identity_if_matches(&location, node_id).expect("match"));
    assert!(!path.join(STATE_FILE).exists());
    assert!(!path.join(NODE_KEY_FILE).exists());
    assert!(path.join(NODE_CONFIG_FILE).exists());
    let _ = fs::remove_dir_all(&path);
}

#[cfg(feature = "daemon")]
#[test]
fn only_the_same_network_gets_what_the_former_one_left() {
    let path = directory("former-network");
    let location = StateLocation::directory(&path);
    let ports = path.join(latchet_proto::naming::PUBLISHED_FILE);
    let former = path.join(latchet_proto::naming::FORMER_FILE);
    let machine = NodePreferences {
        tun: true,
        relay: Some(false),
        ..NodePreferences::default()
    };
    let given = NodePreferences {
        router: true,
        gateway: true,
        exit_node: true,
        ..machine
    };
    let next_key = NodeId::from_bytes([0xA1; 32]);
    // Joins with a new node key, after the server removed the old one.
    let join = |change: &dyn Fn(&mut NodeState)| {
        let identity = load_or_create_identity(&location).unwrap();
        let mut state = sample_state();
        state.node_id = NodeId::from_bytes(identity.node_key());
        change(&mut state);
        save(&location, &state).unwrap();
        state.node_id
    };
    let removed = |node| {
        save_preferences(&location, &given).unwrap();
        fs::write(&ports, "x").unwrap();
        assert!(!settle_former_network(&location).unwrap());
        let record = ServerKeyNextRecord {
            key: next_key,
            at: 1,
        };
        save_server_key_next(&location, &record).unwrap();
        assert!(clear_identity_if_matches(&location, node).unwrap());
        assert!(!settle_former_network(&location).unwrap(), "in none yet");
    };
    let preferences = || load_preferences(&location).unwrap();

    removed(join(&|_| {}));
    note_chosen(&location, "router").unwrap();
    let node = join(&|state| state.server_key = next_key);
    assert!(!settle_former_network(&location).unwrap(), "the same one");
    assert!(preferences() == given && ports.exists() && !former.exists());

    // What was chosen for that one is not chosen for the next.
    removed(node);
    let node = join(&|state| state.network.id = NetworkId::from_bytes([9; 16]));
    assert!(settle_former_network(&location).unwrap());
    assert!(preferences() == machine && !ports.exists() && !former.exists());

    removed(node);
    note_chosen(&location, "router").unwrap();
    // Another server that says it is the same network.
    let node = join(&|state| {
        state.network.id = NetworkId::from_bytes([9; 16]);
        state.server_key = NodeId::from_bytes([0xA2; 32]);
    });
    assert!(settle_former_network(&location).unwrap());
    let router = NodePreferences {
        router: true,
        ..machine
    };
    assert!(preferences() == router && !ports.exists());

    // A file that cannot be read gives nothing away.
    removed(node);
    fs::write(&former, "{").unwrap();
    join(&|_| {});
    assert!(settle_former_network(&location).unwrap());
    assert_eq!(preferences(), machine);
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn a_logout_keeps_the_machine_settings_while_other_networks_are_left() {
    let path = directory("logout-one-of-several");
    let location = StateLocation::directory(&path);
    let machine_files = [NODE_CONFIG_FILE, LOCAL_NAMES_FILE];
    for others in [true, false] {
        fs::create_dir_all(&path).unwrap();
        for name in NETWORK_FILES.into_iter().chain([LOCAL_NAMES_FILE]) {
            fs::write(path.join(name), "x").unwrap();
        }
        let saved = NodePreferences {
            router: true,
            gateway: true,
            tun: true,
            exit_node: true,
            relay: Some(false),
            ..NodePreferences::default()
        };
        save_preferences(&location, &saved).unwrap();
        if others {
            fs::write(path.join(latchet_proto::naming::NETWORKS_FILE), "{}").unwrap();
        }
        clear_registration(&location).unwrap();
        for name in NETWORK_FILES {
            assert!(!path.join(name).exists(), "{name}");
        }
        for name in machine_files {
            assert_eq!(path.join(name).exists(), others, "{name}");
        }
        if others {
            let kept = load_preferences(&location).unwrap();
            let expected = NodePreferences {
                router: false,
                gateway: false,
                ..saved
            };
            assert_eq!(kept, expected);
        }
        fs::remove_dir_all(&path).unwrap();
    }
}

#[cfg(feature = "daemon")]
#[test]
fn sdk_process_lock_tracks_live_owner_and_ignores_stale_files() {
    let path = directory("sdk-lock");
    let location = StateLocation::directory(&path);
    assert_eq!(active_sdk_process(&path), None);
    assert!(acquire_sdk_lock(&StateLocation::Memory).is_none());

    let held = acquire_sdk_lock(&location).expect("acquire sdk.lock");
    let active = active_sdk_process(&path).expect("active SDK lock detected");
    assert_eq!(active.pid, Some(std::process::id()));

    // A second handle to the same open file stands for the copy a child
    // process inherits.
    let inherited = held.file.try_clone().expect("copy of the lock file");
    drop(held);
    assert_eq!(active_sdk_process(&path), None);
    drop(inherited);

    // Unlocked lock/pid files left over from a crash must not report an active process.
    fs::write(path.join(SDK_LOCK_FILE), "").expect("write stale lock");
    fs::write(path.join(SDK_PID_FILE), "{\"pid\":999999}\n").expect("write stale pid");
    assert_eq!(active_sdk_process(&path), None);
    let _ = fs::remove_dir_all(&path);
}

#[test]
fn an_empty_node_key_from_a_cut_short_first_write_is_replaced() {
    let path = directory("empty-key");
    let location = StateLocation::directory(&path);
    crate::sys::create_private_dir(&path).expect("directory");
    fs::write(path.join(NODE_KEY_FILE), b"").expect("write");
    load_or_create_identity(&location).expect("a new key");
    // With a registration the key is not replaced behind its back.
    save(&location, &sample_state()).expect("save");
    fs::write(path.join(NODE_KEY_FILE), b"").expect("write");
    assert!(load_or_create_identity(&location).is_err());
    let _ = fs::remove_dir_all(&path);
}
