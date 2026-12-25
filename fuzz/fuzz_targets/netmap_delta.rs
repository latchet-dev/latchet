#![no_main]
//! Decodes and applies an incremental network map.
//!
//! A delta is a new decode entry point on the control channel: arbitrary bytes
//! arrive from a server that may be broken or hostile, and the node must reject a
//! bad delta without panicking. A delta that decodes must validate, encode and
//! decode back unchanged, and the collection bounds must be enforced by the
//! decoder rather than by whoever calls it. The target then merges the delta into
//! the view exactly as a connection does: the merged map must equal the oracle
//! merge, and a delta before any map must ask for a whole one.


use latchet_core::netmap_view::{merge_delta, MapView, ViewOutcome};
use latchet_proto::control::{PushEvent, ServerFrame, ServerMessage};
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::limits::{MAX_NETMAP_DELTA_ENTRIES, MAX_NETMAP_REASSEMBLY};
use latchet_proto::netmap::{
    Netmap, NetmapDelta, Network, RelayTicket, SelfNode,
};
use libfuzzer_sys::fuzz_target;

/// The node the fixture view belongs to.
fn self_id() -> NodeId {
    NodeId::from_slice(&[1u8; 32]).expect("self id")
}

/// An empty map at one version, so a delta can be merged on top of it.
fn base_map(version: u64) -> Netmap {
    let self_id = self_id();
    let network = NetworkId::from_slice(&[9u8; 16]).expect("network id");
    Netmap {
        version,
        network: std::sync::Arc::new(Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        }),
        self_node: std::sync::Arc::new(SelfNode {
            key: self_id,
            name: NodeName::parse("node-a").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&network, &self_id),
        }),
        peers: Vec::new(),
        relays: std::sync::Arc::new(Vec::new()),
        relay_ticket: std::sync::Arc::new({
            let payload =
                latchet_proto::netmap::RelayTicketPayload::new(self_id, network, 1_760_003_600);
            RelayTicket::from_raw(&serde_json::to_vec(&payload).expect("ticket"), &[0u8; 64])
        }),
        endpoints: std::sync::Arc::new(Vec::new()),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(delta) = NetmapDelta::decode(data) else {
        return;
    };
    // A decoded delta is validated: a malformed one never reaches a node.
    delta.validate().expect("a decoded delta validates");
    assert!(delta.base >= 1 && delta.base < delta.version);
    assert!(delta.upsert.len() <= MAX_NETMAP_DELTA_ENTRIES);
    assert!(delta.remove.len() <= MAX_NETMAP_DELTA_ENTRIES);

    let encoded = delta.encode();
    assert!(encoded.len() <= MAX_NETMAP_REASSEMBLY);
    let again = NetmapDelta::decode(&encoded).expect("an encoded delta decodes");
    assert_eq!(again, delta);

    // The event envelope is the shape a node actually receives; bytes that are
    // one must decode to the same delta and carry the documented name.
    if let Ok(ServerMessage::Event(PushEvent::Delta(decoded))) = ServerMessage::decode(data) {
        assert_eq!(decoded.as_ref(), &delta);
        assert_eq!(
            PushEvent::Delta(decoded.clone()).event_name(),
            "netmap_delta"
        );
        match ServerFrame::decode(data) {
            Ok(ServerFrame::Event(PushEvent::Delta(frame_delta))) => {
                assert_eq!(frame_delta.as_ref(), &delta);
            }
            other => panic!("ServerFrame::decode disagreed on delta envelope: {other:?}"),
        }
    }

    // Both lists are canonical: sorted, unique and disjoint. The merge below
    // relies on exactly that.
    let mut previous_name: Option<&str> = None;
    for entry in &delta.upsert {
        if let Some(previous) = previous_name {
            assert!(previous.as_bytes() < entry.name.as_str().as_bytes());
        }
        previous_name = Some(entry.name.as_str());
    }
    let mut previous_key = None;
    for key in &delta.remove {
        if let Some(previous) = previous_key {
            assert!(previous < *key);
        }
        previous_key = Some(*key);
        assert!(delta.upsert.iter().all(|entry| entry.key != *key));
    }

    // A delta before the first whole map cannot be applied: the node asks for
    // one instead of guessing a base.
    let mut empty = MapView::new(self_id());
    assert!(matches!(empty.on_delta(&delta), ViewOutcome::Resync(_)));

    // On exactly its base the view must produce the same map the oracle merge
    // produces, and it must agree with the oracle when the merge is refused.
    let base = base_map(delta.base);
    let mut view = MapView::new(self_id());
    assert!(matches!(view.on_full(base.clone()), ViewOutcome::Apply(_)));
    let outcome = view.on_delta(&delta);
    match merge_delta(&base, &delta) {
        Ok(merged) => {
            let ViewOutcome::Apply(applied) = outcome else {
                panic!("a mergeable delta must apply: {outcome:?}");
            };
            assert_eq!(*applied, merged);
            assert_eq!(view.applied_version(), delta.version);
            for key in &delta.remove {
                assert!(merged.peers.iter().all(|peer| peer.key != *key));
            }
            for entry in &delta.upsert {
                assert_eq!(
                    merged
                        .peers
                        .iter()
                        .find(|peer| peer.key == entry.key)
                        .map(std::sync::Arc::as_ref),
                    Some(entry)
                );
            }
        }
        Err(_) => assert!(
            matches!(outcome, ViewOutcome::Reject(_)),
            "a delta the oracle refuses must be rejected: {outcome:?}"
        ),
    }

    // Applying the same delta again names a base the view has left behind.
    assert!(matches!(view.on_delta(&delta), ViewOutcome::Resync(_)));
});
