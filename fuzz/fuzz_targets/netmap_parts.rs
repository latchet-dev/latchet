#![no_main]
//! Reassembles a sharded network map.
//!
//! The parts are a second new decode entry point, and the reassembly buffer is a
//! network-facing allocation: at most 32 MiB, at most 64 parts, one version and
//! no interleaved event. The target feeds arbitrary part objects through the
//! node's reassembly state (the map view) and, separately, splits a real map event
//! and feeds it in an order the fuzz bytes choose, so both rejection and
//! completion run.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use latchet_core::netmap_view::{MapView, ViewOutcome};
use latchet_proto::b64;
use latchet_proto::control::{PushEvent, ServerFrame, ServerMessage};
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::limits::{
    MAX_CONTROL_FRAME, MAX_NETMAP_PARTS, MAX_NETMAP_PART_PAYLOAD, MAX_NETMAP_REASSEMBLY,
    NETMAP_PART_TIMEOUT_SECS,
};
use latchet_proto::netmap::{
    Netmap, NetmapDelta, NetmapPart, Network, RelayTicket, SelfNode,
};
use libfuzzer_sys::fuzz_target;

fn network_id() -> NetworkId {
    NetworkId::from_slice(&[9u8; 16]).expect("network id")
}

/// One whole map event, ready to be split into parts.
fn map_event_payload(self_id: NodeId, version: u64) -> Vec<u8> {
    let map = Netmap {
        version,
        network: Network {
            id: network_id(),
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: self_id,
            name: NodeName::parse("node-a").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&network_id(), &self_id),
        },
        peers: Vec::new(),
        relays: Vec::new(),
        relay_ticket: {
            let payload = latchet_proto::netmap::RelayTicketPayload::new(
                self_id,
                network_id(),
                1_760_003_600,
            );
            RelayTicket::from_raw(&serde_json::to_vec(&payload).expect("ticket"), &[0u8; 64])
        },
        endpoints: Vec::new(),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    };
    PushEvent::Netmap(Box::new(map))
        .encode()
        .expect("the map event encodes")
}

/// Splits one event payload the way the server splits it.
fn split(version: u64, payload: &[u8], count: usize) -> Vec<NetmapPart> {
    let count = count.clamp(1, 64);
    let chunk = payload.len().div_ceil(count).max(1);
    let slices: Vec<&[u8]> = payload.chunks(chunk).collect();
    let total = slices.len() as u8;
    slices
        .iter()
        .enumerate()
        .map(|(index, bytes)| NetmapPart::new(version, index as u8, total, bytes))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let self_id = NodeId::from_slice(&[1u8; 32]).expect("self id");
    let now = Instant::now();

    // Phase 1: the input is one arbitrary part object, either bare or as the
    // event a node receives. The view must not panic and must bound its buffer.
    let mut candidates = Vec::new();
    if let Ok(part) = serde_json::from_slice::<NetmapPart>(data) {
        candidates.push(part);
    }
    if let Ok(ServerMessage::Event(PushEvent::Part(part))) = ServerMessage::decode(data) {
        // The envelope keeps the documented event name; a node routes parts by
        // that name, never by position.
        let event = PushEvent::Part(part.clone());
        assert_eq!(event.event_name(), "netmap_part");
        match ServerFrame::decode(data) {
            Ok(ServerFrame::Event(PushEvent::Part(frame_part))) => {
                assert_eq!(frame_part, part);
            }
            other => panic!("ServerFrame::decode disagreed on part envelope: {other:?}"),
        }
        candidates.push(*part);
    }
    for part in &candidates {
        let mut view = MapView::new(self_id);
        let _ = view.on_part(part, now);
        assert!(view.buffered_bytes() <= MAX_NETMAP_REASSEMBLY);
        // A sequence that never finishes is dropped and turns into a request for
        // a whole map, not into an unbounded wait.
        let late = now + Duration::from_secs(NETMAP_PART_TIMEOUT_SECS + 1);
        let _ = view.on_timeout(late);
        assert_eq!(view.buffered_bytes(), 0);
    }

    // Phase 2: a real map event, split the way the server splits it and reordered
    // by the fuzz bytes.
    if data.len() >= 2 {
        const VERSION: u64 = 11;
        static MAP_PAYLOAD: LazyLock<Vec<u8>> = LazyLock::new(|| {
            let self_id = NodeId::from_slice(&[1u8; 32]).expect("self id");
            map_event_payload(self_id, VERSION)
        });
        let version = VERSION;
        let payload = &*MAP_PAYLOAD;
        let count = 1 + usize::from(data[0]) % 8;
        let mut parts = split(version, payload, count);
        let total = parts.len();
        assert!(total <= MAX_NETMAP_PARTS);
        // A sequence of one part cannot be reordered; every other order must be
        // refused by the view.
        let reordered = match data[1] % 3 {
            1 => {
                parts.reverse();
                total > 1
            }
            2 if total > 1 => {
                parts.swap(0, total - 1);
                true
            }
            _ => false,
        };
        let mut view = MapView::new(self_id);
        let mut applied = false;
        for part in &parts {
            if let ViewOutcome::Apply(map) = view.on_part(part, now) {
                assert_eq!(map.version, version);
                assert_eq!(map.self_node.key, self_id);
                applied = true;
            }
            assert!(view.buffered_bytes() <= MAX_NETMAP_REASSEMBLY);
        }
        if reordered {
            assert!(!applied, "a reordered sequence must not apply a map");
        } else {
            assert!(applied, "parts in order must reassemble into the map event");
        }
    }

    // Phase 3: a delta event split into parts, so the reassembly path serves an
    // incremental map exactly like a whole one. The view starts on the base the
    // delta names.
    if data.len() >= 3 {
        static DELTA_PAYLOAD: LazyLock<Vec<u8>> = LazyLock::new(|| {
            let delta = NetmapDelta {
                base: 7,
                version: 8,
                upsert: Vec::new(),
                remove: Vec::new(),
            };
            PushEvent::Delta(Box::new(delta))
                .encode()
                .expect("the delta event encodes")
        });
        let payload = &*DELTA_PAYLOAD;
        let mut view = MapView::new(self_id);
        // The base the delta names is the empty map at its version.
        let Ok(ServerMessage::Event(PushEvent::Netmap(base))) =
            ServerMessage::decode(&map_event_payload(self_id, 7))
        else {
            panic!("the base map event must decode");
        };
        assert!(matches!(view.on_full(*base), ViewOutcome::Apply(_)));
        let parts = split(8, payload, 1 + usize::from(data[2]) % 4);
        let mut applied = false;
        for part in &parts {
            if let ViewOutcome::Apply(map) = view.on_part(part, now) {
                assert_eq!(map.version, 8);
                applied = true;
                break;
            }
        }
        assert!(applied, "a delta split into parts must reassemble");
    }

    // The part payload bound is what makes one part fit a control frame. It does
    // not depend on the input and costs a 700 kB encode and decode, so it runs
    // once per process instead of once per input.
    static BOUND_CHECKED: LazyLock<()> = LazyLock::new(|| {
        let bytes = vec![0u8; MAX_NETMAP_PART_PAYLOAD];
        let largest = NetmapPart::new(1, 0, 1, &bytes);
        assert!(largest.validate().is_ok());
        assert!(largest.data.len() < MAX_CONTROL_FRAME);
        assert!(b64::decode(&largest.data, MAX_NETMAP_PART_PAYLOAD).is_ok());
    });
    LazyLock::force(&BOUND_CHECKED);
});
