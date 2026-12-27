// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Full network map broadcast benchmark with tag-based custom DNS names.
//!
//! Measures wall-clock latency, allocation count, and allocated bytes when
//! building full maps for a 500-peer network with 4 tags per peer and 100
//! tag-based custom names.
//!
//! Run in release mode for meaningful timings:
//! `cargo test --release -p latchet-control --test netmap_names_bench -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::time::Instant;

use latchet_control::netmap::{
    recycle, MapCredentials, MapInputs, NetmapContext, NodeRecord, NodeSource, SharedPeers,
};
use latchet_policy::{compile, NodeInfo};
use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::names::{NameDef, NameSource};
use latchet_proto::netmap::{Network, Offers, RelayTicket, RelayTicketPayload};
use latchet_proto::policy::PolicyDocument;

const NOW: u64 = 1_760_000_000;
const PEER_COUNT: usize = 500;
const NAME_COUNT: usize = 100;
const TAGS_PER_PEER: usize = 4;

struct Counting;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call is forwarded to the system allocator unchanged; the
// wrapper only increments thread-local allocation counters.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the pointer came from System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        // SAFETY: forwarded with the caller's pointer and layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn record(size: usize) {
    // try_with: the counters may already be gone while the thread exits.
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            let _ = ALLOCS.try_with(|count| count.set(count.get() + 1));
            let _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + size));
        }
    });
}

fn measure<T>(f: impl FnOnce() -> T) -> (T, std::time::Duration, usize, usize) {
    ALLOCS.with(|c| c.set(0));
    BYTES.with(|b| b.set(0));
    COUNTING.with(|on| on.set(true));
    let start = Instant::now();
    let out = f();
    let elapsed = start.elapsed();
    COUNTING.with(|on| on.set(false));
    let allocs = ALLOCS.with(Cell::get);
    let bytes = BYTES.with(Cell::get);
    (out, elapsed, allocs, bytes)
}

struct BenchNode {
    id: NodeId,
    name: NodeName,
    tags: Vec<Tag>,
    offers: Offers,
}

impl NodeSource for BenchNode {
    fn netmap_node(&self) -> NodeRecord<'_> {
        NodeRecord {
            id: self.id,
            name: &self.name,
            tags: &self.tags,
            expires_at: None,
            endpoints: &[],
            home_relay: None,
            services: &[],
            online: true,
            paused: false,
            offers: &self.offers,
        }
    }
}

fn node_id(i: usize) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[0] = ((i >> 8) & 0xff) as u8;
    bytes[1] = (i & 0xff) as u8;
    bytes[31] = 1;
    NodeId::from_bytes(bytes)
}

fn credentials(network: NetworkId, node: NodeId) -> MapCredentials {
    let payload = RelayTicketPayload::new(node, network, NOW + 3600);
    MapCredentials {
        relay_ticket: RelayTicket::from_raw(
            &serde_json::to_vec(&payload).expect("ticket payload"),
            &[0x11; 64],
        ),
        server_key_next: None,
        route_standby: false,
    }
}

#[test]
#[ignore]
fn bench_full_broadcast_tag_names() {
    let network = NetworkId::from_slice(&[0x55; 16]).expect("network id");
    let net = Network {
        id: network,
        suffix: "latchet.internal".to_owned(),
    };

    // 500 peers, each carrying 4 tags distributed across 100 distinct tags so
    // every tag-based custom name matches ~20 peers (exercising both matching
    // and truncation at MAX_NAME_TARGETS).
    let nodes: Vec<BenchNode> = (0..PEER_COUNT)
        .map(|i| {
            let mut tags = Vec::with_capacity(TAGS_PER_PEER);
            for slot in 0..TAGS_PER_PEER {
                let tag_idx = (i + slot * 25) % NAME_COUNT;
                tags.push(Tag::parse(&format!("svc-{tag_idx:03}")).expect("tag"));
            }
            BenchNode {
                id: node_id(i),
                name: NodeName::parse(&format!("node-{i:04}")).expect("node name"),
                tags,
                offers: Offers::default(),
            }
        })
        .collect();

    let names: Vec<NameDef> = (0..NAME_COUNT)
        .map(|i| NameDef {
            name: format!("svc-{i:03}.example.com"),
            targets: vec![NameSource::Tag {
                tag: Tag::parse(&format!("svc-{i:03}")).expect("tag"),
            }],
        })
        .collect();

    let policy_doc: PolicyDocument = serde_json::from_value(serde_json::json!({
        "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
        "tests": [],
        "endpoints": [],
        "routes": []
    }))
    .expect("policy");
    let infos: Vec<NodeInfo> = nodes
        .iter()
        .map(|n| NodeInfo::new(n.id, n.name.clone(), n.tags.clone()))
        .collect();
    let compiled = compile(&policy_doc, &infos, NOW).expect("compile");
    let index: HashMap<NodeId, usize> = nodes
        .iter()
        .enumerate()
        .map(|(pos, n)| (n.id, pos))
        .collect();

    let ctx = NetmapContext::new(
        &nodes,
        &index,
        MapInputs {
            relays: &[],
            network: &net,
            compiled: &compiled,
            version: 1,
            now: NOW,
            lock: None,
            names: &names,
        },
    );

    let shared = SharedPeers::new();
    let (total_bytes_shared, shared_time, shared_allocs, shared_alloc_bytes) = measure(|| {
        let mut total = 0usize;
        for node in &nodes {
            let push = ctx
                .push_full_shared(&shared, node.id, credentials(network, node.id))
                .expect("push_full_shared");
            total += push.bytes;
            recycle(push.frames);
        }
        total
    });

    println!(
        "[bench push_full_shared] peers={PEER_COUNT} names={NAME_COUNT} tags_per_peer={TAGS_PER_PEER} \
         wall_ms={:.2} per_receiver_us={:.1} allocs={shared_allocs} allocs_per_receiver={:.1} \
         alloc_mib={:.2} wire_bytes={total_bytes_shared}",
        shared_time.as_secs_f64() * 1000.0,
        shared_time.as_secs_f64() * 1_000_000.0 / PEER_COUNT as f64,
        shared_allocs as f64 / PEER_COUNT as f64,
        shared_alloc_bytes as f64 / (1024.0 * 1024.0),
    );

    // Also measure a 20-receiver slice of the fallback `push_full` (build_node) path.
    let fallback_receivers = 20usize;
    let (total_bytes_fallback, fallback_time, fallback_allocs, fallback_alloc_bytes) =
        measure(|| {
            let mut total = 0usize;
            for node in &nodes[..fallback_receivers] {
                let push = ctx
                    .push_full(node.id, credentials(network, node.id))
                    .expect("push_full");
                total += push.bytes;
            }
            total
        });

    println!(
        "[bench push_full_fallback] receivers={fallback_receivers} peers={PEER_COUNT} names={NAME_COUNT} \
         wall_ms={:.2} per_receiver_us={:.1} allocs={fallback_allocs} allocs_per_receiver={:.1} \
         alloc_mib={:.2} wire_bytes={total_bytes_fallback}",
        fallback_time.as_secs_f64() * 1000.0,
        fallback_time.as_secs_f64() * 1_000_000.0 / fallback_receivers as f64,
        fallback_allocs as f64 / fallback_receivers as f64,
        fallback_alloc_bytes as f64 / (1024.0 * 1024.0),
    );
}
