//! Cost of merging one network map delta into a large map.
//!
//! A rename or a removal in a large network reaches every node as a delta. The
//! merge has to build one new peer list; it must not copy the whole map more
//! than that once, because every node pays it for every change. The allocator
//! below counts the bytes the merging thread allocates, and the test compares
//! them with one plain copy of the base map.
//!
//! Run with `--nocapture` (in a release build for meaningful times) to print
//! the bytes and the time of each merge.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use latchet_core::netmap_view::merge_delta;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{
    Endpoint, EndpointKind, Netmap, NetmapDelta, Network, Peer, RelayTicket, RelayTicketPayload,
    SelfNode, Service,
};
use latchet_proto::policy::{AllowList, PortSpec, Proto};

struct Counting;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call is forwarded to the system allocator unchanged; the
// wrapper only adds the requested size to a thread-local counter.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the pointer came from System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: forwarded with the caller's pointer and layout.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count(size: usize) {
    // try_with: the counters may already be gone while the thread exits.
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            let _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + size));
        }
    });
}

/// Bytes the current thread allocates while running `work`.
fn allocated<T>(work: impl FnOnce() -> T) -> (T, usize) {
    BYTES.with(|bytes| bytes.set(0));
    COUNTING.with(|on| on.set(true));
    let result = work();
    COUNTING.with(|on| on.set(false));
    (result, BYTES.with(Cell::get))
}

const PEERS: u32 = 2000;

fn key(index: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    bytes[31] = 0x5a;
    NodeId::from_bytes(bytes)
}

fn peer(index: u32, name: &str) -> Peer {
    let ports = AllowList::canonicalise(vec![PortSpec::Tcp { lo: 1, hi: 65535 }]);
    Peer {
        ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([9; 16]), &key(index)),
        key: key(index),
        name: NodeName::parse(name).expect("name"),
        tags: Vec::new(),
        online: true,
        paused: false,
        endpoints: vec![
            Endpoint {
                addr: EndpointAddr::new(
                    Ipv4Addr::new(10, 0, (index >> 8) as u8, index as u8),
                    41641,
                ),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::new(
                    Ipv4Addr::new(198, 51, (index >> 8) as u8, index as u8),
                    41641,
                ),
                kind: EndpointKind::Reflexive,
            },
        ],
        home_relay: None,
        services: vec![Service {
            proto: Proto::Tcp,
            port: 8080,
            available: None,
        }],
        allow_in: ports.clone(),
        allow_out: ports,
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn name(index: u32) -> String {
    format!("node-{index:05}")
}

fn base_map() -> Netmap {
    let network = NetworkId::from_bytes([9; 16]);
    Netmap {
        version: 10,
        network: Arc::new(Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        }),
        self_node: Arc::new(SelfNode {
            key: key(u32::MAX),
            name: NodeName::parse("self").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([9; 16]), &key(u32::MAX)),
        }),
        peers: (0..PEERS)
            .map(|index| Arc::new(peer(index, &name(index))))
            .collect(),
        relays: Arc::new(Vec::new()),
        relay_ticket: Arc::new(RelayTicket::from_raw(
            &serde_json::to_vec(&RelayTicketPayload::new(
                key(u32::MAX),
                network,
                1_760_003_600,
            ))
            .expect("ticket"),
            &[0u8; 64],
        )),
        endpoints: Arc::new(Vec::new()),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

/// Merges `delta` a few times and returns the bytes of one merge and the
/// fastest time.
fn measure(base: &Netmap, delta: &NetmapDelta) -> (Netmap, usize, f64) {
    let mut best = f64::MAX;
    let mut bytes = 0;
    let mut merged = None;
    for _ in 0..20 {
        let started = Instant::now();
        let (result, used) = allocated(|| merge_delta(base, delta).expect("merge"));
        best = best.min(started.elapsed().as_secs_f64() * 1000.0);
        bytes = used;
        merged = Some(result);
    }
    (merged.expect("merged"), bytes, best)
}

#[test]
fn a_small_delta_copies_the_map_at_most_once() {
    let base = base_map();
    base.validate().expect("valid base map");
    let (_, one_copy) = allocated(|| base.clone());

    // Renaming a peer moves it to its new place in the name order.
    let renamed = NetmapDelta {
        base: base.version,
        version: base.version + 1,
        upsert: vec![peer(7, "zz-renamed")],
        remove: Vec::new(),
    };
    let (merged, rename_bytes, rename_ms) = measure(&base, &renamed);
    assert_eq!(merged.peers.len(), base.peers.len());
    assert_eq!(merged.peers.last().map(|peer| peer.key), Some(key(7)));
    merged.validate().expect("the renamed map is valid");

    // Removing a peer, as a revocation does.
    let removed = NetmapDelta {
        base: base.version,
        version: base.version + 1,
        upsert: Vec::new(),
        remove: vec![key(1000)],
    };
    let (merged, remove_bytes, remove_ms) = measure(&base, &removed);
    assert_eq!(merged.peers.len(), base.peers.len() - 1);
    assert!(merged.peers.iter().all(|peer| peer.key != key(1000)));
    merged.validate().expect("the reduced map is valid");

    eprintln!(
        "merge of a {PEERS}-peer map: one copy {one_copy} B; rename {rename_bytes} B {rename_ms:.3} ms; remove {remove_bytes} B {remove_ms:.3} ms"
    );
    // Unchanged peers and map sections are shared via Arc, so a 1-peer delta
    // only allocates the Vec<Arc<Peer>> pointer array plus the changed peer.
    // An absolute cap ensures reverting to deep-cloning peers fails this test.
    const MAX_SMALL_DELTA_BYTES: usize = 32_000;
    let bound = (one_copy + one_copy / 4).min(MAX_SMALL_DELTA_BYTES);
    assert!(
        rename_bytes <= bound,
        "a rename allocated {rename_bytes} B (limit {bound} B; one copy of the map is {one_copy} B)"
    );
    assert!(
        remove_bytes <= bound,
        "a removal allocated {remove_bytes} B (limit {bound} B; one copy of the map is {one_copy} B)"
    );
}

#[test]
fn a_delta_that_takes_an_unchanged_name_is_refused() {
    let base = base_map();
    let clash = NetmapDelta {
        base: base.version,
        version: base.version + 1,
        upsert: vec![peer(7, &name(8))],
        remove: Vec::new(),
    };
    assert!(merge_delta(&base, &clash).is_err());
    // Swapping two names in one delta is a rename of both, not a clash.
    let swap = NetmapDelta {
        base: base.version,
        version: base.version + 1,
        upsert: vec![peer(8, &name(7)), peer(7, &name(8))],
        remove: Vec::new(),
    };
    let merged = merge_delta(&base, &swap).expect("a swap merges");
    assert_eq!(merged.peers[7].key, key(8));
    assert_eq!(merged.peers[8].key, key(7));
}
