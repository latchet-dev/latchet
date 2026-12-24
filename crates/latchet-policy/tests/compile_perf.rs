//! Repeatable release-mode benchmarks and regression tests for policy
//! compilation scaling across fleet size and rule count.
//!
//! Run with:
//! `cargo test --release -p latchet-policy --test compile_perf -- --nocapture`

use std::time::{Duration, Instant};

use latchet_policy::{compile, NodeInfo, PolicyError};
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::policy::{PolicyDocument, PortSpec, Rule, Selector};

const NOW: u64 = 1_700_000_000;

fn node_id(index: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_le_bytes());
    NodeId::from_bytes(bytes)
}

fn node(index: u32, tags: &[&str]) -> NodeInfo {
    NodeInfo::new(
        node_id(index),
        NodeName::parse(&format!("node-{index:04}")).expect("valid node name"),
        tags.iter()
            .map(|text| Tag::parse(text).expect("valid tag"))
            .collect(),
    )
}

fn selector(text: &str) -> Selector {
    Selector::parse(text).expect("valid selector")
}

fn port(text: &str) -> PortSpec {
    PortSpec::parse(text).expect("valid port")
}

fn rule(src: &[&str], dst: &[&str], ports: &[&str]) -> Rule {
    Rule {
        src: src.iter().map(|text| selector(text)).collect(),
        dst: dst.iter().map(|text| selector(text)).collect(),
        ports: ports.iter().map(|text| port(text)).collect(),
    }
}

fn document(rules: Vec<Rule>) -> PolicyDocument {
    PolicyDocument {
        rules,
        endpoints: vec![],
        routes: vec![],
        tests: vec![],
    }
}

/// Permissive fleet policy whose total port count across all groups stays at or
/// below MAX_ALLOW_ENTRIES (256), exercising the O(G) total-port fast path.
fn permissive_workload(node_count: u32) -> (Vec<NodeInfo>, PolicyDocument) {
    let nodes: Vec<NodeInfo> = (0..node_count)
        .map(|i| {
            let group = i % 5;
            node(i, &[&format!("tier-{group}")])
        })
        .collect();
    let mut rules = vec![rule(&["*"], &["*"], &["tcp:443"])];
    for group in 0..5 {
        let tag = format!("tag:tier-{group}");
        let p = format!("tcp:{}", 8000 + group * 2);
        rules.push(rule(&[tag.as_str()], &["*"], &[p.as_str()]));
        rules.push(rule(&["*"], &[tag.as_str()], &[p.as_str()]));
    }
    (nodes, document(rules))
}

/// Tag-based fleet policy with 20 tags and >256 total port ranges across the
/// document, while every individual node pair stays well below 256 ranges.
fn multi_tag_slow_path_workload(node_count: u32) -> (Vec<NodeInfo>, PolicyDocument) {
    let tag_count = 20u32;
    let nodes: Vec<NodeInfo> = (0..node_count)
        .map(|i| {
            let t = i % tag_count;
            node(i, &[&format!("svc-{t:02}")])
        })
        .collect();

    // 20 tags * 15 non-adjacent ports each = 300 total port ranges (> 256),
    // but each ordered pair matches at most 1 group (15 ranges <= 256).
    let mut rules = Vec::with_capacity(tag_count as usize);
    for t in 0..tag_count {
        let dst_tag = format!("tag:svc-{t:02}");
        let ports: Vec<String> = (0..15u16)
            .map(|k| format!("tcp:{}", 10_000 + (t as u16) * 40 + k * 2))
            .collect();
        let port_refs: Vec<&str> = ports.iter().map(String::as_str).collect();
        rules.push(rule(&["*"], &[dst_tag.as_str()], &port_refs));
    }
    (nodes, document(rules))
}

/// Policy whose overlapping tag rules across distinct groups exceed 256
/// non-adjacent port ranges for one class pair, triggering
/// PolicyError::InvalidPolicy in the equivalence-class slow path.
fn overflowing_workload(node_count: u32) -> (Vec<NodeInfo>, PolicyDocument) {
    let nodes: Vec<NodeInfo> = (0..node_count)
        .map(|i| match i % 20 {
            0 => node(i, &["alpha", "beta", "dst-a", "dst-b"]),
            1 => node(i, &["alpha", "dst-a"]),
            2 => node(i, &["beta", "dst-b"]),
            _ => node(i, &["other"]),
        })
        .collect();
    let ports_a: Vec<String> = (0..150u16)
        .map(|k| format!("tcp:{}", 2000 + k * 2))
        .collect();
    let ports_b: Vec<String> = (0..150u16)
        .map(|k| format!("tcp:{}", 5000 + k * 2))
        .collect();
    let refs_a: Vec<&str> = ports_a.iter().map(String::as_str).collect();
    let refs_b: Vec<&str> = ports_b.iter().map(String::as_str).collect();
    let rules = vec![
        rule(&["tag:alpha"], &["tag:dst-a"], &refs_a),
        rule(&["tag:beta"], &["tag:dst-b"], &refs_b),
        rule(&["tag:other"], &["tag:other"], &["tcp:443"]),
    ];
    (nodes, document(rules))
}

fn measure_median(iterations: usize, mut f: impl FnMut()) -> Duration {
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

#[test]
fn large_multi_tag_fleet_over_256_total_ports_scales_with_classes() {
    let (nodes, doc) = multi_tag_slow_path_workload(2000);
    let started = Instant::now();
    let compiled = compile(&doc, &nodes, NOW).expect("2000-node 20-tag policy must compile");
    let elapsed = started.elapsed();
    assert_eq!(compiled.group_count(), 20);
    assert_eq!(compiled.allowed(node_id(0), node_id(1)).len(), 15);
    // An O(N^2 * G^2 * log N) pair scan takes >5s even in release mode and
    // tens of seconds in debug mode; class partitioning finishes in tens of
    // milliseconds in release and well under 2s in debug.
    let budget = if cfg!(debug_assertions) {
        Duration::from_secs(5)
    } else {
        Duration::from_millis(500)
    };
    assert!(
        elapsed < budget,
        "2000-node 20-tag policy (>256 total ports) took {elapsed:?}, exceeding {budget:?}"
    );
}

#[test]
fn benchmark_policy_compile_workloads() {
    let (nodes_500_perm, doc_500_perm) = permissive_workload(500);
    let (nodes_2000_perm, doc_2000_perm) = permissive_workload(2000);
    let (nodes_500_tag, doc_500_tag) = multi_tag_slow_path_workload(500);
    let (nodes_2000_tag, doc_2000_tag) = multi_tag_slow_path_workload(2000);
    let (nodes_overflow, doc_overflow) = overflowing_workload(500);

    let t_500_perm = measure_median(3, || {
        let compiled = compile(&doc_500_perm, &nodes_500_perm, NOW).expect("compile");
        assert_eq!(compiled.group_count(), 11);
    });
    let t_2000_perm = measure_median(3, || {
        let compiled = compile(&doc_2000_perm, &nodes_2000_perm, NOW).expect("compile");
        assert_eq!(compiled.group_count(), 11);
    });
    let t_500_tag = measure_median(3, || {
        let compiled = compile(&doc_500_tag, &nodes_500_tag, NOW).expect("compile");
        assert_eq!(compiled.group_count(), 20);
    });
    let t_2000_tag = measure_median(3, || {
        let compiled = compile(&doc_2000_tag, &nodes_2000_tag, NOW).expect("compile");
        assert_eq!(compiled.group_count(), 20);
    });
    let t_overflow = measure_median(3, || {
        let err = compile(&doc_overflow, &nodes_overflow, NOW).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidPolicy { .. }), "{err:?}");
    });

    eprintln!(
        "compile_perf median timings:\n  \
         permissive  500 nodes: {:>8.3} ms\n  \
         permissive 2000 nodes: {:>8.3} ms\n  \
         20-tag >256 500 nodes: {:>8.3} ms\n  \
         20-tag >256 2000 nodes:{:>8.3} ms\n  \
         overflow    500 nodes: {:>8.3} ms",
        t_500_perm.as_secs_f64() * 1000.0,
        t_2000_perm.as_secs_f64() * 1000.0,
        t_500_tag.as_secs_f64() * 1000.0,
        t_2000_tag.as_secs_f64() * 1000.0,
        t_overflow.as_secs_f64() * 1000.0,
    );
}
