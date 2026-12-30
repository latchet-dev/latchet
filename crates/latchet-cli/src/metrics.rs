//! Prometheus text exposition formatting and atomic textfile writes for the
//! local client daemon.
//!
//! All output is hand-formatted directly in Rust without external Prometheus
//! or HTTP dependencies, keeping binary size and attack surface minimal.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use latchet_core::node::NodeStats;
use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::daemon::view::{MetricsSnapshot, PeerRelayView};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct UdpDropMetric {
    name: &'static str,
    help: &'static str,
    get: fn(&NodeStats) -> u64,
}

const UDP_DROP_METRICS: [UdpDropMetric; 5] = [
    UdpDropMetric {
        name: "latchet_udp_reassembly_timeout_total",
        help: "UDP datagrams dropped because reassembly timed out.",
        get: |s| s.udp_reassembly_timeout,
    },
    UdpDropMetric {
        name: "latchet_udp_reassembly_limit_total",
        help: "UDP datagrams dropped because a reassembly resource limit was reached.",
        get: |s| s.udp_reassembly_limit,
    },
    UdpDropMetric {
        name: "latchet_udp_invalid_fragment_total",
        help: "UDP datagrams dropped due to invalid fragments.",
        get: |s| s.udp_invalid_fragment,
    },
    UdpDropMetric {
        name: "latchet_udp_send_dropped_total",
        help: "UDP datagrams the node could not send.",
        get: |s| s.udp_send_dropped,
    },
    UdpDropMetric {
        name: "latchet_udp_receive_dropped_total",
        help: "Incoming UDP datagrams the node could not deliver.",
        get: |s| s.udp_receive_dropped,
    },
];

/// Escapes a Prometheus label value per the text exposition format:
/// `\` -> `\\`, `"` -> `\"`, and newline -> `\n`.
pub fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn network_label(snapshot: &MetricsSnapshot) -> String {
    let id = snapshot
        .status
        .network
        .as_ref()
        .map_or("", |network| network.id.as_str());
    escape_label_value(id)
}

fn path_category(path: &str) -> &'static str {
    if path == "direct" {
        "direct"
    } else if path.starts_with("relay-tcp:") {
        "relay-tcp"
    } else if path.starts_with("relay:") {
        "relay"
    } else if path.starts_with("peer-relay-chained:") {
        "peer-relay-chained"
    } else if path.starts_with("peer-relay:") {
        "peer-relay"
    } else {
        "unknown"
    }
}

struct RttSummary {
    min_s: f64,
    avg_s: f64,
    max_s: f64,
}

fn rtt_summary(snapshot: &MetricsSnapshot) -> Option<RttSummary> {
    let mut count: u64 = 0;
    let mut min_ms = u32::MAX;
    let mut max_ms = 0u32;
    let mut sum_ms: u64 = 0;
    for peer in &snapshot.peers {
        if let Some(rtt_ms) = peer.rtt_ms {
            count += 1;
            min_ms = min_ms.min(rtt_ms);
            max_ms = max_ms.max(rtt_ms);
            sum_ms += u64::from(rtt_ms);
        }
    }
    if count == 0 {
        return None;
    }
    Some(RttSummary {
        min_s: f64::from(min_ms) / 1000.0,
        avg_s: (sum_ms as f64 / count as f64) / 1000.0,
        max_s: f64::from(max_ms) / 1000.0,
    })
}

fn write_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Renders one or more node telemetry snapshots in Prometheus text exposition format.
///
/// Metric families emit `# HELP` and `# TYPE` once even when multiple networks
/// are present. By default, peer latency is emitted as bounded-cardinality
/// min/avg/max summary gauges; set `per_peer` to also emit per-peer RTT series.
pub fn render_metrics(snapshots: &[MetricsSnapshot], now_unix: u64, per_peer: bool) -> String {
    let mut out = String::new();
    let Some(first) = snapshots.first() else {
        return out;
    };

    let labels: Vec<String> = snapshots.iter().map(network_label).collect();

    // Daemon-wide uptime.
    let uptime_seconds = now_unix.saturating_sub(first.status.started_unix);
    write_header(
        &mut out,
        "latchet_daemon_uptime_seconds",
        "Seconds since the local Latchet daemon started.",
        "gauge",
    );
    let _ = writeln!(out, "latchet_daemon_uptime_seconds {uptime_seconds}");

    // Control connection state.
    write_header(
        &mut out,
        "latchet_control_connected",
        "Whether the node holds a registered control connection (1 = registered, 0 = otherwise).",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let connected = u8::from(snap.status.control.state == "registered");
        let _ = writeln!(
            out,
            "latchet_control_connected{{network=\"{net}\"}} {connected}"
        );
    }

    write_header(
        &mut out,
        "latchet_control_state",
        "Current control connection state of the node.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let state = escape_label_value(&snap.status.control.state);
        let _ = writeln!(
            out,
            "latchet_control_state{{network=\"{net}\",state=\"{state}\"}} 1"
        );
    }

    // Readiness.
    write_header(
        &mut out,
        "latchet_ready",
        "Whether the node is ready to serve traffic (1 = ready, 0 = not ready).",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let ready = u8::from(snap.status.ready);
        let _ = writeln!(out, "latchet_ready{{network=\"{net}\"}} {ready}");
    }

    // Map version.
    write_header(
        &mut out,
        "latchet_map_version",
        "Version of the network map currently in force.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let _ = writeln!(
            out,
            "latchet_map_version{{network=\"{net}\"}} {}",
            snap.status.map_version
        );
    }

    // Peer counts.
    write_header(
        &mut out,
        "latchet_peers_visible",
        "Number of peers visible to this node.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let _ = writeln!(
            out,
            "latchet_peers_visible{{network=\"{net}\"}} {}",
            snap.peers.len()
        );
    }

    write_header(
        &mut out,
        "latchet_peers_online",
        "Number of visible peers currently online.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let online = snap.peers.iter().filter(|peer| peer.online).count();
        let _ = writeln!(out, "latchet_peers_online{{network=\"{net}\"}} {online}");
    }

    write_header(
        &mut out,
        "latchet_peers_direct",
        "Number of online peers using a direct UDP path.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let direct = snap
            .peers
            .iter()
            .filter(|peer| peer.path.as_deref() == Some("direct"))
            .count();
        let _ = writeln!(out, "latchet_peers_direct{{network=\"{net}\"}} {direct}");
    }

    write_header(
        &mut out,
        "latchet_peers_relayed",
        "Number of online peers using a relayed path.",
        "gauge",
    );
    for (snap, net) in snapshots.iter().zip(&labels) {
        let relayed = snap
            .peers
            .iter()
            .filter(|peer| matches!(peer.path.as_deref(), Some(path) if path != "direct"))
            .count();
        let _ = writeln!(out, "latchet_peers_relayed{{network=\"{net}\"}} {relayed}");
    }

    // Aggregate peer RTT summary gauges (bounded cardinality).
    let rtt_summaries: Vec<Option<RttSummary>> = snapshots.iter().map(rtt_summary).collect();
    if rtt_summaries.iter().any(Option::is_some) {
        write_header(
            &mut out,
            "latchet_peer_rtt_min_seconds",
            "Minimum measured round trip time across peers in seconds.",
            "gauge",
        );
        for (summary, net) in rtt_summaries.iter().zip(&labels) {
            if let Some(summary) = summary {
                let _ = writeln!(
                    out,
                    "latchet_peer_rtt_min_seconds{{network=\"{net}\"}} {}",
                    summary.min_s
                );
            }
        }

        write_header(
            &mut out,
            "latchet_peer_rtt_avg_seconds",
            "Mean measured round trip time across peers in seconds.",
            "gauge",
        );
        for (summary, net) in rtt_summaries.iter().zip(&labels) {
            if let Some(summary) = summary {
                let _ = writeln!(
                    out,
                    "latchet_peer_rtt_avg_seconds{{network=\"{net}\"}} {}",
                    summary.avg_s
                );
            }
        }

        write_header(
            &mut out,
            "latchet_peer_rtt_max_seconds",
            "Maximum measured round trip time across peers in seconds.",
            "gauge",
        );
        for (summary, net) in rtt_summaries.iter().zip(&labels) {
            if let Some(summary) = summary {
                let _ = writeln!(
                    out,
                    "latchet_peer_rtt_max_seconds{{network=\"{net}\"}} {}",
                    summary.max_s
                );
            }
        }
    }

    // Opt-in per-peer RTT series.
    if per_peer && rtt_summaries.iter().any(Option::is_some) {
        write_header(
            &mut out,
            "latchet_peer_rtt_seconds",
            "Smoothed round trip time to each peer in seconds.",
            "gauge",
        );
        for (snap, net) in snapshots.iter().zip(&labels) {
            for peer in &snap.peers {
                let Some(rtt_ms) = peer.rtt_ms else {
                    continue;
                };
                let peer_name = escape_label_value(&peer.name);
                let path = peer.path.as_deref().map(path_category).unwrap_or("unknown");
                let rtt_s = f64::from(rtt_ms) / 1000.0;
                let _ = writeln!(
                    out,
                    "latchet_peer_rtt_seconds{{network=\"{net}\",peer=\"{peer_name}\",path=\"{path}\"}} {rtt_s}"
                );
            }
        }
    }

    // Peer-relay hosting counters (aggregate only, zero client metadata).
    let peer_relays: Vec<Option<&PeerRelayView>> = snapshots
        .iter()
        .map(|snap| snap.status.peer_relay.as_ref())
        .collect();
    if peer_relays.iter().any(Option::is_some) {
        struct RelayMetric {
            name: &'static str,
            help: &'static str,
            kind: &'static str,
            get: fn(&PeerRelayView) -> u64,
        }

        const RELAY_METRICS: [RelayMetric; 7] = [
            RelayMetric {
                name: "latchet_peer_relay_active_sessions",
                help: "Active authenticated peer-relay sessions hosted by this node.",
                kind: "gauge",
                get: |r| r.active_sessions as u64,
            },
            RelayMetric {
                name: "latchet_peer_relay_max_sessions",
                help: "Maximum concurrent peer-relay sessions configured for this node.",
                kind: "gauge",
                get: |r| r.max_sessions as u64,
            },
            RelayMetric {
                name: "latchet_peer_relay_rate_bytes_per_second",
                help: "Recent aggregate peer-relay forwarding rate in bytes per second.",
                kind: "gauge",
                get: |r| r.rate_bps,
            },
            RelayMetric {
                name: "latchet_peer_relay_forwarded_bytes_in_total",
                help: "Total inbound payload bytes received by the peer-relay host.",
                kind: "counter",
                get: |r| r.forwarded_bytes_in,
            },
            RelayMetric {
                name: "latchet_peer_relay_forwarded_bytes_out_total",
                help: "Total outbound payload bytes forwarded by the peer-relay host.",
                kind: "counter",
                get: |r| r.forwarded_bytes_out,
            },
            RelayMetric {
                name: "latchet_peer_relay_forwarded_packets_total",
                help: "Total payload packets forwarded by the peer-relay host.",
                kind: "counter",
                get: |r| r.forwarded_packets,
            },
            RelayMetric {
                name: "latchet_peer_relay_dropped_congestion_total",
                help: "Total peer-relay packets dropped due to congestion.",
                kind: "counter",
                get: |r| r.dropped_congestion,
            },
        ];
        for metric in &RELAY_METRICS {
            write_header(&mut out, metric.name, metric.help, metric.kind);
            for (relay, net) in peer_relays.iter().zip(&labels) {
                if let Some(relay) = relay {
                    let value = (metric.get)(relay);
                    let _ = writeln!(out, "{}{{network=\"{net}\"}} {value}", metric.name);
                }
            }
        }
    }

    // UDP drop counters from NodeStats.
    for metric in &UDP_DROP_METRICS {
        write_header(&mut out, metric.name, metric.help, "counter");
        for (snap, net) in snapshots.iter().zip(&labels) {
            let value = (metric.get)(&snap.stats);
            let _ = writeln!(out, "{}{{network=\"{net}\"}} {value}", metric.name);
        }
    }

    out
}

/// Renders UDP drop counters from `latchet admin stats --prometheus` in
/// Prometheus text exposition format.
///
/// Entries with `None` as network omit labels (matching `latchet-server admin
/// stats --prometheus`); multi-network entries carry a `network` label.
pub fn render_stats_prometheus(entries: &[(Option<&str>, &NodeStats)]) -> String {
    let mut out = String::new();
    if entries.is_empty() {
        return out;
    }
    for metric in &UDP_DROP_METRICS {
        write_header(&mut out, metric.name, metric.help, "counter");
        for (network, stats) in entries {
            let value = (metric.get)(stats);
            match network {
                Some(id) => {
                    let escaped = escape_label_value(id);
                    let _ = writeln!(out, "{}{{network=\"{escaped}\"}} {value}", metric.name);
                }
                None => {
                    let _ = writeln!(out, "{} {value}", metric.name);
                }
            }
        }
    }
    out
}

fn temp_path_in_parent(parent: &Path, file_name: &std::ffi::OsStr) -> PathBuf {
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = std::ffi::OsString::from(".");
    name.push(file_name);
    name.push(format!(".{pid}.{seq}.tmp"));
    parent.join(name)
}

fn io_error_object(action: &str, path: &Path, error: std::io::Error) -> ErrorObject {
    let (code, hint) = match error.kind() {
        std::io::ErrorKind::NotFound => (
            ErrorCode::NotFound,
            "Create the parent directory first or pass a path inside an existing directory.",
        ),
        std::io::ErrorKind::PermissionDenied => (
            ErrorCode::PermissionDenied,
            "Check write permissions on the target directory and file.",
        ),
        _ => (
            ErrorCode::IoError,
            "Check that the target path is writable and has free disk space.",
        ),
    };
    ErrorObject::new(
        code,
        format!(
            "Could not {action} metrics file {}: {error}.",
            path.display()
        ),
    )
    .with_hint(hint)
}

/// Writes `content` to `path` atomically using a temporary `.tmp` file in the
/// same directory followed by rename, so `node_exporter` never reads a partial
/// `.prom` file.
pub fn write_atomic(path: &Path, content: &[u8]) -> Result<(), ErrorObject> {
    let Some(file_name) = path.file_name() else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{} is not a file path.", path.display()),
        )
        .with_hint(
            "Pass a file path such as /var/lib/node_exporter/textfile_collector/latchet.prom.",
        ));
    };
    if path.is_dir() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{} is a directory, not a file.", path.display()),
        )
        .with_hint("Pass a file path inside the directory, such as latchet.prom."));
    }
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let tmp_path = temp_path_in_parent(parent, file_name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|error| io_error_object("create", path, error))?;

    let write_result = (|| -> std::io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_error_object("write", path, error));
    }

    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_error_object("replace", path, error));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;
    use crate::daemon::view::{ControlView, NetworkView, PeerView, StatusView};

    fn sample_status(network_id: &str, suffix: &str) -> StatusView {
        StatusView {
            replicas: Vec::new(),
            version: String::from("0.2.7"),
            commit: None,
            node: String::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            name: Some(String::from("web-1")),
            ip6: Some(String::from("fd00::1")),
            network: Some(NetworkView {
                id: network_id.to_owned(),
                suffix: suffix.to_owned(),
            }),
            control: ControlView {
                state: String::from("registered"),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            control_kx: None,
            notice: None,
            update_available: None,
            ready: true,
            map_version: 42,
            peers: 2,
            shared_peers: 0,
            published: 1,
            all_tcp: false,
            state_dir: String::from("/tmp/latchet"),
            socket: String::from("/tmp/latchet/daemon.sock"),
            started_unix: 1_700_000_000,
            router: false,
            routes_waiting: Vec::new(),
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay: None,
            exit_node: None,
            inactive: Vec::new(),
        }
    }

    fn sample_peer(name: &str, online: bool, path: Option<&str>, rtt_ms: Option<u32>) -> PeerView {
        PeerView {
            key: String::from("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            name: name.to_owned(),
            ip6: String::from("fd00::2"),
            tun_addr: None,
            tags: Vec::new(),
            shared: false,
            online,
            paused: false,
            path: path.map(str::to_owned),
            rtt_ms,
            fallback_reason: None,
            kx: None,
            allow_in: Vec::new(),
            allow_out: Vec::new(),
            services: Vec::new(),
        }
    }

    /// Strict Prometheus text exposition format parser for tests.
    /// Verifies `# HELP` and `# TYPE` uniqueness, valid metric names, label
    /// syntax/escaping, and numeric sample values.
    fn assert_valid_prometheus_text(text: &str) {
        let mut seen_help = HashSet::new();
        let mut seen_type: HashMap<String, String> = HashMap::new();
        let mut seen_series = HashSet::new();
        let mut sample_count = 0usize;

        for (line_no, line) in text.lines().enumerate() {
            let line_no = line_no + 1;
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("line {line_no}: malformed HELP: {line}"));
                assert!(
                    is_valid_metric_name(name),
                    "line {line_no}: bad metric name {name}"
                );
                assert!(!help.is_empty(), "line {line_no}: empty HELP");
                assert!(
                    seen_help.insert(name.to_owned()),
                    "line {line_no}: duplicate HELP for {name}"
                );
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("line {line_no}: malformed TYPE: {line}"));
                assert!(
                    is_valid_metric_name(name),
                    "line {line_no}: bad metric name {name}"
                );
                assert!(
                    matches!(
                        kind,
                        "counter" | "gauge" | "histogram" | "summary" | "untyped"
                    ),
                    "line {line_no}: invalid TYPE {kind}"
                );
                assert!(
                    seen_type.insert(name.to_owned(), kind.to_owned()).is_none(),
                    "line {line_no}: duplicate TYPE for {name}"
                );
            } else if line.starts_with('#') {
                continue;
            } else {
                sample_count += 1;
                let (series, value_str) = split_sample_line(line)
                    .unwrap_or_else(|| panic!("line {line_no}: malformed sample: {line}"));
                let metric_name = match series.split_once('{') {
                    Some((name, rest)) => {
                        let inner = rest
                            .strip_suffix('}')
                            .unwrap_or_else(|| panic!("line {line_no}: unclosed labels: {line}"));
                        validate_labels(inner, line_no);
                        name
                    }
                    None => series,
                };
                assert!(
                    is_valid_metric_name(metric_name),
                    "line {line_no}: bad metric name {metric_name}"
                );
                assert!(
                    seen_type.contains_key(metric_name),
                    "line {line_no}: sample before TYPE for {metric_name}"
                );
                assert!(
                    seen_help.contains(metric_name),
                    "line {line_no}: sample before HELP for {metric_name}"
                );
                assert!(
                    seen_series.insert(series.to_owned()),
                    "line {line_no}: duplicate series {series}"
                );
                let parsed: f64 = value_str
                    .parse()
                    .unwrap_or_else(|_| panic!("line {line_no}: non-numeric value {value_str}"));
                assert!(parsed.is_finite(), "line {line_no}: non-finite value");
            }
        }
        assert!(sample_count > 0, "expected at least one sample");
    }

    fn is_valid_metric_name(name: &str) -> bool {
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
            return false;
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    }

    fn split_sample_line(line: &str) -> Option<(&str, &str)> {
        let mut in_quotes = false;
        let mut escaped = false;
        let mut split_at = None;
        for (idx, ch) in line.char_indices() {
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
            } else if ch == '"' {
                in_quotes = true;
            } else if ch == ' ' {
                split_at = Some(idx);
                break;
            }
        }
        let idx = split_at?;
        Some((&line[..idx], &line[idx + 1..]))
    }

    fn validate_labels(inner: &str, line_no: usize) {
        let bytes = inner.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let name_start = i;
            while i < bytes.len() && bytes[i] != b'=' {
                i += 1;
            }
            let name = &inner[name_start..i];
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "line {line_no}: invalid label name {name}"
            );
            assert!(i + 1 < bytes.len() && bytes[i] == b'=' && bytes[i + 1] == b'"');
            i += 2;
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => {
                        assert!(
                            i + 1 < bytes.len() && matches!(bytes[i + 1], b'\\' | b'"' | b'n'),
                            "line {line_no}: invalid escape in label {name}"
                        );
                        i += 2;
                    }
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\n' => panic!("line {line_no}: unescaped newline in label {name}"),
                    _ => i += 1,
                }
            }
            assert!(
                closed,
                "line {line_no}: unterminated label value for {name}"
            );
            if i < bytes.len() {
                assert_eq!(
                    bytes[i], b',',
                    "line {line_no}: expected comma between labels"
                );
                i += 1;
            }
        }
    }

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(escape_label_value("plain-name_1"), "plain-name_1");
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
        assert_eq!(escape_label_value("\\\"\\n\n"), "\\\\\\\"\\\\n\\n");
    }

    #[test]
    fn renders_single_network_metrics_with_bounded_cardinality() {
        let mut status = sample_status("net-prod", "prod");
        status.peer_relay = Some(PeerRelayView {
            state: String::from("forwarding"),
            local_enabled: true,
            admin_allowed: true,
            active_sessions: 3,
            max_sessions: 64,
            rate_bps: 12_500,
            forwarded_bytes_in: 1000,
            forwarded_bytes_out: 2000,
            forwarded_packets: 50,
            dropped_congestion: 2,
        });
        let snapshot = MetricsSnapshot {
            status,
            peers: vec![
                sample_peer("db-1", true, Some("direct"), Some(12)),
                sample_peer("api-1", true, Some("relay:us-east-1"), Some(48)),
                sample_peer("worker-1", false, None, None),
            ],
            stats: NodeStats {
                udp_reassembly_timeout: 1,
                udp_reassembly_limit: 2,
                udp_invalid_fragment: 3,
                udp_send_dropped: 4,
                udp_receive_dropped: 5,
            },
        };

        let text = render_metrics(&[snapshot], 1_700_000_120, false);
        assert_valid_prometheus_text(&text);

        assert!(text.contains("latchet_daemon_uptime_seconds 120\n"));
        assert!(text.contains("latchet_control_connected{network=\"net-prod\"} 1\n"));
        assert!(
            text.contains("latchet_control_state{network=\"net-prod\",state=\"registered\"} 1\n")
        );
        assert!(text.contains("latchet_ready{network=\"net-prod\"} 1\n"));
        assert!(text.contains("latchet_map_version{network=\"net-prod\"} 42\n"));
        assert!(text.contains("latchet_peers_visible{network=\"net-prod\"} 3\n"));
        assert!(text.contains("latchet_peers_online{network=\"net-prod\"} 2\n"));
        assert!(text.contains("latchet_peers_direct{network=\"net-prod\"} 1\n"));
        assert!(text.contains("latchet_peers_relayed{network=\"net-prod\"} 1\n"));
        assert!(text.contains("latchet_peer_rtt_min_seconds{network=\"net-prod\"} 0.012\n"));
        assert!(text.contains("latchet_peer_rtt_avg_seconds{network=\"net-prod\"} 0.03\n"));
        assert!(text.contains("latchet_peer_rtt_max_seconds{network=\"net-prod\"} 0.048\n"));
        assert!(
            !text.contains("latchet_peer_rtt_seconds{"),
            "per-peer series must be omitted by default"
        );
        assert!(text.contains("latchet_peer_relay_active_sessions{network=\"net-prod\"} 3\n"));
        assert!(
            text.contains("latchet_peer_relay_forwarded_packets_total{network=\"net-prod\"} 50\n")
        );
        assert!(
            text.contains("latchet_peer_relay_dropped_congestion_total{network=\"net-prod\"} 2\n")
        );
        assert!(text.contains("latchet_udp_reassembly_timeout_total{network=\"net-prod\"} 1\n"));
        assert!(text.contains("latchet_udp_reassembly_limit_total{network=\"net-prod\"} 2\n"));
        assert!(text.contains("latchet_udp_invalid_fragment_total{network=\"net-prod\"} 3\n"));
        assert!(text.contains("latchet_udp_send_dropped_total{network=\"net-prod\"} 4\n"));
        assert!(text.contains("latchet_udp_receive_dropped_total{network=\"net-prod\"} 5\n"));
    }

    #[test]
    fn renders_per_peer_rtt_and_escapes_labels_when_enabled() {
        let snapshot = MetricsSnapshot {
            status: sample_status("net\"1\\a\nb", "prod"),
            peers: vec![
                sample_peer("db\"1\\x\ny", true, Some("direct"), Some(25)),
                sample_peer("edge", true, Some("peer-relay:node-9"), Some(75)),
            ],
            stats: NodeStats::default(),
        };

        let text = render_metrics(&[snapshot], 1_700_000_010, true);
        assert_valid_prometheus_text(&text);
        assert!(text.contains(
            "latchet_peer_rtt_seconds{network=\"net\\\"1\\\\a\\nb\",peer=\"db\\\"1\\\\x\\ny\",path=\"direct\"} 0.025\n"
        ));
        assert!(text.contains(
            "latchet_peer_rtt_seconds{network=\"net\\\"1\\\\a\\nb\",peer=\"edge\",path=\"peer-relay\"} 0.075\n"
        ));
        assert!(!text.contains("latchet_peer_relay_active_sessions"));
    }

    #[test]
    fn renders_multi_network_without_duplicate_headers() {
        let mut status_a = sample_status("net-a", "alpha");
        status_a.map_version = 10;
        let mut status_b = sample_status("net-b", "beta");
        status_b.control.state = String::from("reconnecting");
        status_b.ready = false;
        status_b.map_version = 7;

        let snap_a = MetricsSnapshot {
            status: status_a,
            peers: vec![sample_peer("p1", true, Some("direct"), Some(10))],
            stats: NodeStats {
                udp_send_dropped: 3,
                ..NodeStats::default()
            },
        };
        let snap_b = MetricsSnapshot {
            status: status_b,
            peers: Vec::new(),
            stats: NodeStats {
                udp_send_dropped: 9,
                ..NodeStats::default()
            },
        };

        let text = render_metrics(&[snap_a, snap_b], 1_700_000_050, false);
        assert_valid_prometheus_text(&text);
        assert!(text.contains("latchet_control_connected{network=\"net-a\"} 1\n"));
        assert!(text.contains("latchet_control_connected{network=\"net-b\"} 0\n"));
        assert!(text.contains("latchet_udp_send_dropped_total{network=\"net-a\"} 3\n"));
        assert!(text.contains("latchet_udp_send_dropped_total{network=\"net-b\"} 9\n"));
    }

    #[test]
    fn renders_admin_stats_prometheus_single_and_multi_network() {
        let stats_a = NodeStats {
            udp_reassembly_timeout: 1,
            udp_reassembly_limit: 2,
            udp_invalid_fragment: 3,
            udp_send_dropped: 4,
            udp_receive_dropped: 5,
        };
        let single = render_stats_prometheus(&[(None, &stats_a)]);
        assert_valid_prometheus_text(&single);
        assert!(single.contains("latchet_udp_reassembly_timeout_total 1\n"));
        assert!(single.contains("latchet_udp_receive_dropped_total 5\n"));

        let stats_b = NodeStats {
            udp_send_dropped: 11,
            ..NodeStats::default()
        };
        let multi =
            render_stats_prometheus(&[(Some("net-a"), &stats_a), (Some("net-b"), &stats_b)]);
        assert_valid_prometheus_text(&multi);
        assert!(multi.contains("latchet_udp_send_dropped_total{network=\"net-a\"} 4\n"));
        assert!(multi.contains("latchet_udp_send_dropped_total{network=\"net-b\"} 11\n"));
    }

    #[test]
    fn write_atomic_creates_replaces_and_errors_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "latchet-metrics-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let target = dir.join("latchet.prom");
        write_atomic(&target, b"first\n").expect("initial write");
        assert_eq!(fs::read_to_string(&target).expect("read first"), "first\n");

        write_atomic(&target, b"second\n").expect("atomic replace");
        assert_eq!(
            fs::read_to_string(&target).expect("read second"),
            "second\n"
        );

        // No temporary files left behind.
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "latchet.prom");

        // Missing parent directory fails with NotFound.
        let missing = dir.join("missing-dir").join("latchet.prom");
        let err = write_atomic(&missing, b"x").expect_err("missing parent must fail");
        assert_eq!(err.code, ErrorCode::NotFound);

        // Passing a directory as target fails with InvalidArgument.
        let err = write_atomic(&dir, b"x").expect_err("directory target must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let _ = fs::remove_dir_all(&dir);
    }
}
