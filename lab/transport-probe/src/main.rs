//! Transport path-quality probe for alternating direct UDP, relay UDP, and
//! relay TCP measurements with on-demand QUIC statistics sampling.
//!
//! Usage:
//!   latchet-transport-probe --mode listen [--port 18000] [--name listener]
//!       [--state-dir DIR] [--transport auto|direct-udp|relay-udp|relay-tcp]
//!       [--count N] [--linger-ms MS]
//!   latchet-transport-probe --mode probe --target PEER [--port 18000]
//!       [--name probe] [--state-dir DIR]
//!       [--transport direct-udp|relay-udp|relay-tcp|auto]
//!       [--direction upload|download|echo]
//!       [--seconds 10] [--max-bytes 33554432] [--sample-ms 200]
//!       [--ping-count 15] [--post-ping-count 5]
//!       [--wait-peer-secs 30] [--wait-path-secs 8]
//!       [--network-label NET] [--host-label HOST] [--cycle-id ID]
//!       [--out FILE] [--collapse-ratio R] [--echo-raw]

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_core::node::{Node, NodeConfig, PeerTransportStats, ProbeTransportMode};
use latchet_core::state::StateLocation;
use latchet_proto::discovery::JoinCredential;
use latchet_proto::errors::ErrorObject;
use latchet_proto::identity::{NodeId, NodeName};
use serde::Serialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

const JOIN_ENV: &str = "LATCHET_JOIN";
const BUFFER: usize = 64 * 1024;
const MAGIC: &[u8; 4] = b"LP1\0";
const REPLY_MAGIC: &[u8; 4] = b"LP1R";

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    UploadSink = 1,
    Download = 2,
    Echo = 3,
}

impl Op {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "upload" => Ok(Self::UploadSink),
            "download" => Ok(Self::Download),
            "echo" => Ok(Self::Echo),
            other => Err(format!(
                "unknown --direction '{other}' (expected upload|download|echo)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::UploadSink => "upload",
            Self::Download => "download",
            Self::Echo => "echo",
        }
    }
}

struct Cli {
    values: HashMap<String, String>,
    switches: Vec<String>,
}

impl Cli {
    fn parse() -> Result<Self, String> {
        let known = &[
            "mode",
            "target",
            "port",
            "name",
            "state-dir",
            "transport",
            "direction",
            "seconds",
            "max-bytes",
            "sample-ms",
            "ping-count",
            "post-ping-count",
            "wait-peer-secs",
            "wait-path-secs",
            "network-label",
            "host-label",
            "cycle-id",
            "out",
            "collapse-ratio",
            "count",
            "linger-ms",
        ];
        let flags = &["echo-raw", "help"];
        let mut values = HashMap::new();
        let mut switches = Vec::new();
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let Some(name) = arg.strip_prefix("--") else {
                return Err(format!("unexpected positional argument: {arg}"));
            };
            if flags.contains(&name) {
                switches.push(name.to_owned());
                continue;
            }
            if !known.contains(&name) {
                return Err(format!("unknown option --{name}"));
            }
            let Some(val) = args.next() else {
                return Err(format!("--{name} requires a value"));
            };
            values.insert(name.to_owned(), val);
        }
        Ok(Self { values, switches })
    }

    fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }

    fn str(&self, k: &str, default: &str) -> String {
        self.values
            .get(k)
            .cloned()
            .unwrap_or_else(|| default.to_owned())
    }

    fn opt(&self, k: &str) -> Option<String> {
        self.values.get(k).cloned().filter(|s| !s.is_empty())
    }

    fn u64(&self, k: &str, default: u64) -> Result<u64, String> {
        match self.values.get(k) {
            Some(v) => v
                .parse::<u64>()
                .map_err(|_| format!("--{k} must be an integer, got '{v}'")),
            None => Ok(default),
        }
    }

    fn u16(&self, k: &str, default: u16) -> Result<u16, String> {
        let v = self.u64(k, u64::from(default))?;
        if v == 0 || v > u64::from(u16::MAX) {
            return Err(format!("--{k} must be in 1..=65535"));
        }
        Ok(v as u16)
    }
}

#[derive(Debug, Serialize)]
struct SamplePoint {
    t_ms: u64,
    dt_ms: u64,
    path: String,
    app_tx_bytes: u64,
    app_rx_bytes: u64,
    sent_packets: u64,
    lost_packets: u64,
    lost_bytes: u64,
    acked_bytes: u64,
    d_sent_packets: u64,
    d_lost_packets: u64,
    d_acked_bytes: u64,
    loss_rate_window: Option<f64>,
    app_goodput_mbps: f64,
    quic_delivery_mbps: f64,
    bbr_delivery_mbps: f64,
    rtt_min_ms: f64,
    rtt_smoothed_ms: f64,
    rtt_latest_est_ms: f64,
    rtt_jitter_ms: f64,
    bytes_in_flight: u64,
    cwnd_bytes: u64,
    congestion_events: u64,
    udp_tx_bytes: u64,
    udp_rx_bytes: u64,
    bbr_mode: &'static str,
    policed_mbps: f64,
}

#[derive(Debug, Serialize)]
struct PingSummary {
    samples: usize,
    failures: usize,
    min_ms: Option<f64>,
    p50_ms: Option<f64>,
    p95_ms: Option<f64>,
    max_ms: Option<f64>,
    mean_ms: Option<f64>,
    stddev_ms: Option<f64>,
    jitter_rfc3550_ms: Option<f64>,
    raw_ms: Vec<f64>,
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn bbr_mode_str(mode: u8) -> &'static str {
    match mode {
        0 => "startup",
        1 => "drain",
        2 => "probe_bw",
        3 => "probe_rtt",
        4 => "probe_bw_policed",
        _ => "unknown",
    }
}

fn parse_transport(text: &str) -> Result<ProbeTransportMode, String> {
    match text {
        "auto" => Ok(ProbeTransportMode::Auto),
        "direct-udp" | "direct" => Ok(ProbeTransportMode::DirectUdp),
        "relay-udp" => Ok(ProbeTransportMode::RelayUdp),
        "relay-tcp" => Ok(ProbeTransportMode::RelayTcp),
        other => Err(format!(
            "unknown --transport '{other}' (expected auto|direct-udp|relay-udp|relay-tcp)"
        )),
    }
}

fn transport_name(mode: ProbeTransportMode) -> &'static str {
    match mode {
        ProbeTransportMode::Auto => "auto",
        ProbeTransportMode::DirectUdp => "direct-udp",
        ProbeTransportMode::RelayUdp => "relay-udp",
        ProbeTransportMode::RelayTcp => "relay-tcp",
    }
}

fn build_node_config(cli: &Cli) -> Result<NodeConfig, String> {
    let location = match cli.opt("state-dir") {
        Some(dir) => StateLocation::directory(PathBuf::from(dir)),
        None => StateLocation::memory(),
    };
    let mut config = NodeConfig::new(location);
    if let Ok(raw) = std::env::var(JOIN_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            match JoinCredential::parse(trimmed) {
                Ok(JoinCredential::Token(token)) => config.token = Some(*token),
                Ok(JoinCredential::Short(short)) => config.short_key = Some(short),
                Err(_) => return Err(format!("{JOIN_ENV} is not a valid join credential")),
            }
        }
    }
    if let Some(name) = cli.opt("name") {
        let parsed = NodeName::parse(&name).map_err(|_| format!("invalid node name '{name}'"))?;
        config.name = Some(parsed);
    }
    Ok(config)
}

fn path_string(node: &Node, peer_key: NodeId) -> String {
    node.status()
        .peers
        .into_iter()
        .find(|entry| entry.peer.key == peer_key)
        .and_then(|entry| entry.path)
        .map(|path| path.kind.to_string())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn path_matches(mode: ProbeTransportMode, path: &str) -> bool {
    match mode {
        ProbeTransportMode::Auto => path != "unknown",
        ProbeTransportMode::DirectUdp => path == "direct",
        ProbeTransportMode::RelayUdp => {
            path.starts_with("relay:") && !path.starts_with("relay-tcp:")
        }
        ProbeTransportMode::RelayTcp => path.starts_with("relay-tcp:"),
    }
}

fn fill_pattern(buf: &mut [u8]) {
    const SEED: &[u8] = b"latchet-transport-probe-payload-";
    for (idx, b) in buf.iter_mut().enumerate() {
        *b = SEED[idx % SEED.len()];
    }
}

fn percentile_f64(vals: &[f64], pct: usize) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = (sorted.len() - 1) * pct / 100;
    Some(sorted[idx])
}

/// Median goodput of the last ten successful runs with the same host, network,
/// target, transport and direction. `None` below three such runs, so a fresh
/// host never raises an anomaly.
///
/// The hourly runner writes one file per UTC day, so the runs are read from
/// `out_path` and then from the older files beside it, newest first. Reading
/// only the current file left the first runs of every day without a baseline
/// and let a collapse that lasted all day become its own baseline.
fn recent_goodput_median(out_path: &str, probe: &serde_json::Value) -> Option<f64> {
    let recent = recent_goodputs(Path::new(out_path), probe, 10);
    if recent.len() < 3 {
        return None;
    }
    percentile_f64(&recent, 50)
}

/// Up to `limit` goodputs of matching successful runs, newest first, from
/// `out_path` and the files in its directory with the same extension whose
/// names sort before it (the day files of earlier days).
fn recent_goodputs(out_path: &Path, probe: &serde_json::Value, limit: usize) -> Vec<f64> {
    let same = |rec: &serde_json::Value| {
        [
            "host",
            "network",
            "target",
            "requested_transport",
            "direction",
        ]
        .iter()
        .all(|k| rec.get(*k) == probe.get(*k))
    };
    let mut files = vec![out_path.to_path_buf()];
    if let Some(name) = out_path.file_name() {
        let dir = match out_path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let mut older: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension() == out_path.extension()
                    && path.file_name().is_some_and(|other| other < name)
            })
            .collect();
        older.sort_unstable_by(|a, b| b.cmp(a));
        files.extend(older);
    }
    let mut recent = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let runs: Vec<f64> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|r| r.get("ok") == Some(&json!(true)) && same(r))
            .filter_map(|r| r.get("app_goodput_mbps")?.as_f64())
            .collect();
        for goodput in runs.into_iter().rev() {
            recent.push(goodput);
            if recent.len() == limit {
                return recent;
            }
        }
    }
    recent
}

fn summarize_pings(raw_us: &[u64], failures: usize) -> PingSummary {
    let raw_ms: Vec<f64> = raw_us.iter().map(|&us| us as f64 / 1000.0).collect();
    if raw_ms.is_empty() {
        return PingSummary {
            samples: 0,
            failures,
            min_ms: None,
            p50_ms: None,
            p95_ms: None,
            max_ms: None,
            mean_ms: None,
            stddev_ms: None,
            jitter_rfc3550_ms: None,
            raw_ms,
        };
    }
    let min_ms = raw_ms.iter().copied().reduce(f64::min);
    let max_ms = raw_ms.iter().copied().reduce(f64::max);
    let mean = raw_ms.iter().sum::<f64>() / raw_ms.len() as f64;
    let var = raw_ms
        .iter()
        .map(|&v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / raw_ms.len() as f64;
    let mut jitter = 0.0f64;
    for pair in raw_ms.windows(2) {
        let d = (pair[1] - pair[0]).abs();
        jitter += (d - jitter) / 16.0;
    }
    PingSummary {
        samples: raw_ms.len(),
        failures,
        min_ms,
        p50_ms: percentile_f64(&raw_ms, 50),
        p95_ms: percentile_f64(&raw_ms, 95),
        max_ms,
        mean_ms: Some(mean),
        stddev_ms: Some(var.sqrt()),
        jitter_rfc3550_ms: Some(jitter),
        raw_ms,
    }
}

async fn run_pings(node: &Node, peer_key: NodeId, count: usize, spacing: Duration) -> PingSummary {
    let mut samples = Vec::with_capacity(count);
    let mut failures = 0usize;
    for i in 0..count {
        if i > 0 && !spacing.is_zero() {
            tokio::time::sleep(spacing).await;
        }
        let t0 = Instant::now();
        match tokio::time::timeout(Duration::from_secs(5), node.ping(peer_key)).await {
            Ok(Ok(())) => samples.push(t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64),
            _ => failures += 1,
        }
    }
    summarize_pings(&samples, failures)
}

fn emit_record(out_path: Option<&str>, value: &serde_json::Value) {
    let line = value.to_string();
    println!("{line}");
    if let Some(path) = out_path {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn err_json(
    cli: &Cli,
    mode: ProbeTransportMode,
    direction: Op,
    code: &str,
    message: &str,
) -> serde_json::Value {
    json!({
        "schema": "latchet-transport-probe/v1",
        "ts_unix": unix_secs(),
        "ok": false,
        "cycle_id": cli.opt("cycle-id"),
        "network": cli.str("network-label", "unknown"),
        "host": cli.str("host-label", "unknown"),
        "target": cli.opt("target"),
        "requested_transport": transport_name(mode),
        "direction": direction.as_str(),
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn core_err_exit(
    cli: &Cli,
    mode: ProbeTransportMode,
    direction: Op,
    error: &ErrorObject,
) -> ExitCode {
    let rec = err_json(cli, mode, direction, error.code.as_str(), &error.message);
    emit_record(cli.opt("out").as_deref(), &rec);
    ExitCode::FAILURE
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();

    let cli = match Cli::parse() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    if cli.has("help") {
        println!(
            "Usage:\n  latchet-transport-probe --mode listen [--port 18000] [--name listener] [--state-dir DIR] [--transport auto|direct-udp|relay-udp|relay-tcp]\n  latchet-transport-probe --mode probe --target PEER [--port 18000] [--transport direct-udp|relay-udp|relay-tcp] [--direction upload|download|echo] [--seconds 10] [--max-bytes 33554432] [--sample-ms 200] [--out FILE]"
        );
        return ExitCode::SUCCESS;
    }

    let mode_str = cli.str("mode", "");
    match mode_str.as_str() {
        "listen" => run_listen(&cli).await,
        "probe" => run_probe(&cli).await,
        "" => {
            eprintln!("error: --mode listen|probe is required");
            ExitCode::from(2)
        }
        other => {
            eprintln!("error: unknown --mode '{other}'");
            ExitCode::from(2)
        }
    }
}

async fn run_listen(cli: &Cli) -> ExitCode {
    let port = match cli.u16("port", 18000) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let count = match cli.u64("count", u64::MAX) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let linger_ms = match cli.u64("linger-ms", 1000) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let transport = match parse_transport(&cli.str("transport", "auto")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let config = match build_node_config(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let node = match Node::start_with_probe(config, transport).await {
        Ok(n) => n,
        Err(e) => {
            println!(
                "{}",
                json!({"event": "error", "code": e.code.as_str(), "message": e.message})
            );
            return ExitCode::FAILURE;
        }
    };
    let mut events = node.events();
    tokio::spawn(async move { while events.recv().await.is_some() {} });

    let mut listener = match node.listen_tcp(port).await {
        Ok(l) => l,
        Err(e) => {
            println!(
                "{}",
                json!({"event": "error", "code": e.code.as_str(), "message": e.message})
            );
            let _ = node.shutdown().await;
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{}",
        json!({
            "event": "listening",
            "port": listener.port(),
            "name": node.name().map(|n| n.as_str().to_owned()),
            "node_id": node.node_id().to_hex(),
            "transport": transport_name(transport),
        })
    );

    let mut conns = JoinSet::new();
    let mut served = 0u64;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    while served < count {
        tokio::select! {
            _ = &mut ctrl_c => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => {
                    served += 1;
                    conns.spawn(handle_listener_stream(stream));
                    while conns.try_join_next().is_some() {}
                }
                Err(_) => break,
            }
        }
    }
    while conns.join_next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(linger_ms)).await;
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

async fn handle_listener_stream(mut stream: latchet_core::session::TcpStream) {
    let mut first = [0u8; 4];
    let Ok(n) = stream.read(&mut first).await else {
        return;
    };
    if n == 0 {
        return;
    }
    if n == 4 && &first == MAGIC {
        let mut hdr = [0u8; 12];
        if stream.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let op = hdr[0];
        let param = u64::from_be_bytes(hdr[4..12].try_into().expect("8 bytes"));
        let ack = stream.send_ack();
        let (mut reader, mut writer) = tokio::io::split(stream);
        match op {
            1 => {
                // UploadSink: drain until EOF, then return byte count and elapsed us.
                let started = Instant::now();
                let mut total = 0u64;
                let mut buf = vec![0u8; BUFFER];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(r) => total += r as u64,
                        Err(_) => return,
                    }
                }
                let elapsed_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                let mut reply = [0u8; 20];
                reply[..4].copy_from_slice(REPLY_MAGIC);
                reply[4..12].copy_from_slice(&total.to_be_bytes());
                reply[12..20].copy_from_slice(&elapsed_us.to_be_bytes());
                let _ = writer.write_all(&reply).await;
                let _ = writer.shutdown().await;
                let _ = ack.wait().await;
            }
            2 => {
                // Download: stream `param` deterministic bytes to client.
                let mut buf = vec![0u8; BUFFER];
                fill_pattern(&mut buf);
                let mut sent = 0u64;
                while sent < param {
                    let chunk = (param - sent).min(BUFFER as u64) as usize;
                    if writer.write_all(&buf[..chunk]).await.is_err() {
                        return;
                    }
                    sent += chunk as u64;
                }
                let _ = writer.shutdown().await;
                let _ = ack.wait().await;
            }
            _ => {
                // Echo mode.
                let mut buf = vec![0u8; BUFFER];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(r) => {
                            if writer.write_all(&buf[..r]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = writer.shutdown().await;
                let _ = ack.wait().await;
            }
        }
    } else {
        // Compatibility raw echo (e.g. plain node-dial / node-bench).
        let ack = stream.send_ack();
        let (mut reader, mut writer) = tokio::io::split(stream);
        if writer.write_all(&first[..n]).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; BUFFER];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(r) => {
                    if writer.write_all(&buf[..r]).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
        let _ = writer.shutdown().await;
        let _ = ack.wait().await;
    }
}

/// Bounds userspace write-ahead to max(256 KiB, 4 * cwnd) bytes above QUIC ACKed
/// progress so slow shaped paths do not queue 8 MiB in stream buffers past `deadline`.
async fn wait_write_budget(
    node: &Node,
    peer_key: NodeId,
    baseline_acked: u64,
    written: u64,
    deadline: Option<Instant>,
) -> bool {
    loop {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return false;
        }
        let Some(st) = node.probe_peer_stats(peer_key) else {
            return written < 262_144;
        };
        let acked = st.acked_bytes.saturating_sub(baseline_acked);
        let budget = st
            .cwnd_bytes
            .saturating_mul(4)
            .clamp(262_144, 8 * 1024 * 1024);
        if written.saturating_sub(acked) < budget {
            return true;
        }
        let step = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return false;
                }
                Duration::from_millis(2).min(rem)
            }
            None => Duration::from_millis(2),
        };
        tokio::time::sleep(step).await;
    }
}

async fn run_probe(cli: &Cli) -> ExitCode {
    let transport = match parse_transport(&cli.str("transport", "auto")) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let direction = match Op::parse(&cli.str("direction", "upload")) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let target = match cli.opt("target") {
        Some(t) => t,
        None => {
            eprintln!("error: --target is required for --mode probe");
            return ExitCode::from(2);
        }
    };
    let port = match cli.u16("port", 18000) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let seconds = cli.u64("seconds", 10).unwrap_or(10);
    let max_bytes = cli
        .u64("max-bytes", 32 * 1024 * 1024)
        .unwrap_or(32 * 1024 * 1024);
    if seconds == 0 && max_bytes == 0 {
        eprintln!("error: at least one of --seconds or --max-bytes must be > 0");
        return ExitCode::from(2);
    }
    let sample_ms = cli.u64("sample-ms", 200).unwrap_or(200).max(50);
    let ping_count = cli.u64("ping-count", 15).unwrap_or(15) as usize;
    let post_ping_count = cli.u64("post-ping-count", 5).unwrap_or(5) as usize;
    let wait_peer_secs = cli.u64("wait-peer-secs", 30).unwrap_or(30);
    let wait_path_secs = cli.u64("wait-path-secs", 8).unwrap_or(8);
    let out_path = cli.opt("out");
    let echo_raw = cli.has("echo-raw");

    let config = match build_node_config(cli) {
        Ok(c) => c,
        Err(e) => {
            let rec = err_json(cli, transport, direction, "usage", &e);
            emit_record(out_path.as_deref(), &rec);
            return ExitCode::from(2);
        }
    };

    let t_boot = Instant::now();
    let node = match Node::start_with_probe(config, transport).await {
        Ok(n) => n,
        Err(e) => return core_err_exit(cli, transport, direction, &e),
    };
    let mut events = node.events();
    tokio::spawn(async move { while events.recv().await.is_some() {} });

    let peer_deadline = Instant::now() + Duration::from_secs(wait_peer_secs);
    let peer_key = loop {
        if let Some(p) = node.peers().into_iter().find(|p| {
            p.name.as_str() == target || p.key.to_hex() == target || p.ip.to_string() == target
        }) {
            break p.key;
        }
        if Instant::now() >= peer_deadline {
            let rec = err_json(
                cli,
                transport,
                direction,
                "peer_timeout",
                &format!(
                    "target '{target}' did not appear in network map within {wait_peer_secs}s"
                ),
            );
            emit_record(out_path.as_deref(), &rec);
            let _ = node.shutdown().await;
            return ExitCode::FAILURE;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let ping_start = Instant::now();
    if let Err(e) = tokio::time::timeout(Duration::from_secs(15), node.ping(peer_key))
        .await
        .unwrap_or_else(|_| {
            Err(ErrorObject::new(
                latchet_proto::errors::ErrorCode::Timeout,
                "initial peer ping timed out",
            ))
        })
    {
        let rec = err_json(cli, transport, direction, e.code.as_str(), &e.message);
        emit_record(out_path.as_deref(), &rec);
        let _ = node.shutdown().await;
        return ExitCode::FAILURE;
    }
    let first_ping_ms = ping_start.elapsed().as_millis() as u64;

    // Wait for the requested transport mode to settle when requested.
    let path_wait_start = Instant::now();
    let path_deadline = path_wait_start + Duration::from_secs(wait_path_secs);
    let mut start_path = path_string(&node, peer_key);
    let mut last_keepalive_ping = Instant::now();
    while !path_matches(transport, &start_path) && Instant::now() < path_deadline {
        if last_keepalive_ping.elapsed() >= Duration::from_millis(400) {
            let _ = tokio::time::timeout(Duration::from_secs(2), node.ping(peer_key)).await;
            last_keepalive_ping = Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        start_path = path_string(&node, peer_key);
    }
    let path_wait_ms = path_wait_start.elapsed().as_millis() as u64;
    let setup_ms = t_boot.elapsed().as_millis() as u64;

    let pre_ping = run_pings(&node, peer_key, ping_count, Duration::from_millis(40)).await;

    let stats_before = node.probe_peer_stats(peer_key);
    let dial_started = Instant::now();
    let mut stream =
        match tokio::time::timeout(Duration::from_secs(15), node.dial_tcp(peer_key, port)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                let rec = err_json(cli, transport, direction, e.code.as_str(), &e.message);
                emit_record(out_path.as_deref(), &rec);
                let _ = node.shutdown().await;
                return ExitCode::FAILURE;
            }
            Err(_) => {
                let rec = err_json(
                    cli,
                    transport,
                    direction,
                    "timeout",
                    "dial_tcp timed out after 15s",
                );
                emit_record(out_path.as_deref(), &rec);
                let _ = node.shutdown().await;
                return ExitCode::FAILURE;
            }
        };
    let dial_ms = dial_started.elapsed().as_millis() as u64;

    if !echo_raw {
        let mut hdr = [0u8; 16];
        hdr[..4].copy_from_slice(MAGIC);
        hdr[4] = direction as u8;
        let param = if direction == Op::Download {
            if max_bytes > 0 {
                max_bytes
            } else {
                128 * 1024 * 1024
            }
        } else {
            0
        };
        hdr[8..16].copy_from_slice(&param.to_be_bytes());
        if let Err(e) = stream.write_all(&hdr).await {
            let rec = err_json(cli, transport, direction, "io_error", &e.to_string());
            emit_record(out_path.as_deref(), &rec);
            let _ = node.shutdown().await;
            return ExitCode::FAILURE;
        }
    }

    let app_tx = Arc::new(AtomicU64::new(0));
    let app_rx = Arc::new(AtomicU64::new(0));
    let sampling_done = Arc::new(AtomicBool::new(false));

    let sampler_node = node.clone();
    let sampler_tx = Arc::clone(&app_tx);
    let sampler_rx = Arc::clone(&app_rx);
    let sampler_stop = Arc::clone(&sampling_done);
    let baseline_stats = stats_before.unwrap_or_default();
    let transfer_started = Instant::now();
    let sampler = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(sample_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        let mut prev_t = Instant::now();
        let mut prev_stats = baseline_stats;
        let mut prev_app = 0u64;
        let mut samples = Vec::new();
        while !sampler_stop.load(Ordering::Acquire) {
            ticker.tick().await;
            if sampler_stop.load(Ordering::Acquire) {
                break;
            }
            let now = Instant::now();
            let dt_s = now.duration_since(prev_t).as_secs_f64().max(1e-6);
            let dt_ms = now.duration_since(prev_t).as_millis() as u64;
            let cur = sampler_node
                .probe_peer_stats(peer_key)
                .unwrap_or(prev_stats);
            let cur_tx = sampler_tx.load(Ordering::Relaxed);
            let cur_rx = sampler_rx.load(Ordering::Relaxed);
            let cur_app = match direction {
                Op::UploadSink => cur_tx,
                Op::Download => cur_rx,
                Op::Echo => cur_tx + cur_rx,
            };
            let d_sent = cur.sent_packets.saturating_sub(prev_stats.sent_packets);
            let d_lost = cur.lost_packets.saturating_sub(prev_stats.lost_packets);
            let d_acked = cur.acked_bytes.saturating_sub(prev_stats.acked_bytes);
            let d_app = cur_app.saturating_sub(prev_app);
            let loss_win = if d_sent > 0 {
                Some(d_lost as f64 / d_sent as f64)
            } else {
                None
            };
            samples.push(SamplePoint {
                t_ms: now.duration_since(transfer_started).as_millis() as u64,
                dt_ms,
                path: path_string(&sampler_node, peer_key),
                app_tx_bytes: cur_tx,
                app_rx_bytes: cur_rx,
                sent_packets: cur.sent_packets.saturating_sub(baseline_stats.sent_packets),
                lost_packets: cur.lost_packets.saturating_sub(baseline_stats.lost_packets),
                lost_bytes: cur.lost_bytes.saturating_sub(baseline_stats.lost_bytes),
                acked_bytes: cur.acked_bytes.saturating_sub(baseline_stats.acked_bytes),
                d_sent_packets: d_sent,
                d_lost_packets: d_lost,
                d_acked_bytes: d_acked,
                loss_rate_window: loss_win,
                app_goodput_mbps: d_app as f64 * 8.0 / dt_s / 1_000_000.0,
                quic_delivery_mbps: d_acked as f64 * 8.0 / dt_s / 1_000_000.0,
                bbr_delivery_mbps: cur.bbr_delivery_bps as f64 / 1_000_000.0,
                rtt_min_ms: cur.rtt_min_us as f64 / 1000.0,
                rtt_smoothed_ms: cur.rtt_smoothed_us as f64 / 1000.0,
                rtt_latest_est_ms: cur.rtt_latest_est_us as f64 / 1000.0,
                rtt_jitter_ms: cur.rtt_jitter_us as f64 / 1000.0,
                bytes_in_flight: cur.bytes_in_flight,
                cwnd_bytes: cur.cwnd_bytes,
                congestion_events: cur
                    .congestion_events
                    .saturating_sub(baseline_stats.congestion_events),
                udp_tx_bytes: cur.udp_tx_bytes.saturating_sub(baseline_stats.udp_tx_bytes),
                udp_rx_bytes: cur.udp_rx_bytes.saturating_sub(baseline_stats.udp_rx_bytes),
                bbr_mode: bbr_mode_str(cur.bbr_mode),
                policed_mbps: cur.policed_bw_bps as f64 / 1_000_000.0,
            });
            prev_t = now;
            prev_stats = cur;
            prev_app = cur_app;
        }
        samples
    });

    let duration_cap = if seconds > 0 {
        Some(Duration::from_secs(seconds))
    } else {
        None
    };
    let byte_cap = if max_bytes > 0 { Some(max_bytes) } else { None };

    let mut remote_rx_bytes: Option<u64> = None;
    let mut remote_rx_ms: Option<f64> = None;
    let baseline_acked = baseline_stats.acked_bytes;
    let transfer_result: Result<(), String> = match direction {
        Op::UploadSink => {
            let ack = stream.send_ack();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut buf = vec![0u8; BUFFER];
            fill_pattern(&mut buf);
            let mut written = 0u64;
            let deadline = duration_cap.map(|d| Instant::now() + d);
            let mut write_err: Option<String> = None;
            loop {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    break;
                }
                if byte_cap.is_some_and(|cap| written >= cap) {
                    break;
                }
                if !wait_write_budget(&node, peer_key, baseline_acked, written, deadline).await {
                    break;
                }
                let chunk = match byte_cap {
                    Some(cap) => ((cap - written).min(BUFFER as u64)) as usize,
                    None => BUFFER,
                };
                let write_fut = writer.write(&buf[..chunk]);
                let res = match deadline {
                    Some(dl) => {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::time::timeout(rem, write_fut).await.ok()
                    }
                    None => Some(write_fut.await),
                };
                match res {
                    Some(Ok(0)) => {
                        write_err = Some("stream write returned 0 bytes".to_owned());
                        break;
                    }
                    Some(Ok(n)) => {
                        written += n as u64;
                        app_tx.store(written, Ordering::Relaxed);
                    }
                    Some(Err(e)) => {
                        write_err = Some(format!("write: {e}"));
                        break;
                    }
                    None => break,
                }
            }
            if let Some(err) = write_err {
                Err(err)
            } else if let Err(e) = writer.shutdown().await {
                Err(format!("shutdown: {e}"))
            } else if let Err(e) = tokio::time::timeout(Duration::from_secs(120), ack.wait())
                .await
                .map_err(|_| "send_ack timeout".to_owned())
                .and_then(|r| r.map_err(|e| e.to_string()))
            {
                Err(e)
            } else if !echo_raw {
                let mut reply = [0u8; 20];
                match tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut reply))
                    .await
                {
                    Ok(Ok(_)) if &reply[..4] == REPLY_MAGIC => {
                        remote_rx_bytes =
                            Some(u64::from_be_bytes(reply[4..12].try_into().expect("8")));
                        let us = u64::from_be_bytes(reply[12..20].try_into().expect("8"));
                        remote_rx_ms = Some(us as f64 / 1000.0);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            } else {
                Ok(())
            }
        }
        Op::Download => {
            let mut buf = vec![0u8; BUFFER];
            let mut total = 0u64;
            let deadline = duration_cap.map(|d| Instant::now() + d);
            let mut err_msg = None;
            loop {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    break;
                }
                let fut = stream.read(&mut buf);
                let res = match deadline {
                    Some(dl) => {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::time::timeout(rem, fut).await.ok()
                    }
                    None => Some(fut.await),
                };
                match res {
                    Some(Ok(0)) | None => break,
                    Some(Ok(r)) => {
                        total += r as u64;
                        app_rx.store(total, Ordering::Relaxed);
                        if byte_cap.is_some_and(|cap| total >= cap) {
                            break;
                        }
                    }
                    Some(Err(e)) => {
                        err_msg = Some(format!("read: {e}"));
                        break;
                    }
                }
            }
            match err_msg {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        Op::Echo => {
            let ack = stream.send_ack();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let tx_ctr = Arc::clone(&app_tx);
            let tx_node = node.clone();
            let sender_task = tokio::spawn(async move {
                let mut buf = vec![0u8; BUFFER];
                fill_pattern(&mut buf);
                let mut written = 0u64;
                let deadline = duration_cap.map(|d| Instant::now() + d);
                loop {
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        break;
                    }
                    if byte_cap.is_some_and(|cap| written >= cap) {
                        break;
                    }
                    if !wait_write_budget(&tx_node, peer_key, baseline_acked, written, deadline)
                        .await
                    {
                        break;
                    }
                    let chunk = match byte_cap {
                        Some(cap) => ((cap - written).min(BUFFER as u64)) as usize,
                        None => BUFFER,
                    };
                    let write_fut = writer.write_all(&buf[..chunk]);
                    let res = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            tokio::time::timeout(rem, write_fut).await.ok()
                        }
                        None => Some(write_fut.await),
                    };
                    match res {
                        Some(Ok(())) => {
                            written += chunk as u64;
                            tx_ctr.store(written, Ordering::Relaxed);
                        }
                        Some(Err(e)) => return Err(format!("echo write: {e}")),
                        None => break,
                    }
                }
                writer
                    .shutdown()
                    .await
                    .map_err(|e| format!("shutdown: {e}"))?;
                tokio::time::timeout(Duration::from_secs(120), ack.wait())
                    .await
                    .map_err(|_| "send_ack timeout".to_owned())?
                    .map_err(|e| e.to_string())?;
                Ok::<u64, String>(written)
            });
            let mut rx_buf = vec![0u8; BUFFER];
            let mut rx_total = 0u64;
            let mut rx_err = None;
            loop {
                match tokio::time::timeout(Duration::from_secs(120), reader.read(&mut rx_buf)).await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(r)) => {
                        rx_total += r as u64;
                        app_rx.store(rx_total, Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        rx_err = Some(format!("echo read: {e}"));
                        break;
                    }
                    Err(_) => {
                        rx_err = Some("echo read timeout".to_owned());
                        break;
                    }
                }
            }
            let tx_res = sender_task
                .await
                .map_err(|e| format!("join: {e}"))
                .and_then(|r| r);
            match (tx_res, rx_err) {
                (Ok(_), None) => Ok(()),
                (Err(e), _) | (_, Some(e)) => Err(e),
            }
        }
    };

    let transfer_secs = transfer_started.elapsed().as_secs_f64().max(1e-6);
    sampling_done.store(true, Ordering::Release);
    let samples = sampler.await.unwrap_or_default();
    let stats_after = node.probe_peer_stats(peer_key);
    let end_path = path_string(&node, peer_key);
    let post_ping = run_pings(&node, peer_key, post_ping_count, Duration::from_millis(40)).await;
    let _ = node.shutdown().await;

    if let Err(err_msg) = transfer_result {
        let rec = err_json(cli, transport, direction, "transfer_error", &err_msg);
        emit_record(out_path.as_deref(), &rec);
        return ExitCode::FAILURE;
    }

    let final_tx = app_tx.load(Ordering::Relaxed);
    let final_rx = app_rx.load(Ordering::Relaxed);
    let app_bytes = match direction {
        Op::UploadSink => remote_rx_bytes.unwrap_or(final_tx),
        Op::Download => final_rx,
        Op::Echo => final_tx + final_rx,
    };
    let app_goodput_mbps = app_bytes as f64 * 8.0 / transfer_secs / 1_000_000.0;

    let quic_summary = build_quic_summary(
        stats_before.as_ref(),
        stats_after.as_ref(),
        transfer_secs,
        &samples,
    );

    // A run far below this host's recent goodput on the same path is flagged:
    // a partly lossy path can collapse throughput without any error.
    let collapse_ratio = cli
        .opt("collapse-ratio")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.3);
    let identity = json!({
        "host": cli.str("host-label", "unknown"),
        "network": cli.str("network-label", "unknown"),
        "target": target,
        "requested_transport": transport_name(transport),
        "direction": direction.as_str(),
    });
    let goodput_baseline_mbps = out_path
        .as_deref()
        .and_then(|p| recent_goodput_median(p, &identity));
    let goodput_anomaly =
        goodput_baseline_mbps.is_some_and(|b| app_goodput_mbps < b * collapse_ratio);

    let record = json!({
        "schema": "latchet-transport-probe/v1",
        "ts_unix": unix_secs(),
        "ok": true,
        "cycle_id": cli.opt("cycle-id"),
        "network": cli.str("network-label", "unknown"),
        "host": cli.str("host-label", "unknown"),
        "target": target,
        "peer_key": peer_key.to_hex(),
        "port": port,
        "requested_transport": transport_name(transport),
        "direction": direction.as_str(),
        "start_path": start_path,
        "end_path": end_path,
        "expected_path_matched": path_matches(transport, &start_path) && path_matches(transport, &end_path),
        "setup_ms": setup_ms,
        "first_ping_ms": first_ping_ms,
        "path_wait_ms": path_wait_ms,
        "dial_ms": dial_ms,
        "transfer_secs": transfer_secs,
        "app_tx_bytes": final_tx,
        "app_rx_bytes": final_rx,
        "remote_rx_bytes": remote_rx_bytes,
        "remote_rx_ms": remote_rx_ms,
        "app_bytes": app_bytes,
        "app_goodput_mbps": app_goodput_mbps,
        "goodput_baseline_mbps": goodput_baseline_mbps,
        "goodput_anomaly": goodput_anomaly,
        "quic_summary": quic_summary,
        "pre_ping_ms": pre_ping,
        "post_ping_ms": post_ping,
        "samples": samples,
    });
    emit_record(out_path.as_deref(), &record);
    ExitCode::SUCCESS
}

fn build_quic_summary(
    before: Option<&PeerTransportStats>,
    after: Option<&PeerTransportStats>,
    transfer_secs: f64,
    samples: &[SamplePoint],
) -> serde_json::Value {
    let (Some(b), Some(a)) = (before, after) else {
        return serde_json::Value::Null;
    };
    let sent_packets = a.sent_packets.saturating_sub(b.sent_packets);
    let lost_packets = a.lost_packets.saturating_sub(b.lost_packets);
    let lost_bytes = a.lost_bytes.saturating_sub(b.lost_bytes);
    let acked_bytes = a.acked_bytes.saturating_sub(b.acked_bytes);
    let congestion_events = a.congestion_events.saturating_sub(b.congestion_events);
    let udp_tx_bytes = a.udp_tx_bytes.saturating_sub(b.udp_tx_bytes);
    let udp_rx_bytes = a.udp_rx_bytes.saturating_sub(b.udp_rx_bytes);
    let udp_tx_datagrams = a.udp_tx_datagrams.saturating_sub(b.udp_tx_datagrams);
    let udp_rx_datagrams = a.udp_rx_datagrams.saturating_sub(b.udp_rx_datagrams);
    let acks_rx = a.acks_rx.saturating_sub(b.acks_rx);
    let loss_rate = if sent_packets > 0 {
        Some(lost_packets as f64 / sent_packets as f64)
    } else {
        None
    };
    let srtts: Vec<f64> = samples.iter().map(|s| s.rtt_smoothed_ms).collect();
    let jitters: Vec<f64> = samples.iter().map(|s| s.rtt_jitter_ms).collect();
    let bbrs: Vec<f64> = samples
        .iter()
        .map(|s| s.bbr_delivery_mbps)
        .filter(|&v| v > 0.0)
        .collect();
    let inflights: Vec<f64> = samples.iter().map(|s| s.bytes_in_flight as f64).collect();
    let cwnds: Vec<f64> = samples.iter().map(|s| s.cwnd_bytes as f64).collect();

    json!({
        "sent_packets": sent_packets,
        "lost_packets": lost_packets,
        "lost_bytes": lost_bytes,
        "loss_rate": loss_rate,
        "acked_bytes": acked_bytes,
        "quic_delivery_mbps": acked_bytes as f64 * 8.0 / transfer_secs / 1_000_000.0,
        "bbr_delivery_p50_mbps": percentile_f64(&bbrs, 50).unwrap_or(a.bbr_delivery_bps as f64 / 1_000_000.0),
        "bbr_delivery_max_mbps": bbrs.iter().copied().reduce(f64::max).unwrap_or(a.bbr_delivery_bps as f64 / 1_000_000.0),
        "rtt_min_ms": a.rtt_min_us as f64 / 1000.0,
        "rtt_smoothed_end_ms": a.rtt_smoothed_us as f64 / 1000.0,
        "rtt_smoothed_min_ms": srtts.iter().copied().reduce(f64::min),
        "rtt_smoothed_p50_ms": percentile_f64(&srtts, 50),
        "rtt_smoothed_p95_ms": percentile_f64(&srtts, 95),
        "rtt_smoothed_max_ms": srtts.iter().copied().reduce(f64::max),
        "rtt_jitter_end_ms": a.rtt_jitter_us as f64 / 1000.0,
        "rtt_jitter_p50_ms": percentile_f64(&jitters, 50),
        "rtt_jitter_p95_ms": percentile_f64(&jitters, 95),
        "rtt_jitter_max_ms": jitters.iter().copied().reduce(f64::max),
        "bytes_in_flight_end": a.bytes_in_flight,
        "bytes_in_flight_p50": percentile_f64(&inflights, 50).map(|v| v as u64).unwrap_or(a.bytes_in_flight),
        "bytes_in_flight_max": inflights.iter().copied().reduce(f64::max).map(|v| v as u64).unwrap_or(a.bytes_in_flight),
        "cwnd_end_bytes": a.cwnd_bytes,
        "cwnd_min_bytes": cwnds.iter().copied().reduce(f64::min).map(|v| v as u64).unwrap_or(a.cwnd_bytes),
        "cwnd_p50_bytes": percentile_f64(&cwnds, 50).map(|v| v as u64).unwrap_or(a.cwnd_bytes),
        "congestion_events": congestion_events,
        "udp_tx_bytes": udp_tx_bytes,
        "udp_rx_bytes": udp_rx_bytes,
        "udp_tx_datagrams": udp_tx_datagrams,
        "udp_rx_datagrams": udp_rx_datagrams,
        "acks_rx": acks_rx,
        "current_mtu": a.current_mtu,
        "black_holes_detected": a.black_holes_detected.saturating_sub(b.black_holes_detected),
        "policed_samples": samples.iter().filter(|s| s.policed_mbps > 0.0).count(),
        "policed_first_ms": samples.iter().find(|s| s.policed_mbps > 0.0).map(|s| s.t_ms),
        "policed_last_mbps": samples.iter().rev().find(|s| s.policed_mbps > 0.0).map(|s| s.policed_mbps),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: f64 = 140.0;
    const BAD: f64 = 0.3;
    const RATIO: f64 = 0.3;

    /// A fresh directory under the system temp dir, deleted on drop.
    struct DayFiles(PathBuf);

    impl DayFiles {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "latchet-transport-probe-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }

        fn day(&self, day: &str) -> PathBuf {
            self.0.join(format!("{day}.jsonl"))
        }

        fn write(&self, day: &str, goodputs: &[f64]) {
            let mut text = String::new();
            for goodput in goodputs {
                text.push_str(&run(*goodput, true, "direct-udp").to_string());
                text.push('\n');
            }
            std::fs::write(self.day(day), text).expect("day file");
        }

        /// Whether a run of `goodput` written to `day`'s file is flagged.
        fn flags(&self, day: &str, goodput: f64) -> bool {
            let day = self.day(day);
            let baseline = recent_goodput_median(day.to_str().expect("path"), &identity());
            baseline.is_some_and(|b| goodput < b * RATIO)
        }
    }

    impl Drop for DayFiles {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn identity() -> serde_json::Value {
        json!({
            "host": "sjc",
            "network": "wan",
            "target": "listener",
            "requested_transport": "direct-udp",
            "direction": "download",
        })
    }

    fn run(goodput: f64, ok: bool, transport: &str) -> serde_json::Value {
        let mut rec = identity();
        rec["ok"] = json!(ok);
        rec["requested_transport"] = json!(transport);
        rec["app_goodput_mbps"] = json!(goodput);
        rec
    }

    #[test]
    fn the_first_run_of_a_day_compares_against_the_days_before() {
        let files = DayFiles::new("first-run");
        files.write("2026-12-01", &[GOOD; 6]);
        files.write("2026-12-02", &[GOOD; 4]);
        // No file for today yet: the first run still has a baseline.
        assert!(files.flags("2026-12-03", BAD));
        assert!(!files.flags("2026-12-03", GOOD));
    }

    #[test]
    fn a_collapse_that_carries_into_the_next_day_stays_flagged() {
        let files = DayFiles::new("sustained");
        let mut yesterday = vec![GOOD; 9];
        yesterday.push(BAD);
        files.write("2026-12-02", &yesterday);
        // Today's file holds only collapsed runs so far: on its own it would
        // first be too short for a baseline, and then its own baseline.
        files.write("2026-12-03", &[BAD, BAD, BAD]);
        assert!(files.flags("2026-12-03", BAD));
    }

    #[test]
    fn recovered_runs_are_not_flagged() {
        let files = DayFiles::new("recovery");
        let mut yesterday = vec![BAD; 6];
        yesterday.extend([GOOD; 4]);
        files.write("2026-12-02", &yesterday);
        files.write("2026-12-03", &[GOOD, GOOD]);
        // Back to normal, a little below the best runs: not a collapse.
        assert!(!files.flags("2026-12-03", GOOD * 0.8));
        assert!(!files.flags("2026-12-04", GOOD * 0.8));
    }

    #[test]
    fn only_the_last_ten_matching_successful_runs_count() {
        let files = DayFiles::new("matching");
        // Older good runs fall outside the last ten.
        files.write("2026-12-01", &[GOOD; 10]);
        files.write("2026-12-02", &[BAD; 10]);
        let mut today = String::new();
        for rec in [
            run(GOOD, false, "direct-udp"),
            run(GOOD, true, "relay-udp"),
            run(GOOD, true, "relay-tcp"),
        ] {
            today.push_str(&rec.to_string());
            today.push('\n');
        }
        today.push_str("not json\n");
        std::fs::write(files.day("2026-12-03"), today).expect("day file");
        // A later day's file is never read for an earlier one.
        files.write("2026-12-09", &[GOOD; 10]);
        let day = files.day("2026-12-03");
        let baseline = recent_goodput_median(day.to_str().expect("path"), &identity());
        assert_eq!(baseline, Some(BAD));
    }

    #[test]
    fn fewer_than_three_runs_give_no_baseline() {
        let files = DayFiles::new("fresh");
        files.write("2026-12-03", &[GOOD, GOOD]);
        assert!(!files.flags("2026-12-03", BAD));
    }
}
