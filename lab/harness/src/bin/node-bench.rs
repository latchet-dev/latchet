//! Benchmark helper for lab/bench.sh.
//!
//! Joins the network through the public SDK and measures what the performance
//! targets are about: time to the first byte, throughput of one connection, the
//! round trip of a new stream and of a session ping on an existing connection,
//! idle RSS and CPU, and the resource growth of a node under sustained traffic.
//! One JSON line per run so the scenario script never parses prose.
//!
//! Usage: node-bench --mode measure --target NAME --port N [--bytes N] [--count N]
//!        node-bench --mode idle --seconds N [--name NAME]
//!        node-bench --mode soak --target NAME --port N --seconds N [--bytes N]
//!        node-bench --mode interactive --target NAME --port N [--seconds N] [--interval-ms N]
//!        node-bench --mode upload --target NAME --port N [--seconds N]
//!
//! The interactive mode keeps one bulk stream saturating the session while a
//! 64-byte request and reply round trip runs on a fresh stream every interval,
//! and reports the round-trip percentiles and the bulk throughput of the same
//! window.
//!
//! The upload mode writes to one stream for the given time while the peer only
//! reads, so this side receives nothing but acknowledgements, and samples the
//! path to the peer every 200 ms. It waits for a direct path before it starts
//! and reports every sample that was not direct.
//!
//! --ready-file PATH and --go-file PATH synchronize several concurrent
//! measurements: the process writes the ready file once it has joined and seen
//! the target, then waits for the go file before the transfer starts, so every
//! sender's measured window begins at the same moment.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::Target;
use latchet_lab_harness::{emit, fail, misuse, pattern_fill, up, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &[
    "mode",
    "target",
    "port",
    "bytes",
    "count",
    "seconds",
    "name",
    "state-dir",
    "ready-file",
    "go-file",
    "interval-ms",
];
const DEFAULT_BYTES: u64 = 64 * 1024 * 1024;
const PEER_WAIT: Duration = Duration::from_secs(120);

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let mode = args.value("mode", "");
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };
    match mode.as_str() {
        "measure" => measure(&args, name.as_deref()).await,
        "idle" => idle(&args, name.as_deref()).await,
        "soak" => soak(&args, name.as_deref()).await,
        "interactive" => interactive(&args, name.as_deref()).await,
        "upload" => upload(&args, name.as_deref()).await,
        "" => misuse("--mode is required"),
        other => misuse(&format!("unknown mode {other}")),
    }
}

/// Joins and waits until the named target appears in the network map.
async fn join_and_wait(
    args: &Args,
    name: Option<&str>,
    target_text: &str,
) -> Option<(latchet::Node, latchet::PeerInfo)> {
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => {
            let _ = fail(&error);
            return None;
        }
    };
    let deadline = Instant::now() + PEER_WAIT;
    while Instant::now() < deadline {
        if let Some(peer) = node
            .peers()
            .into_iter()
            .find(|peer| peer.name.as_str() == target_text || peer.key.to_hex() == target_text)
        {
            return Some((node, peer));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    emit(json!({
        "event": "error",
        "code": "timeout",
        "message": format!("{target_text} never appeared in the network map"),
    }));
    None
}

/// Announces that this sender is ready, then waits for the shared start.
///
/// Several measurements that must run at the same time start here instead of
/// racing through their own set-up: the last thing that happens before the
/// transfer is the same file appearing for everyone.
async fn synchronize(args: &Args) -> Result<(), String> {
    let ready = args.value("ready-file", "");
    let go = args.value("go-file", "");
    if ready.is_empty() && go.is_empty() {
        return Ok(());
    }
    if !ready.is_empty() {
        std::fs::write(&ready, b"ready").map_err(|error| format!("ready file: {error}"))?;
    }
    if !go.is_empty() {
        let deadline = Instant::now() + PEER_WAIT;
        while !std::path::Path::new(&go).exists() {
            if Instant::now() >= deadline {
                return Err(format!("the go file {go} never appeared"));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    Ok(())
}

async fn measure(args: &Args, name: Option<&str>) -> ExitCode {
    let target_text = match args.required("target") {
        Ok(text) => text,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let total = match args.number("bytes", DEFAULT_BYTES) {
        Ok(bytes) => bytes as usize,
        Err(message) => return misuse(&message),
    };
    let count = match args.number("count", 20) {
        Ok(count) => count as usize,
        Err(message) => return misuse(&message),
    };
    let Some((node, peer)) = join_and_wait(args, name, &target_text).await else {
        return ExitCode::FAILURE;
    };
    if let Err(error) = synchronize(args).await {
        emit(json!({
            "event": "error",
            "code": "sync",
            "message": error,
            "hint": "Start the measurements with the same ready and go files.",
        }));
        return ExitCode::FAILURE;
    }
    let peer_key = peer.key;
    let target: Target = Target::from(target_text.clone());

    // Time to the first byte: the first dial has to establish the path and then
    // open a stream, so this is the number the first-connection target is about.
    let dial_started = Instant::now();
    let stream = match node.dial(target.clone(), port).await {
        Ok(stream) => stream,
        Err(error) => return fail(&error),
    };
    let first_dial_ms = dial_started.elapsed().as_millis() as u64;
    // The path that carried the first byte: a later measurement must not be
    // attributed to the direct path after the connection upgraded.
    let first_byte_path = node
        .status()
        .peers
        .iter()
        .find(|entry| entry.peer.key == peer_key)
        .and_then(|entry| entry.path.as_ref())
        .map(|path| path.kind.to_string())
        .unwrap_or_else(|| "unknown".to_owned());

    // Throughput of one connection. Two figures come out of the same run:
    //
    // * echo: application bytes in both directions divided by the transfer
    //   time, which is the historic number (the peer echoes every byte);
    // * one-way: the bytes this sender wrote divided by the time until the
    //   peer acknowledged the last of them and the end of the stream. Bytes
    //   still buffered on this side or in flight do not count, so the figure
    //   describes what the receiver got.
    let transfer_started = Instant::now();
    let ack = stream.send_ack();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sender = tokio::spawn(async move {
        // The payload is generated once: regenerating it for every chunk made
        // the measurement tool, not the data path, the top entry in the CPU
        // profile.
        let mut buffer = vec![0u8; BUFFER];
        pattern_fill(&mut buffer, "bench", 0);
        let mut offset = 0usize;
        while offset < total {
            let chunk = BUFFER.min(total - offset);
            writer.write_all(&buffer[..chunk]).await?;
            offset += chunk;
        }
        writer.shutdown().await?;
        ack.wait()
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok::<Instant, std::io::Error>(Instant::now())
    });
    let mut received = 0usize;
    let mut buffer = vec![0u8; BUFFER];
    while received < total {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => received += read,
            Err(error) => {
                emit(json!({
                    "event": "error",
                    "code": "io_error",
                    "message": format!("reading the echo failed: {error}"),
                }));
                return ExitCode::FAILURE;
            }
        }
    }
    let acknowledged = match sender.await {
        Ok(Ok(at)) => Some(at),
        _ => None,
    };
    let transfer_secs = transfer_started.elapsed().as_secs_f64();
    let echo_mbit_per_sec = (total as f64 + received as f64) * 8.0 / transfer_secs / 1_000_000.0;
    let (one_way_secs, one_way_mbit_per_sec) = match acknowledged {
        Some(at) => {
            let secs = at.duration_since(transfer_started).as_secs_f64();
            (Some(secs), Some(total as f64 * 8.0 / secs / 1_000_000.0))
        }
        None => (None, None),
    };

    // Round trip of a new stream on the connection that already exists.
    let mut stream_ms = Vec::with_capacity(count);
    for _ in 0..count {
        let started = Instant::now();
        if let Ok(stream) = node.dial(target.clone(), port).await {
            stream_ms.push(started.elapsed().as_millis() as u64);
            drop(stream);
        }
    }
    // QUIC ping round trip, which is the cheapest session round trip.
    let mut ping_ms = Vec::with_capacity(count);
    for _ in 0..count {
        let started = Instant::now();
        if node.ping(peer_key).await.is_ok() {
            ping_ms.push(started.elapsed().as_millis() as u64);
        }
    }

    let status = node.status();
    let (path, path_rtt_ms) = status
        .peers
        .iter()
        .find(|entry| entry.peer.key == peer_key)
        .and_then(|entry| entry.path.as_ref())
        .map(|path| (path.kind.to_string(), path.rtt_ms))
        .unwrap_or_else(|| ("unknown".to_owned(), None));

    emit(json!({
        "event": "measure",
        "target": target_text,
        "port": port,
        "path": path,
        "path_at_first_byte": first_byte_path,
        "path_rtt_ms": path_rtt_ms,
        "first_dial_ms": first_dial_ms,
        "sent_bytes": total,
        "received_bytes": received,
        "transfer_secs": transfer_secs,
        // Kept for older summaries: the echo figure, both directions summed.
        "mbit_per_sec": echo_mbit_per_sec,
        "echo_mbit_per_sec": echo_mbit_per_sec,
        "one_way_secs": one_way_secs,
        "one_way_mbit_per_sec": one_way_mbit_per_sec,
        "stream_rtt_ms": {
            "samples": stream_ms.len(),
            "p50": percentile(stream_ms.clone(), 50),
            "p95": percentile(stream_ms, 95),
        },
        "ping_rtt_ms": {
            "samples": ping_ms.len(),
            "p50": percentile(ping_ms.clone(), 50),
            "p95": percentile(ping_ms, 95),
        },
        "rss_kb": proc_kb("VmRSS"),
        "rss_peak_kb": proc_kb("VmHWM"),
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// Small request round trips on fresh streams while one bulk stream saturates
/// the same session.
async fn interactive(args: &Args, name: Option<&str>) -> ExitCode {
    let target_text = match args.required("target") {
        Ok(text) => text,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let seconds = match args.number("seconds", 20) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let interval = match args.number("interval-ms", 100) {
        Ok(millis) => Duration::from_millis(millis.max(1)),
        Err(message) => return misuse(&message),
    };
    let Some((node, peer)) = join_and_wait(args, name, &target_text).await else {
        return ExitCode::FAILURE;
    };
    let peer_key = peer.key;
    let target: Target = Target::from(target_text.clone());

    let bulk = match node.dial(target.clone(), port).await {
        Ok(stream) => stream,
        Err(error) => return fail(&error),
    };
    let (mut reader, mut writer) = tokio::io::split(bulk);
    let writer_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; BUFFER];
        pattern_fill(&mut buffer, "bench", 0);
        while writer.write_all(&buffer).await.is_ok() {}
    });
    let received = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = received.clone();
    let reader_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; BUFFER];
        while let Ok(read) = reader.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            counter.fetch_add(read as u64, std::sync::atomic::Ordering::Relaxed);
        }
    });
    // Let the bulk stream reach its steady rate before the window opens.
    tokio::time::sleep(Duration::from_secs(5)).await;

    let window_start_bytes = received.load(std::sync::atomic::Ordering::Relaxed);
    let window_started = Instant::now();
    let window = Duration::from_secs(seconds);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut round_trips_us = Vec::new();
    let mut failures = 0u64;
    while window_started.elapsed() < window {
        ticker.tick().await;
        let started = Instant::now();
        let exchange = async {
            let mut stream = node.dial(target.clone(), port).await.ok()?;
            let request = [0x5au8; 64];
            stream.write_all(&request).await.ok()?;
            let mut reply = [0u8; 64];
            stream.read_exact(&mut reply).await.ok()?;
            Some(())
        };
        match tokio::time::timeout(Duration::from_secs(10), exchange).await {
            Ok(Some(())) => round_trips_us.push(started.elapsed().as_micros() as u64),
            _ => failures += 1,
        }
    }
    let window_secs = window_started.elapsed().as_secs_f64();
    let bulk_bytes = received.load(std::sync::atomic::Ordering::Relaxed) - window_start_bytes;
    writer_task.abort();
    reader_task.abort();

    let path = node
        .status()
        .peers
        .iter()
        .find(|entry| entry.peer.key == peer_key)
        .and_then(|entry| entry.path.as_ref())
        .map(|path| path.kind.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    emit(json!({
        "event": "interactive",
        "target": target_text,
        "path": path,
        "samples": round_trips_us.len(),
        "failures": failures,
        "p50_ms": percentile(round_trips_us.clone(), 50) as f64 / 1000.0,
        "p95_ms": percentile(round_trips_us, 95) as f64 / 1000.0,
        "bulk_bytes": bulk_bytes,
        "bulk_mbit_per_sec": bulk_bytes as f64 * 8.0 / window_secs / 1_000_000.0,
        "window_secs": window_secs,
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// The kind of path to `peer` right now, `"none"` without one.
fn path_kind(node: &latchet::Node, peer: latchet::NodeId) -> String {
    node.status()
        .peers
        .iter()
        .find(|entry| entry.peer.key == peer)
        .and_then(|entry| entry.path.as_ref())
        .map(|path| path.kind.to_string())
        .unwrap_or_else(|| "none".to_owned())
}

/// Waits until the path to `peer` is direct, pinging it meanwhile.
async fn wait_direct(node: &latchet::Node, peer: latchet::NodeId) -> bool {
    let deadline = Instant::now() + PEER_WAIT;
    while !path_kind(node, peer).contains("direct") {
        if Instant::now() >= deadline {
            emit(json!({
                "event": "error",
                "code": "no_direct_path",
                "message": "the path to the peer never became direct",
            }));
            return false;
        }
        let _ = node.ping(peer).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    true
}

/// One-way bulk upload: the peer only reads, so all this side receives are
/// acknowledgements. Reports whether the path stayed direct throughout.
async fn upload(args: &Args, name: Option<&str>) -> ExitCode {
    let target_text = match args.required("target") {
        Ok(text) => text,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let seconds = match args.number("seconds", 30) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let Some((node, peer)) = join_and_wait(args, name, &target_text).await else {
        return ExitCode::FAILURE;
    };
    let peer_key = peer.key;
    // With loss in both directions the first dial can expire while the
    // peers are still learning their routes. Establish the direct path
    // before opening the single upload stream.
    if !wait_direct(&node, peer_key).await {
        return ExitCode::FAILURE;
    }
    let stream = match node.dial(Target::from(target_text.clone()), port).await {
        Ok(stream) => stream,
        Err(error) => return fail(&error),
    };
    // Direct before announcing readiness, and again when the go file appears:
    // the transfer is what is measured, not how the path came up.
    if !wait_direct(&node, peer_key).await {
        return ExitCode::FAILURE;
    }
    if let Err(error) = synchronize(args).await {
        emit(json!({"event": "error", "code": "sync", "message": error}));
        return ExitCode::FAILURE;
    }
    if !wait_direct(&node, peer_key).await {
        return ExitCode::FAILURE;
    }

    let (_reader, mut writer) = tokio::io::split(stream);
    let window = Duration::from_secs(seconds);
    let started = Instant::now();
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = written.clone();
    let writer_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; BUFFER];
        pattern_fill(&mut buffer, "bench", 0);
        while started.elapsed() < window {
            writer.write_all(&buffer).await?;
            counter.fetch_add(buffer.len() as u64, std::sync::atomic::Ordering::Relaxed);
        }
        writer.shutdown().await
    });
    let mut samples = 0u64;
    let mut not_direct = Vec::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    while !writer_task.is_finished() && started.elapsed() < window + Duration::from_secs(30) {
        ticker.tick().await;
        samples += 1;
        let kind = path_kind(&node, peer_key);
        if !kind.contains("direct") {
            not_direct.push(json!({"ms": started.elapsed().as_millis() as u64, "path": kind}));
        }
    }
    let write_error = match writer_task.await {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(error) => Some(error.to_string()),
    };
    let secs = started.elapsed().as_secs_f64();
    let bytes = written.load(std::sync::atomic::Ordering::Relaxed);
    emit(json!({
        "event": "upload",
        "target": target_text,
        "path_end": path_kind(&node, peer_key),
        "samples": samples,
        "not_direct_samples": not_direct.len(),
        "not_direct": not_direct.iter().take(20).collect::<Vec<_>>(),
        "write_error": write_error,
        "bytes": bytes,
        "secs": secs,
        "mbit_per_sec": bytes as f64 * 8.0 / secs / 1_000_000.0,
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

async fn idle(args: &Args, name: Option<&str>) -> ExitCode {
    let seconds = match args.number("seconds", 60) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    // Let registration, the first map and the path probes settle before the
    // sample starts; an idle node should be quiet after that.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let rss_start_kb = proc_kb("VmRSS");
    let cpu_start = cpu_ticks();
    let started = Instant::now();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let elapsed = started.elapsed().as_secs_f64();
    let cpu_percent = (cpu_ticks().saturating_sub(cpu_start)) as f64 / 100.0 / elapsed * 100.0;
    emit(json!({
        "event": "idle",
        "seconds": seconds,
        "state": latchet_lab_harness::state_text(&node.status().state),
        "cpu_percent": cpu_percent,
        "rss_start_kb": rss_start_kb,
        "rss_kb": proc_kb("VmRSS"),
        "rss_peak_kb": proc_kb("VmHWM"),
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

async fn soak(args: &Args, name: Option<&str>) -> ExitCode {
    let target_text = match args.required("target") {
        Ok(text) => text,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let seconds = match args.number("seconds", 1800) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let total = match args.number("bytes", 64 * 1024) {
        Ok(bytes) => bytes as usize,
        Err(message) => return misuse(&message),
    };
    let Some((node, _peer)) = join_and_wait(args, name, &target_text).await else {
        return ExitCode::FAILURE;
    };
    let target: Target = Target::from(target_text.clone());
    let cpu_start = cpu_ticks();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let (mut iterations, mut errors) = (0u64, 0u64);
    let mut rss_start_kb = proc_kb("VmRSS");
    let mut rss_max_kb = rss_start_kb;
    let mut rss_end_kb = rss_start_kb;
    while Instant::now() < deadline {
        let result = async {
            let mut stream = node.dial(target.clone(), port).await?;
            let mut buffer = vec![0u8; total.min(BUFFER)];
            pattern_fill(&mut buffer, "soak", 0);
            stream.write_all(&buffer).await.map_err(|error| {
                latchet::Error::new(latchet::ErrorCode::IoError, error.to_string())
            })?;
            let mut received = 0usize;
            let mut echo = vec![0u8; total.min(BUFFER)];
            while received < total {
                let read = stream
                    .read(&mut echo[..total - received])
                    .await
                    .map_err(|error| {
                        latchet::Error::new(latchet::ErrorCode::IoError, error.to_string())
                    })?;
                if read == 0 {
                    break;
                }
                received += read;
            }
            if received != total {
                return Err(latchet::Error::new(
                    latchet::ErrorCode::IoError,
                    "the echo came back short",
                ));
            }
            Ok::<(), latchet::Error>(())
        }
        .await;
        match result {
            Ok(()) => iterations += 1,
            Err(_) => {
                errors += 1;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        if iterations == 1 {
            // The first round includes connection setup; the growth figure
            // starts after it so the baseline is a warm process.
            rss_start_kb = proc_kb("VmRSS");
        }
        rss_end_kb = proc_kb("VmRSS");
        rss_max_kb = rss_max_kb.max(rss_end_kb);
    }
    let elapsed = started.elapsed().as_secs_f64();
    let cpu_percent = (cpu_ticks().saturating_sub(cpu_start)) as f64 / 100.0 / elapsed * 100.0;
    let growth_percent = if rss_start_kb == 0 {
        0.0
    } else {
        (rss_max_kb as f64 - rss_start_kb as f64) / rss_start_kb as f64 * 100.0
    };
    emit(json!({
        "event": "soak",
        "target": target_text,
        "port": port,
        "seconds": seconds,
        "iterations": iterations,
        "errors": errors,
        "cpu_percent": cpu_percent,
        "rss_start_kb": rss_start_kb,
        "rss_kb": rss_end_kb,
        "rss_max_kb": rss_max_kb,
        "rss_growth_percent": growth_percent,
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// The nearest-rank percentile of a sample set, in whole milliseconds.
fn percentile(mut values: Vec<u64>, percent: usize) -> u64 {
    values.sort_unstable();
    if values.is_empty() {
        return 0;
    }
    let index = (values.len() - 1) * percent / 100;
    values[index]
}

/// One field of /proc/self/status in kilobytes, or zero when unreadable.
fn proc_kb(field: &str) -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    text.lines()
        .find_map(|line| {
            let (name, rest) = line.split_once(':')?;
            if name != field {
                return None;
            }
            rest.trim().trim_end_matches("kB").trim().parse().ok()
        })
        .unwrap_or(0)
}

/// User plus system CPU time of this process in USER_HZ ticks.
fn cpu_ticks() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(after) = text.rsplit(')').next() else {
        return 0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    let utime: u64 = fields
        .get(11)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let stime: u64 = fields
        .get(12)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    utime + stime
}
