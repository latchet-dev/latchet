//! Network map watcher for the lab scenarios.
//!
//! Joins the network from LATCHET_JOIN and prints the node's view as one JSON line
//! per interval: the map version, the control state and the path and round trip
//! time to every visible peer. A scenario reads the path to decide whether a
//! direct or a relayed path was chosen, and the cumulative direct path PINGs
//! sent (pings_sent) to measure probe traffic.
//!
//! A node only probes for a direct path to peers it talks to, so a scenario that
//! reads the path to a peer names it with --ping: the watcher pings it every
//! interval, the way an application with traffic keeps its session.
//!
//! With --power-mode foreground|background|silent the node is told its application
//! is in that mode, and every line carries the relay keepalive it chose and the
//! NAT mapping lifetime it measured. In silent mode, if --ping-once is also
//! passed, it pings the peer once first and then enters silent mode. With
//! --silent-cycles N it runs N silent->foreground transitions and reports the
//! reconnect latency distribution.
//!
//! Options: --name, --interval-ms (default 1000), --seconds, --once, --state-dir,
//! --ping PEER, --ping-once, --power-mode MODE, --silent-cycles N,
//! --silent-hold-ms MS (default 200).
//! The process ends on the --seconds deadline, after --silent-cycles, after one
//! line with --once, or on Ctrl-C.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet_lab_harness::{emit, fail, misuse, state_text, up, Args};
use serde_json::json;

const OPTIONS: &[&str] = &[
    "name",
    "interval-ms",
    "seconds",
    "state-dir",
    "ping",
    "power-mode",
    "silent-cycles",
    "silent-hold-ms",
];
/// Upper bound on one keepalive ping, so a dead peer cannot stall the status lines.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const SWITCHES: &[&str] = &["once", "ping-once"];

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64) * p).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

async fn ping_peer_once(node: &latchet::Node, peer: &str) -> bool {
    let key = node
        .peers()
        .into_iter()
        .find(|entry| entry.name.as_str() == peer)
        .map(|entry| entry.key);
    let Some(key) = key else {
        return false;
    };
    tokio::time::timeout(PING_TIMEOUT, node.ping(key))
        .await
        .is_ok_and(|result| result.is_ok())
}

// A single-threaded runtime: a convergence run starts hundreds of these
// processes at once, and one tokio runtime per process with a worker thread per
// core makes the measurement compete with itself for the machine instead of
// measuring the control plane.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, SWITCHES) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let interval = match args.number("interval-ms", 1000) {
        Ok(millis) => Duration::from_millis(millis),
        Err(message) => return misuse(&message),
    };
    let seconds = match args.number("seconds", 0) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let silent_cycles = match args.number("silent-cycles", 0) {
        Ok(cycles) => cycles,
        Err(message) => return misuse(&message),
    };
    let silent_hold = match args.number("silent-hold-ms", 200) {
        Ok(millis) => Duration::from_millis(millis),
        Err(message) => return misuse(&message),
    };
    let once = args.has("once");
    let ping_once = args.has("ping-once");
    let power_mode = match args.value("power-mode", "").as_str() {
        "" => None,
        "foreground" => Some(latchet::PowerMode::Foreground),
        "background" => Some(latchet::PowerMode::Background),
        "silent" => Some(latchet::PowerMode::Silent),
        other => return misuse(&format!("unknown power mode {other}")),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };

    let node = match up(&args, name.as_deref()).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "joined",
        "name": node.name().map(|name| name.as_str().to_owned()),
        "node_id": node.node_id().to_hex(),
        "network": node.network().map(|network| network.suffix.clone()),
    }));

    let mut node_events = node.events();
    tokio::spawn(async move {
        while let Some(event) = node_events.recv().await {
            if let latchet::NodeEvent::NetmapRejected(error) = event {
                emit(json!({
                    "event": "netmap_rejected",
                    "code": error.code.as_str(),
                    "message": error.message,
                }));
            }
        }
    });

    let ping = args.value("ping", "");
    if silent_cycles > 0 {
        if !ping.is_empty() {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !ping_peer_once(&node, &ping).await {
                if Instant::now() >= deadline {
                    return fail(&latchet::Error::new(
                        latchet::ErrorCode::Timeout,
                        format!("initial ping to {ping} did not succeed before silent cycles"),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        let mut reg_samples = Vec::with_capacity(silent_cycles as usize);
        let mut ready_samples = Vec::with_capacity(silent_cycles as usize);
        for cycle in 1..=silent_cycles {
            node.set_power_mode(latchet::PowerMode::Silent);
            let pause_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if matches!(node.status().state, latchet::ConnectionState::Paused) {
                    break;
                }
                if Instant::now() >= pause_deadline {
                    return fail(&latchet::Error::new(
                        latchet::ErrorCode::Timeout,
                        format!("cycle {cycle}: node did not enter paused state within 5s"),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(silent_hold).await;

            let started = Instant::now();
            node.set_power_mode(latchet::PowerMode::Foreground);
            let resume_deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if node.status().state.is_registered() {
                    break;
                }
                if Instant::now() >= resume_deadline {
                    return fail(&latchet::Error::new(
                        latchet::ErrorCode::Timeout,
                        format!("cycle {cycle}: node did not resume within 10s"),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let register_ms = started.elapsed().as_secs_f64() * 1000.0;
            let ready_ms = if !ping.is_empty() {
                while !ping_peer_once(&node, &ping).await {
                    if Instant::now() >= resume_deadline {
                        return fail(&latchet::Error::new(
                            latchet::ErrorCode::Timeout,
                            format!("cycle {cycle}: peer {ping} not reachable within 10s"),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Some(started.elapsed().as_secs_f64() * 1000.0)
            } else {
                None
            };
            reg_samples.push(register_ms);
            if let Some(ms) = ready_ms {
                ready_samples.push(ms);
            }
            emit(json!({
                "event": "resume_sample",
                "cycle": cycle,
                "register_ms": (register_ms * 10.0).round() / 10.0,
                "ready_ms": ready_ms.map(|ms| (ms * 10.0).round() / 10.0),
            }));
        }
        reg_samples.sort_by(|a, b| a.total_cmp(b));
        ready_samples.sort_by(|a, b| a.total_cmp(b));
        let ready_p95 = (!ready_samples.is_empty()).then(|| percentile(&ready_samples, 0.95));
        emit(json!({
            "event": "resume_summary",
            "samples": reg_samples.len(),
            "register_p50_ms": (percentile(&reg_samples, 0.50) * 10.0).round() / 10.0,
            "register_p95_ms": (percentile(&reg_samples, 0.95) * 10.0).round() / 10.0,
            "register_max_ms": (reg_samples.last().copied().unwrap_or(0.0) * 10.0).round() / 10.0,
            "ready_p95_ms": ready_p95.map(|ms| (ms * 10.0).round() / 10.0),
        }));
        let _ = node.shutdown().await;
        return ExitCode::SUCCESS;
    }

    let silent_requested = power_mode == Some(latchet::PowerMode::Silent);
    let mut silent_entered = false;
    if let Some(mode) = power_mode {
        if !(silent_requested && !ping.is_empty() && ping_once) {
            node.set_power_mode(mode);
            if silent_requested {
                silent_entered = true;
            }
        }
    }

    let started = Instant::now();
    let mut pinged = false;
    let mut paused_emitted = false;
    loop {
        if !silent_entered && !ping.is_empty() && !(ping_once && pinged) {
            pinged = ping_peer_once(&node, &ping).await;
            if silent_requested && ping_once && pinged {
                let pause_started = Instant::now();
                node.set_power_mode(latchet::PowerMode::Silent);
                silent_entered = true;
                let pause_deadline = pause_started + Duration::from_secs(5);
                while !matches!(node.status().state, latchet::ConnectionState::Paused) {
                    if Instant::now() >= pause_deadline {
                        return fail(&latchet::Error::new(
                            latchet::ErrorCode::Timeout,
                            "node did not enter paused state within 5s",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                emit(json!({
                    "event": "paused",
                    "state": "paused",
                    "elapsed_ms": pause_started.elapsed().as_millis() as u64,
                }));
                paused_emitted = true;
            }
        } else if silent_entered && !paused_emitted {
            if matches!(node.status().state, latchet::ConnectionState::Paused) {
                emit(json!({
                    "event": "paused",
                    "state": "paused",
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                }));
                paused_emitted = true;
            }
        }
        let status = node.status();
        let power = node.runtime_unstable().power_status();
        let peers: Vec<serde_json::Value> = status
            .peers
            .iter()
            .map(|peer| {
                json!({
                    "name": peer.peer.name.as_str(),
                    "key": peer.peer.key.short(),
                    "ip6": peer.peer.ip6.to_string(),
                    "online": peer.online,
                    "paused": peer.paused,
                    "path": peer.path.as_ref().map(|path| path.kind.to_string()),
                    "rtt_ms": peer.path.as_ref().and_then(|path| path.rtt_ms),
                    "kx": peer.kx,
                })
            })
            .collect();
        emit(json!({
            "event": "status",
            "state": state_text(&status.state),
            "map_version": status.map_version,
            "control_kx": status.control_kx,
            "elapsed_s": started.elapsed().as_secs(),
            "pings_sent": node
                .runtime_unstable()
                .path_stats()
                .map_or(0, |stats| stats.pings_sent),
            "relay_keepalive_secs": power.map(|power| power.relay_keepalive_secs),
            "nat_lifetime_secs": power.and_then(|power| power.nat_lifetime_secs),
            "measuring": power.map(|power| power.measuring),
            "pinged": pinged,
            "peers": peers,
        }));
        if once {
            break;
        }
        if seconds > 0 && started.elapsed() >= Duration::from_secs(seconds) {
            break;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(interval) => {}
        }
    }

    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}
