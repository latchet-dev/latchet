//! Many nodes in one process, for measuring what each extra node costs.
//!
//! A gateway that stands in for many small devices hosts one node per device
//! in a single process, so the figure that matters is the resident memory one
//! more node adds, not the cost of a whole process. This probe joins --count
//! nodes from LATCHET_JOIN on one Tokio runtime and waits for the scenario to
//! release each step by creating a file in --ctl-dir:
//!
//! 1. prints "joined" once every node is up and waits for the file `conns`;
//! 2. every node dials --target:--port, proves the stream carries a byte, then
//!    keeps echoing --message bytes once per --interval-ms on it; prints
//!    "connections-open" and waits for `quit`.
//!
//! With --count 0 the process only runs the runtime, which gives the baseline
//! the first node is measured against.
//!
//! Options: --count (required), --ctl-dir (required), --target, --port,
//! --name-prefix (fleet), --batch (10), --message (32), --interval-ms (1000).

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::{Error, Node, Target, TcpStream};
use latchet_lab_harness::{emit, fail, io_error, join, misuse, Args};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "../../../../crates/latchet-ffi/src/track_alloc.rs"]
mod track_alloc;

#[global_allocator]
static TRACK_ALLOC: track_alloc::TrackAlloc = track_alloc::TrackAlloc;

const OPTIONS: &[&str] = &[
    "count",
    "ctl-dir",
    "target",
    "port",
    "name-prefix",
    "batch",
    "message",
    "interval-ms",
];
/// How long the first dial of a node may keep retrying while its map arrives.
const DIAL_WAIT: Duration = Duration::from_secs(120);
/// Upper bound on the echoed message, so a typo cannot make the probe measure
/// its own buffers instead of the nodes.
const MAX_MESSAGE: u64 = 4096;

#[tokio::main]
async fn main() -> ExitCode {
    track_alloc::init_from_env();
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let (count, ctl) = match (args.number("count", 0), args.required("ctl-dir")) {
        (Ok(count), Ok(ctl)) => (count as usize, ctl),
        (Err(message), _) | (_, Err(message)) => return misuse(&message),
    };
    let (batch, message, interval) = match (
        args.number("batch", 10),
        args.number("message", 32),
        args.number("interval-ms", 1000),
    ) {
        (Ok(batch), Ok(message), Ok(interval)) if message <= MAX_MESSAGE => (
            batch.max(1) as usize,
            message.max(1) as usize,
            Duration::from_millis(interval.max(10)),
        ),
        (Ok(_), Ok(_), Ok(_)) => return misuse("--message must be at most 4096"),
        (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
            return misuse(&message)
        }
    };
    let prefix = args.value("name-prefix", "fleet");

    // Joining in small batches keeps the control plane's unauthenticated
    // connection cap out of the measurement while still finishing in seconds.
    let started = Instant::now();
    let mut nodes = Vec::with_capacity(count);
    for first in (0..count).step_by(batch) {
        let last = (first + batch).min(count);
        let mut joining = tokio::task::JoinSet::new();
        for index in first..last {
            let name = format!("{prefix}-{index}");
            joining.spawn(async move {
                let args = Args::default();
                join(&args, Some(&name), false).await
            });
        }
        while let Some(joined) = joining.join_next().await {
            match joined {
                Ok(Ok(node)) => nodes.push(node),
                Ok(Err(error)) => return fail(&error),
                Err(error) => {
                    emit(json!({"event": "error", "code": "join", "message": error.to_string()}));
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    emit(json!({
        "event": "joined",
        "count": nodes.len(),
        "elapsed_ms": started.elapsed().as_millis() as u64,
    }));

    wait_for(&ctl, "conns").await;
    if !nodes.is_empty() {
        let target = match args.required("target") {
            Ok(target) => Target::from(target),
            Err(message) => return misuse(&message),
        };
        let port = match args.port("port", None) {
            Ok(port) => port,
            Err(message) => return misuse(&message),
        };
        let mut opening = tokio::task::JoinSet::new();
        for node in &nodes {
            let node = node.clone();
            let target = target.clone();
            opening.spawn(async move { open(&node, &target, port).await });
        }
        let mut open_streams = 0usize;
        while let Some(opened) = opening.join_next().await {
            match opened {
                Ok(Ok(stream)) => {
                    open_streams += 1;
                    tokio::spawn(chatter(stream, message, interval));
                }
                Ok(Err(error)) => return fail(&error),
                Err(error) => {
                    emit(json!({"event": "error", "code": "dial", "message": error.to_string()}));
                    return ExitCode::FAILURE;
                }
            }
        }
        emit(json!({"event": "connections-open", "count": open_streams}));
    } else {
        emit(json!({"event": "connections-open", "count": 0}));
    }

    wait_for(&ctl, "quit").await;
    for node in &nodes {
        let _ = node.shutdown().await;
    }
    ExitCode::SUCCESS
}

/// Waits until the scenario creates the named file.
async fn wait_for(dir: &str, name: &str) {
    let path = Path::new(dir).join(name);
    while !path.exists() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Dials the echo service and proves the stream carries a byte both ways.
async fn open(node: &Node, target: &Target, port: u16) -> Result<TcpStream, Error> {
    let deadline = Instant::now() + DIAL_WAIT;
    loop {
        match node.dial(target.clone(), port).await {
            Ok(mut stream) => {
                stream.write_all(b"x").await.map_err(io_error)?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.map_err(io_error)?;
                return Ok(stream);
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Echoes a small message on the stream at a fixed pace, the way a sensor
/// reports, so the stream stays active while memory is read.
async fn chatter(mut stream: TcpStream, size: usize, interval: Duration) {
    let message = vec![0x5au8; size];
    let mut reply = vec![0u8; size];
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        if stream.write_all(&message).await.is_err() || stream.read_exact(&mut reply).await.is_err()
        {
            emit(json!({"event": "stream-closed"}));
            return;
        }
    }
}
