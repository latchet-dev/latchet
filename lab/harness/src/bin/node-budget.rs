//! Resource budget probe for lab/resource-budget.sh.
//!
//! Two roles, both through the public SDK:
//!
//! * `--mode serve --port N`: publishes one TCP port and echoes every stream
//!   with a 1 KiB buffer, so the process memory is the node's own and not a
//!   per-stream application buffer.
//! * `--mode dial --target NAME --port N --ctl-dir DIR [--streams N]`: joins,
//!   then performs one step per control file the scenario creates in DIR:
//!   - `peers-N`: waits until the map lists at least N peers, prints "peers";
//!   - `open`: opens --streams streams to the target, proves each carries one
//!     byte both ways, keeps them open and prints "open";
//!   - `fill`: echoes --fill-bytes (128 KiB) over every held stream, one
//!     stream after the other, and prints "filled";
//!   - `revoke`: prints "armed", waits for the next applied map and for every
//!     held stream to end, and prints "revoked" with the time from the map
//!     event to the first and to the last stream that ended;
//!   - `quit`: shuts the node down.
//!
//! The scenario reads VmRSS from /proc between the steps.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet::{Node, NodeEvent, Target, TcpStream};
use latchet_lab_harness::{emit, fail, io_error, misuse, up, Args};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

const OPTIONS: &[&str] = &[
    "mode",
    "target",
    "port",
    "ctl-dir",
    "streams",
    "fill-bytes",
    "name",
];
const DIAL_WAIT: Duration = Duration::from_secs(120);
const REVOKE_WAIT: Duration = Duration::from_secs(60);

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };
    match args.value("mode", "").as_str() {
        "serve" => serve(&args, name.as_deref(), port).await,
        "dial" => dial(&args, name.as_deref(), port).await,
        _ => misuse("--mode is serve or dial"),
    }
}

async fn serve(args: &Args, name: Option<&str>, port: u16) -> ExitCode {
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let mut listener = match node.listen(port).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "listening", "port": port}));
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return ExitCode::FAILURE;
        };
        tokio::spawn(async move {
            let mut buffer = [0u8; 1024];
            while let Ok(read) = stream.read(&mut buffer).await {
                if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
        });
    }
}

async fn dial(args: &Args, name: Option<&str>, port: u16) -> ExitCode {
    let (target, ctl) = match (args.required("target"), args.required("ctl-dir")) {
        (Ok(target), Ok(ctl)) => (Target::from(target), ctl),
        (Err(message), _) | (_, Err(message)) => return misuse(&message),
    };
    let (streams, fill) = match (
        args.number("streams", 1000),
        args.number("fill-bytes", 128 * 1024),
    ) {
        (Ok(count), Ok(fill)) => (count as usize, fill as usize),
        (Err(message), _) | (_, Err(message)) => return misuse(&message),
    };
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "joined"}));
    let mut held: Vec<TcpStream> = Vec::new();
    loop {
        let step = next_step(&ctl).await;
        if let Some(count) = step.strip_prefix("peers-") {
            let count: usize = count.parse().unwrap_or(0);
            while node.peers().len() < count {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            emit(json!({"event": "peers", "count": node.peers().len()}));
        } else if step == "open" {
            for _ in 0..streams {
                match open(&node, &target, port).await {
                    Ok(stream) => held.push(stream),
                    Err(error) => return fail(&error),
                }
            }
            emit(json!({"event": "open", "count": held.len()}));
        } else if step == "fill" {
            let payload = vec![0x5au8; fill];
            for stream in &mut held {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let mut echoed = vec![0u8; fill];
                let (sent, read) =
                    tokio::join!(writer.write_all(&payload), reader.read_exact(&mut echoed));
                if let Err(error) = sent.and(read.map(|_| ())) {
                    return fail(&io_error(error));
                }
            }
            emit(json!({"event": "filled", "bytes": fill}));
        } else if step == "revoke" {
            revoke(&node, std::mem::take(&mut held)).await;
        } else if step == "quit" {
            let _ = node.shutdown().await;
            return ExitCode::SUCCESS;
        }
    }
}

/// Waits for the next control file, removes it and returns its name.
async fn next_step(dir: &str) -> String {
    loop {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("peers-")
                    || ["open", "fill", "revoke", "quit"].contains(&name.as_str())
                {
                    let _ = std::fs::remove_file(Path::new(dir).join(&name));
                    return name;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open(node: &Node, target: &Target, port: u16) -> Result<TcpStream, latchet::Error> {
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

/// Times the end of every held stream against the map that revoked them.
async fn revoke(node: &Node, held: Vec<TcpStream>) {
    let mut events = node.events();
    let total = held.len();
    let ended: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::with_capacity(total)));
    for mut stream in held {
        let ended = ended.clone();
        tokio::spawn(async move {
            let mut byte = [0u8; 1];
            // Revocation ends the read with an error or an end of file.
            while let Ok(1) = stream.read(&mut byte).await {}
            ended.lock().await.push(Instant::now());
        });
    }
    emit(json!({"event": "armed", "streams": total}));
    let deadline = Instant::now() + REVOKE_WAIT;
    // The scenario applies one policy change after "armed", so the first map
    // applied from here on is the revoking one. Its event can be seen a moment
    // after the first stream already ended, so the times are signed.
    let mut applied_at = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::select! {
            event = events.recv() => match event {
                Some(NodeEvent::NetmapApplied { .. }) => {
                    applied_at.get_or_insert_with(Instant::now);
                }
                Some(_) => {}
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(5).min(remaining)) => {
                if ended.lock().await.len() >= total {
                    break;
                }
            }
        }
    }
    let ended = ended.lock().await.clone();
    let first = ended.iter().min().copied();
    let last = ended.iter().max().copied();
    let since = |at: Option<Instant>| match (applied_at, at) {
        (Some(applied), Some(at)) if at >= applied => {
            Some(at.duration_since(applied).as_secs_f64() * 1000.0)
        }
        (Some(applied), Some(at)) => Some(-(applied.duration_since(at).as_secs_f64() * 1000.0)),
        _ => None,
    };
    emit(json!({
        "event": "revoked",
        "streams": total,
        "ended": ended.len(),
        "map_seen": applied_at.is_some(),
        "first_ms": since(first),
        "last_ms": since(last),
    }));
}
