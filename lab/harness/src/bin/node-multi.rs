//! Multi-stream benchmark helper.
//!
//! Opens several concurrent streams to one peer, sends a fixed payload on each
//! while reading the echo, and reports the aggregate one-way and echo
//! throughput of the whole run as one JSON line, over one wall clock window.
//!
//! Usage:
//!   node-multi --mode measure --target NAME --port N [--bytes N] [--streams K]
//!              [--name NAME]
//!   node-multi --mode serve --port N [--streams K] [--name NAME]

use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::Target;
use latchet_lab_harness::{emit, fail, misuse, pattern_fill, up, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &["mode", "target", "port", "bytes", "streams", "name"];
const DEFAULT_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_STREAMS: usize = 4;
const PEER_WAIT: Duration = Duration::from_secs(120);

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    match args.value("mode", "").as_str() {
        "measure" => measure(&args).await,
        "serve" => serve(&args).await,
        "" => misuse("--mode is required"),
        other => misuse(&format!("unknown mode {other}")),
    }
}

/// Waits until the named peer appears in the network map.
async fn wait_peer(node: &latchet::Node, target: &str) -> bool {
    let deadline = Instant::now() + PEER_WAIT;
    while Instant::now() < deadline {
        if node
            .peers()
            .into_iter()
            .any(|peer| peer.name.as_str() == target || peer.key.to_hex() == target)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    emit(json!({
        "event": "error",
        "code": "timeout",
        "message": format!("{target} never appeared in the network map"),
    }));
    false
}

async fn measure(args: &Args) -> ExitCode {
    let Ok(target_text) = args.required("target") else {
        return misuse("--target is required");
    };
    let Ok(port) = args.port("port", None) else {
        return misuse("--port is required");
    };
    let total = match args.number("bytes", DEFAULT_BYTES) {
        Ok(bytes) => bytes as usize,
        Err(message) => return misuse(&message),
    };
    let streams = match args.number("streams", DEFAULT_STREAMS as u64) {
        Ok(streams) => streams as usize,
        Err(message) => return misuse(&message),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() {
        None
    } else {
        Some(name.as_str())
    };
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    if !wait_peer(&node, &target_text).await {
        return ExitCode::FAILURE;
    }
    let target = Target::from(target_text.clone());

    // One wall clock window for the whole run: the aggregate divides the total
    // bytes by the window, not by summed per-stream windows.
    let started = Instant::now();
    let mut handles = Vec::with_capacity(streams);
    for index in 0..streams {
        let node = node.clone();
        let target = target.clone();
        handles.push(tokio::spawn(one_stream(
            node, target, port, total, index, started,
        )));
    }
    let mut handed_secs = 0.0f64;
    let mut done_secs = 0.0f64;
    let mut failures = 0usize;
    for handle in handles {
        match handle.await {
            Ok(Some((handed, done))) => {
                handed_secs = handed_secs.max(handed);
                done_secs = done_secs.max(done);
            }
            _ => failures += 1,
        }
    }
    if failures > 0 || handed_secs == 0.0 {
        emit(json!({
            "event": "error",
            "code": "transfer_failed",
            "message": format!("{failures} of {streams} streams failed"),
        }));
        let _ = node.shutdown().await;
        return ExitCode::FAILURE;
    }
    let total_bytes = total * streams;
    let total_bytes = total_bytes as f64;
    emit(json!({
        "event": "measure",
        "target": target_text,
        "port": port,
        "streams": streams,
        "bytes_each": total,
        "sent_bytes": total_bytes as u64,
        "one_way_mbit_per_sec": total_bytes * 8.0 / handed_secs / 1_000_000.0,
        "echo_mbit_per_sec": total_bytes * 2.0 * 8.0 / done_secs / 1_000_000.0,
        "one_way_secs_max": handed_secs,
        "done_secs_max": done_secs,
    }));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}

/// One concurrent stream: write everything, read the echo back, and report the
/// write-handoff time and the finish time relative to the run start.
async fn one_stream(
    node: latchet::Node,
    target: Target,
    port: u16,
    total: usize,
    index: usize,
    started: Instant,
) -> Option<(f64, f64)> {
    // A small stagger stops every stream from dialing in the same instant.
    if index > 0 {
        tokio::time::sleep(Duration::from_millis(20 * index as u64)).await;
    }
    let stream = match node.dial(target.clone(), port).await {
        Ok(stream) => stream,
        Err(_) => return None,
    };
    let mut buffer = vec![0u8; BUFFER];
    pattern_fill(&mut buffer, "matrix", 0);
    // The sender runs beside the reader: a peer that only echoes cannot make
    // progress while this side fills the stream window without draining it,
    // so a sequential write-then-read of a large payload deadlocks. The same
    // shape node-bench uses: split the stream, one task per direction.
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sender = tokio::spawn(async move {
        let mut offset = 0usize;
        while offset < total {
            let chunk = BUFFER.min(total - offset);
            if writer.write_all(&buffer[..chunk]).await.is_err() {
                return None;
            }
            offset += chunk;
        }
        if writer.shutdown().await.is_err() {
            return None;
        }
        Some(started.elapsed().as_secs_f64())
    });
    let mut received = 0usize;
    let mut read_buffer = vec![0u8; BUFFER];
    while received < total {
        match reader.read(&mut read_buffer).await {
            Ok(0) => return None,
            Ok(read) => received += read,
            Err(_) => return None,
        }
    }
    let handed = match sender.await {
        Ok(Some(handed)) => handed,
        _ => return None,
    };
    Some((handed, started.elapsed().as_secs_f64()))
}

/// Accepts streams connections and echoes each until the peer stops writing.
async fn serve(args: &Args) -> ExitCode {
    let Ok(port) = args.port("port", None) else {
        return misuse("--port is required");
    };
    let streams = match args.number("streams", DEFAULT_STREAMS as u64) {
        Ok(streams) => streams as usize,
        Err(message) => return misuse(&message),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() {
        None
    } else {
        Some(name.as_str())
    };
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let mut listener = match node.listen(port).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "listening",
        "port": listener.port(),
        "name": node.name().map(|name| name.as_str().to_owned()),
    }));
    let mut handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let (mut stream, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => return fail(&error),
        };
        handles.push(tokio::spawn(async move {
            let mut echoed = 0u64;
            let mut buffer = vec![0u8; BUFFER];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(read) => {
                        if stream.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                        echoed += read as u64;
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.shutdown().await;
            echoed
        }));
    }
    let mut total = 0u64;
    for handle in handles {
        total += handle.await.unwrap_or(0);
    }
    emit(json!({"event": "echoed", "bytes": total}));
    let _ = node.shutdown().await;
    ExitCode::SUCCESS
}
