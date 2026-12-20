//! Memory probe for the Rust SDK.
//!
//! Joins the network from LATCHET_JOIN, then does one job per step and waits for
//! the scenario to release the next step by creating a file in --ctl-dir, so the
//! scenario can read this process's memory between the steps:
//!
//! 1. prints "joined" and waits for the file `conns`;
//! 2. opens --connections streams to the echo service, proves each carries a
//!    byte, prints "connections-open" and waits for `transfer`;
//! 3. echoes --bytes over one more stream, closes every stream, prints "closed"
//!    and waits for `transfer2`;
//! 4. with --transfers above 1, repeats the echo over a fresh stream for each
//!    further file `transferN`, printing "closed-N", so the scenario can tell a
//!    one-time growth from a leak; then waits for `quit`.
//!
//! Options: --target, --port, --ctl-dir (required), --connections (100),
//! --bytes (100 MiB), --transfers (1), --name.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::{Error, Node, Target, TcpStream};
use latchet_lab_harness::{emit, fail, io_error, join, misuse, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "../../../../crates/latchet-ffi/src/track_alloc.rs"]
mod track_alloc;

#[global_allocator]
static TRACK_ALLOC: track_alloc::TrackAlloc = track_alloc::TrackAlloc;

const OPTIONS: &[&str] = &[
    "target",
    "port",
    "ctl-dir",
    "connections",
    "bytes",
    "transfers",
    "name",
];
/// How long the first dial may keep retrying while the network map arrives.
const DIAL_WAIT: Duration = Duration::from_secs(120);

#[tokio::main]
async fn main() -> ExitCode {
    track_alloc::init_from_env();
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let (target, port, ctl) = match (
        args.required("target"),
        args.port("port", None),
        args.required("ctl-dir"),
    ) {
        (Ok(target), Ok(port), Ok(ctl)) => (Target::from(target), port, ctl),
        (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
            return misuse(&message)
        }
    };
    let (connections, bytes, transfers) = match (
        args.number("connections", 100),
        args.number("bytes", 100 * 1024 * 1024),
        args.number("transfers", 1),
    ) {
        (Ok(connections), Ok(bytes), Ok(transfers)) => {
            (connections as usize, bytes as usize, transfers.max(1))
        }
        (Err(message), _, _) | (_, Err(message), _) | (_, _, Err(message)) => {
            return misuse(&message)
        }
    };
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };

    // Keep the harness's default error logging without linking its log
    // directive parser into the measured process. The SDK has no subscriber.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    let node = match join(&args, name.as_deref(), false).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "joined"}));

    wait_for(&ctl, "conns").await;
    let mut held = Vec::with_capacity(connections);
    for _ in 0..connections {
        match open(&node, &target, port).await {
            Ok(stream) => held.push(stream),
            Err(error) => return fail(&error),
        }
    }
    emit(json!({"event": "connections-open", "count": held.len()}));

    wait_for(&ctl, "transfer").await;
    let echoed = match open(&node, &target, port).await {
        Ok(stream) => echo(stream, bytes).await,
        Err(error) => Err(error.to_string()),
    };
    drop(held);
    match echoed {
        Ok(received) => emit(json!({"event": "closed", "echoed_bytes": received})),
        Err(message) => {
            emit(json!({"event": "error", "code": "transfer", "message": message}));
            return ExitCode::FAILURE;
        }
    }

    for round in 2..=transfers {
        wait_for(&ctl, &format!("transfer{round}")).await;
        let echoed = match open(&node, &target, port).await {
            Ok(stream) => echo(stream, bytes).await,
            Err(error) => Err(error.to_string()),
        };
        match echoed {
            Ok(received) => {
                emit(json!({"event": format!("closed-{round}"), "echoed_bytes": received}))
            }
            Err(message) => {
                emit(json!({"event": "error", "code": "transfer", "message": message}));
                return ExitCode::FAILURE;
            }
        }
    }

    wait_for(&ctl, "quit").await;
    let _ = node.shutdown().await;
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
///
/// The first dial can run before the network map lists the service, so it is
/// retried until the deadline.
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

/// Sends `total` bytes while reading the echo back; returns the bytes read.
async fn echo(stream: TcpStream, total: usize) -> Result<usize, String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        let chunk = vec![0x5au8; BUFFER];
        let mut sent = 0usize;
        while sent < total {
            let size = BUFFER.min(total - sent);
            writer.write_all(&chunk[..size]).await?;
            sent += size;
        }
        writer.shutdown().await
    };
    let receive = async {
        let mut buffer = vec![0u8; BUFFER];
        let mut received = 0usize;
        while received < total {
            let read = reader.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            received += read;
        }
        Ok::<usize, std::io::Error>(received)
    };
    let (sent, received) = tokio::join!(send, receive);
    sent.map_err(|error| error.to_string())?;
    let received = received.map_err(|error| error.to_string())?;
    if received == total {
        Ok(received)
    } else {
        Err(format!("echoed {received} of {total} bytes"))
    }
}
