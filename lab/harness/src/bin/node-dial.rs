//! Dial and transfer helper for the lab scenarios.
//!
//! Joins the network from LATCHET_JOIN, dials one peer, sends a deterministic
//! payload and reads the echo back, hashing both as they stream so a 100 MB
//! transfer does not have to sit in memory. One JSON line reports the two hashes
//! and whether they match; the exit code is zero only when they do.
//!
//! Options: --target (required), --port (required), --bytes (default 1 MiB),
//! --pattern, --name, --timeout, --state-dir, --delay-secs (wait that long after
//! joining before dialling, for scenarios that need a freshly restarted node to
//! settle on a path first), --release-file (wait for this file after sending
//! the first chunk, without closing or redialling the stream).

use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Target};
use latchet_lab_harness::{
    emit, fail, hex, io_error, misuse, pattern_fill, state_text, up, Args, BUFFER, DEFAULT_PATTERN,
};
use ring::digest::{Context, SHA256};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &[
    "target",
    "port",
    "bytes",
    "pattern",
    "name",
    "timeout",
    "state-dir",
    "delay-secs",
    "release-file",
];

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let target: Target = match args.required("target") {
        Ok(text) => Target::from(text),
        Err(message) => return misuse(&message),
    };
    let port = match args.port("port", None) {
        Ok(port) => port,
        Err(message) => return misuse(&message),
    };
    let total = match args.number("bytes", 1024 * 1024) {
        Ok(bytes) => bytes as usize,
        Err(message) => return misuse(&message),
    };
    let seed = args.value("pattern", DEFAULT_PATTERN);
    let timeout_secs = match args.number("timeout", 60) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };
    let delay_secs = match args.number("delay-secs", 0) {
        Ok(seconds) => seconds,
        Err(message) => return misuse(&message),
    };

    let node = match up(&args, name.as_deref()).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    emit(json!({
        "event": "joined",
        "name": node.name().map(|name| name.as_str().to_owned()),
        "node_id": node.node_id().to_hex(),
        "state": state_text(&node.status().state),
    }));

    // A node that just started (or just restarted after a control connection
    // change) needs a moment before it has a usable path to its peer.
    if delay_secs > 0 {
        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
    }
    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);
    let dialled = tokio::time::timeout(deadline, node.dial(target.clone(), port)).await;
    let stream = match dialled {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return fail(&error),
        Err(_) => {
            return fail(&Error::new(
                ErrorCode::Timeout,
                format!("dialling {target} port {port} took longer than {timeout_secs} seconds"),
            ))
        }
    };
    emit(json!({"event": "connected", "target": target.to_string(), "port": port}));

    // A progress line every second lets a scenario notice that a stream keeps
    // flowing after a network change without waiting for the whole transfer.
    let received_now = Arc::new(AtomicUsize::new(0));
    let progress_counter = Arc::clone(&received_now);
    let progress_started = Instant::now();
    let progress = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            emit(json!({
                "event": "progress",
                "received_bytes": progress_counter.load(Ordering::Relaxed),
                "elapsed_ms": progress_started.elapsed().as_millis() as u64,
            }));
        }
    });
    let release = args.value("release-file", "");
    let transfer = tokio::time::timeout(
        deadline,
        transfer(stream, total, &seed, received_now, &release),
    )
    .await;
    progress.abort();
    let elapsed = started.elapsed();
    let (sent, received, received_bytes) = match transfer {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return fail(&error),
        Err(_) => {
            return fail(&Error::new(
                ErrorCode::Timeout,
                format!("the transfer took longer than {timeout_secs} seconds"),
            ))
        }
    };
    let matched = sent == received && received_bytes == total;
    // Report the transport the dial settled on, so a scenario can prove which
    // path carried the transfer instead of guessing it (the dial's output has
    // no peer table of its own).
    let path = node
        .status()
        .peers
        .iter()
        .find(|peer| peer.peer.name.as_str() == target.to_string())
        .and_then(|peer| peer.path.as_ref().map(|path| path.kind.to_string()));
    let status = node.status();
    let kx = status
        .peers
        .iter()
        .find(|peer| peer.peer.name.as_str() == target.to_string())
        .and_then(|peer| peer.kx.clone());
    emit(json!({
        "event": "done",
        "kx": kx,
        "control_kx": status.control_kx,
        "sent_bytes": total,
        "received_bytes": received_bytes,
        "sent_sha256": sent,
        "received_sha256": received,
        "match": matched,
        "path": path,
        "elapsed_ms": elapsed.as_millis() as u64,
    }));

    let _ = node.shutdown().await;
    if matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Streams the payload out and the echo back, hashing both as they go.
async fn transfer(
    stream: latchet::TcpStream,
    total: usize,
    seed: &str,
    received_now: Arc<AtomicUsize>,
    release: &str,
) -> Result<(String, String, usize), Error> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let seed = seed.to_owned();
    let send = async {
        let mut context = Context::new(&SHA256);
        let mut buffer = vec![0u8; BUFFER];
        let mut offset = 0usize;
        while offset < total {
            let chunk = BUFFER.min(total - offset);
            pattern_fill(&mut buffer[..chunk], &seed, offset);
            context.update(&buffer[..chunk]);
            writer.write_all(&buffer[..chunk]).await?;
            offset += chunk;
            if offset == BUFFER && offset < total && !release.is_empty() {
                while !std::path::Path::new(release).try_exists()? {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        // Half-close: the echo server stops after the last byte instead of
        // waiting for a timeout.
        writer.shutdown().await?;
        Ok::<String, std::io::Error>(hex(context.finish().as_ref()))
    };

    let receive = async {
        let mut context = Context::new(&SHA256);
        let mut buffer = vec![0u8; BUFFER];
        let mut received = 0usize;
        while received < total {
            let read = reader.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            context.update(&buffer[..read]);
            received += read;
            received_now.store(received, Ordering::Relaxed);
        }
        Ok::<_, std::io::Error>((hex(context.finish().as_ref()), received))
    };
    let (sent, (received, count)) = tokio::try_join!(send, receive).map_err(io_error)?;
    Ok((sent, received, count))
}
