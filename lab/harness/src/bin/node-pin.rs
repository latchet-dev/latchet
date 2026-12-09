//! Receive-buffer pinning attack, for the stream-pin scenario.
//!
//! A STREAM frame the receiver keeps buffered holds a reference to the buffer
//! its datagram was received in. When that buffer is a whole coalesced run of
//! datagrams, one tiny frame kept per run holds the whole run, which is far more
//! memory than the stream's data. This helper is both sides of that test.
//!
//! `node-pin --mode hold --port P`: the target. It publishes P and P+1. Streams on P
//! are accepted and never read, so what they receive stays buffered; streams on
//! P+1 are read and discarded. Prints its resident memory once a second as
//! `{"event":"rss","rss_kb":..,"hwm_kb":..}`.
//!
//! `node-pin --mode attack --target T --port P`: the sender, an ordinary member of the
//! network. It opens one discarded filler stream on P+1 and `--streams` held
//! streams on P, writes `--prefill` bytes to each held stream (buffered data
//! raises the receiver's allowance for over-allocation, so the tiny frames that
//! follow are not compacted away by it), then for `--rounds` rounds writes one
//! byte to each held stream in turn, each followed by `--filler` bytes on the
//! filler stream and a pause of `--pause-us`, so each byte travels in its own
//! burst of full datagrams. It prints `prefilled` before the rounds and
//! `attacked` after them, then keeps the streams open until it is stopped.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Target};
use latchet_lab_harness::{emit, fail, io_error, misuse, up, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &[
    "mode",
    "port",
    "name",
    "target",
    "streams",
    "prefill",
    "rounds",
    "filler",
    "pause-us",
];

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let mode = args.value("mode", "");
    let port = match args.port("port", None) {
        Ok(port) if port < u16::MAX => port,
        Ok(_) => return misuse("--port must leave room for the filler port above it"),
        Err(message) => return misuse(&message),
    };
    let name = args.value("name", "");
    let name = if name.is_empty() { None } else { Some(name) };
    match mode.as_str() {
        "hold" => hold(&args, name.as_deref(), port).await,
        "attack" => attack(&args, name.as_deref(), port).await,
        _ => misuse("--mode must be hold or attack"),
    }
}

/// Resident and peak resident memory of this process, in KiB.
fn memory_kb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

async fn hold(args: &Args, name: Option<&str>, port: u16) -> ExitCode {
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let mut held = match node.listen(port).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    let mut filler = match node.listen(port + 1).await {
        Ok(listener) => listener,
        Err(error) => return fail(&error),
    };
    emit(json!({"event": "listening", "port": port}));
    tokio::spawn(async {
        loop {
            let (rss, hwm) = memory_kb();
            emit(json!({"event": "rss", "rss_kb": rss, "hwm_kb": hwm}));
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = filler.accept().await {
            tokio::spawn(async move {
                let mut buffer = vec![0u8; BUFFER];
                while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
            });
        }
    });
    // Held streams are kept, unread, until the process ends.
    let mut kept = Vec::new();
    while let Ok((stream, _)) = held.accept().await {
        kept.push(stream);
        emit(json!({"event": "held", "streams": kept.len()}));
    }
    ExitCode::SUCCESS
}

async fn attack(args: &Args, name: Option<&str>, port: u16) -> ExitCode {
    let numbers = (|| {
        Ok::<_, String>((
            args.number("streams", 1)?,
            args.number("prefill", 4 << 20)?,
            args.number("rounds", 4096)?,
            args.number("filler", 20_000)?,
            args.number("pause-us", 1000)?,
        ))
    })();
    let (streams, prefill, rounds, filler_len, pause_us) = match numbers {
        Ok(values) => values,
        Err(message) => return misuse(&message),
    };
    let target = match args.required("target") {
        Ok(text) => Target::from(text),
        Err(message) => return misuse(&message),
    };
    let node = match up(args, name).await {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    let dial = |port| {
        let node = &node;
        let target = target.clone();
        async move {
            match tokio::time::timeout(Duration::from_secs(60), node.dial(target, port)).await {
                Ok(result) => result,
                Err(_) => Err(Error::new(ErrorCode::Timeout, "dialling took too long")),
            }
        }
    };
    let mut filler = match dial(port + 1).await {
        Ok(stream) => stream,
        Err(error) => return fail(&error),
    };
    let mut held = Vec::new();
    for _ in 0..streams {
        match dial(port).await {
            Ok(stream) => held.push(stream),
            Err(error) => return fail(&error),
        }
    }
    let bulk = vec![0x5au8; BUFFER];
    let filler_data = vec![0xa5u8; filler_len as usize];
    for stream in &mut held {
        let mut left = prefill as usize;
        while left > 0 {
            let take = left.min(bulk.len());
            if let Err(error) = stream.write_all(&bulk[..take]).await {
                return fail(&io_error(error));
            }
            left -= take;
        }
        if let Err(error) = stream.flush().await {
            return fail(&io_error(error));
        }
    }
    // Let the receiver settle so its memory before the rounds is a baseline.
    for _ in 0..200 {
        if let Err(error) = filler.write_all(&filler_data).await {
            return fail(&io_error(error));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    emit(json!({"event": "prefilled", "streams": streams, "prefill": prefill}));
    tokio::time::sleep(Duration::from_secs(3)).await;

    let started = Instant::now();
    let pause = Duration::from_micros(pause_us);
    for _ in 0..rounds {
        for stream in &mut held {
            if let Err(error) = stream.write_all(&[0x42]).await {
                return fail(&io_error(error));
            }
            if let Err(error) = filler.write_all(&filler_data).await {
                return fail(&io_error(error));
            }
            tokio::time::sleep(pause).await;
        }
    }
    emit(json!({
        "event": "attacked",
        "streams": streams,
        "rounds": rounds,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    }));
    tokio::time::sleep(Duration::from_secs(3600)).await;
    ExitCode::SUCCESS
}
