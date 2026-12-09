// SPDX-License-Identifier: Apache-2.0
// Control for the Rust SDK memory probe: the same steps over plain TCP sockets
// to an external echo server on loopback, with no Latchet. The scenario
// subtracts this process's readings from node-memory so memory owned by the
// Tokio runtime and host allocator is not charged to the SDK.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CHUNK: usize = 64 * 1024;

async fn wait_for(ctl: &Path, name: &str) {
    let target = ctl.join(name);
    while !target.exists() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_echo(addr: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to control echo server");
    stream.write_all(b"x").await.expect("write ping");
    let mut reply = [0u8; 1];
    stream.read_exact(&mut reply).await.expect("read ping");
    assert_eq!(reply[0], b'x', "control echo server mismatch");
    stream
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let ctl = args
        .next()
        .expect("usage: memory-control CTL_DIR [CONNECTIONS] [BYTES] [PORT]");
    let connections: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(100);
    let total: usize = args
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100 * 1024 * 1024);
    let port: u16 = args.next().and_then(|v| v.parse().ok()).unwrap_or(19400);

    let ctl_path = Path::new(&ctl);
    let addr = format!("127.0.0.1:{port}");
    println!("{{\"event\":\"joined\"}}");

    wait_for(ctl_path, "conns").await;
    let mut held = Vec::with_capacity(connections);
    for _ in 0..connections {
        held.push(open_echo(&addr).await);
    }
    println!(
        "{{\"event\":\"connections-open\",\"count\":{}}}",
        held.len()
    );

    wait_for(ctl_path, "transfer").await;
    let stream = open_echo(&addr).await;
    let (mut reader, mut writer) = stream.into_split();
    let sender = tokio::spawn(async move {
        let chunk = vec![0u8; CHUNK];
        let mut sent = 0usize;
        while sent < total {
            let n = CHUNK.min(total - sent);
            if writer.write_all(&chunk[..n]).await.is_err() {
                return;
            }
            sent += n;
        }
    });
    let mut buf = vec![0u8; CHUNK];
    let mut received = 0usize;
    while received < total {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => received += n,
        }
    }
    let _ = sender.await;
    drop(reader);
    held.clear();
    println!("{{\"event\":\"closed\",\"echoed_bytes\":{received}}}");

    wait_for(ctl_path, "quit").await;
    if received == total {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
