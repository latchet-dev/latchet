//! The orchestrator side of the agent sub-agents example.
//!
//! It joins the network with a delegable join key and demonstrates the three
//! outcomes a sub-agent deployment has: a mint request outside the scope is
//! refused with the exact protocol code, one child token is deliberately
//! short lived so its worker expires and loses access, and one worker token
//! keeps working. The tokens are minted in-process over the control channel;
//! the administration socket is never touched.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use latchet::{ErrorCode, Node};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long the orchestrator waits for a worker to connect.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(120);

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            step(&serde_json::json!({"step": "error", "ok": false, "error": message}));
            ExitCode::FAILURE
        }
    }
}

fn step(value: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}

async fn run() -> Result<(), String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let value = |flag: &str| -> Option<String> {
        arguments
            .iter()
            .position(|argument| argument == flag)
            .and_then(|index| arguments.get(index + 1))
            .cloned()
    };
    let state_dir = value("--state").ok_or("--state is required")?;
    let out_dir = value("--out-dir").ok_or("--out-dir is required")?;
    let port: u16 = value("--port")
        .unwrap_or_else(|| String::from("9500"))
        .parse()
        .map_err(|_| "--port is not a port number")?;
    let tag = value("--tag").unwrap_or_else(|| String::from("subagent"));
    // The short token is what makes the expiry leg deterministic: its worker
    // stops being covered a few seconds after it joined.
    let short_ttl: u64 = value("--short-ttl")
        .unwrap_or_else(|| String::from("12"))
        .parse()
        .map_err(|_| "--short-ttl is not a number of seconds")?;

    let node = Node::builder()
        .join_from_env()
        .state_dir(&state_dir)
        .name("orchestrator")
        .build()
        .await
        .map_err(|error| format!("the orchestrator did not start: {error}"))?;
    step(&serde_json::json!({
        "step": "joined",
        "ok": true,
        "name": node.name().map(|name| name.as_str().to_owned()),
    }));

    // 1. The overreach attempt: a tag the human's scope does not list. The
    //    server refuses the whole request with the protocol code and its
    //    hint, which is exactly what the deployment should surface.
    refusal(
        &node,
        &["db"],
        60,
        1,
        ErrorCode::DelegationTagDenied,
        "overreach-denied",
    )
    .await?;

    // 2. The worker that keeps working: inside the scope, a normal lifetime.
    let worker_token = node
        .mint_join_token(&[tag.as_str()], Duration::from_secs(500), 1)
        .await
        .map_err(|error| format!("minting the worker token failed: {error}"))?;
    write_token(&token_path(&out_dir, "worker-ok.token"), &worker_token)?;
    step(&serde_json::json!({
        "step": "minted-worker-ok",
        "ok": true,
    }));

    // 3. The worker that expires: the same scope, a deliberately short life.
    let expiry_token = node
        .mint_join_token(&[tag.as_str()], Duration::from_secs(short_ttl), 1)
        .await
        .map_err(|error| format!("minting the expiry token failed: {error}"))?;
    write_token(&token_path(&out_dir, "worker-expiry.token"), &expiry_token)?;
    step(&serde_json::json!({
        "step": "minted-worker-expiry",
        "ok": true,
        "ttl_secs": short_ttl,
    }));

    // The service both workers reach. Delegation changes the identity, not
    // the data path: a child dials this port like any other peer.
    let mut listener = node
        .listen(port)
        .await
        .map_err(|error| format!("publishing port {port} failed: {error}"))?;
    step(&serde_json::json!({
        "step": "ready",
        "ok": true,
        "port": port,
    }));

    // Serve every worker until the caller stops the process. Each connection
    // is one worker proving it still holds access.
    loop {
        let accepted = tokio::time::timeout(ACCEPT_TIMEOUT, listener.accept()).await;
        let Ok(Ok((mut stream, peer))) = accepted else {
            continue;
        };
        let mut request = [0u8; 4];
        if stream.read_exact(&mut request).await.is_err() {
            continue;
        }
        let _ = stream.write_all(b"pong").await;
        step(&serde_json::json!({
            "step": "served",
            "ok": request == *b"ping",
            "peer": peer.name.as_str(),
        }));
    }
}

/// Asserts that one out-of-scope mint request fails with the expected code.
async fn refusal(
    node: &Node,
    tags: &[&str],
    ttl: u64,
    max_uses: u32,
    expected: ErrorCode,
    name: &str,
) -> Result<(), String> {
    match node
        .mint_join_token(tags, Duration::from_secs(ttl), max_uses)
        .await
    {
        Ok(_) => Err(format!("{name}: an out-of-scope mint request succeeded")),
        Err(error) if error.code == expected => {
            step(&serde_json::json!({
                "step": name,
                "ok": true,
                "code": error.code.to_string(),
            }));
            Ok(())
        }
        Err(error) => Err(format!(
            "{name}: expected {expected} but the server reported {}: {error}",
            error.code
        )),
    }
}

/// The token file for one worker, with owner-only permissions.
fn token_path(out_dir: &str, name: &str) -> String {
    Path::new(out_dir).join(name).to_string_lossy().into_owned()
}

/// Writes a token with owner-only permissions.
fn write_token(path: &str, token: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("the token file could not be created: {error}"))?;
    file.write_all(token.as_bytes())
        .map_err(|error| format!("the token could not be written: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("the token file could not be flushed: {error}"))
}
