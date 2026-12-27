//! The orchestrator side of the agent sandbox example.
//!
//! It joins the network with a delegable join key and mints one narrow, short
//! lived token per sandbox through the control channel, without touching the
//! administration socket. The sandbox program then joins with that token and
//! reaches the orchestrator's service, which is a normal in-network port: the
//! child inherits no administrative capability, it is just a node with fewer
//! tags, a shorter lifetime and no right to delegate again.

use std::io::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use latchet::{ErrorCode, Node};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long the orchestrator waits for its sandbox to connect.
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
    let token_out = value("--token-out").ok_or("--token-out is required")?;
    let revoked_token_out = value("--revoked-token-out");
    let port: u16 = value("--port")
        .unwrap_or_else(|| String::from("9000"))
        .parse()
        .map_err(|_| "--port is not a port number")?;
    let tag = value("--tag").unwrap_or_else(|| String::from("agent"));
    let child_ttl: u64 = value("--ttl")
        .unwrap_or_else(|| String::from("300"))
        .parse()
        .map_err(|_| "--ttl is not a number of seconds")?;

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

    // A request outside the scope a human set on this node's key is refused by
    // the server, not silently trimmed: a child can never get a wider tag, a
    // longer lifetime or more uses than the scope allows.
    refusal(
        &node,
        &["db"],
        60,
        1,
        ErrorCode::DelegationTagDenied,
        "refused-tag",
    )
    .await?;
    refusal(
        &node,
        &[tag.as_str()],
        3600,
        1,
        ErrorCode::DelegationTtlDenied,
        "refused-ttl",
    )
    .await?;

    // Mint the sandbox token. The example's key allows two live children, so
    // one more token stays unused and the third request must be refused.
    let token = node
        .mint_join_token(&[tag.as_str()], Duration::from_secs(child_ttl), 1)
        .await
        .map_err(|error| format!("minting the sandbox token failed: {error}"))?;
    write_token(&token_out, &token)?;
    step(&serde_json::json!({
        "step": "minted",
        "ok": true,
        "token_out": token_out,
        "ttl_secs": child_ttl,
    }));

    let unused = node
        .mint_child_key(&[tag.as_str()], Duration::from_secs(child_ttl), 1)
        .await
        .map_err(|error| format!("minting an unused second token failed: {error}"))?;
    refusal(
        &node,
        &[tag.as_str()],
        child_ttl,
        1,
        ErrorCode::DelegationLimit,
        "refused-limit",
    )
    .await?;

    let revoked_key_id = unused
        .key_id
        .as_deref()
        .ok_or("mint_child_key returned no key_id for the unused child key")?;
    node.revoke_child_key(revoked_key_id)
        .await
        .map_err(|error| format!("revoking the unused child key failed: {error}"))?;
    if let Some(ref path) = revoked_token_out {
        write_token(path, &unused.token)?;
    }
    step(&serde_json::json!({
        "step": "revoked-child-key",
        "ok": true,
        "key_id": revoked_key_id,
    }));

    // A plain service the sandbox reaches: nothing about delegation gives the
    // child a different data path, only a shorter, narrower identity.
    let mut listener = node
        .listen(port)
        .await
        .map_err(|error| format!("publishing port {port} failed: {error}"))?;
    step(&serde_json::json!({
        "step": "ready",
        "ok": true,
        "port": port,
    }));

    let (mut stream, peer) = tokio::time::timeout(ACCEPT_TIMEOUT, listener.accept())
        .await
        .map_err(|_| {
            format!(
                "no sandbox connected within {} seconds",
                ACCEPT_TIMEOUT.as_secs()
            )
        })?
        .map_err(|error| format!("accepting the sandbox connection failed: {error}"))?;
    let mut request = [0u8; 4];
    stream
        .read_exact(&mut request)
        .await
        .map_err(|error| format!("the sandbox sent no request: {error}"))?;
    let ok = request == *b"ping";
    stream
        .write_all(b"pong")
        .await
        .map_err(|error| format!("the reply to the sandbox failed: {error}"))?;
    step(&serde_json::json!({
        "step": "served",
        "ok": ok,
        "peer": peer.name.as_str(),
    }));

    // Stay registered: the verification script removes this node next and
    // checks that the sandbox disappears with it.
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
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

/// Writes the token with owner-only permissions.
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
