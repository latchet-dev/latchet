//! The worker side of the agent sub-agents example.
//!
//! It joins with a token the orchestrator minted, proves it cannot delegate,
//! and reaches the orchestrator's service. In `--hold` mode it then waits
//! past its own expiry and tries again: an expired sub-agent's access is
//! refused, and the exact protocol code it reports is part of the output.

use std::process::ExitCode;
use std::time::Duration;

use latchet::{ErrorCode, Node};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!(
                "{}",
                serde_json::json!({"step": "error", "ok": false, "error": message})
            );
            ExitCode::FAILURE
        }
    }
}

fn step(value: &serde_json::Value) {
    println!("{value}");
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
    let orchestrator = value("--orchestrator").ok_or("--orchestrator is required")?;
    let port: u16 = value("--port")
        .unwrap_or_else(|| String::from("9500"))
        .parse()
        .map_err(|_| "--port is not a port number")?;
    let name = value("--name").ok_or("--name is required")?;
    // How long the worker stays connected before it proves what happens
    // after its token expires. Zero means the token outlives the check.
    let hold: u64 = value("--hold")
        .unwrap_or_else(|| String::from("0"))
        .parse()
        .map_err(|_| "--hold is not a number of seconds")?;
    let dial_timeout: u64 = value("--dial-timeout")
        .unwrap_or_else(|| String::from("10"))
        .parse()
        .map_err(|_| "--dial-timeout is not a number of seconds")?;

    // A sub-agent is short lived, so it keeps nothing on disk and joins with
    // the token it was given in the environment.
    let node = Node::builder()
        .join_from_env()
        .ephemeral()
        .name(&name)
        .build()
        .await
        .map_err(|error| format!("the worker did not start: {error}"))?;
    step(&serde_json::json!({
        "step": "joined",
        "ok": true,
        "name": node.name().map(|name| name.as_str().to_owned()),
    }));

    // A child token cannot delegate: the worker must not be able to mint.
    match node
        .mint_join_token(&["subagent"], Duration::from_secs(60), 1)
        .await
    {
        Ok(_) => return Err("a worker minted a token, which the scope must forbid".to_owned()),
        Err(error) => step(&serde_json::json!({
            "step": "refused-redelegate",
            "ok": error.code == ErrorCode::DelegationDenied,
            "code": error.code.to_string(),
        })),
    }

    dial(&node, &orchestrator, port, dial_timeout)
        .await
        .map_err(|error| format!("the worker could not reach the orchestrator: {error}"))?;
    step(&serde_json::json!({
        "step": "dialed",
        "ok": true,
        "orchestrator": orchestrator,
    }));

    if hold > 0 {
        // The identity expires while this worker sleeps. The next dial can
        // only succeed if expiry failed to remove it, which is the failure
        // the scenario exists to catch.
        tokio::time::sleep(Duration::from_secs(hold)).await;
        step(&serde_json::json!({
            "step": "hold-finished",
            "ok": true,
        }));
        match dial(&node, &orchestrator, port, dial_timeout).await {
            Ok(()) => {
                return Err("a dial after expiry succeeded, which the scope must forbid".to_owned());
            }
            Err(error) => step(&serde_json::json!({
                "step": "post-expiry-denied",
                "ok": true,
                "code": error.code.to_string(),
            })),
        }
    }

    // Stay registered until the caller stops the process.
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// One dial with the exchange the worker performs. The error keeps its
/// protocol code, because the code is exactly what the expiry leg reports.
async fn dial(
    node: &Node,
    orchestrator: &str,
    port: u16,
    timeout_secs: u64,
) -> Result<(), latchet::Error> {
    let attempt = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        dial_once(node, orchestrator, port),
    )
    .await;
    match attempt {
        Ok(result) => result,
        Err(_) => Err(latchet::Error::from_code(ErrorCode::Timeout)),
    }
}

async fn dial_once(node: &Node, orchestrator: &str, port: u16) -> Result<(), latchet::Error> {
    let mut stream = node.dial(orchestrator, port).await?;
    stream
        .write_all(b"ping")
        .await
        .map_err(|_| latchet::Error::from_code(ErrorCode::IoError))?;
    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|_| latchet::Error::from_code(ErrorCode::IoError))?;
    if reply != *b"pong" {
        return Err(latchet::Error::from_code(ErrorCode::Internal));
    }
    Ok(())
}
