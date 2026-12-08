//! The sandbox side of the agent sandbox example.
//!
//! It joins the network with the token the orchestrator minted, reaches the
//! orchestrator's service and stays registered until the verification script
//! removes the orchestrator, which must take the sandbox with it.

use std::process::ExitCode;
use std::time::Duration;

use latchet::Node;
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
        .unwrap_or_else(|| String::from("9000"))
        .parse()
        .map_err(|_| "--port is not a port number")?;
    let name = value("--name").ok_or("--name is required")?;

    // A sandbox is short lived, so it keeps nothing on disk and joins with the
    // token it was given in the environment.
    let node = Node::builder()
        .join_from_env()
        .ephemeral()
        .name(&name)
        .build()
        .await
        .map_err(|error| format!("the sandbox did not start: {error}"))?;
    step(&serde_json::json!({
        "step": "joined",
        "ok": true,
        "name": node.name().map(|name| name.as_str().to_owned()),
    }));

    // A child token cannot delegate: the sandbox must not be able to mint.
    match node
        .mint_join_token(&["agent"], Duration::from_secs(60), 1)
        .await
    {
        Ok(_) => return Err("a sandbox minted a token, which the scope must forbid".to_owned()),
        Err(error) => step(&serde_json::json!({
            "step": "refused-redelegate",
            "ok": error.code == latchet::ErrorCode::DelegationDenied,
            "code": error.code.to_string(),
        })),
    }

    let mut stream = node
        .dial(orchestrator.as_str(), port)
        .await
        .map_err(|error| format!("the sandbox could not reach the orchestrator: {error}"))?;
    stream
        .write_all(b"ping")
        .await
        .map_err(|error| format!("the request to the orchestrator failed: {error}"))?;
    let mut reply = [0u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|error| format!("the orchestrator sent no reply: {error}"))?;
    step(&serde_json::json!({
        "step": "dialed",
        "ok": reply == *b"pong",
        "orchestrator": orchestrator,
    }));

    // Stay registered until the orchestrator is removed.
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
