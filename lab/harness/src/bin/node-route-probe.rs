//! Vendor-side SDK probe for the overlapping customer route scenario.

use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Node};
use latchet_lab_harness::{emit, fail, io_error, misuse, up, Args};
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::time::{sleep, timeout};

const TARGET: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 6);
const PORT: u16 = 8080;
const CUSTOMERS: [&str; 2] = ["customer-a", "customer-b"];
const DEADLINE: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(&["state-dir"], &["explicit"]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let result = timeout(DEADLINE, run(&args)).await;
    match result {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => fail(&error),
        Err(_) => fail(&Error::new(ErrorCode::Timeout, "route probe timed out")),
    }
}

async fn run(args: &Args) -> Result<(), Error> {
    let node = up(args, Some("rt1-vendor")).await?;
    let routes = loop {
        let routes = node.routes();
        if CUSTOMERS
            .iter()
            .all(|name| routes.iter().any(|r| r.name == *name))
        {
            break routes;
        }
        sleep(Duration::from_millis(100)).await;
    };
    let listed: Vec<_> = routes
        .iter()
        .map(|route| {
            json!({
                "name": route.name,
                "via": route.via.to_hex(),
                "targets": route.targets,
                "ports": route.ports,
            })
        })
        .collect();
    emit(json!({"event": "routes", "routes": listed}));

    if args.has("explicit") {
        for customer in CUSTOMERS {
            probe_explicit(&node, customer).await?;
        }
    } else {
        let started = Instant::now();
        match node.dial_to(TARGET, PORT).await {
            Err(error) if error.code == ErrorCode::AmbiguousRoute => {
                emit(json!({
                    "event": "implicit-dial-refused",
                    "code": error.code.as_str(),
                    "elapsed_us": started.elapsed().as_micros(),
                }));
            }
            Err(error) => return Err(error),
            Ok(_) => return Err(Error::new(ErrorCode::Internal, "implicit dial connected")),
        }
    }
    node.shutdown().await?;
    Ok(())
}

async fn probe_explicit(node: &Node, customer: &str) -> Result<(), Error> {
    let started = Instant::now();
    let stream = node.dial_via(customer, &TARGET.to_string(), PORT).await?;
    // Read at most one byte beyond the expected reply so extra data also fails.
    let mut reply = Vec::new();
    stream
        .take(customer.len() as u64 + 1)
        .read_to_end(&mut reply)
        .await
        .map_err(io_error)?;
    emit(json!({
        "event": "explicit-dial-reply",
        "via": customer,
        "reply": String::from_utf8_lossy(&reply),
        "elapsed_ms": started.elapsed().as_millis(),
    }));
    if reply != customer.as_bytes() {
        return Err(Error::new(
            ErrorCode::Internal,
            format!("wrong reply via {customer}"),
        ));
    }
    Ok(())
}
