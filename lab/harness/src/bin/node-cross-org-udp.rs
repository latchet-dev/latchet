//! Checks that a TCP-authorized vendor cannot open a routed UDP association.

use std::process::ExitCode;
use std::time::Duration;

use latchet::{Error, ErrorCode};
use latchet_lab_harness::{emit, fail, misuse, up, Args};
use serde_json::json;
use tokio::time::{sleep, timeout};

const CONNECTOR: &str = "connector1";
const TARGET: &str = "127.0.0.1";
const PORT: u16 = 9443;

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(&[], &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    match timeout(Duration::from_secs(60), probe(&args)).await {
        Ok(Ok(())) => {
            emit(json!({"event": "routed-udp-denied"}));
            ExitCode::SUCCESS
        }
        Ok(Err(error)) => fail(&error),
        Err(_) => fail(&Error::new(
            ErrorCode::Timeout,
            "cross-org UDP probe timed out",
        )),
    }
}

async fn probe(args: &Args) -> Result<(), Error> {
    let node = up(args, Some("vendor-udp")).await?;
    while !node
        .routes()
        .iter()
        .any(|route| route.name == "cross-org-db")
    {
        sleep(Duration::from_millis(200)).await;
    }
    // The connector loads the signed grant asynchronously. Confirm it covers
    // this exact subject and service over TCP before attempting UDP.
    loop {
        match node.dial_via(CONNECTOR, TARGET, PORT).await {
            Ok(_) => break,
            Err(error) if error.code == ErrorCode::PolicyDenied => {
                sleep(Duration::from_millis(200)).await;
            }
            Err(error) => return Err(error),
        }
    }
    match node.dial_udp_via(CONNECTOR, TARGET, PORT).await {
        Err(error) if error.code == ErrorCode::PolicyDenied => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(Error::new(ErrorCode::Internal, "routed UDP was accepted")),
    }
}
