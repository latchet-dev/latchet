// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//! A control plane with two networks for the node sharing scenario. It is not
//! adversarial; it lives here because this is the lab's fixture control plane.
//!
//!   share-serve --listen ADDR --advertise HOST:PORT --control ADDR
//!               --relay-x R --relay-y R --tokens DIR [--allow NAME,NAME]
//!       R is ID,RELAY_KEY,HOST:PORT. Writes DIR/x.token and DIR/y.token.
//!       The control key is fixed; `share-key` prints it for the relays.
//!   share-ctl ADDR COMMAND [ARG...]
//!       share NODE PORT...   create a share, or replace its ports
//!       end                  end the share
//!       shared-ticket SECS   lifetime of the shared node's next tickets, 0 for
//!                            the normal one
//!       stop | start         take the control plane away and bring it back
//!       status               who is registered and who declared sharing support

#[path = "../../../crates/latchet-server/tests/two_networks/mod.rs"]
mod two_networks;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use latchet_proto::identity::{ControlEndpoint, JoinToken, NodeId};
use latchet_proto::netmap::Relay;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use two_networks::{control_identity, join_secret, serve, Control, X, Y};

/// The public key relays have to trust.
pub fn server_key() -> String {
    NodeId::from_bytes(control_identity().node_key()).to_hex()
}

fn relay(spec: &str) -> Result<Relay, String> {
    let mut parts = spec.split(',');
    let (Some(id), Some(key), Some(address)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("a relay is ID,KEY,HOST:PORT, not {spec}"));
    };
    serde_json::from_value(json!({
        "id": id, "key": key, "udp": [address], "tcp": [address], "region": "lab"
    }))
    .map_err(|error| format!("relay {id}: {error}"))
}

pub async fn run(args: &[String]) -> Result<(), String> {
    let mut options = HashMap::new();
    for pair in args.chunks(2) {
        let [key, value] = pair else {
            return Err(format!("{} needs a value", pair[0]));
        };
        options.insert(key.as_str(), value.as_str());
    }
    let need = |key: &str| {
        options
            .get(key)
            .copied()
            .ok_or_else(|| format!("{key} is missing"))
    };
    let listen: SocketAddr = need("--listen")?
        .parse()
        .map_err(|error| format!("--listen: {error}"))?;
    let endpoint = need("--advertise")?;
    let control = Arc::new(Control::new([
        vec![relay(need("--relay-x")?)?],
        vec![relay(need("--relay-y")?)?],
    ]));
    if let Some(allow) = options.get("--allow") {
        control.state.lock().unwrap().allowed = allow.split(',').map(str::to_owned).collect();
    }
    let commands = TcpListener::bind(need("--control")?)
        .await
        .map_err(|error| format!("--control: {error}"))?;
    let (first, address) = serve(Arc::clone(&control), listen).await;
    let mut serving = Some(first);
    let tokens = std::path::Path::new(need("--tokens")?);
    for (net, file) in [(X, "x.token"), (Y, "y.token")] {
        let token = JoinToken::new(
            ControlEndpoint::parse(endpoint).map_err(|error| error.to_string())?,
            NodeId::from_bytes(control_identity().node_key()),
            join_secret(net),
        );
        std::fs::write(tokens.join(file), token.encode())
            .map_err(|error| format!("{file}: {error}"))?;
    }
    println!("serving on {address}");

    loop {
        let (stream, _) = commands.accept().await.map_err(|error| error.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        let words: Vec<&str> = line.split_whitespace().collect();
        let answer = match words.as_slice() {
            ["share", node, ports @ ..] if !ports.is_empty() => match find(&control, node) {
                Some(id) => {
                    control.share(id, ports);
                    "ok".to_owned()
                }
                None => format!("error: no node named {node}"),
            },
            ["end"] => {
                let shared = control.state.lock().unwrap().share.clone();
                match shared {
                    Some((id, _)) => {
                        control.share(id, &[]);
                        "ok".to_owned()
                    }
                    None => "error: nothing is shared".to_owned(),
                }
            }
            ["shared-ticket", seconds] => match seconds.parse::<u64>() {
                Ok(seconds) => {
                    let shared = {
                        let mut state = control.state.lock().unwrap();
                        state.shared_ticket_secs = (seconds > 0).then_some(seconds);
                        state.share.as_ref().map(|(id, _)| *id)
                    };
                    // A map carries the ticket, so send one now.
                    if let Some(id) = shared {
                        control.lead(id).send_modify(|lead| *lead += 1);
                    }
                    "ok".to_owned()
                }
                Err(error) => format!("error: {error}"),
            },
            ["stop"] => match serving.take() {
                Some(runtime) => {
                    runtime.shutdown_background();
                    "ok".to_owned()
                }
                None => "error: already stopped".to_owned(),
            },
            ["start"] => {
                if serving.is_none() {
                    serving = Some(serve(Arc::clone(&control), address).await.0);
                }
                "ok".to_owned()
            }
            ["status"] => status(&control),
            _ => "error: unknown command".to_owned(),
        };
        let _ = reader
            .get_mut()
            .write_all(format!("{answer}\n").as_bytes())
            .await;
    }
}

fn find(control: &Control, name: &str) -> Option<NodeId> {
    let state = control.state.lock().unwrap();
    state
        .members
        .iter()
        .find(|member| member.name.as_str() == name)
        .map(|member| member.id)
}

fn status(control: &Control) -> String {
    let state = control.state.lock().unwrap();
    let names = |accepts: bool| -> Vec<&str> {
        state
            .members
            .iter()
            .filter(|member| !accepts || state.accepts.contains(&member.id))
            .map(|member| member.name.as_str())
            .collect()
    };
    json!({"nodes": names(false), "accepts_shared_peers": names(true)}).to_string()
}

/// Sends one command and prints the answer; an error answer fails the call.
pub async fn command(args: &[String]) -> Result<(), String> {
    let [address, words @ ..] = args else {
        return Err("share-ctl ADDR COMMAND".to_owned());
    };
    let mut stream = TcpStream::connect(address.as_str())
        .await
        .map_err(|error| format!("{address}: {error}"))?;
    stream
        .write_all(format!("{}\n", words.join(" ")).as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .await
        .map_err(|error| error.to_string())?;
    print!("{answer}");
    if answer.starts_with("error:") || answer.is_empty() {
        return Err("the fixture refused the command".to_owned());
    }
    Ok(())
}
