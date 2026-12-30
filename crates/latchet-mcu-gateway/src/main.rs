//! `latchet-mcu-gateway`: runs the gateway and the commands of the person who
//! approves devices.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;

use latchet_mcu_gateway::code::fingerprint;
use latchet_mcu_gateway::gateway::{link_identity, Gateway};
use latchet_mcu_gateway::limits::{open_files_needed, MAX_DEVICES};
use latchet_mcu_gateway::local::{self, Answer, Command, Failure};
use latchet_mcu_gateway::sys;

#[derive(Parser)]
#[command(
    name = "latchet-mcu-gateway",
    version,
    about = "Gives microcontrollers on your local network their own nodes"
)]
struct Cli {
    /// Directory with the gateway's keys and devices.
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Print JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Run the gateway. The first start joins with the key in LATCHET_JOIN.
    Run {
        /// Address devices connect to. Everyone who can reach it can try a
        /// TLS handshake; only approved keys get further, and new keys only
        /// while claim mode is open. Use the address of the device network.
        #[arg(long, value_name = "IP:PORT")]
        listen: SocketAddr,
        /// Name of the gateway's own node, used at the first start.
        #[arg(long)]
        name: Option<String>,
        /// Maximum number of approved devices this gateway serves (1 to 256).
        #[arg(long, default_value_t = MAX_DEVICES, value_parser = max_devices)]
        max_devices: usize,
    },
    /// Let new devices ask to be enrolled, or stop that.
    Claim {
        #[command(subcommand)]
        action: ClaimAction,
    },
    /// List approved and waiting devices.
    Devices,
    /// Approve a waiting device whose code matches the one it shows.
    Approve {
        code: String,
        #[arg(long)]
        name: String,
        /// A tag the gateway may give; repeat for more.
        #[arg(long = "tag", required = true)]
        tags: Vec<String>,
        /// A port peers may reach, as tcp:PORT; at most 4.
        #[arg(long = "publish", value_parser = published)]
        ports: Vec<u16>,
    },
    /// Drop a device here. The administrator removes its node.
    Forget { name: String },
    /// Show the public key to flash into devices.
    Key,
}

#[derive(Subcommand)]
enum ClaimAction {
    /// Open claim mode.
    Open {
        /// How long, at most 10m.
        #[arg(long = "for", value_name = "DURATION", default_value = "10m", value_parser = seconds)]
        seconds: u64,
    },
    /// Close claim mode.
    Close,
}

fn published(text: &str) -> Result<u16, String> {
    text.strip_prefix("tcp:")
        .and_then(|port| port.parse().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "write a port as tcp:PORT, for example tcp:80".to_owned())
}

fn max_devices(text: &str) -> Result<usize, String> {
    text.parse::<usize>()
        .ok()
        .filter(|count| (1..=MAX_DEVICES).contains(count))
        .ok_or_else(|| format!("choose a device limit from 1 to {MAX_DEVICES}"))
}

fn seconds(text: &str) -> Result<u64, String> {
    let (number, unit) = match text.strip_suffix('m') {
        Some(number) => (number, 60),
        None => (text.strip_suffix('s').unwrap_or(text), 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|seconds| (1..=600).contains(seconds))
        .ok_or_else(|| "write a time of at most 10m, for example 90s or 5m".to_owned())
}

fn report(failure: &Failure, json: bool) -> ExitCode {
    if json {
        println!("{}", json!({ "error": failure }));
    } else {
        eprintln!("error: {}\n{}", failure.message, failure.hint);
    }
    ExitCode::FAILURE
}

fn print(answer: &Answer, json: bool) {
    if json {
        println!("{}", json!(answer));
        return;
    }
    match answer {
        Answer::ClaimMode(mode) if mode.open => {
            println!("Claim mode is open for {} seconds.", mode.seconds_left);
        }
        Answer::ClaimMode(_) => println!("Claim mode is closed."),
        Answer::Devices(devices) => {
            if devices.claim_mode.open {
                println!(
                    "Claim mode is open for {} seconds.",
                    devices.claim_mode.seconds_left
                );
            } else {
                println!("Claim mode is closed.");
            }
            if let Some(code) = &devices.gateway_error {
                println!("The gateway's own node is not running ({code}).");
            }
            println!("Approved:");
            for device in &devices.approved {
                println!(
                    "  {}  fingerprint {}  code {}  tags {}  ports {:?}  {}{}",
                    device.name,
                    device.fingerprint,
                    device.code,
                    device.tags.join(","),
                    device.publish,
                    device.state,
                    device
                        .error
                        .as_ref()
                        .map_or(String::new(), |code| format!(" ({code})"))
                );
            }
            println!("Waiting:");
            for device in &devices.pending {
                println!(
                    "  code {}  fingerprint {}  from {}",
                    device.code, device.fingerprint, device.address
                );
            }
        }
        Answer::Approved(device) => println!(
            "Approved {} (fingerprint {}).",
            device.name, device.fingerprint
        ),
        Answer::Forgotten {
            forgotten,
            remove_node_command,
            node_key,
        } => {
            println!(
                "Forgot {forgotten}. Its node is still in the network. To remove it, run this on the server:\n  {remove_node_command}"
            );
            if let Some(key) = node_key {
                println!("Its node key starts with {key}. `latchet-server admin node list` shows the same key next to the node name.");
            }
        }
    }
}

async fn run(
    state_dir: &Path,
    listen: SocketAddr,
    name: Option<String>,
    max_devices: usize,
    json: bool,
) -> Result<(), Failure> {
    let failed = |what: &str, error: std::io::Error| {
        Failure::new(
            "io_error",
            &format!("{what}: {error}."),
            "Check the state directory and that no other gateway uses it.",
        )
    };
    let needed = open_files_needed(max_devices);
    if let Some(limit) = latchet_core::sys::raise_open_file_limit() {
        if limit < needed {
            tracing::warn!(
                limit,
                needed,
                max_devices,
                "the open file limit is too low to serve the configured number of devices"
            );
        }
    }
    let gateway = Gateway::open_with_max_devices(state_dir, max_devices)
        .map_err(|e| failed("The state directory could not be used", e))?;
    let devices = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| {
            Failure::new(
                "io_error",
                &format!("Could not listen on {listen}: {error}."),
                "Pass an address of this host that is free.",
            )
        })?;
    let socket = sys::bind_local(&local::socket_path(state_dir))
        .map_err(|e| failed("The local socket could not be opened", e))?;
    gateway
        .start_parent(name)
        .await
        .map_err(|error| Failure::new(error.code.as_str(), &error.message, &error.hint))?;
    gateway.start_children();
    let address = devices.local_addr().map_or(listen, |address| address);
    if json {
        println!("{}", json!({"event": "listening", "address": address}));
    } else {
        println!("Listening for devices on {address}.");
    }
    tokio::spawn(local::serve(gateway.clone(), socket));
    tokio::select! {
        () = gateway.clone().serve_devices(devices) => {}
        result = sys::shutdown_signal() => {
            result.map_err(|e| failed("Signals could not be watched", e))?;
        }
    }
    gateway.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    let Some(state_dir) = cli.state_dir else {
        return report(
            &Failure::new(
                "invalid_argument",
                "No state directory was given.",
                "Pass --state-dir DIR.",
            ),
            json,
        );
    };
    let command = match cli.command {
        Action::Run {
            listen,
            name,
            max_devices,
        } => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .init();
            return match run(&state_dir, listen, name, max_devices, json).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(failure) => report(&failure, json),
            };
        }
        Action::Key => {
            return match link_identity(&state_dir, false) {
                Ok(Some(identity)) => {
                    let key = hex::encode(&identity.spki);
                    let print = fingerprint(&identity.spki);
                    if json {
                        println!("{}", json!({"key": key, "fingerprint": print}));
                    } else {
                        println!("key {key}\nfingerprint {print}");
                    }
                    ExitCode::SUCCESS
                }
                Ok(None) => report(
                    &Failure::new(
                        "not_found",
                        "This state directory has no gateway key yet.",
                        "Run the gateway once, then ask again.",
                    ),
                    json,
                ),
                Err(error) => report(
                    &Failure::new(
                        "io_error",
                        &format!("The gateway key could not be read: {error}."),
                        "Run this as the user that runs the gateway.",
                    ),
                    json,
                ),
            };
        }
        Action::Claim {
            action: ClaimAction::Open { seconds },
        } => Command::ClaimOpen { seconds },
        Action::Claim {
            action: ClaimAction::Close,
        } => Command::ClaimClose,
        Action::Devices => Command::Devices,
        Action::Approve {
            code,
            name,
            tags,
            ports,
        } => Command::Approve {
            code,
            name,
            tags,
            ports,
        },
        Action::Forget { name } => Command::Forget { name },
    };
    match local::call(&state_dir, &command).await {
        Ok(answer) => {
            print(&answer, json);
            ExitCode::SUCCESS
        }
        Err(failure) => report(&failure, json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_mcu_gateway::limits::OPEN_FILES_NEEDED;

    #[test]
    fn max_devices_cli_flag_defaults_and_validates_range() {
        let default_cli = Cli::try_parse_from([
            "latchet-mcu-gateway",
            "--state-dir",
            "/tmp/gw",
            "run",
            "--listen",
            "127.0.0.1:7443",
        ])
        .unwrap();
        match default_cli.command {
            Action::Run { max_devices, .. } => assert_eq!(max_devices, MAX_DEVICES),
            _ => panic!("expected Run subcommand"),
        }

        let capped_cli = Cli::try_parse_from([
            "latchet-mcu-gateway",
            "--state-dir",
            "/tmp/gw",
            "run",
            "--listen",
            "127.0.0.1:7443",
            "--max-devices",
            "32",
        ])
        .unwrap();
        match capped_cli.command {
            Action::Run { max_devices, .. } => assert_eq!(max_devices, 32),
            _ => panic!("expected Run subcommand"),
        }

        for invalid in ["0", "257", "-1", "abc"] {
            assert!(
                Cli::try_parse_from([
                    "latchet-mcu-gateway",
                    "--state-dir",
                    "/tmp/gw",
                    "run",
                    "--listen",
                    "127.0.0.1:7443",
                    "--max-devices",
                    invalid,
                ])
                .is_err(),
                "expected --max-devices {invalid} to be rejected"
            );
        }

        assert_eq!(open_files_needed(MAX_DEVICES), OPEN_FILES_NEEDED);
        assert_eq!(open_files_needed(32), 32 * 16 + 128 * 2 + 64);
    }
}
