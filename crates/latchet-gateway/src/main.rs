//! `latchet-gateway`: runs the gateway and the commands of the person who
//! approves devices.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use latchet_core::lan::Sources;
use latchet_proto::errors::ErrorCode;
use serde_json::json;

use latchet_gateway::code::fingerprint;
use latchet_gateway::gateway::{link_identity, Gateway};
use latchet_gateway::limits::OPEN_FILES_NEEDED;
use latchet_gateway::listen;
use latchet_gateway::local::{self, Answer, Command, Failure};
use latchet_gateway::sys;

#[derive(Parser)]
#[command(
    name = "latchet-gateway",
    version,
    about = "Gives microcontrollers on your local network their own nodes"
)]
struct Cli {
    /// Directory with the gateway's keys and devices (required).
    #[arg(
        long,
        global = true,
        env = "LATCHET_GATEWAY_STATE_DIR",
        value_name = "DIR"
    )]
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
        /// Range of addresses that may connect to `--listen`, as ADDRESS/BITS;
        /// repeat for more.
        #[arg(long = "from", value_name = "CIDR")]
        from: Vec<String>,
        /// Name of the gateway's own node, used at the first start.
        #[arg(long)]
        name: Option<String>,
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

fn format_ports(ports: &[u16]) -> String {
    if ports.is_empty() {
        "none".to_owned()
    } else {
        ports
            .iter()
            .map(|port| format!("tcp:{port}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// The general hint of an error is written for a node; this one is for the
/// gateway's operator.
fn hint(error: ErrorCode) -> &'static str {
    match error {
        ErrorCode::ServerKeyChanged => {
            "Something with another key answered at the server's address. If this stays, find out why: the gateway connects only to a server with the key it knows."
        }
        _ => error.hint(),
    }
}

fn format_devices(devices: &local::Devices) -> String {
    let mut out = String::new();
    if devices.claim_mode.open {
        let _ = writeln!(
            out,
            "Claim mode is open for {} seconds.",
            devices.claim_mode.seconds_left
        );
    } else {
        let _ = writeln!(out, "Claim mode is closed.");
    }
    if let Some(code) = &devices.gateway_error {
        match ErrorCode::parse(code) {
            Some(error) => {
                let _ = writeln!(
                    out,
                    "The gateway's own node is not running ({code}): {}",
                    error.default_message()
                );
                let _ = writeln!(out, "  {}", hint(error));
            }
            None => {
                let _ = writeln!(out, "The gateway's own node is not running ({code}).");
            }
        }
    }
    let _ = writeln!(out, "Approved:");
    if devices.approved.is_empty() {
        let _ = writeln!(out, "  No approved devices yet.");
    } else {
        for device in &devices.approved {
            let _ = writeln!(
                out,
                "  {}  fingerprint {}  code {}  tags {}  ports {}  {}{}",
                device.name,
                device.fingerprint,
                device.code,
                device.tags.join(","),
                format_ports(&device.publish),
                device.state,
                device
                    .error
                    .as_ref()
                    .map_or(String::new(), |code| format!(" ({code})"))
            );
            if let Some(error) = device.error.as_deref().and_then(ErrorCode::parse) {
                let _ = writeln!(out, "    {} {}", error.default_message(), hint(error));
            }
        }
    }
    let _ = writeln!(out, "Waiting:");
    if devices.pending.is_empty() {
        if devices.claim_mode.open {
            let _ = writeln!(
                out,
                "  No devices waiting. Power on a device so it can ask to be enrolled."
            );
        } else {
            let _ = writeln!(
                out,
                "  No devices waiting. Run `latchet-gateway claim open` to accept new devices."
            );
        }
    } else {
        for device in &devices.pending {
            let _ = writeln!(
                out,
                "  code {}  fingerprint {}  from {}",
                device.code, device.fingerprint, device.address
            );
        }
    }
    out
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
        Answer::Devices(devices) => print!("{}", format_devices(devices)),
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
                "Forgot {forgotten}. Its node is still in the network. Remove it in the panel under Nodes, or on your own server with:\n  {remove_node_command}"
            );
            if let Some(key) = node_key {
                println!("Its node ID starts with {key}. Compare it with the ID shown for the node before you remove it.");
            }
        }
    }
}

async fn run(
    state_dir: &Path,
    listen: SocketAddr,
    from: &[String],
    name: Option<String>,
    json: bool,
) -> Result<(), Failure> {
    let allowed = listen::resolve_allowed(listen, from)?;
    let failed = |what: &str, error: std::io::Error| {
        Failure::new(
            "io_error",
            &format!("{what}: {error}."),
            "Check the state directory and that no other gateway uses it.",
        )
    };
    if let Some(limit) = latchet_core::sys::raise_open_file_limit() {
        if limit < OPEN_FILES_NEEDED {
            tracing::warn!(
                limit,
                needed = OPEN_FILES_NEEDED,
                "the open file limit is too low to serve the maximum number of devices"
            );
        }
    }
    let gateway =
        Gateway::open(state_dir).map_err(|e| failed("The state directory could not be used", e))?;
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
    let sources = Sources::new(address, allowed);
    if json {
        println!("{}", json!({"event": "listening", "address": address}));
    } else {
        println!("Listening for devices on {address}.");
    }
    tokio::spawn(local::serve(gateway.clone(), socket));
    tokio::select! {
        () = gateway.clone().serve_devices(devices, sources) => {}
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
                "Pass --state-dir DIR or set LATCHET_GATEWAY_STATE_DIR.",
            ),
            json,
        );
    };
    let command = match cli.command {
        Action::Run { listen, from, name } => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .init();
            return match run(&state_dir, listen, &from, name, json).await {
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
    use std::ffi::OsString;
    use std::sync::Mutex;

    use latchet_gateway::local::{ApprovedDevice, ClaimMode, Devices};

    use super::*;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: Option<&str>) -> Self {
            let previous = std::env::var_os(key);
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn sample_device(
        name: &str,
        publish: Vec<u16>,
        state: &str,
        error: Option<&str>,
    ) -> ApprovedDevice {
        ApprovedDevice {
            name: name.to_owned(),
            fingerprint: "aa:bb:cc".to_owned(),
            code: "ABCD-EFGH-JKLM-NPQR".to_owned(),
            tags: vec!["device".to_owned()],
            publish,
            state: state.to_owned(),
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn run_parses_repeatable_from_flags() {
        let cli = Cli::try_parse_from([
            "latchet-gateway",
            "--state-dir",
            "/tmp/mcu",
            "run",
            "--listen",
            "10.0.1.10:7443",
            "--from",
            "10.0.1.0/24",
            "--from",
            "10.0.2.5/32",
        ])
        .unwrap();
        assert_eq!(cli.state_dir, Some(PathBuf::from("/tmp/mcu")));
        match cli.command {
            Action::Run { listen, from, .. } => {
                assert_eq!(listen, "10.0.1.10:7443".parse::<SocketAddr>().unwrap());
                assert_eq!(from, vec!["10.0.1.0/24", "10.0.2.5/32"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn state_dir_reads_env_and_flag_positions() {
        let _lock = ENV_LOCK.lock().unwrap();

        {
            let _env = EnvGuard::set("LATCHET_GATEWAY_STATE_DIR", None);
            let missing = Cli::try_parse_from(["latchet-gateway", "devices"]).unwrap();
            assert_eq!(missing.state_dir, None);

            let after = Cli::try_parse_from([
                "latchet-gateway",
                "devices",
                "--state-dir",
                "/var/lib/latchet-gateway",
            ])
            .unwrap();
            assert_eq!(
                after.state_dir,
                Some(PathBuf::from("/var/lib/latchet-gateway"))
            );

            let nested = Cli::try_parse_from([
                "latchet-gateway",
                "claim",
                "open",
                "--for",
                "5m",
                "--state-dir",
                "/var/lib/latchet-gateway",
            ])
            .unwrap();
            assert_eq!(
                nested.state_dir,
                Some(PathBuf::from("/var/lib/latchet-gateway"))
            );
        }

        {
            let _env = EnvGuard::set("LATCHET_GATEWAY_STATE_DIR", Some("/var/lib/env-gateway"));
            let from_env = Cli::try_parse_from(["latchet-gateway", "devices"]).unwrap();
            assert_eq!(
                from_env.state_dir,
                Some(PathBuf::from("/var/lib/env-gateway"))
            );

            let flag_wins = Cli::try_parse_from([
                "latchet-gateway",
                "devices",
                "--state-dir",
                "/var/lib/flag-mcu",
            ])
            .unwrap();
            assert_eq!(
                flag_wins.state_dir,
                Some(PathBuf::from("/var/lib/flag-mcu"))
            );
        }
    }

    #[test]
    fn format_devices_formats_ports_and_none() {
        let devices = Devices {
            claim_mode: ClaimMode {
                open: false,
                seconds_left: 0,
            },
            gateway_error: None,
            approved: vec![
                sample_device("sensor-1", vec![80, 443], "ready", None),
                sample_device("sensor-2", vec![], "ready", None),
            ],
            pending: vec![],
        };
        let text = format_devices(&devices);
        assert!(text.contains("ports tcp:80,tcp:443  ready"), "{text}");
        assert!(text.contains("ports none  ready"), "{text}");
        assert!(!text.contains("[80, 443]"), "{text}");
        assert!(!text.contains("[]"), "{text}");
    }

    #[test]
    fn format_devices_empty_states_follow_claim_mode() {
        let closed = Devices {
            claim_mode: ClaimMode {
                open: false,
                seconds_left: 0,
            },
            gateway_error: None,
            approved: vec![],
            pending: vec![],
        };
        let closed_text = format_devices(&closed);
        assert!(
            closed_text.contains("Approved:\n  No approved devices yet.\n"),
            "{closed_text}"
        );
        assert!(
            closed_text
                .contains("Waiting:\n  No devices waiting. Run `latchet-gateway claim open`"),
            "{closed_text}"
        );

        let open = Devices {
            claim_mode: ClaimMode {
                open: true,
                seconds_left: 120,
            },
            gateway_error: None,
            approved: vec![],
            pending: vec![],
        };
        let open_text = format_devices(&open);
        assert!(
            open_text.contains("Claim mode is open for 120 seconds.\n"),
            "{open_text}"
        );
        assert!(
            open_text.contains("Approved:\n  No approved devices yet.\n"),
            "{open_text}"
        );
        assert!(
            open_text.contains("Waiting:\n  No devices waiting. Power on a device"),
            "{open_text}"
        );
    }

    #[test]
    fn format_devices_resolves_known_and_unknown_error_codes() {
        let known = Devices {
            claim_mode: ClaimMode {
                open: false,
                seconds_left: 0,
            },
            gateway_error: Some("control_unavailable".to_owned()),
            approved: vec![sample_device(
                "sensor-1",
                vec![80],
                "failed",
                Some("node_removed"),
            )],
            pending: vec![],
        };
        let known_text = format_devices(&known);
        assert!(
            known_text.contains(&format!(
                "The gateway's own node is not running (control_unavailable): {}\n  {}\n",
                ErrorCode::ControlUnavailable.default_message(),
                ErrorCode::ControlUnavailable.hint()
            )),
            "{known_text}"
        );
        assert!(
            known_text.contains(&format!(
                "failed (node_removed)\n    {} {}\n",
                ErrorCode::NodeRemoved.default_message(),
                ErrorCode::NodeRemoved.hint()
            )),
            "{known_text}"
        );

        let unknown = Devices {
            claim_mode: ClaimMode {
                open: false,
                seconds_left: 0,
            },
            gateway_error: Some("future_gateway_err".to_owned()),
            approved: vec![sample_device(
                "sensor-2",
                vec![],
                "failed",
                Some("future_device_err"),
            )],
            pending: vec![],
        };
        let unknown_text = format_devices(&unknown);
        assert!(
            unknown_text.contains("The gateway's own node is not running (future_gateway_err).\n"),
            "{unknown_text}"
        );
        assert!(
            unknown_text.contains("failed (future_device_err)\nWaiting:"),
            "{unknown_text}"
        );
    }
}
