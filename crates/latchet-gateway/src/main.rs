//! `latchet-gateway`: runs the gateway and the commands of the person who
//! approves and adds devices.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use latchet_core::lan::Sources;
use latchet_proto::errors::ErrorCode;
use serde_json::json;

use latchet_gateway::code::fingerprint;
use latchet_gateway::gateway::{link_identity, Gateway};
use latchet_gateway::lan::Refused;
use latchet_gateway::limits::{MACHINE_CONNECTIONS, OPEN_FILES_NEEDED};
use latchet_gateway::listen;
use latchet_gateway::local::{self, Answer, ApprovedDevice, Command, Failure};
use latchet_gateway::outbound::{self, Forward};
use latchet_gateway::sys;

#[derive(Parser)]
#[command(
    name = "latchet-gateway",
    version,
    about = "Gives devices on your local network that cannot run Latchet their own nodes"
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
        /// Address microcontrollers connect to; leave it out if you have none.
        /// Everyone who can reach it can try a TLS handshake; only approved
        /// keys get further, and new keys only while claim mode is open.
        #[arg(long, value_name = "IP:PORT")]
        listen: Option<SocketAddr>,
        /// Range of addresses that may connect to `--listen`, as ADDRESS/BITS;
        /// repeat for more.
        #[arg(long = "from", value_name = "CIDR", requires = "listen")]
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
    /// List the devices, and those waiting for approval.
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
    /// Add a machine that cannot run Latchet, such as a printer, by its address.
    #[command(group(clap::ArgGroup::new("use").required(true).multiple(true)))]
    Add {
        /// Name of its node.
        name: String,
        /// Its address on the local network. Give it a fixed one: whoever has
        /// the address is the machine.
        address: IpAddr,
        /// A tag the gateway may give; repeat for more.
        #[arg(long = "tag", required = true)]
        tags: Vec<String>,
        /// A port of the machine peers may reach, as tcp:PORT; at most 4.
        #[arg(long = "publish", value_parser = published, group = "use")]
        ports: Vec<u16>,
        /// Lets the machine reach a port of a node: it connects to PORT of this
        /// host. Written as tcp:PORT=NODE:PORT; at most 4.
        #[arg(long = "forward", value_name = "tcp:PORT=NODE:PORT", group = "use")]
        forwards: Vec<Forward>,
    },
    /// Give an added machine another address, other ports or other forwards. Its
    /// node and the access rules that name it stay.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true)))]
    Change {
        name: String,
        /// Its new address.
        #[arg(long, group = "what")]
        address: Option<IpAddr>,
        /// A port peers may reach, as tcp:PORT, in place of the ones before; at
        /// most 4.
        #[arg(long = "publish", value_parser = published, group = "what")]
        ports: Vec<u16>,
        /// Take all its published ports away.
        #[arg(long, group = "what", conflicts_with = "ports")]
        no_publish: bool,
        /// What the machine reaches through this host, as tcp:PORT=NODE:PORT, in
        /// place of the ones before; at most 4.
        #[arg(long = "forward", value_name = "tcp:PORT=NODE:PORT", group = "what")]
        forwards: Vec<Forward>,
        /// Take all its forwards away.
        #[arg(long, group = "what", conflicts_with = "forwards")]
        no_forward: bool,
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

fn format_forward_line(host: &str, forward: &Forward) -> String {
    format!(
        "{host}:{} leads to {}:{}",
        forward.listen, forward.target, forward.port
    )
}

/// Where a machine has to connect to for its forwards, one line for each.
fn format_forwards(device: &ApprovedDevice) -> String {
    let mut out = String::new();
    let host = device
        .forward_address
        .map_or_else(|| "this host".to_owned(), |address| address.to_string());
    for forward in &device.forwards {
        let _ = writeln!(out, "{}", format_forward_line(&host, forward));
    }
    out
}

fn format_forward_fault(
    code: &str,
    name: &str,
    address: IpAddr,
    forward: Option<&Forward>,
) -> String {
    let why = match (
        outbound::explain(code, name, address, forward),
        ErrorCode::parse(code),
    ) {
        (Some(why), _) => why,
        (None, Some(error)) => format!("{} {}", error.default_message(), hint(error)),
        (None, None) => String::new(),
    };
    let lead = if outbound::is_bind_fault(code) {
        match forward {
            Some(forward) => format!("Port {} could not be opened ({code}).", forward.listen),
            None => format!("A port could not be opened ({code})."),
        }
    } else {
        format!("A connection failed ({code}).")
    };
    if why.is_empty() {
        lead
    } else {
        format!("{lead} {why}")
    }
}

fn format_devices(devices: &local::Devices) -> String {
    let mut out = String::new();
    match &devices.claim_mode {
        Some(mode) if mode.open => {
            let _ = writeln!(out, "Claim mode is open for {} seconds.", mode.seconds_left);
        }
        Some(_) => {
            let _ = writeln!(out, "Claim mode is closed.");
        }
        None => {}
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
    let _ = writeln!(out, "Devices:");
    if devices.approved.is_empty() {
        let _ = writeln!(out, "  No devices yet.");
    } else {
        for device in &devices.approved {
            let identity = match (device.address, &device.fingerprint, &device.code) {
                (Some(address), ..) => format!("address {address}"),
                (None, Some(fingerprint), Some(code)) => {
                    format!("fingerprint {fingerprint}  code {code}")
                }
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "  {}  {identity}  tags {}  ports {}  {}{}",
                device.name,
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
            let refused = device.error.as_deref().and_then(Refused::parse);
            if let (Some(refused), Some(address)) = (refused, device.address) {
                let (message, hint) = refused.explain(address);
                let _ = writeln!(out, "    {message} {hint}");
            }
            let host = device
                .forward_address
                .map_or_else(|| "this host".to_owned(), |address| address.to_string());
            for forward in &device.forwards {
                let _ = writeln!(out, "    {}", format_forward_line(&host, forward));
                if let Some(address) = device.address {
                    if let Some(entry) = device
                        .forward_errors
                        .iter()
                        .find(|entry| entry.forward == *forward)
                    {
                        let line =
                            format_forward_fault(&entry.code, &device.name, address, Some(forward));
                        let _ = writeln!(out, "      {line}");
                    }
                }
            }
            if let (Some(code), Some(address)) = (&device.forward_error, device.address) {
                if device.forward_errors.is_empty() || outbound::is_machine_fault(code) {
                    let line = format_forward_fault(code, &device.name, address, None);
                    let _ = writeln!(out, "    {line}");
                }
            }
        }
    }
    // Without a listener no device can ask to be approved.
    let Some(claim_mode) = &devices.claim_mode else {
        return out;
    };
    let _ = writeln!(out, "Waiting:");
    if devices.pending.is_empty() {
        if claim_mode.open {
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

/// Why a node has another name than the one asked for.
fn renamed(asked: &str, name: &str) -> String {
    format!(
        "The name {asked} is in use, or an access rule still names it, so the node is {name}. Rules for {asked} do not apply to it."
    )
}

fn format_changed(changed: &ApprovedDevice) -> String {
    let address = changed
        .address
        .map_or(String::new(), |address| address.to_string());
    if changed.publish.is_empty() {
        format!("{} is now {address}.", changed.name)
    } else {
        format!(
            "{} is now {address} with {}.",
            changed.name,
            format_ports(&changed.publish)
        )
    }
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
        Answer::Changed { changed } => {
            println!("{}", format_changed(changed));
            print_forwards(changed);
        }
        Answer::Approved(device) => match (device.address, &device.fingerprint) {
            (Some(address), _) => {
                println!("Added {} ({address}).", device.name);
                if !device.publish.is_empty() {
                    println!("Nodes your access rules allow can reach it now.");
                }
                print_forwards(device);
            }
            (None, Some(fingerprint)) => {
                println!("Approved {} (fingerprint {fingerprint}).", device.name);
            }
            (None, None) => println!("Approved {}.", device.name),
        },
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

fn print_forwards(device: &ApprovedDevice) {
    if device.forwards.is_empty() {
        return;
    }
    println!(
        "What {} connects to on this host, once an access rule allows it:",
        device.name
    );
    for line in format_forwards(device).lines() {
        println!("  {line}");
    }
}

async fn run(
    state_dir: &Path,
    listen: Option<SocketAddr>,
    from: &[String],
    name: Option<String>,
    json: bool,
) -> Result<(), Failure> {
    let link = match listen {
        Some(listen) => Some((listen, listen::resolve_allowed(listen, from)?)),
        None => None,
    };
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
    latchet_core::session::limit_local_sockets(MACHINE_CONNECTIONS);
    let gateway =
        Gateway::open(state_dir).map_err(|e| failed("The state directory could not be used", e))?;
    let link = match link {
        Some((listen, allowed)) => {
            let devices = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|error| {
                    Failure::new(
                        "io_error",
                        &format!("Could not listen on {listen}: {error}."),
                        "Pass an address of this host that is free.",
                    )
                })?;
            let address = devices.local_addr().map_or(listen, |address| address);
            Some((devices, Sources::new(address, allowed), address))
        }
        None => {
            gateway.without_device_link();
            None
        }
    };
    let socket = sys::bind_local(&local::socket_path(state_dir))
        .map_err(|e| failed("The local socket could not be opened", e))?;
    gateway
        .start_parent(name)
        .await
        .map_err(|error| Failure::new(error.code.as_str(), &error.message, &error.hint))?;
    gateway.start_children();
    match &link {
        Some((_, _, address)) if json => {
            println!("{}", json!({"event": "listening", "address": address}));
        }
        Some((_, _, address)) => println!("Listening for devices on {address}."),
        None if json => println!("{}", json!({"event": "ready"})),
        None => println!("The gateway is running. Add a machine with `latchet-gateway add`."),
    }
    tokio::spawn(local::serve(gateway.clone(), socket));
    tokio::spawn(gateway.clone().serve_machines());
    let serve_link = async {
        match link {
            Some((devices, sources, _)) => gateway.clone().serve_devices(devices, sources).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = serve_link => {}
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
        Action::Add {
            name,
            address,
            tags,
            ports,
            forwards,
        } => Command::Add {
            address,
            name,
            tags,
            ports,
            forwards,
        },
        Action::Change {
            name,
            address,
            ports,
            no_publish,
            forwards,
            no_forward,
        } => Command::Change {
            name,
            address,
            ports: (no_publish || !ports.is_empty()).then_some(ports),
            forwards: (no_forward || !forwards.is_empty()).then_some(forwards),
        },
        Action::Forget { name } => Command::Forget { name },
    };
    let asked = match &command {
        Command::Add { name, .. } | Command::Approve { name, .. } => Some(name.clone()),
        _ => None,
    };
    match local::call(&state_dir, &command).await {
        Ok(answer) => {
            print(&answer, json);
            if let (Answer::Approved(device), Some(asked)) = (&answer, asked) {
                if device.name != asked {
                    eprintln!("note: {}", renamed(&asked, &device.name));
                }
            }
            ExitCode::SUCCESS
        }
        Err(failure) => report(&failure, json),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::sync::Mutex;

    use latchet_gateway::local::{ApprovedDevice, ClaimMode, Devices, ForwardError};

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
            fingerprint: Some("aa:bb:cc".to_owned()),
            code: Some("ABCD-EFGH-JKLM-NPQR".to_owned()),
            address: None,
            tags: vec!["device".to_owned()],
            publish,
            forward_address: None,
            forwards: Vec::new(),
            forward_error: None,
            forward_errors: Vec::new(),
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
                assert_eq!(listen, "10.0.1.10:7443".parse().ok());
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
            claim_mode: Some(ClaimMode {
                open: false,
                seconds_left: 0,
            }),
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
    fn a_machine_is_added_by_address_and_shown_with_it() {
        let add = |rest: &[&str]| {
            let command = ["latchet-gateway", "add", "printer-1", "10.0.1.23"];
            Cli::try_parse_from(command.iter().chain(rest))
        };
        let cli = add(&["--tag", "device", "--publish", "tcp:9100"]).unwrap();
        assert!(matches!(cli.command, Action::Add { address, ports, .. }
            if address == IpAddr::from([10, 0, 1, 23]) && ports == [9100]));
        assert!(add(&["--tag", "device"]).is_err());
        let change = |rest: &[&str]| {
            let command = ["latchet-gateway", "change", "printer-1"];
            Cli::try_parse_from(command.iter().chain(rest)).is_ok()
        };
        assert!(change(&["--address", "10.0.1.24"]));
        assert!(change(&["--publish", "tcp:80", "--publish", "tcp:443"]));
        assert!(!change(&[]));
        // Without microcontrollers there is nothing to listen for.
        assert!(Cli::try_parse_from(["latchet-gateway", "run"]).is_ok());
        assert!(Cli::try_parse_from(["latchet-gateway", "run", "--from", "10.0.1.0/24"]).is_err());

        let mut printer = sample_device("printer-1", vec![9100], "failed", None);
        printer.fingerprint = None;
        printer.code = None;
        printer.address = Some(IpAddr::from([10, 0, 1, 23]));
        printer.error = Some(Refused::NotAttached.code().to_owned());
        let text = format_devices(&Devices {
            claim_mode: None,
            gateway_error: None,
            approved: vec![printer],
            pending: vec![],
        });
        assert!(
            text.contains("  printer-1  address 10.0.1.23  tags device  ports tcp:9100  failed"),
            "{text}"
        );
        assert!(
            !text.contains("laim") && !text.contains("Waiting"),
            "{text}"
        );
        assert!(
            text.contains("    10.0.1.23 is not in a network this host is attached to. Run"),
            "{text}"
        );
    }

    #[test]
    fn format_devices_empty_states_follow_claim_mode() {
        let closed = Devices {
            claim_mode: Some(ClaimMode {
                open: false,
                seconds_left: 0,
            }),
            gateway_error: None,
            approved: vec![],
            pending: vec![],
        };
        let closed_text = format_devices(&closed);
        assert!(
            closed_text.contains("Devices:\n  No devices yet.\n"),
            "{closed_text}"
        );
        assert!(
            closed_text
                .contains("Waiting:\n  No devices waiting. Run `latchet-gateway claim open`"),
            "{closed_text}"
        );

        let open = Devices {
            claim_mode: Some(ClaimMode {
                open: true,
                seconds_left: 120,
            }),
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
            open_text.contains("Devices:\n  No devices yet.\n"),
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
            claim_mode: Some(ClaimMode {
                open: false,
                seconds_left: 0,
            }),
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
            claim_mode: Some(ClaimMode {
                open: false,
                seconds_left: 0,
            }),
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

    #[test]
    fn change_parses_no_publish_and_rejects_conflict() {
        let cli = Cli::try_parse_from(["latchet-gateway", "change", "printer-1", "--no-publish"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Action::Change {
                ref ports,
                no_publish: true,
                no_forward: false,
                ..
            } if ports.is_empty()
        ));
        assert!(Cli::try_parse_from([
            "latchet-gateway",
            "change",
            "printer-1",
            "--no-publish",
            "--publish",
            "tcp:80",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "latchet-gateway",
            "change",
            "printer-1",
            "--no-publish",
            "--forward",
            "tcp:5432=db:5432",
        ])
        .is_ok());
    }

    #[test]
    fn format_changed_omits_with_none_for_forward_only_machine() {
        let mut published = sample_device("printer-1", vec![631], "ready", None);
        published.address = Some(IpAddr::from([10, 0, 1, 24]));
        assert_eq!(
            format_changed(&published),
            "printer-1 is now 10.0.1.24 with tcp:631."
        );

        let mut forward_only = sample_device("recorder-1", vec![], "ready", None);
        forward_only.address = Some(IpAddr::from([10, 0, 1, 40]));
        assert_eq!(
            format_changed(&forward_only),
            "recorder-1 is now 10.0.1.40."
        );
    }

    #[test]
    fn format_devices_renders_per_forward_bind_and_dial_faults() {
        let healthy: Forward = "tcp:15432=db:5432".parse().unwrap();
        let bind_failed: Forward = "tcp:15433=cache:6379".parse().unwrap();
        let dial_failed: Forward = "tcp:15434=api:8443".parse().unwrap();
        let mut recorder = sample_device("recorder", vec![], "ready", None);
        recorder.fingerprint = None;
        recorder.code = None;
        recorder.address = Some(IpAddr::from([10, 0, 1, 23]));
        recorder.forward_address = Some(IpAddr::from([10, 0, 1, 1]));
        recorder.forwards = vec![healthy.clone(), bind_failed.clone(), dial_failed.clone()];
        recorder.forward_error = Some(outbound::PORT_IN_USE.to_owned());
        recorder.forward_errors = vec![
            ForwardError {
                forward: bind_failed.clone(),
                code: outbound::PORT_IN_USE.to_owned(),
            },
            ForwardError {
                forward: dial_failed.clone(),
                code: "policy_denied".to_owned(),
            },
        ];

        let text = format_devices(&Devices {
            claim_mode: None,
            gateway_error: None,
            approved: vec![recorder],
            pending: vec![],
        });

        assert!(
            text.contains(
                "    10.0.1.1:15432 leads to db:5432\n    10.0.1.1:15433 leads to cache:6379\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "      Port 15433 could not be opened (port_in_use). Another program on this host uses port 15433."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "    10.0.1.1:15434 leads to api:8443\n      A connection failed (policy_denied). No access rule lets recorder reach api:8443, or no node is named api."
            ),
            "{text}"
        );
        // Backwards-compatible forward_error is not duplicated as a device-level line.
        assert_eq!(text.matches("port_in_use").count(), 1, "{text}");
    }

    #[test]
    fn format_devices_renders_machine_fault_and_legacy_fallback() {
        let f1: Forward = "tcp:80=web:8080".parse().unwrap();
        let mut with_machine_fault = sample_device("recorder", vec![], "ready", None);
        with_machine_fault.fingerprint = None;
        with_machine_fault.code = None;
        with_machine_fault.address = Some(IpAddr::from([10, 0, 1, 23]));
        with_machine_fault.forward_address = Some(IpAddr::from([10, 0, 1, 1]));
        with_machine_fault.forwards = vec![f1.clone()];
        with_machine_fault.forward_error = Some(outbound::MACHINE_CHANGED.to_owned());
        with_machine_fault.forward_errors = vec![ForwardError {
            forward: f1.clone(),
            code: outbound::LISTEN_FAILED.to_owned(),
        }];

        let text = format_devices(&Devices {
            claim_mode: None,
            gateway_error: None,
            approved: vec![with_machine_fault],
            pending: vec![],
        });
        assert!(
            text.contains(
                "      Port 80 could not be opened (listen_failed). The gateway may not listen on port 80."
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "    A connection failed (machine_changed). Another machine answers at 10.0.1.23 now"
            ),
            "{text}"
        );

        // Older gateway daemon omits forward_errors and only sets forward_error.
        let mut legacy = sample_device("legacy-box", vec![], "ready", None);
        legacy.fingerprint = None;
        legacy.code = None;
        legacy.address = Some(IpAddr::from([10, 0, 1, 24]));
        legacy.forward_address = Some(IpAddr::from([10, 0, 1, 1]));
        legacy.forwards = vec![f1];
        legacy.forward_error = Some(outbound::PORT_IN_USE.to_owned());
        legacy.forward_errors = Vec::new();

        let legacy_text = format_devices(&Devices {
            claim_mode: None,
            gateway_error: None,
            approved: vec![legacy],
            pending: vec![],
        });
        assert!(
            legacy_text.contains(
                "    A port could not be opened (port_in_use). Another program on this host uses the port."
            ),
            "{legacy_text}"
        );
    }
}
