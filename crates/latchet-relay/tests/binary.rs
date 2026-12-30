// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The latchet-relay binary: the stable startup lines scripts parse, the key
//! file, and a real exchange with the relay the binary started.

use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use latchet_core::tls::Identity;
use latchet_proto::relay::{Hello, RelayMessage};

const SERVER_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

struct RelayProcess {
    child: Child,
}

impl RelayProcess {
    fn spawn(arguments: &[OsString]) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the relay binary starts");
        Self { child }
    }

    fn read_startup(&mut self) -> Vec<String> {
        let stdout = self.child.stdout.take().expect("piped stdout");
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let lines: Vec<String> = BufReader::new(stdout)
                .lines()
                .take(3)
                .map_while(|line| line.ok())
                .collect();
            let _ = sender.send(lines);
        });
        match receiver.recv_timeout(Duration::from_secs(15)) {
            Ok(lines) => lines,
            Err(_) => panic!("the relay printed no startup lines"),
        }
    }
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temporary_directory(name: &str) -> std::path::PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "latchet-relay-binary-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&directory).expect("temporary directory");
    directory
}

fn line_value<'a>(lines: &'a [String], prefix: &str) -> &'a str {
    let line = lines
        .iter()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting with {prefix:?} in {lines:?}"));
    &line[prefix.len()..]
}

fn parse_address(text: &str) -> SocketAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text:?} is not a socket address"))
}

#[test]
fn the_binary_prints_stable_startup_lines_and_serves_udp() {
    let directory = temporary_directory("serve");
    let key_file = directory.join("relay.key");
    let mut relay = RelayProcess::spawn(&[
        OsString::from("run"),
        OsString::from("--server-key"),
        OsString::from(SERVER_KEY),
        OsString::from("--listen"),
        OsString::from("127.0.0.1:0"),
        OsString::from("--key-file"),
        key_file.clone().into_os_string(),
    ]);
    let lines = relay.read_startup();
    assert_eq!(
        lines.len(),
        3,
        "expected three startup lines, got {lines:?}"
    );

    let key = line_value(&lines, "relay-key: ");
    assert_eq!(key.len(), 64, "the relay key is 64 hex characters");
    assert!(key
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    let udp = parse_address(line_value(&lines, "relay-udp: "));
    let tcp = parse_address(line_value(&lines, "relay-tcp: "));
    assert_eq!(udp.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
    assert_ne!(udp.port(), 0, "the bound UDP port is reported");
    assert_ne!(tcp.port(), 0, "the bound TCP port is reported");

    // The key in the startup line is the public key of the persisted seed.
    let text = std::fs::read_to_string(&key_file).expect("key file");
    let seed: [u8; 32] = hex::decode(text.trim())
        .expect("hex seed")
        .try_into()
        .expect("32 bytes");
    let identity = Identity::from_seed(&seed).expect("identity");
    assert_eq!(key, hex::encode(identity.node_key()));

    // The relay really is serving UDP on the printed address.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("socket");
        let hello = RelayMessage::Hello(Hello {
            nonce: [0x66; 16],
            node: latchet_proto::identity::NodeId::from_bytes([0x11; 32]),
        })
        .encode()
        .expect("hello");
        socket.send_to(&hello, udp).await.expect("send hello");
        let mut buffer = [0u8; 1400];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
            .await
            .expect("the relay answers a HELLO")
            .expect("recv");
        assert!(matches!(
            RelayMessage::decode(&buffer[..len]).expect("decode"),
            RelayMessage::Challenge(_)
        ));
    });

    std::fs::remove_dir_all(&directory).ok();
}

#[test]
fn the_binary_reports_no_tcp_listener_when_it_is_disabled() {
    let directory = temporary_directory("udp-only");
    let key_file = directory.join("relay.key");
    let mut relay = RelayProcess::spawn(&[
        OsString::from("run"),
        OsString::from("--server-key"),
        OsString::from(SERVER_KEY),
        OsString::from("--listen"),
        OsString::from("127.0.0.1:0"),
        OsString::from("--no-tcp"),
        // Without effect, but older start commands have them.
        OsString::from("--hellos-per-sec=5"),
        OsString::from("--hellos-burst=5"),
        OsString::from("--key-file"),
        key_file.into_os_string(),
    ]);
    let lines = relay.read_startup();
    assert_eq!(line_value(&lines, "relay-tcp: "), "none");
    std::fs::remove_dir_all(&directory).ok();
}

#[test]
fn the_binary_refuses_a_server_key_that_is_not_hexadecimal() {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
        .args([
            "run",
            "--server-key",
            "not-a-key",
            "--listen",
            "127.0.0.1:0",
            "--key-file",
            "/tmp/latchet-relay-binary-invalid.key",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("the relay binary runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--server-key"),
        "the error names the option: {stderr}"
    );
}

#[test]
fn the_binary_reports_product_version_and_commit() {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
        .arg("--version")
        .output()
        .expect("run latchet-relay --version");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!(
            "latchet-relay {}",
            latchet_proto::naming::VERSION_WITH_COMMIT
        )
    );
}

#[test]
fn the_binary_reads_server_key_and_advertise_from_env() {
    let directory = temporary_directory("env");
    let key_file = directory.join("relay.key");
    let second_key = "2222222222222222222222222222222222222222222222222222222222222222";
    let child = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
        .env("LATCHET_SERVER_KEY", format!("{SERVER_KEY},{second_key}"))
        .env("LATCHET_RELAY_ADVERTISE", "127.0.0.1:17301")
        .args([
            OsString::from("run"),
            OsString::from("--listen"),
            OsString::from("0.0.0.0:0"),
            OsString::from("--key-file"),
            key_file.into_os_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start relay with env vars");
    let mut relay = RelayProcess { child };
    let lines = relay.read_startup();
    assert_eq!(line_value(&lines, "relay-udp: "), "127.0.0.1:17301");
    assert_eq!(line_value(&lines, "relay-tcp: "), "127.0.0.1:17301");
    drop(relay);
    std::fs::remove_dir_all(&directory).ok();
}

#[test]
fn the_binary_reports_clear_errors_for_missing_env_key_and_wildcard_advertise() {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
        .env("LATCHET_SERVER_KEY", "")
        .args(["run", "--listen", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .output()
        .expect("run relay without server key");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--server-key") && stderr.contains("LATCHET_SERVER_KEY"),
        "expected actionable server key error, got: {stderr}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_latchet-relay"))
        .env("LATCHET_SERVER_KEY", SERVER_KEY)
        .env("LATCHET_RELAY_ADVERTISE", "")
        .args(["run", "--listen", "0.0.0.0:7301"])
        .stdin(Stdio::null())
        .output()
        .expect("run relay with wildcard listen and empty advertise");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--advertise") && stderr.contains("LATCHET_RELAY_ADVERTISE"),
        "expected actionable advertise error, got: {stderr}"
    );
}
