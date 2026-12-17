// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Regression tests for `latchet-server init` CLI output, JSON fields,
//! `--advertise` host[:port] handling, and data directory file permissions.

use std::path::PathBuf;
use std::process::Command;

use latchet_proto::identity::JoinToken;
use serde_json::Value;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "latchet-server-cli-init-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run_server(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet-server"))
        .args(args)
        .output()
        .expect("run latchet-server");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn init_json_uses_unambiguous_join_key_and_join_key_id_fields() {
    let dir = temp_dir("json-fields");
    let data = dir.to_str().expect("utf-8 path");
    let (code, stdout, stderr) = run_server(&[
        "--json",
        "--data",
        data,
        "init",
        "--no-relay",
        "--advertise",
        "net.example.com",
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let value: Value = serde_json::from_str(stdout.trim()).expect("init JSON");
    assert_eq!(value["join_key_id"], "k1");
    assert!(
        value.get("join_token").is_none(),
        "init --json should not emit redundant join_token field: {value}"
    );
    let join_key = value["join_key"]
        .as_str()
        .expect("join_key must be a string");
    let token = JoinToken::parse(join_key).expect("join_key must be a usable latchet1. join key");
    assert_eq!(token.endpoint().to_string(), "net.example.com:7300");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [
            "server.key",
            "server.json",
            "audit.key",
            "audit-leaves.bin",
            "audit-checkpoint.txt",
        ] {
            let mode = std::fs::metadata(dir.join(file))
                .expect(file)
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{file} must have mode 0600, got {mode:04o}");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_human_output_distinguishes_join_key_id_from_join_key() {
    let dir = temp_dir("human-fields");
    let data = dir.to_str().expect("utf-8 path");
    let (code, stdout, stderr) = run_server(&[
        "--data",
        data,
        "init",
        "--no-relay",
        "--advertise",
        "net.example.com",
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.lines().any(|line| line == "join key id: k1"),
        "expected 'join key id: k1' in:\n{stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line == "join key: k1"),
        "must not label key id 'k1' as 'join key:':\n{stdout}"
    );
    assert!(
        stdout.lines().any(|line| line.starts_with("latchet1.")),
        "expected latchet1. join key in:\n{stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_advertise_accepts_host_and_host_port_and_gives_clear_error_on_invalid() {
    for (label, listen, advertise, expected_endpoint) in [
        (
            "bare-host",
            "0.0.0.0:17400",
            "198.51.100.10",
            "198.51.100.10:17400",
        ),
        (
            "ipv4-port",
            "0.0.0.0:17400",
            "198.51.100.10:17400",
            "198.51.100.10:17400",
        ),
        (
            "host-custom-port",
            "0.0.0.0:7300",
            "net.example.com:17300",
            "net.example.com:17300",
        ),
        (
            "ipv6-bare",
            "0.0.0.0:7300",
            "2001:db8::1",
            "[2001:db8::1]:7300",
        ),
        (
            "ipv6-bracketed",
            "0.0.0.0:7300",
            "[2001:db8::1]",
            "[2001:db8::1]:7300",
        ),
        (
            "ipv6-port",
            "0.0.0.0:7300",
            "[2001:db8::1]:7300",
            "[2001:db8::1]:7300",
        ),
    ] {
        let dir = temp_dir(label);
        let data = dir.to_str().expect("utf-8 path");
        let (code, stdout, stderr) = run_server(&[
            "--json",
            "--data",
            data,
            "init",
            "--no-relay",
            "--listen",
            listen,
            "--advertise",
            advertise,
        ]);
        assert_eq!(code, 0, "{label} failed: stderr={stderr} stdout={stdout}");
        let value: Value = serde_json::from_str(stdout.trim()).expect("init JSON");
        let token = JoinToken::parse(value["join_key"].as_str().expect("join_key"))
            .expect("valid join key");
        assert_eq!(token.endpoint().to_string(), expected_endpoint, "{label}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    for (label, bad_advertise) in [
        ("invalid-url", "https://net.example.com"),
        ("port-zero", "net.example.com:0"),
    ] {
        let dir = temp_dir(label);
        let data = dir.to_str().expect("utf-8 path");
        let (code, stdout, stderr) = run_server(&[
            "--data",
            data,
            "init",
            "--no-relay",
            "--listen",
            "0.0.0.0:7300",
            "--advertise",
            bad_advertise,
        ]);
        assert_ne!(code, 0, "{label} must be rejected: {stdout}");
        assert!(
            stderr.contains("--advertise"),
            "{label}: error should name --advertise: {stderr}"
        );
        assert!(
            !stderr.contains("join key endpoint must be host:port"),
            "{label}: error must not repeat contradictory 'must be host:port' message: {stderr}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    let dir = temp_dir("duplicate-advertise");
    let data = dir.to_str().expect("utf-8 path");
    let (code, stdout, stderr) = run_server(&[
        "--data",
        data,
        "init",
        "--no-relay",
        "--listen",
        "0.0.0.0:7300",
        "--advertise",
        "net.example.com",
        "--advertise",
        "net.example.com:7300",
    ]);
    assert_ne!(code, 0, "duplicate endpoint must be rejected: {stdout}");
    assert!(
        stderr.contains("more than once"),
        "expected duplicate error: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
