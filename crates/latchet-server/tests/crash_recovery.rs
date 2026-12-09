// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use latchet_proto::errors::ErrorCode;
use latchet_server::admin::request_blocking;
use latchet_server::state::{InitOptions, Server};
use serde_json::json;

const SERVER: &str = env!("CARGO_BIN_EXE_latchet-server");

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("latchet-{name}-{}", std::process::id()));
    fs::create_dir(&path).expect("create test directory");
    path
}

struct RunningServer(Child);

impl RunningServer {
    fn start(data: &Path) -> Self {
        let mut server = Self(
            Command::new(SERVER)
                .arg("--data")
                .arg(data)
                .arg("run")
                .stdout(Stdio::null())
                .spawn()
                .expect("start server"),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match request_blocking(data, "status", json!({})) {
                Ok(_) => return server,
                Err(error) if error.code == ErrorCode::NotRunning => {}
                Err(error) => panic!("admin status failed: {error}"),
            }
            assert!(server.0.try_wait().expect("server status").is_none());
            assert!(Instant::now() < deadline, "admin socket did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn acknowledged_policy_and_audit_survive_sigkill() {
    let data = directory("sigkill");
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve a control port");
    let options = InitOptions::new(
        data.clone(),
        listener.local_addr().expect("control address").to_string(),
        "127.0.0.1".to_owned(),
    );
    Server::init(&options).expect("initialize server");
    drop(listener);

    let mut server = RunningServer::start(&data);
    let admin = |command, params| request_blocking(&data, command, params).expect(command);
    let old_audit = admin("audit.key", json!({}));
    let policy = json!({"rules": [], "tests": [], "endpoints": []});
    let proposal = admin("policy.propose", json!({"policy": policy.to_string()}));
    let id = proposal["id"].as_u64().expect("proposal id");
    let sha256 = proposal["policy_sha256"].as_str().expect("policy digest");
    admin(
        "policy.apply",
        json!({"id": id, "policy_sha256": sha256, "yes_i_reviewed": id}),
    );
    server.0.kill().expect("send SIGKILL");
    assert_eq!(server.0.wait().expect("reap server").signal(), Some(9));

    let restarted = RunningServer::start(&data);
    let recovered = admin("policy.show", json!({}));
    assert_eq!(recovered["document"], policy);
    assert_eq!(recovered["sha256"], sha256);
    let audit = admin("audit.key", json!({}));
    assert_eq!(audit["key"], old_audit["key"]);
    assert_eq!(audit["leaves"], 1);
    drop(restarted);
    fs::remove_dir_all(&data).expect("remove test directory");
}

#[test]
fn locked_init_accepts_a_bare_network_key_filename() {
    let directory = directory("lock-filename");
    let status = Command::new(SERVER)
        .current_dir(&directory)
        .args([
            "--data",
            "data",
            "init",
            "--listen",
            "127.0.0.1:7300",
            "--no-relay",
            "--lock",
            "--network-key-out",
            "network.key",
        ])
        .stdout(Stdio::null())
        .status()
        .expect("initialize locked server");
    assert!(status.success());
    for filename in ["network.key", "network.key.proof"] {
        let metadata = fs::metadata(directory.join(filename)).expect(filename);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
    fs::remove_dir_all(&directory).expect("remove test directory");
}
