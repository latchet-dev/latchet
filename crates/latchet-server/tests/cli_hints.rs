// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! What the latchet-server commands tell the operator to do next, including
//! that every printed command carries the data directory that was passed.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("latchet-hints-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn server(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet-server"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run latchet-server");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn admin_and_run_without_a_network_say_where_they_looked_and_what_to_do() {
    let dir = temp_dir("empty");
    let data = dir.join("net");
    let data = data.to_str().expect("utf-8 path");

    let (code, _, stderr) = server(&["--data", data, "admin", "node", "list"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains(&format!(
            "No server is running for the data directory {data}."
        )),
        "{stderr}"
    );
    assert!(stderr.contains("Pass --data DIR"), "{stderr}");
    assert!(
        stderr.contains(&format!("`latchet-server --data {data} run`")),
        "{stderr}"
    );
    assert!(!stderr.contains("latchet up"), "{stderr}");

    let (code, _, stderr) = server(&["admin", "node", "list"]);
    assert_ne!(code, 0);
    assert!(
        !stderr.contains("directory ..") && stderr.contains("`latchet-server --data DIR run`"),
        "{stderr}"
    );

    let (code, _, stderr) = server(&["--data", data, "run"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains(&format!("The data directory {data} is not initialised.")),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "`latchet-server --data {data} init --advertise HOST`"
        )),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_init_file_error_names_the_path() {
    let dir = temp_dir("not-a-directory");
    let file = dir.join("file");
    std::fs::write(&file, b"x").expect("write");
    let data = file.join("net");
    let data = data.to_str().expect("utf-8 path");
    let (code, _, stderr) = server(&["--data", data, "init", "--no-relay"]);
    assert_ne!(code, 0);
    assert!(
        stderr.contains(&format!("{data} could not be created")),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_warns_about_a_localhost_key_and_describes_the_first_key() {
    let dir = temp_dir("init");
    let data = dir.to_str().expect("utf-8 path");
    let (code, stdout, stderr) = server(&["--data", data, "init", "--no-relay"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains("warning: no --advertise was given"),
        "{stderr}"
    );
    assert!(
        stdout.contains("any number of machines and does not expire"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "`latchet-server --data {data} admin key revoke k1`"
        )),
        "{stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    let (code, _, stderr) = server(&[
        "--data",
        data,
        "init",
        "--no-relay",
        "--advertise",
        "net.example.com",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("warning:"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_running_server_prints_commands_that_carry_its_data_directory() {
    let dir = temp_dir("running");
    let data = dir.join("net");
    let data = data.to_str().expect("utf-8 path");
    let (code, _, stderr) = server(&[
        "--data",
        data,
        "init",
        "--no-relay",
        "--listen",
        "127.0.0.1:0",
        "--advertise",
        "127.0.0.1:7300",
    ]);
    assert_eq!(code, 0, "{stderr}");
    let _running = Running(
        Command::new(env!("CARGO_BIN_EXE_latchet-server"))
            .args(["--data", data, "run"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the server"),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while server(&["--data", data, "admin", "node", "list"]).0 != 0 {
        assert!(Instant::now() < deadline, "the server did not start");
        std::thread::sleep(Duration::from_millis(100));
    }

    let policy = dir.join("policy.json");
    std::fs::write(&policy, r#"{"rules":[],"tests":[],"endpoints":[]}"#).expect("write");
    let policy = policy.to_str().expect("utf-8 path");
    let (code, stdout, stderr) = server(&["--data", data, "admin", "policy", "propose", policy]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains(&format!(
            "latchet-server --data {data} admin policy apply 1 --yes-i-reviewed 1"
        )),
        "{stdout}"
    );

    let apply = [
        "--data",
        data,
        "admin",
        "policy",
        "apply",
        "1",
        "--yes-i-reviewed",
        "1",
    ];
    let (code, _, stderr) = server(&apply);
    assert_eq!(code, 0, "{stderr}");
    let (code, stdout, stderr) = server(&apply);
    assert_ne!(code, 0);
    assert!(
        stdout.is_empty(),
        "no difference before the error: {stdout}"
    );
    assert!(
        stderr.contains("Proposal 1 was already applied."),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "`latchet-server --data {data} admin policy proposals`"
        )),
        "{stderr}"
    );

    let (code, _, stderr) = server(&[
        "--data", data, "admin", "policy", "explain", "nosuch", "other", "tcp:80",
    ]);
    assert_ne!(code, 0);
    assert!(!stderr.contains("proposal"), "{stderr}");
    assert!(
        stderr.contains(&format!("`latchet-server --data {data} admin node list`")),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
