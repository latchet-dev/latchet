//! `latchet update --dry-run` against an isolated per-user installation.

mod support;
use support::sys::user_install_paths;

use std::process::{Command, Stdio};

use serde_json::Value;

#[test]
fn a_dry_run_fails_when_the_release_cannot_be_verified() {
    let dir = support::TempDir::new("update-dry-run");
    let home = std::fs::canonicalize(dir.path()).expect("home");
    let (binary, _service, state_dir) = user_install_paths(&home);
    std::fs::create_dir_all(binary.parent().expect("bin parent")).expect("mkdir bin");
    std::fs::copy(env!("CARGO_BIN_EXE_latchet"), &binary).expect("copy latchet binary");
    // A machine that is not signed in is refused before the release is read.
    std::fs::create_dir_all(&state_dir).expect("mkdir state");
    std::fs::write(state_dir.join("state.json"), "{}").expect("write state");

    let mut command = Command::new(&binary);
    command
        .args(["update", "--dry-run", "--version", "999.0.0", "--json"])
        .stdin(Stdio::null())
        .env_remove("LATCHET_STATE_DIR")
        // Nothing listens there, so the signed list cannot be fetched.
        .env("LATCHET_DOWNLOAD_BASE", "http://127.0.0.1:1")
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1");
    support::sys::set_home(&mut command, &home);
    let output = command.output().expect("run latchet update");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success(), "stdout: {stdout}");
    let error: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(error["code"], "io_error", "stdout: {stdout}");
}
