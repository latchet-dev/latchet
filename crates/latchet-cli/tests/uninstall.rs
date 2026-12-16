//! End-to-end tests for `latchet uninstall` against isolated temporary homes.
//!
//! Every test redirects `HOME` (Unix) or `LOCALAPPDATA` (Windows) to a fresh
//! temporary directory so the host machine's real installation is never touched.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

fn run_in_home(home: &Path, arguments: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_latchet"));
    cmd.args(arguments)
        .stdin(Stdio::null())
        .env_remove("LATCHET_STATE_DIR");
    #[cfg(unix)]
    cmd.env("HOME", home);
    #[cfg(windows)]
    cmd.env("LOCALAPPDATA", home);
    let output = cmd.output().expect("run latchet uninstall");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn canonical_home(dir: &support::TempDir) -> PathBuf {
    std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf())
}

fn user_install_paths(home: &Path) -> (PathBuf, Option<PathBuf>, PathBuf) {
    #[cfg(target_os = "macos")]
    {
        (
            home.join(".local/bin/latchet"),
            Some(home.join("Library/LaunchAgents/com.latchet.agent.plist")),
            home.join(".latchet"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        (
            home.join(".local/bin/latchet"),
            Some(home.join(".config/systemd/user/latchet.service")),
            home.join(".latchet"),
        )
    }
    #[cfg(windows)]
    {
        (
            home.join("Latchet").join("latchet.exe"),
            None,
            home.join("Latchet").join("state"),
        )
    }
}

fn write_latchet_user_service(service_path: &Path, binary: &Path, state_dir: &Path) {
    if let Some(parent) = service_path.parent() {
        std::fs::create_dir_all(parent).expect("create service parent");
    }
    #[cfg(target_os = "macos")]
    {
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>com.latchet.agent</string>\n\
             <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>\n\
             <string>exec \"{}\" up --state-dir \"{}\" --json</string></array>\n\
             </dict></plist>\n",
            binary.display(),
            state_dir.display()
        );
        std::fs::write(service_path, plist).expect("write plist");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit = format!(
            "[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\n\
             ExecStart=\"{}\" up --state-dir \"{}\" --json\n\n\
             [Install]\nWantedBy=default.target\n",
            binary.display(),
            state_dir.display()
        );
        std::fs::write(service_path, unit).expect("write unit");
    }
    #[cfg(windows)]
    let _ = (service_path, binary, state_dir);
}

#[test]
fn uninstall_user_keeps_state_then_purge_removes_state() {
    let dir = support::TempDir::new("uninstall-user");
    let home = canonical_home(&dir);
    let (binary, service, state_dir) = user_install_paths(&home);

    std::fs::create_dir_all(binary.parent().expect("bin parent")).expect("mkdir bin");
    std::fs::copy(env!("CARGO_BIN_EXE_latchet"), &binary).expect("copy latchet binary");
    if let Some(ref srv) = service {
        write_latchet_user_service(srv, &binary, &state_dir);
    }
    std::fs::create_dir_all(&state_dir).expect("mkdir state");
    std::fs::write(state_dir.join("node.key"), [0x11u8; 32]).expect("write key");
    std::fs::write(state_dir.join("node-config.json"), r#"{"router":false}"#).expect("write cfg");

    // 1. --json without --yes must refuse with confirmation_required.
    let (code, stdout, _stderr) = run_in_home(&home, &["uninstall", "--user", "--json"]);
    assert_eq!(code, 1);
    let err: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(err["code"], "confirmation_required");
    assert!(binary.exists(), "binary must not be removed without --yes");

    // 2. Non-interactive stdin without --yes must also refuse.
    let (code, _stdout, stderr) = run_in_home(&home, &["uninstall", "--user"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--yes"), "stderr: {stderr}");
    assert!(binary.exists());

    // 3. Uninstall without --purge removes binary and service, keeps state dir.
    let (code, stdout, stderr) = run_in_home(&home, &["uninstall", "--user", "--yes", "--json"]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("uninstall report json");
    assert_eq!(report["scope"], "user");
    assert_eq!(report["purge"], false);
    assert_eq!(report["uninstalled"], true);
    assert_eq!(report["binary_removed"], true);
    assert_eq!(report["state_dir_kept"], true);
    assert_eq!(report["state_dir_removed"], false);
    assert!(!binary.exists(), "installed binary should be removed");
    if let Some(ref srv) = service {
        assert!(!srv.exists(), "service file should be removed");
        assert_eq!(report["service_removed"], true);
    }
    assert!(
        state_dir.exists(),
        "state directory must be kept by default"
    );
    assert!(
        state_dir.join("node.key").exists(),
        "node identity must be preserved without --purge"
    );

    // 4. Running again with --purge deletes the preserved state directory.
    let (code, stdout, stderr) = run_in_home(
        &home,
        &["uninstall", "--user", "--purge", "--yes", "--json"],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("purge report json");
    assert_eq!(report["purge"], true);
    assert_eq!(report["state_dir_removed"], true);
    assert!(
        !state_dir.exists(),
        "state dir should be removed on --purge"
    );
}

#[test]
fn uninstall_leaves_symlinks_and_foreign_files_untouched() {
    let dir = support::TempDir::new("uninstall-safety");
    let home = canonical_home(&dir);
    let (binary, service, state_dir) = user_install_paths(&home);

    std::fs::create_dir_all(binary.parent().expect("bin parent")).expect("mkdir bin");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");

    // Foreign binary (plain text script) must not be deleted.
    std::fs::write(&binary, "#!/bin/sh\necho custom-tool\n").expect("write foreign bin");
    if let Some(ref srv) = service {
        std::fs::create_dir_all(srv.parent().expect("srv parent")).expect("mkdir srv");
        std::fs::write(
            srv,
            "[Unit]\nDescription=Foreign\n[Service]\nExecStart=/bin/true\n",
        )
        .expect("write foreign srv");
    }
    std::fs::write(state_dir.join("node.key"), [0x22u8; 32]).expect("write key");
    let keep_me = state_dir.join("keep-me.txt");
    std::fs::write(&keep_me, "precious user file").expect("write keep-me");

    let (code, stdout, stderr) = run_in_home(
        &home,
        &["uninstall", "--user", "--purge", "--yes", "--json"],
    );
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("json report");
    assert_eq!(report["binary_removed"], false);
    assert_eq!(report["service_removed"], false);
    assert_eq!(report["state_dir_removed"], false);
    assert!(binary.exists(), "foreign binary must remain");
    if let Some(ref srv) = service {
        assert!(srv.exists(), "foreign service file must remain");
    }
    assert!(
        !state_dir.join("node.key").exists(),
        "Latchet key should be purged"
    );
    assert!(
        keep_me.exists(),
        "foreign file inside state_dir must remain"
    );
    assert!(
        report["skipped"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "skipped files should be reported: {report}"
    );
}

#[cfg(unix)]
#[test]
fn uninstall_refuses_symlinks_and_forbidden_state_dirs() {
    let dir = support::TempDir::new("uninstall-symlink");
    let home = canonical_home(&dir);
    let (binary, _service, state_dir) = user_install_paths(&home);

    std::fs::create_dir_all(binary.parent().expect("bin parent")).expect("mkdir bin");
    let target = home.join("precious-binary");
    std::fs::copy(env!("CARGO_BIN_EXE_latchet"), &target).expect("copy target");
    std::os::unix::fs::symlink(&target, &binary).expect("symlink binary");

    let (code, stdout, stderr) = run_in_home(&home, &["uninstall", "--user", "--yes", "--json"]);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(report["binary_removed"], false);
    assert!(target.exists(), "symlink target must remain untouched");
    assert!(
        binary.symlink_metadata().is_ok(),
        "symlink itself must remain untouched"
    );

    // Symlinked --state-dir must be rejected with invalid_argument.
    let real_target = home.join("real-dir");
    std::fs::create_dir_all(&real_target).expect("mkdir real");
    std::os::unix::fs::symlink(&real_target, &state_dir).expect("symlink state_dir");
    let (code, stdout, _stderr) = run_in_home(
        &home,
        &[
            "uninstall",
            "--user",
            "--purge",
            "--yes",
            "--json",
            "--state-dir",
            state_dir.to_str().expect("path"),
        ],
    );
    assert_eq!(code, 1);
    let err: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(err["code"], "invalid_argument");
    assert!(real_target.exists());

    // System root /etc as --state-dir must be rejected.
    let (code, stdout, _stderr) = run_in_home(
        &home,
        &[
            "uninstall",
            "--user",
            "--purge",
            "--yes",
            "--json",
            "--state-dir",
            "/etc",
        ],
    );
    assert_eq!(code, 1);
    let err: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(err["code"], "invalid_argument");
}

#[cfg(unix)]
#[test]
fn system_uninstall_without_root_reports_permission_denied_with_sudo_hint() {
    if latchet_cli::sys::uninstall::is_elevated() {
        return;
    }
    let dir = support::TempDir::new("uninstall-nopriv");
    let home = canonical_home(&dir);
    let (code, stdout, _stderr) = run_in_home(&home, &["uninstall", "--system", "--yes", "--json"]);
    assert_eq!(code, 1);
    let err: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(err["code"], "permission_denied");
    assert!(
        err["hint"].as_str().is_some_and(|h| h.contains("sudo")),
        "hint should tell user to run with sudo: {err}"
    );
}
