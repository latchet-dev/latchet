//! The command line contract without a control plane.
//!
//! These run the real binary against an empty state directory: the JSON error
//! shape, the "no daemon" code and the doctor classification that needs no
//! network.

mod support;

use std::process::Command;

use serde_json::Value;

/// Runs the binary and returns its exit code, standard output and standard error.
fn run(arguments: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(arguments)
        .output()
        .expect("run the latchet binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn version_outputs_product_version_and_commit_in_text_and_json() {
    for args in [vec!["--version"], vec!["version"]] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 0, "{args:?} stderr: {stderr}");
        assert_eq!(
            stdout.trim(),
            format!("latchet {}", latchet_proto::naming::VERSION_WITH_COMMIT)
        );
    }

    for args in [
        ["--version", "--json"],
        ["--json", "--version"],
        ["version", "--json"],
        ["--json", "version"],
    ] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 0, "{args:?} stderr: {stderr}");
        let value: Value = serde_json::from_str(stdout.trim()).expect("version JSON object");
        assert_eq!(value["version"], latchet_proto::naming::PRODUCT_VERSION);
        assert_eq!(value["commit"], latchet_proto::naming::BUILD_COMMIT);
    }
}

#[test]
fn a_command_without_a_daemon_reports_not_running_in_json() {
    let directory = support::TempDir::new("errors");
    let (code, stdout, _stderr) = run(&[
        "status",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
    ]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("the output is one JSON object");
    assert_eq!(error["code"], "not_running");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "the error has a message"
    );
    assert!(
        error["hint"].as_str().is_some_and(|text| !text.is_empty()),
        "the error has a hint"
    );
}

#[test]
fn an_error_points_to_its_troubleshooting_section_in_text_and_json() {
    let directory = support::TempDir::new("errors-docs");
    let path = directory.path().to_str().expect("path").to_owned();
    let expected = format!(
        "{}/troubleshooting#not_running",
        latchet_proto::naming::docs_base()
    );

    let (code, _stdout, stderr) = run(&["status", "--state-dir", &path]);
    assert_eq!(code, 1);
    assert!(
        stderr
            .lines()
            .any(|line| line == format!("docs: {expected}")),
        "stderr: {stderr}"
    );

    let (code, stdout, _stderr) = run(&["status", "--json", "--state-dir", &path]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON object");
    assert_eq!(error["docs_url"], expected);
}

#[test]
fn every_command_without_a_daemon_reports_not_running() {
    let directory = support::TempDir::new("errors-all");
    let path = directory.path().to_str().expect("path").to_owned();
    for arguments in [
        vec!["peers", "--json", "--state-dir", &path],
        vec!["services", "--json", "--state-dir", &path],
        vec!["proxy", "--json", "--state-dir", &path],
        vec!["ping", "db", "--json", "--state-dir", &path],
        vec!["events", "--json", "--state-dir", &path],
        vec!["expose", "add", "8000", "--json", "--state-dir", &path],
        vec!["expose", "--json", "--state-dir", &path],
        vec![
            "forward",
            "add",
            "15432",
            "db:5432",
            "--json",
            "--state-dir",
            &path,
        ],
    ] {
        let (code, stdout, _stderr) = run(&arguments);
        assert_eq!(code, 1, "{arguments:?}");
        let error: Value =
            serde_json::from_str(stdout.trim()).expect("{arguments:?} prints one JSON object");
        assert_eq!(error["code"], "not_running", "{arguments:?}");
    }
}

#[test]
fn down_on_a_stopped_daemon_succeeds() {
    let directory = support::TempDir::new("down-twice");
    let path = directory.path().to_str().expect("path");
    let (code, stdout, _stderr) = run(&["down", "--json", "--state-dir", path]);
    assert_eq!(code, 0, "{stdout}");
    let answer: Value = serde_json::from_str(stdout.trim()).expect("one JSON object");
    assert_eq!(answer["stopped"], true);
    assert_eq!(answer["already_stopped"], true);
}

#[test]
fn a_malformed_join_token_is_reported_by_the_doctor() {
    let directory = support::TempDir::new("doctor-token");
    let (code, stdout, _stderr) = run(&[
        "doctor",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
        "--join",
        "not-a-join-token",
    ]);
    assert_eq!(code, 1);
    let report: Value = serde_json::from_str(stdout.trim()).expect("one JSON report");
    assert_eq!(report["ok"], false);
    assert_eq!(report["mode"], "standalone");
    let checks = report["checks"].as_array().expect("checks");
    let token = checks
        .iter()
        .find(|check| check["name"] == "token")
        .expect("a token check");
    assert_eq!(token["verdict"], "fail");
    assert_eq!(token["code"], "invalid_join_token");
    assert!(
        token["hint"]
            .as_str()
            .is_some_and(|text| text.contains("latchet1.") && text.contains("latchet1_")),
        "the token check hint should name both full and short join key prefixes: {:?}",
        token["hint"]
    );
}

#[test]
fn logout_without_saved_registration_outputs_json() {
    let directory = support::TempDir::new("logout-empty");
    let (code, stdout, stderr) = run(&[
        "logout",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let value: Value = serde_json::from_str(stdout.trim()).expect("one JSON object");
    assert_eq!(value["stopped"], true);
    assert_eq!(value["logged_out"], false);
}

#[test]
fn the_doctor_without_a_token_explains_that_one_is_needed() {
    let directory = support::TempDir::new("doctor-missing");
    let (code, stdout, _stderr) = run(&[
        "doctor",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
    ]);
    assert_eq!(code, 1);
    let report: Value = serde_json::from_str(stdout.trim()).expect("one JSON report");
    let checks = report["checks"].as_array().expect("checks");
    let token = checks
        .iter()
        .find(|check| check["name"] == "token")
        .expect("a token check");
    assert_eq!(token["code"], "join_secret_required");
}

#[test]
fn a_bad_connect_target_is_an_argument_error() {
    let directory = support::TempDir::new("doctor-connect");
    let (code, stdout, _stderr) = run(&[
        "doctor",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
        "--connect",
        "db",
    ]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "invalid_argument");
}

#[test]
fn set_without_a_daemon_saves_the_setting_for_the_next_start() {
    let directory = support::TempDir::new("set-saved");
    let path = directory.path().to_str().expect("path").to_owned();
    let (code, stdout, _stderr) = run(&["set", "tun", "on", "--json", "--state-dir", &path]);
    assert_eq!(code, 0, "{stdout}");
    let settings: Value = serde_json::from_str(stdout.trim()).expect("one JSON object");
    assert_eq!(settings["tun"], true);
    let (code, _stdout, _stderr) =
        run(&["set", "local-proxy", "127.0.0.1:7400", "--state-dir", &path]);
    assert_eq!(code, 0);
    let saved: Value = serde_json::from_slice(
        &std::fs::read(directory.path().join("node-config.json")).expect("saved file"),
    )
    .expect("JSON");
    assert_eq!(saved["tun"], true);
    assert_eq!(saved["local_proxy"], "127.0.0.1:7400");
    let (code, stdout, _stderr) = run(&["set", "tun", "maybe", "--json", "--state-dir", &path]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "invalid_argument");
}

#[test]
fn a_bad_forward_target_is_an_argument_error() {
    let directory = support::TempDir::new("forward-target");
    let (code, stdout, _stderr) = run(&[
        "forward",
        "add",
        "15432",
        "db-without-a-port",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("path"),
    ]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "invalid_argument");
}

#[test]
fn human_errors_go_to_standard_error() {
    let directory = support::TempDir::new("errors-human");
    let (_code, stdout, stderr) = run(&[
        "status",
        "--state-dir",
        directory.path().to_str().expect("path"),
    ]);
    assert!(stdout.is_empty(), "human errors do not use stdout");
    assert!(stderr.contains("error:"));
    assert!(stderr.contains("hint:"));
}

#[test]
fn latchet_state_dir_env_is_honored_without_fallback() {
    let directory = support::TempDir::new("env-state-dir");
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["status", "--json"])
        .env("LATCHET_STATE_DIR", directory.path())
        .output()
        .expect("run latchet with LATCHET_STATE_DIR");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON object");
    assert_eq!(error["code"], "not_running");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|text| text.contains(&directory.path().display().to_string())),
        "expected message to name LATCHET_STATE_DIR path, got: {error}"
    );
}

#[test]
fn standalone_doctor_flags_temporary_node_in_human_json_and_report() {
    let directory = support::TempDir::new("doctor-temp-notice");
    let dir = directory.path().to_str().expect("path");

    // JSON mode carries temporary_node: true and notice.
    let (code, stdout, _stderr) = run(&["doctor", "--json", "--state-dir", dir]);
    assert_eq!(code, 1);
    let report: Value = serde_json::from_str(stdout.trim()).expect("one JSON report");
    assert_eq!(report["mode"], "standalone");
    assert_eq!(report["temporary_node"], true);
    assert!(
        report["notice"]
            .as_str()
            .is_some_and(|text| text.contains("temporary throwaway node")),
        "expected temporary-node notice in JSON report: {report}"
    );

    // Human mode prints the Note line before checks.
    let (code, stdout, _stderr) = run(&["doctor", "--state-dir", dir]);
    assert_eq!(code, 1);
    let first_line = stdout.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("Note:") && first_line.contains("temporary throwaway node"),
        "expected leading Note line in human doctor output, got: {stdout}"
    );

    // --report JSON file also carries temporary_node and notice.
    let report_file = directory.path().join("diag.json");
    let (code, stdout, _stderr) = run(&[
        "doctor",
        "--state-dir",
        dir,
        "--report",
        report_file.to_str().expect("report path"),
    ]);
    assert_eq!(code, 1);
    assert!(
        stdout
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("Note:")),
        "expected leading Note line in human --report output, got: {stdout}"
    );
    assert!(
        stdout.contains("Summary:"),
        "expected human Summary line in --report output, got: {stdout}"
    );
    assert!(
        stdout.contains(&format!("report   saved to {}", report_file.display())),
        "expected saved-path line in --report output, got: {stdout}"
    );
    assert!(
        !stdout.contains("\"format\":"),
        "expected human --report output not to dump raw JSON, got: {stdout}"
    );
    let saved: Value = serde_json::from_str(
        &std::fs::read_to_string(&report_file).expect("read diagnostic report"),
    )
    .expect("valid JSON diagnostic report");
    assert_eq!(saved["mode"], "standalone");
    assert_eq!(saved["temporary_node"], true);
    assert!(
        saved["notice"]
            .as_str()
            .is_some_and(|text| text.contains("temporary throwaway node")),
        "expected temporary-node notice in saved diagnostic report: {saved}"
    );

    // --report - emits the raw redacted diagnostic JSON to stdout without writing a file.
    let (dash_code, dash_stdout, _dash_stderr) =
        run(&["doctor", "--state-dir", dir, "--report", "-"]);
    assert_eq!(dash_code, 1);
    let dash_json: Value = serde_json::from_str(&dash_stdout).expect("valid JSON from --report -");
    assert_eq!(dash_json["mode"], "standalone");
    assert_eq!(dash_json["temporary_node"], true);
    assert!(
        !std::path::Path::new("-").exists(),
        "--report - must not create a file named `-`"
    );
}

#[test]
fn malformed_declarative_config_fails_startup_with_line_number() {
    let directory = support::TempDir::new("bad-declarative-config");
    let config_file = directory.path().join("node.conf");
    std::fs::write(&config_file, "expose 8080\nnotadirective 123\n").expect("write config");
    let (code, stdout, _stderr) = run(&[
        "up",
        "--json",
        "--state-dir",
        directory.path().to_str().expect("state dir"),
        "--config",
        config_file.to_str().expect("config path"),
    ]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "invalid_argument");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|msg| msg.contains("node.conf:2") && msg.contains("notadirective")),
        "expected line number and directive in startup error: {error}"
    );
}

#[test]
fn status_live_and_ready_fail_when_daemon_not_running() {
    let directory = support::TempDir::new("probe-not-running");
    let dir = directory.path().to_str().expect("path");
    for flag in ["--live", "--ready"] {
        let (code, stdout, _stderr) = run(&["status", flag, "--json", "--state-dir", dir]);
        assert_eq!(
            code, 1,
            "status {flag} must fail when daemon is not running"
        );
        let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
        assert_eq!(error["code"], "not_running");
    }
}

// Named pipes on Windows have no path limit a state directory can reach.
#[cfg(unix)]
#[test]
fn status_names_a_state_directory_path_that_is_too_long_for_a_socket() {
    let directory = support::TempDir::new("long-path");
    let long = directory.path().join("a".repeat(120));
    std::fs::create_dir_all(&long).expect("create the long directory");
    let dir = long.to_str().expect("path");
    let (code, stdout, _stderr) = run(&["status", "--json", "--state-dir", dir]);
    assert_eq!(code, 1);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "not_running");
    assert!(
        error["message"].as_str().unwrap().contains("too long"),
        "unexpected message: {error}"
    );
    assert!(error["hint"]
        .as_str()
        .unwrap()
        .contains("shorter --state-dir"));
}

// Named pipes on Windows have no path limit a state directory can reach.
#[cfg(unix)]
#[test]
fn up_names_a_state_directory_path_that_is_too_long_for_a_socket() {
    let directory = support::TempDir::new("long-path-up");
    let long = directory.path().join("a".repeat(120));
    std::fs::create_dir_all(&long).expect("create the long directory");
    let dir = long.to_str().expect("path");
    let (code, stdout, stderr) = run(&["up", "--json", "--state-dir", dir]);
    assert_ne!(code, 0);
    let text = format!("{stdout}{stderr}");
    assert!(text.contains("too long"), "unexpected output: {text}");
    assert!(
        text.contains("invalid_argument"),
        "a path the user chose is an argument error: {text}"
    );
}

#[test]
fn up_with_explicit_state_dir_and_no_key_exits_78_with_login_and_join_file_hint() {
    let directory = support::TempDir::new("up-no-key");
    let dir = directory.path().to_str().expect("path");
    let (code, stdout, _stderr) = run(&["up", "--json", "--state-dir", dir]);
    assert_eq!(code, 78);
    let error: Value = serde_json::from_str(stdout.trim()).expect("one JSON error");
    assert_eq!(error["code"], "join_secret_required");
    let hint = error["hint"].as_str().expect("hint");
    assert!(hint.contains("latchet login"), "{hint}");
    assert!(hint.contains("latchet up --join-file"), "{hint}");
}

#[test]
fn json_parse_errors_output_stable_json_and_exit_one() {
    for args in [
        vec!["--json"],
        vec!["--json", "audit"],
        vec!["--json", "bogus-x"],
        vec!["--json", "status", "--bogus-flag"],
        vec!["--json", "expose", "add"],
        vec!["--json", "set", "foo", "on"],
        vec!["--json", "events", "--count", "abc"],
    ] {
        let (code, stdout, stderr) = run(&args);
        assert_eq!(code, 1, "{args:?}: stdout={stdout:?} stderr={stderr:?}");
        assert!(
            stderr.trim().is_empty(),
            "{args:?}: expected empty stderr in --json mode, got: {stderr:?}"
        );
        let error: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("{args:?}: expected JSON on stdout ({e}), got: {stdout:?}"));
        assert_eq!(error["code"], "invalid_argument", "{args:?}: {error}");
        let message = error["message"].as_str().expect("message");
        assert!(!message.is_empty(), "{args:?}: empty message in {error}");
        assert!(
            !message.contains(":."),
            "{args:?}: malformed punctuation in {error}"
        );
        if args == vec!["--json"] || args == vec!["--json", "audit"] {
            assert!(
                message.contains("subcommand"),
                "{args:?}: expected missing subcommand message in {error}"
            );
            assert!(
                !message.contains("Private network"),
                "{args:?}: unexpected about blurb in {error}"
            );
        }
        if args == vec!["--json", "expose", "add"] {
            assert!(
                message.contains("<PORTS>"),
                "{args:?}: expected missing arg name in {error}"
            );
        }
        assert!(
            error["hint"].as_str().is_some_and(|text| !text.is_empty()),
            "{args:?}: empty hint in {error}"
        );
        assert!(
            error["docs_url"]
                .as_str()
                .is_some_and(|text| text.ends_with("#invalid_argument")),
            "{args:?}: bad docs_url in {error}"
        );
    }

    // --json --help still prints help and exits 0.
    let (help_code, help_out, _help_err) = run(&["--json", "--help"]);
    assert_eq!(help_code, 0);
    assert!(help_out.contains("Usage:"), "{help_out}");

    // --json --version prints structured version JSON and exits 0.
    let (ver_code, ver_out, ver_err) = run(&["--json", "--version"]);
    assert_eq!(ver_code, 0);
    assert!(ver_err.trim().is_empty(), "{ver_err}");
    let ver: Value = serde_json::from_str(ver_out.trim()).expect("version JSON");
    assert!(ver["version"].is_string(), "{ver}");

    // --json after `--` is not treated as the global --json flag.
    let (sep_code, sep_out, sep_err) = run(&["status", "--", "--json"]);
    assert_ne!(sep_code, 0);
    assert!(sep_out.trim().is_empty(), "{sep_out}");
    assert!(sep_err.contains("unexpected argument"), "{sep_err}");
}

mod sys {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    #[test]
    fn doctor_report_file_is_owner_only_0600() {
        use std::os::unix::fs::PermissionsExt;

        let directory = support::TempDir::new("doctor-report-mode");
        let dir = directory.path().to_str().expect("path");
        let report_file = directory.path().join("diag-mode.json");
        let (_code, _stdout, _stderr) = run(&[
            "doctor",
            "--json",
            "--state-dir",
            dir,
            "--report",
            report_file.to_str().expect("report path"),
        ]);
        let mode = std::fs::metadata(&report_file)
            .expect("report metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "diagnostic report must be mode 0600, got {:o}",
            mode
        );
    }
}

#[test]
fn cli_reports_running_sdk_process_for_status_down_doctor_up_logout_and_login() {
    let directory = support::TempDir::new("sdk-running");
    let location = latchet_core::state::StateLocation::directory(directory.path());
    let _sdk_lock =
        latchet_core::state::acquire_sdk_lock(&location).expect("acquire sdk process lock");
    // Write a dummy saved key to verify logout does not touch state while an SDK owns it.
    let key_path = directory.path().join(latchet_core::state::NODE_KEY_FILE);
    std::fs::write(&key_path, b"dummy-key").expect("write dummy key");
    let dir = directory.path().to_str().expect("path");
    let pid = std::process::id().to_string();

    for (args, expected_code, hint_needle) in [
        (
            vec!["status", "--json", "--state-dir", dir],
            "not_running",
            "node.status()",
        ),
        (
            vec!["down", "--json", "--state-dir", dir],
            "not_running",
            "shutdown()",
        ),
        (
            vec!["doctor", "--json", "--state-dir", dir],
            "not_running",
            "latchet doctor cannot query the live SDK node",
        ),
        (
            vec!["up", "--json", "--state-dir", dir],
            "already_running",
            "Stop the SDK process",
        ),
        (
            vec!["logout", "--json", "--state-dir", dir],
            "already_running",
            "before running latchet logout",
        ),
        (
            vec!["login", "--json", "--state-dir", dir],
            "already_running",
            "before signing in",
        ),
    ] {
        let (code, stdout, _stderr) = run(&args);
        assert_ne!(
            code, 0,
            "{args:?} must fail when SDK process owns state dir"
        );
        let error: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|err| panic!("expected JSON error for {args:?}: {err}\n{stdout}"));
        assert_eq!(error["code"], expected_code, "{args:?}: {error}");
        let message = error["message"].as_str().expect("message");
        assert!(
            message.contains("SDK process") && message.contains(&pid),
            "{args:?}: expected SDK process and pid in message, got {message:?}"
        );
        let hint = error["hint"].as_str().expect("hint");
        assert!(
            hint.contains(hint_needle),
            "{args:?}: expected {hint_needle:?} in hint, got {hint:?}"
        );
    }
    assert!(
        key_path.exists(),
        "latchet logout must not remove saved keys while an SDK process holds the state dir"
    );
}

#[test]
fn completion_exits_cleanly_when_stdout_pipe_closes() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["completion", "bash"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn latchet completion bash");
    // Drop the read end immediately so writing to stdout hits BrokenPipe,
    // matching `latchet completion bash | true`.
    drop(child.stdout.take());
    let output = child.wait_with_output().expect("wait for child");
    assert!(
        output.status.success(),
        "expected exit 0 on closed pipe, got {:?}, stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr on closed pipe, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_closed_stdout_pipe_ends_a_command_without_a_panic_message() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .arg("version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn latchet version");
    drop(child.stdout.take());
    let output = child.wait_with_output().expect("wait for child");
    assert_eq!(
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).as_ref()
        ),
        (Some(141), "")
    );
}

#[test]
fn cli_color_env_vars_and_json_behavior() {
    let directory = support::TempDir::new("color-env");
    let state_dir = directory.path().to_str().expect("path");

    let run_with_env = |args: &[&str], envs: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latchet"));
        cmd.args(args)
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR")
            .env_remove("CLICOLOR_FORCE");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let output = cmd.output().expect("run latchet");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    // Piped (non-TTY) emits plain text with zero ANSI escapes.
    let (_stdout, stderr) = run_with_env(&["status", "--state-dir", state_dir], &[]);
    assert!(!stderr.contains("\x1b["), "piped stderr: {stderr}");

    // CLICOLOR_FORCE=1 emits styled ANSI output on human errors even when piped.
    let (_stdout, stderr) = run_with_env(
        &["status", "--state-dir", state_dir],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(
        stderr.contains("\x1b[1;31merror:\x1b[0m"),
        "expected styled error prefix: {stderr}"
    );
    assert!(
        stderr.contains("\x1b[2mcode: not_running\x1b[0m"),
        "expected dim code metadata: {stderr}"
    );

    // NO_COLOR=1 overrides CLICOLOR_FORCE=1 and emits zero ANSI escapes.
    let (_stdout, stderr) = run_with_env(
        &["status", "--state-dir", state_dir],
        &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
    );
    assert!(!stderr.contains("\x1b["), "NO_COLOR stderr: {stderr}");

    // --json never emits ANSI escapes even when CLICOLOR_FORCE=1 is set.
    let (stdout, stderr) = run_with_env(
        &["status", "--json", "--state-dir", state_dir],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(!stdout.contains("\x1b["), "json stdout: {stdout}");
    assert!(!stderr.contains("\x1b["), "json stderr: {stderr}");
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("valid json");
    assert_eq!(parsed["code"], "not_running");

    // `latchet completion` never emits ANSI escapes even when CLICOLOR_FORCE=1 is set.
    let (stdout, stderr) = run_with_env(&["completion", "bash"], &[("CLICOLOR_FORCE", "1")]);
    assert!(!stdout.contains("\x1b["), "completion stdout: {stdout}");
    assert!(!stderr.contains("\x1b["), "completion stderr: {stderr}");

    // `latchet doctor --report <path>` writes plain JSON to the file even with CLICOLOR_FORCE=1.
    let report_path = directory.path().join("doctor-report.json");
    let (stdout, _stderr) = run_with_env(
        &[
            "doctor",
            "--state-dir",
            state_dir,
            "--report",
            report_path.to_str().expect("report path"),
        ],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(
        stdout.contains("\x1b["),
        "expected styled human doctor output with CLICOLOR_FORCE=1: {stdout}"
    );
    let saved = std::fs::read_to_string(&report_path).expect("read report file");
    assert!(!saved.contains("\x1b["), "report file must be plain JSON");
    let _: Value = serde_json::from_str(&saved).expect("report file is valid JSON");
}

#[test]
fn cross_org_inspect_human_output_and_failure_hints_and_json_compat() {
    let dir = support::TempDir::new("cross-org-inspect");
    let root = dir.path();

    let cak_pem = root.join("cak.pem");
    let vak_pem = root.join("vak.pem");
    let cak_pub = root.join("cak.pub");
    let vak_pub = root.join("vak.pub");

    let (code, stdout, stderr) = run(&[
        "cross-org",
        "keygen",
        "--json",
        "--out",
        cak_pem.to_str().expect("cak.pem"),
    ]);
    assert_eq!(code, 0, "keygen cak stderr: {stderr}");
    let cak_json: Value = serde_json::from_str(stdout.trim()).expect("cak keygen json");
    std::fs::write(&cak_pub, cak_json["public_key"].as_str().expect("cak pub"))
        .expect("write cak.pub");

    let (code, stdout, stderr) = run(&[
        "cross-org",
        "keygen",
        "--json",
        "--out",
        vak_pem.to_str().expect("vak.pem"),
    ]);
    assert_eq!(code, 0, "keygen vak stderr: {stderr}");
    let vak_json: Value = serde_json::from_str(stdout.trim()).expect("vak keygen json");
    std::fs::write(&vak_pub, vak_json["public_key"].as_str().expect("vak pub"))
        .expect("write vak.pub");

    let customer_net = latchet_proto::identity::NetworkId::from_bytes([0xAA; 16]).to_text();
    let vendor_net = latchet_proto::identity::NetworkId::from_bytes([0xBB; 16]).to_text();
    let draft_path = root.join("draft.json");
    let draft_json = serde_json::json!({
        "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
        "version": 1,
        "customer_network_id": customer_net,
        "vendor_network_id": vendor_net,
        "connector_vendor_key": "44".repeat(32),
        "not_before": 1_800_000_000u64,
        "not_after": 1_800_086_400u64,
        "subjects": ["11".repeat(32)],
        "services": [{"address": "10.0.0.1", "port": 5432}],
        "max_streams": 64,
        "max_new_streams_per_sec": 50
    });
    std::fs::write(
        &draft_path,
        serde_json::to_string(&draft_json).expect("draft json"),
    )
    .expect("write draft.json");

    let body_coa = root.join("body.coa");
    let (code, _stdout, stderr) = run(&[
        "cross-org",
        "draft",
        "--draft",
        draft_path.to_str().expect("draft"),
        "--out",
        body_coa.to_str().expect("body.coa"),
    ]);
    assert_eq!(code, 0, "draft stderr: {stderr}");

    let half_coa = root.join("half.coa");
    let (code, _stdout, stderr) = run(&[
        "cross-org",
        "sign",
        "--key",
        cak_pem.to_str().expect("cak.pem"),
        "--input",
        body_coa.to_str().expect("body.coa"),
        "--out",
        half_coa.to_str().expect("half.coa"),
        "--role",
        "customer",
    ]);
    assert_eq!(code, 0, "sign half stderr: {stderr}");

    // Human inspect on half-signed file with both keys fails with error: and hint: on stderr.
    let (code, stdout, stderr) = run(&[
        "cross-org",
        "inspect",
        "--input",
        half_coa.to_str().expect("half.coa"),
        "--customer-key",
        cak_pub.to_str().expect("cak.pub"),
        "--vendor-key",
        vak_pub.to_str().expect("vak.pub"),
    ]);
    assert_eq!(code, 1, "expected failure when vendor signature is missing");
    assert!(
        stdout.contains("object: authorization (partially signed)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("limits: 64 concurrent streams, 50 new streams/sec"),
        "{stdout}"
    );
    assert!(stdout.contains("customer signature: valid"), "{stdout}");
    assert!(stdout.contains("vendor signature: missing"), "{stdout}");
    assert!(!stdout.contains("partially_signed"), "{stdout}");
    assert!(!stdout.contains("max_streams"), "{stdout}");
    assert!(
        stderr.contains("error: The vendor signature is missing."),
        "{stderr}"
    );
    assert!(stderr.contains("hint:"), "{stderr}");
    assert!(stderr.contains("code: invalid_argument"), "{stderr}");

    // --json preserves snake_case tokens, exits 1, and does not print stderr error summary.
    let (code, stdout, stderr) = run(&[
        "cross-org",
        "inspect",
        "--json",
        "--input",
        half_coa.to_str().expect("half.coa"),
        "--customer-key",
        cak_pub.to_str().expect("cak.pub"),
        "--vendor-key",
        vak_pub.to_str().expect("vak.pub"),
    ]);
    assert_eq!(code, 1);
    assert!(
        stderr.is_empty(),
        "json mode must not emit print_error to stderr: {stderr}"
    );
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("inspect json");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["state"], "partially_signed");
    assert_eq!(parsed["signatures"]["customer"]["status"], "valid");
    assert_eq!(parsed["signatures"]["vendor"]["status"], "missing");

    // Revocation inspect with wrong key prints plain labels and stderr error/hint.
    let rev_corev = root.join("rev.corev");
    let (code, _stdout, stderr) = run(&[
        "cross-org",
        "revoke",
        "--key",
        vak_pem.to_str().expect("vak.pem"),
        "--role",
        "vendor",
        "--out",
        rev_corev.to_str().expect("rev.corev"),
        "--list-version",
        "1",
        "--network-id",
        &vendor_net,
        "--authorization-id",
        "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
        "--vendor-subject",
        &"11".repeat(32),
    ]);
    assert_eq!(code, 0, "revoke stderr: {stderr}");

    let (code, stdout, stderr) = run(&[
        "cross-org",
        "inspect",
        "--input",
        rev_corev.to_str().expect("rev.corev"),
        "--customer-key",
        cak_pub.to_str().expect("cak.pub"),
    ]);
    assert_eq!(code, 1);
    assert!(
        stdout.contains("  - authorization 0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("  - vendor subject {}", "11".repeat(32))),
        "{stdout}"
    );
    assert!(
        stdout.contains("signature: invalid (customer: invalid, vendor: not checked)"),
        "{stdout}"
    );
    assert!(!stdout.contains("kind 1"), "{stdout}");
    assert!(!stdout.contains("kind 2"), "{stdout}");
    assert!(!stdout.contains("vendor_subject"), "{stdout}");
    assert!(
        stderr.contains("error: The revocation signature did not verify under the customer key."),
        "{stderr}"
    );
    assert!(stderr.contains("hint:"), "{stderr}");
}
