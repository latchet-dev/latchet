//! `latchet login` against an in-process server that speaks the sign-in calls.
//!
//! The real binary runs with `--env-file`, so the join key lands in a private
//! file instead of starting a node; the node start itself is the same code as
//! `up --join` and is covered by the lab.

mod support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::Value;

const KEY: &str = "latchet1_mockkeymockkeymockkey";

/// What the mock answers to the token call, in order; the last entry repeats.
struct Mock {
    port: u16,
    authorizations: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
    bodies: Arc<std::sync::Mutex<Vec<String>>>,
}

/// A line of the form `status|extra-header|body`.
fn start(authorize: &'static str, tokens: &'static [&'static str]) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let authorizations = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (a, p, b) = (authorizations.clone(), polls.clone(), bodies.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut raw = Vec::new();
            let mut buffer = [0u8; 1024];
            let (head_end, length) = loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break (0, 0);
                }
                raw.extend_from_slice(&buffer[..read]);
                if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..end]).to_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    break (end + 4, length);
                }
            };
            while head_end > 0 && raw.len() < head_end + length {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&buffer[..read]);
            }
            if head_end == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            b.lock()
                .expect("bodies")
                .push(String::from_utf8_lossy(&raw[head_end..]).into_owned());
            let reply = if head.starts_with("POST /api/v1/device/authorize ") {
                a.fetch_add(1, Ordering::SeqCst);
                authorize.replace("{port}", &port.to_string())
            } else if head.starts_with("POST /api/v1/device/token ") {
                let index = p.fetch_add(1, Ordering::SeqCst).min(tokens.len() - 1);
                tokens[index].to_owned()
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    Mock {
        port,
        authorizations,
        polls,
        bodies,
    }
}

fn json_reply(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn authorize_ok() -> &'static str {
    Box::leak(
        json_reply(
            "200 OK",
            r#"{"device_code":"devicecodedevicecode","user_code":"BCDF-GHJK","verification_uri":"http://127.0.0.1:{port}/device","verification_uri_complete":"http://127.0.0.1:{port}/device?code=BCDF-GHJK","interval":1,"expires_in":600}"#,
        )
        .into_boxed_str(),
    )
}

fn error_reply(status: &str, code: &str) -> &'static str {
    Box::leak(
        json_reply(
            status,
            &format!(r#"{{"error":{{"code":"{code}","message":"m","hint":"h"}}}}"#),
        )
        .into_boxed_str(),
    )
}

fn granted() -> &'static str {
    Box::leak(
        json_reply(
            "200 OK",
            &format!(r#"{{"join_key":"{KEY}","network":"acme net","node_name":"laptop"}}"#),
        )
        .into_boxed_str(),
    )
}

fn login(mock: &Mock, state: &std::path::Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["login", "--no-browser", "--json", "--server"])
        .arg(format!("http://127.0.0.1:{}", mock.port))
        .arg("--state-dir")
        .arg(state)
        .args(extra)
        .env_remove("LATCHET_JOIN")
        .env_remove("LATCHET_LOGIN_SERVER")
        .output()
        .expect("run latchet login")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn approval_writes_the_key_to_a_private_file_and_prints_it_nowhere() {
    let pending: &'static str = error_reply("400 Bad Request", "authorization_pending");
    let tokens: &'static [&'static str] = Box::leak(vec![pending, granted()].into_boxed_slice());
    let mock = start(authorize_ok(), tokens);
    let dir = support::TempDir::new("login-ok");
    let env_file = dir.path().join("login.env");
    let output = login(
        &mock,
        &dir.path().join("state"),
        &["--env-file", env_file.to_str().expect("path")],
    );
    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    let lines: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert_eq!(lines[0]["login"], "pending");
    assert_eq!(lines[0]["user_code"], "BCDF-GHJK");
    assert_eq!(
        lines[0]["verification_uri_complete"],
        format!("http://127.0.0.1:{}/device?code=BCDF-GHJK", mock.port)
    );
    assert_eq!(lines[1]["login"], "approved");
    assert_eq!(lines[1]["network"], "acme net");
    assert_eq!(lines[1]["node"], "laptop");

    for output in [&stdout, &stderr] {
        assert!(!output.contains(KEY), "the key was printed: {output}");
        assert!(!output.contains("devicecodedevicecode"));
    }
    let saved = std::fs::read_to_string(&env_file).expect("env file");
    assert_eq!(
        saved,
        format!("LATCHET_JOIN={KEY}\nLATCHET_NAME=laptop\nLATCHET_NETWORK=acme net\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&env_file)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(mock.authorizations.load(Ordering::SeqCst), 1);
    assert_eq!(mock.polls.load(Ordering::SeqCst), 2);
    let bodies = mock.bodies.lock().expect("bodies");
    let request: Value = serde_json::from_str(&bodies[0]).expect("authorize body");
    for name in ["hostname", "os", "arch", "version"] {
        assert!(
            request[name]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "{name}"
        );
    }
    assert_eq!(bodies[1], r#"{"device_code":"devicecodedevicecode"}"#);
}

#[test]
fn a_network_hint_reaches_the_authorize_call_and_a_bad_one_is_refused() {
    let id = "3f2b8c1e-9d4a-4c6e-8f10-2a7b5d9e0c11";
    let mock = start(
        authorize_ok(),
        Box::leak(vec![granted()].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-network");
    let env_file = dir.path().join("login.env");
    let output = login(
        &mock,
        &dir.path().join("state"),
        &[
            "--env-file",
            env_file.to_str().expect("path"),
            "--network",
            id,
        ],
    );
    assert!(output.status.success(), "{}", text(&output.stderr));
    let request: Value =
        serde_json::from_str(&mock.bodies.lock().expect("bodies")[0]).expect("authorize body");
    assert_eq!(request["network"], id);

    let refused = login(&mock, &dir.path().join("state2"), &["--network", "a b;c"]);
    assert!(!refused.status.success());
    assert_eq!(
        mock.authorizations.load(Ordering::SeqCst),
        1,
        "nothing was sent"
    );
}

#[test]
fn a_chosen_name_wins_over_the_suggested_one() {
    let mock = start(
        authorize_ok(),
        Box::leak(vec![granted()].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-name");
    let env_file = dir.path().join("login.env");
    let output = login(
        &mock,
        &dir.path().join("state"),
        &[
            "--name",
            "my-box",
            "--env-file",
            env_file.to_str().expect("path"),
        ],
    );
    assert!(output.status.success(), "{}", text(&output.stderr));
    let saved = std::fs::read_to_string(&env_file).expect("env file");
    assert!(
        saved.contains("LATCHET_NAME=my-box\n") && saved.ends_with("LATCHET_NETWORK=acme net\n"),
        "{saved}"
    );
}

#[test]
fn a_refusal_exits_with_a_clear_error_and_leaves_no_key() {
    let mock = start(
        authorize_ok(),
        Box::leak(vec![error_reply("400 Bad Request", "access_denied")].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-denied");
    let env_file = dir.path().join("login.env");
    let output = login(
        &mock,
        &dir.path().join("state"),
        &["--env-file", env_file.to_str().expect("path")],
    );
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let error: Value =
        serde_json::from_str(stdout.lines().last().expect("error line")).expect("error JSON");
    assert_eq!(error["code"], "forbidden");
    assert!(error["hint"]
        .as_str()
        .expect("hint")
        .contains("latchet login"));
    assert!(!env_file.exists());
}

#[test]
fn an_expired_code_says_to_run_login_again() {
    let mock = start(
        authorize_ok(),
        Box::leak(vec![error_reply("400 Bad Request", "expired_token")].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-expired");
    let output = login(&mock, &dir.path().join("state"), &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let error: Value =
        serde_json::from_str(stdout.lines().last().expect("error line")).expect("error JSON");
    assert_eq!(error["code"], "timeout");
    assert!(error["hint"]
        .as_str()
        .expect("hint")
        .contains("latchet login"));
}

#[test]
fn a_server_without_device_login_points_at_join_keys() {
    let mock = start(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        &["unused"],
    );
    let dir = support::TempDir::new("login-404");
    let output = login(&mock, &dir.path().join("state"), &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let error: Value = serde_json::from_str(stdout.trim()).expect("error JSON");
    assert_eq!(error["code"], "unsupported");
    assert!(error["hint"].as_str().expect("hint").contains("join keys"));
    assert_eq!(mock.polls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_registered_machine_is_told_so_before_any_request() {
    let mock = start(
        authorize_ok(),
        Box::leak(vec![granted()].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-registered");
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    std::fs::write(state.join("state.json"), "{}").expect("state file");
    let output = login(&mock, &state, &[]);
    assert_eq!(output.status.code(), Some(1));
    let error: Value = serde_json::from_str(text(&output.stdout).trim()).expect("error JSON");
    assert!(error["message"]
        .as_str()
        .expect("message")
        .contains("already a node"));
    assert!(error["hint"]
        .as_str()
        .expect("hint")
        .contains("latchet logout"));
    assert_eq!(mock.authorizations.load(Ordering::SeqCst), 0);
}

#[test]
fn a_join_key_and_login_do_not_mix() {
    let mock = start(
        authorize_ok(),
        Box::leak(vec![granted()].into_boxed_slice()),
    );
    let dir = support::TempDir::new("login-join");
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["login", "--no-browser", "--json", "--server"])
        .arg(format!("http://127.0.0.1:{}", mock.port))
        .arg("--state-dir")
        .arg(dir.path())
        .env("LATCHET_JOIN", "latchet1_whatever")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(mock.authorizations.load(Ordering::SeqCst), 0);
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert!(!stdout.contains("latchet1_whatever"));
    assert!(!stderr.contains("latchet1_whatever"));
    let error: Value = serde_json::from_str(stdout.trim()).expect("error JSON");
    assert_eq!(error["code"], "invalid_argument");
    assert!(
        error["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("LATCHET_JOIN")),
        "expected LATCHET_JOIN unset hint: {error}"
    );
}

#[test]
fn plain_http_to_a_real_host_is_refused() {
    let dir = support::TempDir::new("login-http");
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args([
            "login",
            "--no-browser",
            "--json",
            "--server",
            "http://app.latchet.dev",
        ])
        .arg("--state-dir")
        .arg(dir.path())
        .env_remove("LATCHET_JOIN")
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    let error: Value = serde_json::from_str(text(&output.stdout).trim()).expect("error JSON");
    assert_eq!(error["code"], "invalid_argument");
}

#[test]
fn expose_flag_and_env_reach_the_daemon_started_by_login() {
    for (name, extra_args, env_expose) in [
        ("flag", vec!["--expose", "not-a-valid-port"], None),
        ("env", vec![], Some("not-a-valid-port")),
    ] {
        let mock = start(
            authorize_ok(),
            Box::leak(vec![granted()].into_boxed_slice()),
        );
        let dir = support::TempDir::new(&format!("login-expose-{name}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latchet"));
        cmd.args(["login", "--no-browser", "--json", "--server"])
            .arg(format!("http://127.0.0.1:{}", mock.port))
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .args(&extra_args)
            .env_remove("LATCHET_JOIN")
            .env_remove("LATCHET_LOGIN_SERVER")
            .env_remove("LATCHET_EXPOSE");
        if let Some(value) = env_expose {
            cmd.env("LATCHET_EXPOSE", value);
        }
        let output = cmd.output().expect("run latchet login");
        assert_eq!(output.status.code(), Some(1));
        let stdout = text(&output.stdout);
        let lines: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
            .collect();
        // Login completed and handed off to `start_up`, where `parse_static_config`
        // parsed `--expose` / `LATCHET_EXPOSE` before failing on the mock join key.
        assert_eq!(lines.len(), 3, "{name}: {stdout}");
        assert_eq!(lines[0]["login"], "pending", "{name}: {stdout}");
        assert_eq!(lines[1]["login"], "approved", "{name}: {stdout}");
        assert_eq!(lines[2]["code"], "invalid_argument", "{name}: {stdout}");
        assert!(
            lines[2]["message"]
                .as_str()
                .is_some_and(|message| message.contains("LATCHET_EXPOSE")),
            "{name}: expected LATCHET_EXPOSE validation error from start_up, got: {stdout}"
        );
    }
}

#[test]
fn qr_flag_prints_terminal_qr_code_to_stderr() {
    let tokens: &'static [&'static str] = Box::leak(vec![granted()].into_boxed_slice());
    let mock = start(authorize_ok(), tokens);
    let dir = support::TempDir::new("login-qr");
    let env_file = dir.path().join("login.env");
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args([
            "login",
            "--no-browser",
            "--qr",
            "--qr-format",
            "ascii",
            "--server",
        ])
        .arg(format!("http://127.0.0.1:{}", mock.port))
        .arg("--state-dir")
        .arg(dir.path().join("state"))
        .args(["--env-file", env_file.to_str().expect("path")])
        .env_remove("LATCHET_JOIN")
        .env_remove("LATCHET_LOGIN_SERVER")
        .output()
        .expect("run latchet login --qr");
    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.is_empty(), "expected empty stdout, got: {stdout}");
    assert!(
        stderr.contains(&format!(
            "http://127.0.0.1:{}/device?code=BCDF-GHJK",
            mock.port
        )),
        "{stderr}"
    );
    assert!(stderr.contains("Your code: BCDF-GHJK"), "{stderr}");
    assert!(stderr.contains("##############"), "{stderr}");
    assert!(
        stderr.contains("Waiting for you to confirm in the browser..."),
        "{stderr}"
    );
    assert!(!stderr.contains(KEY), "{stderr}");
}

#[test]
fn qr_flag_is_suppressed_when_json_is_set() {
    let tokens: &'static [&'static str] = Box::leak(vec![granted()].into_boxed_slice());
    let mock = start(authorize_ok(), tokens);
    let dir = support::TempDir::new("login-qr-json");
    let env_file = dir.path().join("login.env");
    let output = login(
        &mock,
        &dir.path().join("state"),
        &[
            "--qr",
            "--qr-format",
            "ascii",
            "--env-file",
            env_file.to_str().expect("path"),
        ],
    );
    let (stdout, stderr) = (text(&output.stdout), text(&output.stderr));
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    let lines: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert_eq!(lines[0]["login"], "pending", "{stdout}");
    assert_eq!(lines[1]["login"], "approved", "{stdout}");
    assert!(!stderr.contains("##############"), "{stderr}");
}
