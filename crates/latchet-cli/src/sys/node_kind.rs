//! Detecting whether this machine is a desktop computer or a server.
//!
//! When `--kind` is omitted, the CLI and the install scripts make the same
//! conservative choice:
//! - Linux: computer only when a graphical session is active (`DISPLAY`,
//!   `WAYLAND_DISPLAY`, or a `loginctl` session of type `x11`/`wayland`) and
//!   the shell is not over SSH (`SSH_CONNECTION` or `SSH_TTY`); otherwise
//!   server.
//! - macOS: computer in a local terminal, server over SSH.
//! - Windows: computer on workstation editions, server on Windows Server.

#[cfg(any(target_os = "linux", windows))]
use std::time::Duration;

use latchet_proto::errors::{ErrorCode, ErrorObject};

/// How this machine is classified in the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Computer,
    Server,
}

impl NodeKind {
    /// Wire and CLI string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Computer => "computer",
            Self::Server => "server",
        }
    }

    /// Parses an explicit `--kind` value, returning a structured error with a hint on unknown input.
    pub fn parse(raw: &str) -> Result<Self, ErrorObject> {
        match raw {
            "computer" => Ok(Self::Computer),
            "server" => Ok(Self::Server),
            _ => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Unknown --kind '{raw}'."),
            )
            .with_hint(
                "Use --kind computer or --kind server, or omit --kind to detect automatically.",
            )),
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Detects whether this machine is a computer or a server using the current environment.
pub fn detect() -> NodeKind {
    let over_ssh = non_empty_env("SSH_CONNECTION").is_some() || non_empty_env("SSH_TTY").is_some();
    let display = non_empty_env("DISPLAY");
    let wayland = non_empty_env("WAYLAND_DISPLAY");
    detect_with(
        std::env::consts::OS,
        over_ssh,
        display.as_deref(),
        wayland.as_deref(),
        query_loginctl_session_type,
        query_windows_server,
    )
}

fn detect_with(
    os: &str,
    over_ssh: bool,
    display: Option<&str>,
    wayland: Option<&str>,
    loginctl_type: impl FnOnce() -> Option<String>,
    windows_server: impl FnOnce() -> bool,
) -> NodeKind {
    let non_empty = |value: Option<&str>| value.is_some_and(|text| !text.is_empty());
    match os {
        "linux" => {
            if over_ssh {
                return NodeKind::Server;
            }
            if non_empty(display) || non_empty(wayland) {
                return NodeKind::Computer;
            }
            if matches!(loginctl_type().as_deref(), Some("x11" | "wayland")) {
                NodeKind::Computer
            } else {
                NodeKind::Server
            }
        }
        "macos" => {
            if over_ssh {
                NodeKind::Server
            } else {
                NodeKind::Computer
            }
        }
        "windows" => {
            if windows_server() {
                NodeKind::Server
            } else {
                NodeKind::Computer
            }
        }
        _ => NodeKind::Server,
    }
}

/// Extracts the session type from `loginctl show-session <id> -p Type` output.
#[cfg(any(target_os = "linux", test))]
fn parse_loginctl_session_type(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value = trimmed.strip_prefix("Type=").unwrap_or(trimmed).trim();
        if !value.is_empty() {
            return Some(value.to_ascii_lowercase());
        }
    }
    None
}

/// Extracts a valid Linux audit session ID from `/proc/self/sessionid`.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "0"
        || trimmed == "4294967295"
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(target_os = "linux")]
fn query_loginctl_session_type() -> Option<String> {
    let sid = non_empty_env("XDG_SESSION_ID")
        .or_else(|| {
            std::fs::read_to_string("/proc/self/sessionid")
                .ok()
                .and_then(|raw| parse_proc_session_id(&raw))
        })
        .unwrap_or_else(|| "auto".to_owned());
    let result = crate::sys::tool::run_command_timeout(
        "loginctl",
        &["show-session", &sid, "-p", "Type"],
        Duration::from_secs(2),
    )
    .ok()?;
    if !result.success {
        return None;
    }
    let stdout = String::from_utf8_lossy(&result.stdout);
    parse_loginctl_session_type(&stdout)
}

#[cfg(not(target_os = "linux"))]
fn query_loginctl_session_type() -> Option<String> {
    None
}

/// Checks `reg query HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions /v ProductType` output.
/// `ServerNT` and `LanmanNT` denote Windows Server; `WinNT` denotes workstation editions.
#[cfg(any(windows, test))]
fn is_windows_server_reg_output(output: &str) -> bool {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        if !name.eq_ignore_ascii_case("ProductType") {
            continue;
        }
        let Some(_reg_type) = parts.next() else {
            continue;
        };
        if let Some(value) = parts.next() {
            return value.eq_ignore_ascii_case("ServerNT")
                || value.eq_ignore_ascii_case("LanmanNT");
        }
    }
    false
}

#[cfg(windows)]
fn query_windows_server() -> bool {
    let Ok(result) = crate::sys::tool::run_command_timeout(
        "reg",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions",
            "/v",
            "ProductType",
        ],
        Duration::from_secs(2),
    ) else {
        return false;
    };
    if !result.success {
        return false;
    }
    is_windows_server_reg_output(&String::from_utf8_lossy(&result.stdout))
}

#[cfg(not(windows))]
fn query_windows_server() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_graphical_session_without_ssh_is_computer() {
        assert_eq!(
            detect_with("linux", false, Some(":0"), None, || None, || false),
            NodeKind::Computer
        );
        assert_eq!(
            detect_with("linux", false, None, Some("wayland-0"), || None, || false),
            NodeKind::Computer
        );
        assert_eq!(
            detect_with(
                "linux",
                false,
                None,
                None,
                || Some("x11".to_owned()),
                || false
            ),
            NodeKind::Computer
        );
        assert_eq!(
            detect_with(
                "linux",
                false,
                None,
                None,
                || Some("wayland".to_owned()),
                || false
            ),
            NodeKind::Computer
        );
    }

    #[test]
    fn linux_headless_or_ssh_is_server() {
        assert_eq!(
            detect_with("linux", false, None, None, || None, || false),
            NodeKind::Server
        );
        assert_eq!(
            detect_with(
                "linux",
                false,
                Some(""),
                Some(""),
                || Some("tty".to_owned()),
                || false
            ),
            NodeKind::Server
        );
        assert_eq!(
            detect_with(
                "linux",
                true,
                Some(":10.0"),
                Some("wayland-0"),
                || Some("wayland".to_owned()),
                || false
            ),
            NodeKind::Server
        );
    }

    #[test]
    fn macos_local_is_computer_and_ssh_is_server() {
        assert_eq!(
            detect_with("macos", false, None, None, || None, || false),
            NodeKind::Computer
        );
        assert_eq!(
            detect_with("macos", true, None, None, || None, || false),
            NodeKind::Server
        );
    }

    #[test]
    fn windows_workstation_is_computer_and_server_is_server() {
        assert_eq!(
            detect_with("windows", false, None, None, || None, || false),
            NodeKind::Computer
        );
        assert_eq!(
            detect_with("windows", false, None, None, || None, || true),
            NodeKind::Server
        );
    }

    #[test]
    fn unknown_os_falls_back_to_server() {
        assert_eq!(
            detect_with("freebsd", false, Some(":0"), None, || None, || false),
            NodeKind::Server
        );
    }

    #[test]
    fn parse_accepts_computer_and_server_and_gives_hint_for_unknown() {
        assert_eq!(
            NodeKind::parse("computer").expect("computer"),
            NodeKind::Computer
        );
        assert_eq!(NodeKind::parse("server").expect("server"), NodeKind::Server);
        let err = NodeKind::parse("desktop").expect_err("unknown kind must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("desktop"), "{err:?}");
        assert!(
            err.hint.contains("computer") && err.hint.contains("server"),
            "{err:?}"
        );
    }

    #[test]
    fn parses_loginctl_and_proc_session_id() {
        assert_eq!(
            parse_loginctl_session_type("Type=wayland\n"),
            Some("wayland".to_owned())
        );
        assert_eq!(
            parse_loginctl_session_type("Type=x11\n"),
            Some("x11".to_owned())
        );
        assert_eq!(
            parse_loginctl_session_type("Type=tty\n"),
            Some("tty".to_owned())
        );
        assert_eq!(
            parse_loginctl_session_type("wayland\n"),
            Some("wayland".to_owned())
        );
        assert_eq!(parse_loginctl_session_type(""), None);

        assert_eq!(parse_proc_session_id("42\n"), Some("42".to_owned()));
        assert_eq!(parse_proc_session_id("4294967295\n"), None);
        assert_eq!(parse_proc_session_id("0\n"), None);
        assert_eq!(parse_proc_session_id("abc"), None);
    }

    #[test]
    fn parses_windows_product_type_registry_output() {
        let workstation = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions\r\n    ProductType    REG_SZ    WinNT\r\n";
        let server = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions\r\n    ProductType    REG_SZ    ServerNT\r\n";
        let dc = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ProductOptions\r\n    ProductType    REG_SZ    LanmanNT\r\n";
        assert!(!is_windows_server_reg_output(workstation));
        assert!(is_windows_server_reg_output(server));
        assert!(is_windows_server_reg_output(dc));
        assert!(!is_windows_server_reg_output(""));
    }
}
