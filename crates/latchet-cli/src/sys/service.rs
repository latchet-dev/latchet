//! Cross-platform startup and state checks for installed Latchet background services.
//!
//! Wraps systemd on Linux, launchd on macOS, and Windows Task Scheduler so
//! `latchet up` and `latchet login` share one platform boundary.

use std::fmt;
#[cfg(all(unix, not(target_os = "macos")))]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::time::Duration;

use super::state_dir::InstalledScope;

const SERVICE_CMD_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(any(all(unix, not(target_os = "macos")), target_os = "macos"))]
const SERVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Failure returned when starting an installed background service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// The caller lacks administrator or root privileges for the service.
    PermissionDenied(String),
    /// The platform service manager does not know about the unit or task.
    NotFound(String),
    /// No supported service manager is available for this scope on this host.
    Unsupported(String),
    /// The service manager returned another error or timed out.
    Failed(String),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied(msg)
            | Self::NotFound(msg)
            | Self::Unsupported(msg)
            | Self::Failed(msg) => f.write_str(msg),
        }
    }
}

/// Attempts to start an installed system or per-user service non-interactively.
///
/// Returns `Ok(())` when the service manager accepted the start request, or
/// `Err(reason)` when the caller lacks privileges or no service manager is
/// available so the caller can show the manual start command instead.
pub fn try_start_installed_service(scope: InstalledScope) -> Result<(), String> {
    start(scope).map_err(|error| error.to_string())
}

/// Starts the installed background service for `scope`.
pub fn start(scope: InstalledScope) -> Result<(), ServiceError> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_start(scope)
    }
    #[cfg(target_os = "macos")]
    {
        macos_start(scope)
    }
    #[cfg(windows)]
    {
        windows_start(scope)
    }
}

/// Reports whether the platform service manager currently considers `scope`
/// active (`Some(true)`), stopped/failed (`Some(false)`), or unknown (`None`).
pub fn is_active(scope: InstalledScope) -> Option<bool> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_is_active(scope)
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let _ = scope;
        None
    }
}

/// When the installed service is disabled from starting at boot, returns the
/// command that enables boot-time startup again.
pub fn boot_disabled_enable_command(scope: InstalledScope) -> Option<String> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_boot_disabled_enable_command(scope)
    }
    #[cfg(target_os = "macos")]
    {
        macos_boot_disabled_enable_command(scope)
    }
    #[cfg(windows)]
    {
        let _ = scope;
        None
    }
}

/// Actionable hint telling the user how to run `latchet up` with privileges to
/// start a stopped installed service.
pub fn start_privilege_hint(scope: InstalledScope) -> String {
    match scope {
        InstalledScope::System => {
            #[cfg(unix)]
            {
                format!("Start it with: {} up", super::state_dir::sudo_latchet())
            }
            #[cfg(windows)]
            {
                String::from("Run `latchet up` in PowerShell opened as an administrator.")
            }
        }
        InstalledScope::User => {
            String::from("Check permissions on the user state directory and service manager.")
        }
    }
}

/// Actionable hint pointing to service logs or status for `scope`.
pub fn service_logs_hint(scope: InstalledScope) -> String {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match scope {
            InstalledScope::System => format!(
                "Check the service logs with `journalctl -u latchet` or run `{} status`.",
                super::state_dir::sudo_latchet()
            ),
            InstalledScope::User => String::from(
                "Check the service logs with `journalctl --user -u latchet` or run `latchet status`.",
            ),
        }
    }
    #[cfg(target_os = "macos")]
    {
        match scope {
            InstalledScope::System => format!(
                "Check the daemon log or run `{} status`.",
                super::state_dir::sudo_latchet()
            ),
            InstalledScope::User => String::from("Check the daemon log or run `latchet status`."),
        }
    }
    #[cfg(windows)]
    {
        let _ = scope;
        String::from("Check the Latchet task in Task Scheduler or run `latchet status`.")
    }
}

#[cfg(any(unix, windows, test))]
fn command_detail(result: &super::tool::CommandResult) -> String {
    let stderr = String::from_utf8_lossy(&result.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(&result.stdout).trim().to_owned();
    if !stdout.is_empty() {
        return stdout;
    }
    result.status_text.clone()
}

fn is_permission_denied_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "access denied",
        "access is denied",
        "permission denied",
        "interactive authentication required",
        "authentication is required",
        "operation not permitted",
        "not privileged",
        "insufficient privilege",
        "elevated privilege",
        "must be root",
        "requires elevation",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_command_failure(detail: String) -> ServiceError {
    if is_permission_denied_text(&detail) {
        return ServiceError::PermissionDenied(detail);
    }
    let lower = detail.to_ascii_lowercase();
    if lower.contains("not found")
        || lower.contains("could not be found")
        || lower.contains("does not exist")
        || lower.contains("cannot find the file")
    {
        return ServiceError::NotFound(detail);
    }
    ServiceError::Failed(detail)
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn parse_systemd_is_active(stdout: &str) -> Option<bool> {
    match stdout.trim() {
        "active" | "activating" | "reloading" => Some(true),
        "inactive" | "failed" | "deactivating" => Some(false),
        _ => None,
    }
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn parse_systemd_is_enabled_disabled(stdout: &str) -> bool {
    matches!(stdout.trim(), "disabled" | "disabled-runtime")
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchctl_disabled(stdout: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&quoted) {
            if let Some(value) = rest.trim().strip_prefix("=>") {
                let value = value.trim();
                return value.eq_ignore_ascii_case("disabled")
                    || value.eq_ignore_ascii_case("true");
            }
        }
    }
    false
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_start(scope: InstalledScope) -> Result<(), ServiceError> {
    let args: Vec<&str> = match scope {
        InstalledScope::System => {
            if !Path::new("/run/systemd/system").is_dir() {
                return Err(ServiceError::Unsupported(String::from(
                    "systemd is not running",
                )));
            }
            vec!["--no-ask-password", "start", "latchet.service"]
        }
        InstalledScope::User => vec!["--user", "--no-ask-password", "start", "latchet.service"],
    };
    let result = super::tool::run_command_timeout("systemctl", &args, SERVICE_CMD_TIMEOUT)
        .map_err(ServiceError::Failed)?;
    if result.success {
        return Ok(());
    }
    Err(classify_command_failure(command_detail(&result)))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_is_active(scope: InstalledScope) -> Option<bool> {
    let args: &[&str] = match scope {
        InstalledScope::System => {
            if !Path::new("/run/systemd/system").is_dir() {
                return None;
            }
            &["is-active", "latchet.service"]
        }
        InstalledScope::User => &["--user", "is-active", "latchet.service"],
    };
    let result = super::tool::run_command_timeout("systemctl", args, SERVICE_PROBE_TIMEOUT).ok()?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    parse_systemd_is_active(&stdout)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_boot_disabled_enable_command(scope: InstalledScope) -> Option<String> {
    let args: &[&str] = match scope {
        InstalledScope::System => {
            if !Path::new("/run/systemd/system").is_dir() {
                return None;
            }
            &["is-enabled", "latchet.service"]
        }
        InstalledScope::User => &["--user", "is-enabled", "latchet.service"],
    };
    let result = super::tool::run_command_timeout("systemctl", args, SERVICE_PROBE_TIMEOUT).ok()?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    if !parse_systemd_is_enabled_disabled(&stdout) {
        return None;
    }
    Some(match scope {
        InstalledScope::System => String::from("sudo systemctl enable latchet"),
        InstalledScope::User => String::from("systemctl --user enable latchet"),
    })
}

#[cfg(target_os = "macos")]
struct MacosServiceTarget {
    domain: String,
    label: &'static str,
    target: String,
    plist: PathBuf,
}

#[cfg(target_os = "macos")]
fn macos_target(scope: InstalledScope) -> Result<MacosServiceTarget, ServiceError> {
    match scope {
        InstalledScope::System => Ok(MacosServiceTarget {
            domain: String::from("system"),
            label: "com.latchet.daemon",
            target: String::from("system/com.latchet.daemon"),
            plist: PathBuf::from("/Library/LaunchDaemons/com.latchet.daemon.plist"),
        }),
        InstalledScope::User => {
            let id_out = super::tool::run_command_timeout("id", &["-u"], SERVICE_PROBE_TIMEOUT)
                .map_err(ServiceError::Failed)?;
            if !id_out.success {
                return Err(ServiceError::Failed(String::from(
                    "could not determine user id",
                )));
            }
            let uid_text = String::from_utf8_lossy(&id_out.stdout).trim().to_owned();
            let uid: u32 = uid_text
                .parse()
                .map_err(|_| ServiceError::Failed(String::from("invalid user id")))?;
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| ServiceError::Failed(String::from("HOME is not set")))?;
            Ok(MacosServiceTarget {
                domain: format!("gui/{uid}"),
                label: "com.latchet.agent",
                target: format!("gui/{uid}/com.latchet.agent"),
                plist: PathBuf::from(home).join("Library/LaunchAgents/com.latchet.agent.plist"),
            })
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_start(scope: InstalledScope) -> Result<(), ServiceError> {
    let target = macos_target(scope)?;
    match super::tool::run_command_timeout(
        "launchctl",
        &["kickstart", &target.target],
        SERVICE_CMD_TIMEOUT,
    ) {
        Ok(result) if result.success => return Ok(()),
        Ok(result) => {
            let detail = command_detail(&result);
            if is_permission_denied_text(&detail) {
                return Err(ServiceError::PermissionDenied(detail));
            }
        }
        Err(_) => {}
    }
    let plist_str = target.plist.to_string_lossy();
    let result = super::tool::run_command_timeout(
        "launchctl",
        &["bootstrap", &target.domain, &plist_str],
        SERVICE_CMD_TIMEOUT,
    )
    .map_err(ServiceError::Failed)?;
    if result.success {
        return Ok(());
    }
    Err(classify_command_failure(command_detail(&result)))
}

#[cfg(target_os = "macos")]
fn macos_boot_disabled_enable_command(scope: InstalledScope) -> Option<String> {
    let target = macos_target(scope).ok()?;
    let result = super::tool::run_command_timeout(
        "launchctl",
        &["print-disabled", &target.domain],
        SERVICE_PROBE_TIMEOUT,
    )
    .ok()?;
    if !result.success {
        return None;
    }
    let stdout = String::from_utf8_lossy(&result.stdout);
    if !parse_launchctl_disabled(&stdout, target.label) {
        return None;
    }
    Some(match scope {
        InstalledScope::System => String::from("sudo launchctl enable system/com.latchet.daemon"),
        InstalledScope::User => String::from("launchctl enable gui/$(id -u)/com.latchet.agent"),
    })
}

#[cfg(windows)]
fn windows_start(scope: InstalledScope) -> Result<(), ServiceError> {
    match scope {
        InstalledScope::System => {
            let result = super::tool::run_command_timeout(
                "schtasks",
                &["/Run", "/TN", "\\Latchet"],
                SERVICE_CMD_TIMEOUT,
            )
            .map_err(ServiceError::Failed)?;
            if result.success {
                return Ok(());
            }
            Err(classify_command_failure(command_detail(&result)))
        }
        InstalledScope::User => Err(ServiceError::Unsupported(String::from(
            "no user service manager",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_command_failure_reports_real_cause_without_forcing_permission_denied() {
        assert_eq!(
            classify_command_failure(String::from("Interactive authentication required.")),
            ServiceError::PermissionDenied(String::from("Interactive authentication required."))
        );
        assert_eq!(
            classify_command_failure(String::from("ERROR: Access is denied.")),
            ServiceError::PermissionDenied(String::from("ERROR: Access is denied."))
        );
        assert_eq!(
            classify_command_failure(String::from("Unit latchet.service could not be found.")),
            ServiceError::NotFound(String::from("Unit latchet.service could not be found."))
        );
        assert_eq!(
            classify_command_failure(String::from(
                "Failed to start latchet.service: Unit latchet.service is masked."
            )),
            ServiceError::Failed(String::from(
                "Failed to start latchet.service: Unit latchet.service is masked."
            ))
        );
        assert_eq!(
            classify_command_failure(String::from("Job for latchet.service failed.")),
            ServiceError::Failed(String::from("Job for latchet.service failed."))
        );
    }

    #[test]
    fn parse_systemd_is_active_handles_standard_states() {
        assert_eq!(parse_systemd_is_active("active\n"), Some(true));
        assert_eq!(parse_systemd_is_active("activating\n"), Some(true));
        assert_eq!(parse_systemd_is_active("inactive\n"), Some(false));
        assert_eq!(parse_systemd_is_active("failed\n"), Some(false));
        assert_eq!(parse_systemd_is_active(""), None);
    }

    #[test]
    fn parse_systemd_is_enabled_detects_disabled_units() {
        assert!(parse_systemd_is_enabled_disabled("disabled\n"));
        assert!(parse_systemd_is_enabled_disabled("disabled-runtime\n"));
        assert!(!parse_systemd_is_enabled_disabled("enabled\n"));
        assert!(!parse_systemd_is_enabled_disabled("static\n"));
        assert!(!parse_systemd_is_enabled_disabled("masked\n"));
        assert!(!parse_systemd_is_enabled_disabled(""));
    }

    #[test]
    fn parse_launchctl_disabled_detects_disabled_labels() {
        let disabled = "disabled services = {\n\t\"com.latchet.daemon\" => disabled\n}\n";
        assert!(parse_launchctl_disabled(disabled, "com.latchet.daemon"));
        assert!(!parse_launchctl_disabled(disabled, "com.latchet.agent"));

        let legacy_true = "disabled services = {\n\t\"com.latchet.daemon\" => true\n}\n";
        assert!(parse_launchctl_disabled(legacy_true, "com.latchet.daemon"));

        let enabled = "disabled services = {\n\t\"com.latchet.daemon\" => enabled\n}\n";
        assert!(!parse_launchctl_disabled(enabled, "com.latchet.daemon"));
    }
}
