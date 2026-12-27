//! Cross-platform control for installed Latchet background services.
//!
//! Wraps systemd on Linux, launchd on macOS, and Windows Task Scheduler so
//! `latchet up`, `latchet login`, and `latchet service` share one platform
//! boundary.

use std::fmt;
#[cfg(all(unix, not(target_os = "macos")))]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::time::Duration;

use super::state_dir::InstalledScope;

const SERVICE_CMD_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(target_os = "macos")]
const SERVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Failure returned when controlling an installed background service.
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

/// Service manager state reported for an installed background service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceManagerStatus {
    /// Name of the platform service manager (`systemd`, `launchd`, `schtasks`).
    pub manager: &'static str,
    /// Unit, label, or scheduled task name.
    pub unit: String,
    /// Whether the service manager reports the service as active/running.
    pub active: Option<bool>,
    /// Concise raw status from the service manager (for example `active`, `inactive`, `running`).
    pub detail: String,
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
        linux_run_action(scope, "start")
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

/// Stops the installed background service for `scope`.
pub fn stop(scope: InstalledScope) -> Result<(), ServiceError> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_run_action(scope, "stop")
    }
    #[cfg(target_os = "macos")]
    {
        macos_stop(scope)
    }
    #[cfg(windows)]
    {
        windows_stop(scope)
    }
}

/// Restarts the installed background service for `scope`.
pub fn restart(scope: InstalledScope) -> Result<(), ServiceError> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_run_action(scope, "restart")
    }
    #[cfg(target_os = "macos")]
    {
        macos_restart(scope)
    }
    #[cfg(windows)]
    {
        windows_restart(scope)
    }
}

/// Queries the platform service manager for the current state of `scope`.
pub fn status(scope: InstalledScope) -> Result<ServiceManagerStatus, ServiceError> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_status(scope)
    }
    #[cfg(target_os = "macos")]
    {
        macos_status(scope)
    }
    #[cfg(windows)]
    {
        windows_status(scope)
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
        "must be root",
        "requires elevation",
        "privilege",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_command_failure(scope: InstalledScope, elevated: bool, detail: String) -> ServiceError {
    if is_permission_denied_text(&detail) || (scope == InstalledScope::System && !elevated) {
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
fn parse_systemd_is_active(stdout: &str) -> (Option<bool>, String) {
    let state = stdout.trim();
    match state {
        "active" => (Some(true), String::from("active")),
        "inactive" | "failed" | "deactivating" | "activating" | "reloading" => {
            (Some(false), state.to_owned())
        }
        "" => (None, String::from("unknown")),
        other => (None, other.to_owned()),
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchctl_print_state(stdout: &str) -> (Option<bool>, String) {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("state =") {
            let state = rest.trim();
            if state.eq_ignore_ascii_case("running") {
                return (Some(true), String::from("running"));
            }
            if !state.is_empty() {
                return (Some(false), state.to_owned());
            }
        }
    }
    (Some(false), String::from("loaded"))
}

#[cfg(any(windows, test))]
fn parse_schtasks_status(stdout: &str) -> (Option<bool>, String) {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Status:") {
            let state = rest.trim();
            if state.eq_ignore_ascii_case("running") {
                return (Some(true), state.to_owned());
            }
            if !state.is_empty() {
                return (Some(false), state.to_owned());
            }
        }
    }
    (None, String::from("unknown"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_run_action(scope: InstalledScope, action: &str) -> Result<(), ServiceError> {
    let args: Vec<&str> = match scope {
        InstalledScope::System => {
            if !Path::new("/run/systemd/system").is_dir() {
                return Err(ServiceError::Unsupported(String::from(
                    "systemd is not running",
                )));
            }
            vec!["--no-ask-password", action, "latchet.service"]
        }
        InstalledScope::User => vec!["--user", "--no-ask-password", action, "latchet.service"],
    };
    let result = super::tool::run_command_timeout("systemctl", &args, SERVICE_CMD_TIMEOUT)
        .map_err(ServiceError::Failed)?;
    if result.success {
        return Ok(());
    }
    Err(classify_command_failure(
        scope,
        super::uninstall::is_elevated(),
        command_detail(&result),
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_status(scope: InstalledScope) -> Result<ServiceManagerStatus, ServiceError> {
    let args: &[&str] = match scope {
        InstalledScope::System => {
            if !Path::new("/run/systemd/system").is_dir() {
                return Err(ServiceError::Unsupported(String::from(
                    "systemd is not running",
                )));
            }
            &["is-active", "latchet.service"]
        }
        InstalledScope::User => &["--user", "is-active", "latchet.service"],
    };
    let result = super::tool::run_command_timeout("systemctl", args, SERVICE_CMD_TIMEOUT)
        .map_err(ServiceError::Failed)?;
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    if !result.success && stdout.trim().is_empty() {
        let detail = stderr.trim();
        if is_permission_denied_text(detail) {
            return Err(ServiceError::PermissionDenied(detail.to_owned()));
        }
        if !detail.is_empty() {
            return Err(ServiceError::Failed(detail.to_owned()));
        }
    }
    let (active, detail) = parse_systemd_is_active(&stdout);
    Ok(ServiceManagerStatus {
        manager: "systemd",
        unit: String::from("latchet.service"),
        active,
        detail,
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
    if super::tool::run_command_timeout(
        "launchctl",
        &["kickstart", &target.target],
        SERVICE_CMD_TIMEOUT,
    )
    .is_ok_and(|result| result.success)
    {
        return Ok(());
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
    Err(classify_command_failure(
        scope,
        super::uninstall::is_elevated(),
        command_detail(&result),
    ))
}

#[cfg(target_os = "macos")]
fn macos_stop(scope: InstalledScope) -> Result<(), ServiceError> {
    let target = macos_target(scope)?;
    let result = super::tool::run_command_timeout(
        "launchctl",
        &["bootout", &target.target],
        SERVICE_CMD_TIMEOUT,
    )
    .map_err(ServiceError::Failed)?;
    if result.success {
        // bootout returns before launchd finishes unloading the job; wait briefly.
        for _ in 0..20 {
            let still_loaded = super::tool::run_command_timeout(
                "launchctl",
                &["print", &target.target],
                SERVICE_PROBE_TIMEOUT,
            )
            .is_ok_and(|r| r.success);
            if !still_loaded {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        return Ok(());
    }
    let detail = command_detail(&result);
    let lower = detail.to_ascii_lowercase();
    if lower.contains("could not find service") || lower.contains("no such process") {
        return Ok(());
    }
    Err(classify_command_failure(
        scope,
        super::uninstall::is_elevated(),
        detail,
    ))
}

#[cfg(target_os = "macos")]
fn macos_restart(scope: InstalledScope) -> Result<(), ServiceError> {
    let target = macos_target(scope)?;
    if super::tool::run_command_timeout(
        "launchctl",
        &["kickstart", "-k", &target.target],
        SERVICE_CMD_TIMEOUT,
    )
    .is_ok_and(|result| result.success)
    {
        return Ok(());
    }
    macos_start(scope)
}

#[cfg(target_os = "macos")]
fn macos_status(scope: InstalledScope) -> Result<ServiceManagerStatus, ServiceError> {
    let target = macos_target(scope)?;
    let result = super::tool::run_command_timeout(
        "launchctl",
        &["print", &target.target],
        SERVICE_CMD_TIMEOUT,
    )
    .map_err(ServiceError::Failed)?;
    if result.success {
        let stdout = String::from_utf8_lossy(&result.stdout);
        let (active, detail) = parse_launchctl_print_state(&stdout);
        return Ok(ServiceManagerStatus {
            manager: "launchd",
            unit: String::from(target.label),
            active,
            detail,
        });
    }
    let detail = command_detail(&result);
    if is_permission_denied_text(&detail) {
        return Err(ServiceError::PermissionDenied(detail));
    }
    Ok(ServiceManagerStatus {
        manager: "launchd",
        unit: String::from(target.label),
        active: Some(false),
        detail: String::from("not loaded"),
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
            Err(classify_command_failure(
                scope,
                super::uninstall::is_elevated(),
                command_detail(&result),
            ))
        }
        InstalledScope::User => Err(ServiceError::Unsupported(String::from(
            "no user service manager",
        ))),
    }
}

#[cfg(windows)]
fn windows_stop(scope: InstalledScope) -> Result<(), ServiceError> {
    match scope {
        InstalledScope::System => {
            let result = super::tool::run_command_timeout(
                "schtasks",
                &["/End", "/TN", "\\Latchet"],
                SERVICE_CMD_TIMEOUT,
            )
            .map_err(ServiceError::Failed)?;
            if result.success {
                return Ok(());
            }
            let detail = command_detail(&result);
            let lower = detail.to_ascii_lowercase();
            if lower.contains("not currently running") || lower.contains("is not running") {
                return Ok(());
            }
            Err(classify_command_failure(
                scope,
                super::uninstall::is_elevated(),
                detail,
            ))
        }
        InstalledScope::User => Err(ServiceError::Unsupported(String::from(
            "no user service manager",
        ))),
    }
}

#[cfg(windows)]
fn windows_restart(scope: InstalledScope) -> Result<(), ServiceError> {
    windows_stop(scope)?;
    windows_start(scope)
}

#[cfg(windows)]
fn windows_status(scope: InstalledScope) -> Result<ServiceManagerStatus, ServiceError> {
    match scope {
        InstalledScope::System => {
            let result = super::tool::run_command_timeout(
                "schtasks",
                &["/Query", "/TN", "\\Latchet", "/FO", "LIST"],
                SERVICE_CMD_TIMEOUT,
            )
            .map_err(ServiceError::Failed)?;
            if !result.success {
                return Err(classify_command_failure(
                    scope,
                    super::uninstall::is_elevated(),
                    command_detail(&result),
                ));
            }
            let stdout = String::from_utf8_lossy(&result.stdout);
            let (active, detail) = parse_schtasks_status(&stdout);
            Ok(ServiceManagerStatus {
                manager: "schtasks",
                unit: String::from("\\Latchet"),
                active,
                detail,
            })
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
    fn classify_command_failure_detects_permission_denied_and_not_found() {
        assert_eq!(
            classify_command_failure(
                InstalledScope::System,
                true,
                String::from("Interactive authentication required."),
            ),
            ServiceError::PermissionDenied(String::from("Interactive authentication required."))
        );
        assert_eq!(
            classify_command_failure(
                InstalledScope::System,
                false,
                String::from("Failed to start latchet.service: exit status 1"),
            ),
            ServiceError::PermissionDenied(String::from(
                "Failed to start latchet.service: exit status 1"
            ))
        );
        assert_eq!(
            classify_command_failure(
                InstalledScope::User,
                false,
                String::from("Unit latchet.service could not be found."),
            ),
            ServiceError::NotFound(String::from("Unit latchet.service could not be found."))
        );
        assert_eq!(
            classify_command_failure(
                InstalledScope::User,
                false,
                String::from("Job for latchet.service failed."),
            ),
            ServiceError::Failed(String::from("Job for latchet.service failed."))
        );
    }

    #[test]
    fn parse_systemd_is_active_handles_standard_states() {
        assert_eq!(
            parse_systemd_is_active("active\n"),
            (Some(true), String::from("active"))
        );
        assert_eq!(
            parse_systemd_is_active("inactive\n"),
            (Some(false), String::from("inactive"))
        );
        assert_eq!(
            parse_systemd_is_active("failed\n"),
            (Some(false), String::from("failed"))
        );
        assert_eq!(parse_systemd_is_active(""), (None, String::from("unknown")));
    }

    #[test]
    fn parse_launchctl_print_state_extracts_running_and_loaded_states() {
        let running = "system/com.latchet.daemon = {\n\tactive count = 1\n\tstate = running\n}\n";
        assert_eq!(
            parse_launchctl_print_state(running),
            (Some(true), String::from("running"))
        );

        let waiting = "system/com.latchet.daemon = {\n\tstate = waiting\n}\n";
        assert_eq!(
            parse_launchctl_print_state(waiting),
            (Some(false), String::from("waiting"))
        );

        assert_eq!(
            parse_launchctl_print_state("system/com.latchet.daemon = {\n}\n"),
            (Some(false), String::from("loaded"))
        );
    }

    #[test]
    fn parse_schtasks_status_extracts_task_state() {
        let running = "Folder: \\\nTaskName: \\Latchet\nStatus: Running\n";
        assert_eq!(
            parse_schtasks_status(running),
            (Some(true), String::from("Running"))
        );

        let ready = "Folder: \\\nTaskName: \\Latchet\nStatus: Ready\n";
        assert_eq!(
            parse_schtasks_status(ready),
            (Some(false), String::from("Ready"))
        );

        assert_eq!(
            parse_schtasks_status("TaskName: \\Latchet\n"),
            (None, String::from("unknown"))
        );
    }
}
