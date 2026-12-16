//! Where a daemon keeps its state when the command line names no directory.
//!
//! `latchet up` uses the platform user state directory unless `--state-dir` or
//! `LATCHET_STATE_DIR` is set, and refuses to start a second daemon when a
//! system or per-user installation already exists. Client commands check the
//! user state directories first and fall back to the system-wide service
//! directory so an installed service works without repeating `--state-dir`.

use std::path::{Path, PathBuf};

use crate::sys::socket::{self, DaemonProbe};

/// The default user state directory, when the platform defines one.
pub fn default_state_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(base).join(latchet_proto::naming::BINARY_NAME))
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME")?;
            Some(
                PathBuf::from(home)
                    .join("Library/Application Support")
                    .join(latchet_proto::naming::BINARY_NAME),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
                return Some(PathBuf::from(state).join(latchet_proto::naming::BINARY_NAME));
            }
            let home = std::env::var_os("HOME")?;
            Some(
                PathBuf::from(home)
                    .join(".local/state")
                    .join(latchet_proto::naming::BINARY_NAME),
            )
        }
    }
}

/// The state directory used by the per-user installer (`--user` / `-User`).
pub fn user_installer_state_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".latchet"))
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(base).join("Latchet").join("state"))
    }
}

/// The state directory used by the system-wide installer on this platform.
pub fn system_state_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        Some(PathBuf::from("/var/lib/latchet"))
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramFiles")?;
        Some(PathBuf::from(base).join("Latchet").join("state"))
    }
}

/// Actionable hint when the caller lacks permission to reach the system daemon.
pub fn system_permission_hint() -> &'static str {
    #[cfg(unix)]
    {
        "Run with sudo, run as the user that owns that directory (the service account, in a container), or start a user daemon with latchet up."
    }
    #[cfg(windows)]
    {
        "Run from an administrator PowerShell, or start a user daemon with latchet up."
    }
}

/// Actionable hint when the installed system daemon is stopped.
pub fn system_stopped_hint() -> &'static str {
    #[cfg(unix)]
    {
        "Check the service with systemctl status latchet (or launchctl print system/com.latchet.daemon on macOS), then restart it."
    }
    #[cfg(windows)]
    {
        "Check the Latchet task in Task Scheduler, then start it."
    }
}

/// Command that starts an installed system service on this platform.
pub fn system_start_command() -> &'static str {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "systemctl start latchet"
    }
    #[cfg(target_os = "macos")]
    {
        "sudo launchctl bootstrap system /Library/LaunchDaemons/com.latchet.daemon.plist"
    }
    #[cfg(windows)]
    {
        "Start-ScheduledTask -TaskName Latchet"
    }
}

/// Command that inspects the system service when the caller lacks permission
/// to reach its socket directly.
pub fn system_status_command() -> &'static str {
    #[cfg(unix)]
    {
        "sudo latchet status"
    }
    #[cfg(windows)]
    {
        "latchet status (from an administrator PowerShell)"
    }
}

/// Command that starts an installed per-user daemon on this platform.
pub fn user_start_command(service_installed: bool, state_dir: &Path) -> String {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if service_installed {
            return String::from("systemctl --user start latchet");
        }
        format!("latchet up --state-dir {}", state_dir.display())
    }
    #[cfg(target_os = "macos")]
    {
        if service_installed {
            return String::from(
                "launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.latchet.agent.plist",
            );
        }
        format!("latchet up --state-dir {}", state_dir.display())
    }
    #[cfg(windows)]
    {
        let _ = service_installed;
        format!("latchet up --state-dir \"{}\"", state_dir.display())
    }
}

/// Which installer-managed daemon was found on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledScope {
    /// System-wide service (`/var/lib/latchet` on Unix, `%ProgramFiles%\Latchet\state` on Windows).
    System,
    /// Per-user installation (`~/.latchet` on Unix, `%LOCALAPPDATA%\Latchet\state` on Windows).
    User,
}

/// Whether an installed daemon is answering on its local control endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledState {
    /// A live daemon answered on the control endpoint.
    Running,
    /// A socket or state directory exists, but this user cannot inspect it.
    PermissionDenied,
    /// An installation exists (service unit, socket, or registration), but no daemon answered.
    Stopped,
}

/// An existing system or per-user installation detected on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledDaemon {
    /// Whether this is the system service or the per-user installation.
    pub scope: InstalledScope,
    /// State directory owned by that installation.
    pub state_dir: PathBuf,
    /// Live state of the installed daemon.
    pub state: InstalledState,
    /// Whether `state.json` exists in `state_dir`. `None` when permission prevented checking.
    pub registered: Option<bool>,
    /// Whether a platform service unit or scheduled task is present.
    pub service_installed: bool,
}

/// Whether `dir` holds a node registration (`state.json`).
///
/// Returns `None` when the caller lacks permission to inspect `dir`.
pub fn registration_state(dir: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(dir.join(latchet_proto::naming::STATE_FILE)) {
        Ok(_) => Some(true),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(_) => Some(false),
    }
}

fn system_service_installed() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        [
            "/etc/systemd/system/latchet.service",
            "/usr/lib/systemd/system/latchet.service",
            "/lib/systemd/system/latchet.service",
        ]
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok())
    }
    #[cfg(target_os = "macos")]
    {
        std::fs::symlink_metadata("/Library/LaunchDaemons/com.latchet.daemon.plist").is_ok()
    }
    #[cfg(windows)]
    {
        let task_file = super::tun::system_directory().join("Tasks").join("Latchet");
        if std::fs::symlink_metadata(task_file).is_ok() {
            return true;
        }
        super::tool::run_command_timeout(
            "schtasks",
            &["/Query", "/TN", "\\Latchet"],
            std::time::Duration::from_secs(2),
        )
        .is_ok_and(|result| result.success)
    }
}

fn user_service_installed() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut paths = Vec::new();
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
            paths.push(PathBuf::from(config).join("systemd/user/latchet.service"));
        }
        if let Some(home) = std::env::var_os("HOME") {
            paths.push(PathBuf::from(home).join(".config/systemd/user/latchet.service"));
        }
        paths
            .iter()
            .any(|path| std::fs::symlink_metadata(path).is_ok())
    }
    #[cfg(target_os = "macos")]
    {
        let Some(home) = std::env::var_os("HOME") else {
            return false;
        };
        std::fs::symlink_metadata(
            PathBuf::from(home).join("Library/LaunchAgents/com.latchet.agent.plist"),
        )
        .is_ok()
    }
    #[cfg(windows)]
    {
        false
    }
}

/// Detects an existing system or per-user installation so `latchet up` without
/// `--state-dir` does not silently launch a second daemon beside it.
pub fn detect_installed_daemon() -> Option<InstalledDaemon> {
    detect_installed_daemon_with(
        system_state_dir(),
        system_service_installed(),
        user_installer_state_dir(),
        user_service_installed(),
        socket::probe,
        has_daemon_socket,
        registration_state,
    )
}

fn detect_installed_daemon_with(
    system_dir: Option<PathBuf>,
    system_service: bool,
    user_installer_dir: Option<PathBuf>,
    user_service: bool,
    probe: impl Fn(&Path) -> DaemonProbe,
    has_socket: impl Fn(&Path) -> bool,
    registration: impl Fn(&Path) -> Option<bool>,
) -> Option<InstalledDaemon> {
    let mut found = Vec::with_capacity(2);
    for (scope, maybe_dir, service_installed) in [
        (InstalledScope::System, system_dir, system_service),
        (InstalledScope::User, user_installer_dir, user_service),
    ] {
        let Some(dir) = maybe_dir else {
            continue;
        };
        let probed = probe(&dir);
        let socket_present = has_socket(&dir);
        let registered = registration(&dir);
        let installed = probed != DaemonProbe::NotRunning
            || socket_present
            || registered == Some(true)
            || service_installed;
        if !installed {
            continue;
        }
        let state = match probed {
            DaemonProbe::Running => InstalledState::Running,
            DaemonProbe::PermissionDenied => InstalledState::PermissionDenied,
            DaemonProbe::NotRunning => InstalledState::Stopped,
        };
        found.push(InstalledDaemon {
            scope,
            state_dir: dir,
            state,
            registered,
            service_installed,
        });
    }
    found
        .iter()
        .find(|entry| entry.state == InstalledState::Running)
        .or_else(|| {
            found
                .iter()
                .find(|entry| entry.state == InstalledState::PermissionDenied)
        })
        .or_else(|| found.first())
        .cloned()
}

/// Filename checked by [`has_daemon_socket`] inside a state directory.
pub fn daemon_marker_file() -> &'static str {
    #[cfg(unix)]
    {
        latchet_proto::naming::DAEMON_SOCKET_FILE
    }
    #[cfg(windows)]
    {
        latchet_proto::naming::STATE_FILE
    }
}

/// True when `dir` appears to hold an installed system daemon endpoint.
pub fn has_daemon_socket(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir.join(daemon_marker_file())) {
        Ok(_) => true,
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// True when `dir` holds a node registration, which is what makes the machine a
/// node. A node key alone is what a start that never joined leaves behind.
pub fn has_registration(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(latchet_proto::naming::STATE_FILE)).is_ok()
}

/// True when `dir` holds a saved node registration or identity key.
pub fn has_saved_state(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(latchet_proto::naming::STATE_FILE)).is_ok()
        || std::fs::symlink_metadata(dir.join(latchet_proto::naming::NODE_KEY_FILE)).is_ok()
}

/// Resolves the state directory for a client command.
///
/// Explicit `--state-dir` or `LATCHET_STATE_DIR` always wins without probing.
/// Otherwise, running daemons are preferred in order: default user directory,
/// per-user installer directory, then system service directory.
pub fn resolve_client_state_dir(
    given: Option<&Path>,
    allow_permission_denied_fallback: bool,
) -> Option<PathBuf> {
    resolve_client_state_dir_with(
        given,
        default_state_dir(),
        user_installer_state_dir(),
        system_state_dir(),
        allow_permission_denied_fallback,
        socket::probe,
        has_saved_state,
    )
}

fn resolve_client_state_dir_with(
    given: Option<&Path>,
    user_dir: Option<PathBuf>,
    user_installer_dir: Option<PathBuf>,
    system_dir: Option<PathBuf>,
    allow_permission_denied_fallback: bool,
    probe: impl Fn(&Path) -> DaemonProbe,
    saved_state: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if let Some(path) = given {
        return Some(path.to_path_buf());
    }
    let mut candidates = Vec::with_capacity(3);
    for dir in [user_dir.clone(), user_installer_dir, system_dir]
        .into_iter()
        .flatten()
    {
        if !candidates.contains(&dir) {
            candidates.push(dir);
        }
    }
    let mut first_denied = None;
    for dir in &candidates {
        match probe(dir) {
            DaemonProbe::Running => return Some(dir.clone()),
            DaemonProbe::PermissionDenied if first_denied.is_none() => {
                first_denied = Some(dir.clone());
            }
            DaemonProbe::PermissionDenied | DaemonProbe::NotRunning => {}
        }
    }
    if allow_permission_denied_fallback {
        if let Some(dir) = first_denied {
            return Some(dir);
        }
    }
    for dir in &candidates {
        if saved_state(dir) {
            return Some(dir.clone());
        }
    }
    user_dir.or_else(|| candidates.into_iter().next())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_state_dir_never_falls_back_to_system_daemon() {
        let explicit = PathBuf::from("/tmp/explicit-state");
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            Some(&explicit),
            Some(user),
            None,
            Some(system.clone()),
            true,
            |dir| {
                if dir == system {
                    DaemonProbe::Running
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |_| false,
        );
        assert_eq!(resolved, Some(explicit));
    }

    #[test]
    fn user_daemon_wins_over_system_daemon_when_both_run() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            Some(PathBuf::from("/home/u/.latchet")),
            Some(system),
            true,
            |_| DaemonProbe::Running,
            |_| false,
        );
        assert_eq!(resolved, Some(user));
    }

    #[test]
    fn user_installer_daemon_wins_over_denied_system_daemon() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let installer = PathBuf::from("/home/u/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user),
            Some(installer.clone()),
            Some(system.clone()),
            true,
            |dir| {
                if dir == installer {
                    DaemonProbe::Running
                } else if dir == system {
                    DaemonProbe::PermissionDenied
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |_| false,
        );
        assert_eq!(resolved, Some(installer));
    }

    #[test]
    fn system_daemon_is_auto_discovered_when_user_daemon_is_absent() {
        let user = PathBuf::from("/root/.local/state/latchet");
        let installer = PathBuf::from("/root/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user),
            Some(installer),
            Some(system.clone()),
            true,
            |dir| {
                if dir == system {
                    DaemonProbe::Running
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |_| false,
        );
        assert_eq!(resolved, Some(system));
    }

    #[test]
    fn permission_denied_system_daemon_is_selected_when_allowed() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let probe = |dir: &Path| {
            if dir == system {
                DaemonProbe::PermissionDenied
            } else {
                DaemonProbe::NotRunning
            }
        };
        let selected = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            None,
            Some(system.clone()),
            true,
            probe,
            |_| false,
        );
        assert_eq!(selected, Some(system.clone()));

        let skipped = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            None,
            Some(system.clone()),
            false,
            probe,
            |_| false,
        );
        assert_eq!(skipped, Some(user));
    }

    #[test]
    fn stopped_system_daemon_with_saved_state_is_discovered_for_logout_or_doctor() {
        let user = PathBuf::from("/root/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user),
            None,
            Some(system.clone()),
            true,
            |_| DaemonProbe::NotRunning,
            |dir| dir == system,
        );
        assert_eq!(resolved, Some(system));
    }

    #[test]
    fn empty_host_defaults_to_user_state_dir() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            Some(PathBuf::from("/home/u/.latchet")),
            Some(system),
            true,
            |_| DaemonProbe::NotRunning,
            |_| false,
        );
        assert_eq!(resolved, Some(user));
    }

    #[test]
    fn detect_installed_daemon_reports_running_system_service() {
        let system = PathBuf::from("/var/lib/latchet");
        let found = detect_installed_daemon_with(
            Some(system.clone()),
            true,
            Some(PathBuf::from("/root/.latchet")),
            false,
            |dir| {
                if dir == system {
                    DaemonProbe::Running
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |dir| dir == system,
            |dir| Some(dir == system),
        );
        assert_eq!(
            found,
            Some(InstalledDaemon {
                scope: InstalledScope::System,
                state_dir: system,
                state: InstalledState::Running,
                registered: Some(true),
                service_installed: true,
            })
        );
    }

    #[test]
    fn detect_installed_daemon_reports_stopped_system_install_from_unit_socket_or_state() {
        let system = PathBuf::from("/var/lib/latchet");
        let from_unit = detect_installed_daemon_with(
            Some(system.clone()),
            true,
            None,
            false,
            |_| DaemonProbe::NotRunning,
            |_| false,
            |_| Some(false),
        );
        assert_eq!(
            from_unit,
            Some(InstalledDaemon {
                scope: InstalledScope::System,
                state_dir: system.clone(),
                state: InstalledState::Stopped,
                registered: Some(false),
                service_installed: true,
            })
        );

        let from_socket = detect_installed_daemon_with(
            Some(system.clone()),
            false,
            None,
            false,
            |_| DaemonProbe::NotRunning,
            |dir| dir == system,
            |_| Some(false),
        );
        assert_eq!(
            from_socket.map(|d| (d.scope, d.state, d.registered)),
            Some((InstalledScope::System, InstalledState::Stopped, Some(false)))
        );

        let from_registration = detect_installed_daemon_with(
            Some(system.clone()),
            false,
            None,
            false,
            |_| DaemonProbe::NotRunning,
            |_| false,
            |dir| Some(dir == system),
        );
        assert_eq!(
            from_registration.map(|d| (d.scope, d.state, d.registered)),
            Some((InstalledScope::System, InstalledState::Stopped, Some(true)))
        );
    }

    #[test]
    fn detect_installed_daemon_handles_permission_denied_and_user_install() {
        let system = PathBuf::from("/var/lib/latchet");
        let user = PathBuf::from("/home/u/.latchet");

        let denied = detect_installed_daemon_with(
            Some(system.clone()),
            true,
            Some(user.clone()),
            false,
            |dir| {
                if dir == system {
                    DaemonProbe::PermissionDenied
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |dir| dir == system,
            |dir| if dir == system { None } else { Some(false) },
        );
        assert_eq!(
            denied,
            Some(InstalledDaemon {
                scope: InstalledScope::System,
                state_dir: system.clone(),
                state: InstalledState::PermissionDenied,
                registered: None,
                service_installed: true,
            })
        );

        // Running user install takes precedence over a stopped system install.
        let user_running = detect_installed_daemon_with(
            Some(system.clone()),
            true,
            Some(user.clone()),
            true,
            |dir| {
                if dir == user {
                    DaemonProbe::Running
                } else {
                    DaemonProbe::NotRunning
                }
            },
            |dir| dir == user,
            |dir| Some(dir == user),
        );
        assert_eq!(
            user_running,
            Some(InstalledDaemon {
                scope: InstalledScope::User,
                state_dir: user.clone(),
                state: InstalledState::Running,
                registered: Some(true),
                service_installed: true,
            })
        );

        // Clean host returns None.
        let clean = detect_installed_daemon_with(
            Some(system),
            false,
            Some(user),
            false,
            |_| DaemonProbe::NotRunning,
            |_| false,
            |_| Some(false),
        );
        assert_eq!(clean, None);
    }
}
