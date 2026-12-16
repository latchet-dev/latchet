//! Where a daemon keeps its state when the command line names no directory.
//!
//! `latchet up` uses the platform user state directory unless `--state-dir` or
//! `LATCHET_STATE_DIR` is set. Client commands check the user state directories
//! first and fall back to the system-wide service directory so an installed
//! service works without repeating `--state-dir`.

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

/// Returns standard state directories other than `selected` where a Latchet
/// daemon is currently running (or present but owned by another user, e.g. the
/// system service).
pub fn other_running_daemons(selected: &Path) -> Vec<PathBuf> {
    other_running_daemons_with(
        selected,
        default_state_dir(),
        user_installer_state_dir(),
        system_state_dir(),
        socket::probe,
    )
}

fn paths_match(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn other_running_daemons_with(
    selected: &Path,
    user_dir: Option<PathBuf>,
    user_installer_dir: Option<PathBuf>,
    system_dir: Option<PathBuf>,
    probe: impl Fn(&Path) -> DaemonProbe,
) -> Vec<PathBuf> {
    let mut others = Vec::new();
    for dir in [user_dir, user_installer_dir, system_dir]
        .into_iter()
        .flatten()
    {
        if paths_match(&dir, selected)
            || others.iter().any(|seen: &PathBuf| paths_match(seen, &dir))
        {
            continue;
        }
        match probe(&dir) {
            DaemonProbe::Running => others.push(dir),
            DaemonProbe::PermissionDenied | DaemonProbe::NotRunning => {}
        }
    }
    others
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
    fn other_running_daemons_reports_live_system_or_installer_daemon() {
        let user = PathBuf::from("/root/.local/state/latchet");
        let installer = PathBuf::from("/root/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let others = other_running_daemons_with(
            &user,
            Some(user.clone()),
            Some(installer),
            Some(system.clone()),
            |dir| {
                if dir == system {
                    DaemonProbe::Running
                } else {
                    DaemonProbe::NotRunning
                }
            },
        );
        assert_eq!(others, vec![system]);
    }

    #[test]
    fn other_running_daemons_ignores_permission_denied_dir() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let installer = PathBuf::from("/home/u/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        // On Unix a stopped 0700 root:root /var/lib/latchet returns EACCES to
        // non-root callers even when no daemon is running; never treat it as live.
        let others = other_running_daemons_with(
            &user,
            Some(user.clone()),
            Some(installer),
            Some(system.clone()),
            |dir| {
                if dir == system {
                    DaemonProbe::PermissionDenied
                } else {
                    DaemonProbe::NotRunning
                }
            },
        );
        assert!(others.is_empty());
    }
}
