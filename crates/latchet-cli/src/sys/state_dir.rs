//! Where a daemon keeps its state when the command line names no directory.
//!
//! `latchet up` uses the platform user state directory unless `--state-dir` or
//! `LATCHET_STATE_DIR` is set, and refuses to start a second daemon when a
//! system or per-user installation already exists. Client commands (`status`,
//! `login`, `down`, `logout`, and others) prefer a running daemon, then an
//! installed per-user or system service directory (even when its state
//! directory was deleted or has no identity yet), then saved state, before
//! falling back to the platform user state directory. Explicit `--state-dir`
//! or `LATCHET_STATE_DIR` always wins.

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
        let base = std::env::var_os("ProgramData")?;
        Some(PathBuf::from(base).join("Latchet").join("state"))
    }
}

/// Actionable hint when the caller lacks permission to reach the system daemon.
pub fn system_permission_hint() -> &'static str {
    #[cfg(unix)]
    {
        "Run with sudo or as the owner of the state directory. In a container, use the service account."
    }
    #[cfg(windows)]
    {
        "Only the account that installed Latchet and administrators can control Latchet on this computer. Sign in as that account, or run the command again in PowerShell opened as an administrator."
    }
}

/// Actionable hint when a command must write the state of the stopped
/// system daemon, which only administrators can.
pub fn system_admin_hint() -> &'static str {
    #[cfg(unix)]
    {
        "Run the command again with sudo."
    }
    #[cfg(windows)]
    {
        "Run the command again in PowerShell opened as an administrator."
    }
}

/// Actionable hint when the installed system daemon is stopped.
pub fn system_stopped_hint() -> String {
    #[cfg(windows)]
    {
        String::from("Check the Latchet task in Task Scheduler, then start it.")
    }
    #[cfg(unix)]
    {
        format!("Start it with: {}", system_start_command())
    }
}

/// How to run latchet with sudo here. On Red Hat Enterprise Linux and its
/// rebuilds sudo does not look in `/usr/local/bin`, where the installer puts it.
#[cfg(unix)]
pub fn sudo_latchet() -> &'static str {
    let short_path =
        Path::new("/etc/redhat-release").exists() && !Path::new("/etc/fedora-release").exists();
    if short_path && Path::new("/usr/local/bin/latchet").exists() {
        "sudo /usr/local/bin/latchet"
    } else {
        "sudo latchet"
    }
}

/// Actionable hint when the caller lacks permission to write node identity into
/// the system service state directory during `latchet login`.
pub fn system_login_permission_hint() -> String {
    #[cfg(unix)]
    {
        format!(
            "Run with sudo ({} login), or pass --state-dir DIRECTORY to sign in a separate node.",
            sudo_latchet()
        )
    }
    #[cfg(windows)]
    {
        String::from("Run from an administrator PowerShell, or pass --state-dir DIRECTORY to sign in a separate node.")
    }
}

/// Actionable hint when `latchet doctor --report <path>` cannot access the
/// system daemon socket. Suggests streaming the report to stdout under `sudo`
/// so the caller's own shell creates the file with the caller's ownership.
pub fn system_doctor_report_permission_hint(path: &Path) -> String {
    #[cfg(unix)]
    {
        format!(
            "Run: {} doctor --report - > {}",
            sudo_latchet(),
            shell_path(&path.display().to_string()),
        )
    }
    #[cfg(windows)]
    {
        let _ = path;
        String::from(system_permission_hint())
    }
}

#[cfg(unix)]
fn shell_path(path: &str) -> String {
    let plain = !path.is_empty()
        && path.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':' | '@' | ',')
        });
    if plain {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Command that starts the installed system daemon on this machine.
pub fn system_start_command() -> String {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let systemd = Path::new("/run/systemd/system").is_dir() && system_service_installed();
        let program = std::env::current_exe()
            .ok()
            .and_then(|path| path.to_str().map(str::to_owned))
            .unwrap_or_else(|| String::from(latchet_proto::naming::BINARY_NAME));
        linux_start_command(systemd, super::uninstall::is_elevated(), &program)
    }
    #[cfg(target_os = "macos")]
    {
        // `latchet down` leaves the job loaded, and bootstrapping it again fails.
        String::from("sudo launchctl kickstart system/com.latchet.daemon")
    }
    #[cfg(windows)]
    {
        String::from("Start-ScheduledTask -TaskName Latchet")
    }
}

/// Without a systemd service the installer runs the daemon in the background;
/// this repeats that, with the log opened by the same user as the daemon.
#[cfg(all(unix, not(target_os = "macos")))]
fn linux_start_command(systemd: bool, elevated: bool, program: &str) -> String {
    if systemd {
        return String::from("systemctl start latchet");
    }
    let run = format!(
        "nohup {program} up --state-dir /var/lib/latchet >>/var/lib/latchet/latchet.log 2>&1 &"
    );
    if elevated {
        run
    } else {
        format!("sudo sh -c '{run}'")
    }
}

/// The command that joins this machine with a join key: the installer for an
/// installed node, because `latchet up` refuses to run beside its service, and
/// `latchet up` for any other state directory.
pub fn join_key_command(scope: Option<InstalledScope>, state_dir: &Path) -> String {
    let base = latchet_proto::naming::download_base();
    #[cfg(unix)]
    {
        match scope {
            Some(InstalledScope::System) => format!("curl -fsSL {base} | LATCHET_JOIN=KEY sh"),
            Some(InstalledScope::User) => {
                format!("curl -fsSL {base} | LATCHET_JOIN=KEY sh -s -- --user")
            }
            None => format!(
                "LATCHET_JOIN=KEY latchet up --state-dir {}",
                state_dir.display()
            ),
        }
    }
    #[cfg(windows)]
    {
        let script = format!("& ([scriptblock]::Create((irm {base}/windows)))");
        match scope {
            Some(InstalledScope::System) => format!("$env:LATCHET_JOIN='KEY'; {script}"),
            Some(InstalledScope::User) => format!("$env:LATCHET_JOIN='KEY'; {script} -User"),
            None => format!(
                "$env:LATCHET_JOIN='KEY'; latchet up --state-dir \"{}\"",
                state_dir.display()
            ),
        }
    }
}

/// How a machine that is not logged in joins again, with an account or a key.
pub fn rejoin_hint(scope: Option<InstalledScope>, state_dir: &Path) -> String {
    let sign_in = match scope {
        #[cfg(unix)]
        Some(InstalledScope::System) => format!("{} login", sudo_latchet()),
        Some(_) => String::from("latchet login"),
        None => format!("latchet login --state-dir {}", state_dir.display()),
    };
    format!(
        "To sign in with your account at {}, run: {sign_in}. On a self-hosted network, get a join key from its administrator and run: {}",
        latchet_proto::naming::login_base(),
        join_key_command(scope, state_dir)
    )
}

/// The installation that owns `state_dir`. A system without a service manager
/// has no unit to look for, so the log its background daemon writes counts too.
pub fn install_scope(state_dir: &Path) -> Option<InstalledScope> {
    if let Some(scope) = installed_service_for(state_dir) {
        return Some(scope);
    }
    (system_state_dir().as_deref() == Some(state_dir) && state_dir.join("latchet.log").exists())
        .then_some(InstalledScope::System)
}

/// Why the control server ended this node's membership, kept after the daemon
/// has cleared the identity and exited so later commands can still say it.
pub(crate) const REMOVAL_FILE: &str = "removed.txt";

/// Saves why this node's membership ended.
pub fn record_removal(state_dir: &Path, reason: &str) {
    if let Err(error) =
        super::private_file::write_private(&state_dir.join(REMOVAL_FILE), reason.as_bytes())
    {
        tracing::warn!(%error, "could not save why this node was removed");
    }
}

/// The saved reason this node's membership ended, if it did.
pub fn removal_reason(state_dir: &Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(state_dir.join(REMOVAL_FILE)).ok()?;
    let mut text = String::new();
    file.take(512).read_to_string(&mut text).ok()?;
    let text = text.trim();
    (!text.is_empty() && !text.chars().any(char::is_control)).then(|| text.to_owned())
}

/// Forgets the saved reason once the machine joined again or logged out.
pub fn clear_removal(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join(REMOVAL_FILE));
}

/// Command that inspects the system service when the caller lacks permission
/// to reach its socket directly.
pub fn system_status_command() -> String {
    #[cfg(unix)]
    {
        format!("{} status", sudo_latchet())
    }
    #[cfg(windows)]
    {
        String::from("latchet status (from an administrator PowerShell)")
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
            return String::from("launchctl kickstart gui/$(id -u)/com.latchet.agent");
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
    /// System-wide service (`/var/lib/latchet` on Unix, `%ProgramData%\Latchet\state` on Windows).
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

/// True when a system-wide Latchet service (unit, installer drop-in, launchd
/// daemon plist, or Windows scheduled task) is installed on this machine.
pub fn system_service_installed() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        [
            "/etc/systemd/system/latchet.service",
            "/etc/systemd/system/latchet.service.d/installer.conf",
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

/// True when a per-user Latchet service (systemd user unit or launchd user
/// agent plist) is installed for the current user.
pub fn user_service_installed() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut paths = Vec::new();
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(config).join("systemd/user/latchet.service"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(home).join(".config/systemd/user/latchet.service"));
        }
        paths
            .iter()
            .any(|path| std::fs::symlink_metadata(path).is_ok())
    }
    #[cfg(target_os = "macos")]
    {
        let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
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

/// Returns which installed service owns `state_dir`, when a platform service
/// unit, installer drop-in, launchd plist, or scheduled task is present for it.
pub fn installed_service_for(state_dir: &Path) -> Option<InstalledScope> {
    installed_service_for_with(
        state_dir,
        system_state_dir().as_deref(),
        system_service_installed(),
        user_installer_state_dir().as_deref(),
        user_service_installed(),
    )
}

fn installed_service_for_with(
    state_dir: &Path,
    system_dir: Option<&Path>,
    system_service: bool,
    user_installer_dir: Option<&Path>,
    user_service: bool,
) -> Option<InstalledScope> {
    if system_service && system_dir == Some(state_dir) {
        return Some(InstalledScope::System);
    }
    if user_service && user_installer_dir == Some(state_dir) {
        return Some(InstalledScope::User);
    }
    None
}

/// Checks whether the current process can create or write files inside
/// `state_dir`, failing fast before interactive sign-in when permission is
/// missing.
pub fn check_state_dir_writable(state_dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(state_dir) {
        Ok(_) => {
            std::fs::read_dir(state_dir)?;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let probe = state_dir.join(format!(
                ".latchet-write-check-{}-{nanos}",
                std::process::id()
            ));
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)?;
            drop(file);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            latchet_core::sys::create_private_dir(state_dir)
        }
        Err(error) => Err(error),
    }
}

/// Attempts to start an installed system or per-user service non-interactively.
///
/// Returns `Ok(())` when the service manager accepted the start request, or
/// `Err(reason)` when the caller lacks privileges or no service manager is
/// available so the caller can show the manual start command instead.
pub fn try_start_installed_service(scope: InstalledScope) -> Result<(), String> {
    let timeout = std::time::Duration::from_secs(15);
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let args: &[&str] = match scope {
            InstalledScope::System => {
                if !Path::new("/run/systemd/system").is_dir() {
                    return Err(String::from("systemd is not running"));
                }
                &["--no-ask-password", "start", "latchet.service"]
            }
            InstalledScope::User => &["--user", "--no-ask-password", "start", "latchet.service"],
        };
        let result = super::tool::run_command_timeout("systemctl", args, timeout)?;
        if result.success {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        if detail.is_empty() {
            Err(result.status_text)
        } else {
            Err(detail)
        }
    }
    #[cfg(target_os = "macos")]
    {
        match scope {
            InstalledScope::System => {
                if super::tool::run_command_timeout(
                    "launchctl",
                    &["kickstart", "system/com.latchet.daemon"],
                    timeout,
                )
                .is_ok_and(|result| result.success)
                {
                    return Ok(());
                }
                let result = super::tool::run_command_timeout(
                    "launchctl",
                    &[
                        "bootstrap",
                        "system",
                        "/Library/LaunchDaemons/com.latchet.daemon.plist",
                    ],
                    timeout,
                )?;
                if result.success {
                    return Ok(());
                }
                let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
                if detail.is_empty() {
                    Err(result.status_text)
                } else {
                    Err(detail)
                }
            }
            InstalledScope::User => {
                let id_out = super::tool::run_command_timeout(
                    "id",
                    &["-u"],
                    std::time::Duration::from_secs(2),
                )?;
                if !id_out.success {
                    return Err(String::from("could not determine user id"));
                }
                let uid_text = String::from_utf8_lossy(&id_out.stdout).trim().to_owned();
                let uid: u32 = uid_text
                    .parse()
                    .map_err(|_| String::from("invalid user id"))?;
                let target = format!("gui/{uid}/com.latchet.agent");
                if super::tool::run_command_timeout("launchctl", &["kickstart", &target], timeout)
                    .is_ok_and(|result| result.success)
                {
                    return Ok(());
                }
                let home = std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| String::from("HOME is not set"))?;
                let plist =
                    PathBuf::from(home).join("Library/LaunchAgents/com.latchet.agent.plist");
                let plist_str = plist.to_string_lossy();
                let domain = format!("gui/{uid}");
                let result = super::tool::run_command_timeout(
                    "launchctl",
                    &["bootstrap", &domain, &plist_str],
                    timeout,
                )?;
                if result.success {
                    return Ok(());
                }
                let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
                if detail.is_empty() {
                    Err(result.status_text)
                } else {
                    Err(detail)
                }
            }
        }
    }
    #[cfg(windows)]
    {
        match scope {
            InstalledScope::System => {
                let result = super::tool::run_command_timeout(
                    "schtasks",
                    &["/Run", "/TN", "\\Latchet"],
                    timeout,
                )?;
                if result.success {
                    return Ok(());
                }
                let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
                if detail.is_empty() {
                    Err(result.status_text)
                } else {
                    Err(detail)
                }
            }
            InstalledScope::User => Err(String::from("no user service manager")),
        }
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
/// Otherwise:
/// 1. Running daemons win in order: default user directory, per-user installer
///    directory, then system service directory.
/// 2. Permission-denied daemons win next when allowed.
/// 3. Installed services (per-user unit/plist, then system unit/drop-in/plist/
///    scheduled task when allowed) win even if their state directory was
///    deleted or has no saved identity yet.
/// 4. Saved state (`state.json` or `node.key`) wins next.
/// 5. Otherwise, falls back to the platform user state directory.
pub fn resolve_client_state_dir(
    given: Option<&Path>,
    allow_permission_denied_fallback: bool,
) -> Option<PathBuf> {
    resolve_client_state_dir_with(
        given,
        default_state_dir(),
        user_installer_state_dir(),
        user_service_installed(),
        system_state_dir(),
        system_service_installed(),
        allow_permission_denied_fallback,
        socket::probe,
        has_saved_state,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_client_state_dir_with(
    given: Option<&Path>,
    user_dir: Option<PathBuf>,
    user_installer_dir: Option<PathBuf>,
    user_service: bool,
    system_dir: Option<PathBuf>,
    system_service: bool,
    allow_permission_denied_fallback: bool,
    probe: impl Fn(&Path) -> DaemonProbe,
    saved_state: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if let Some(path) = given {
        return Some(path.to_path_buf());
    }
    let mut candidates = Vec::with_capacity(3);
    for dir in [
        user_dir.clone(),
        user_installer_dir.clone(),
        system_dir.clone(),
    ]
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
    if user_service {
        if let Some(dir) = user_installer_dir {
            return Some(dir);
        }
    }
    if allow_permission_denied_fallback && system_service {
        if let Some(dir) = system_dir {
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
/// daemon is currently running. Directories that return `PermissionDenied`
/// (such as a stopped `0700` root-owned `/var/lib/latchet`) are ignored so
/// non-root callers are not falsely blocked or warned.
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
    /// A machine without systemd must never be told to run `systemctl`.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn the_start_command_without_systemd_runs_the_daemon_itself() {
        let program = "/usr/local/bin/latchet";
        assert_eq!(
            super::linux_start_command(true, false, program),
            "systemctl start latchet"
        );
        let as_root = super::linux_start_command(false, true, program);
        assert!(
            as_root.starts_with("nohup /usr/local/bin/latchet up "),
            "{as_root}"
        );
        assert!(!as_root.contains("systemctl") && !as_root.contains("sudo"));
        let as_user = super::linux_start_command(false, false, program);
        assert_eq!(as_user, format!("sudo sh -c '{as_root}'"));
    }

    #[test]
    fn a_removal_is_remembered_until_cleared() {
        let dir = std::env::temp_dir().join(format!("latchet-removal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        assert_eq!(super::removal_reason(&dir), None);
        super::record_removal(&dir, "This node's membership expired.");
        assert_eq!(
            super::removal_reason(&dir).as_deref(),
            Some("This node's membership expired.")
        );
        assert!(crate::sys::uninstall::is_known_state_file(
            super::REMOVAL_FILE
        ));
        super::clear_removal(&dir);
        assert_eq!(super::removal_reason(&dir), None);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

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
            false,
            Some(system.clone()),
            true,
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
            false,
            Some(system),
            true,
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
            true,
            Some(system.clone()),
            true,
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
            false,
            Some(system.clone()),
            true,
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
            false,
            Some(system.clone()),
            true,
            true,
            probe,
            |_| false,
        );
        assert_eq!(selected, Some(system.clone()));

        let skipped = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            None,
            false,
            Some(system.clone()),
            true,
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
            false,
            Some(system.clone()),
            false,
            true,
            |_| DaemonProbe::NotRunning,
            |dir| dir == system,
        );
        assert_eq!(resolved, Some(system));
    }

    #[test]
    fn installed_system_service_uses_system_state_dir_even_when_deleted() {
        let user = PathBuf::from("/root/.local/state/latchet");
        let installer = PathBuf::from("/root/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        // No running daemon, /var/lib/latchet deleted (no socket, no state.json),
        // even if stale files exist in the user state dir.
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            Some(installer),
            false,
            Some(system.clone()),
            true,
            true,
            |_| DaemonProbe::NotRunning,
            |dir| dir == user,
        );
        assert_eq!(resolved, Some(system.clone()));

        // Disabling system fallback (e.g. `doctor --join`) skips the system service.
        let skipped = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            None,
            false,
            Some(system),
            true,
            false,
            |_| DaemonProbe::NotRunning,
            |_| false,
        );
        assert_eq!(skipped, Some(user));
    }

    #[test]
    fn installed_user_service_uses_user_installer_state_dir_even_when_deleted() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let installer = PathBuf::from("/home/u/.latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user),
            Some(installer.clone()),
            true,
            Some(system),
            true,
            true,
            |_| DaemonProbe::NotRunning,
            |_| false,
        );
        assert_eq!(resolved, Some(installer));
    }

    #[test]
    fn installed_service_for_matches_exact_scope_state_dir() {
        let system = PathBuf::from("/var/lib/latchet");
        let user = PathBuf::from("/home/u/.latchet");
        let custom = PathBuf::from("/tmp/custom");

        assert_eq!(
            installed_service_for_with(&system, Some(&system), true, Some(&user), false),
            Some(InstalledScope::System)
        );
        assert_eq!(
            installed_service_for_with(&user, Some(&system), true, Some(&user), true),
            Some(InstalledScope::User)
        );
        assert_eq!(
            installed_service_for_with(&custom, Some(&system), true, Some(&user), true),
            None
        );
        assert_eq!(
            installed_service_for_with(&system, Some(&system), false, Some(&user), false),
            None
        );
    }

    #[test]
    fn empty_host_defaults_to_user_state_dir() {
        let user = PathBuf::from("/home/u/.local/state/latchet");
        let system = PathBuf::from("/var/lib/latchet");
        let resolved = resolve_client_state_dir_with(
            None,
            Some(user.clone()),
            Some(PathBuf::from("/home/u/.latchet")),
            false,
            Some(system),
            false,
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

    #[cfg(unix)]
    #[test]
    fn system_doctor_report_permission_hint_suggests_stdout_redirect() {
        let default_hint =
            system_doctor_report_permission_hint(Path::new("latchet-doctor-report.json"));
        assert_eq!(
            default_hint,
            format!(
                "Run: {} doctor --report - > latchet-doctor-report.json",
                sudo_latchet()
            )
        );
        let spaced = system_doctor_report_permission_hint(Path::new("/tmp/my report.json"));
        assert_eq!(
            spaced,
            format!(
                "Run: {} doctor --report - > '/tmp/my report.json'",
                sudo_latchet()
            )
        );
    }
}
