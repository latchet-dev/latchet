//! Platform adapters for `latchet uninstall`.
//!
//! All operating-system paths, privilege checks, service managers, file
//! ownership and symlink/reparse-point guards, process discovery, and
//! Windows self-deletion live here so `crate::uninstall` stays free of
//! platform conditionals.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use serde::Serialize;

/// Whether Latchet is installed system-wide or for the current user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallScope {
    /// Installed for the whole machine (`/usr/local/bin`, `/var/lib/latchet`,
    /// or `%ProgramFiles%\Latchet`).
    System,
    /// Installed for the current user (`~/.local/bin`, `~/.latchet`, or
    /// `%LOCALAPPDATA%\Latchet`).
    User,
}

impl InstallScope {
    /// Human-readable label for prompts and summaries.
    pub fn label(self) -> &'static str {
        match self {
            InstallScope::System => "system-wide",
            InstallScope::User => "per-user",
        }
    }
}

/// One path that exists at an install location but was left untouched for safety.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedItem {
    /// Path that was left alone.
    pub path: String,
    /// Why it was not removed.
    pub reason: String,
}

/// Result of checking whether a path is a Latchet-installed artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    /// Nothing exists at the path.
    Absent,
    /// Verified as a Latchet artifact owned by the expected account.
    Ours,
    /// Something exists there, but safety checks refused to touch it.
    Skipped(String),
}

/// On-disk layout for one installation scope on the current platform.
#[derive(Debug, Clone)]
pub struct InstallLayout {
    /// Scope this layout represents.
    pub scope: InstallScope,
    /// User home directory (Unix user scope) or Windows install root.
    pub base_root: Option<PathBuf>,
    /// Parent directory holding Latchet files on Windows (`...\Latchet`).
    pub install_dir: Option<PathBuf>,
    /// Path to the installed `latchet` executable.
    pub binary: PathBuf,
    /// Path to the service definition (systemd unit, launchd plist, or
    /// Windows `daemon.ps1`).
    pub service_file: Option<PathBuf>,
    /// Systemd drop-in directory (Linux system installs).
    pub service_dropin_dir: Option<PathBuf>,
    /// Systemd `*.wants` symlink path (Linux installs).
    pub service_wants_link: Option<PathBuf>,
    /// Default state directory for this scope.
    pub default_state_dir: PathBuf,
    /// System configuration directory (`/etc/latchet` on Unix system scope),
    /// removed only on `--purge`.
    pub config_dir: Option<PathBuf>,
    /// System daemon log file (`/var/log/latchet.log` on macOS system scope),
    /// removed only on `--purge`.
    pub log_file: Option<PathBuf>,
    /// Extra files written by the Windows installer next to `latchet.exe`.
    pub companion_files: Vec<PathBuf>,
    /// Scheduled task name on Windows system installs.
    pub scheduled_task: Option<String>,
    /// Human-readable description of the service mechanism, if any.
    pub service_kind: Option<&'static str>,
    /// Expected numeric owner UID on Unix (0 for system, current euid for user).
    pub expected_uid: Option<u32>,
}

/// Timeout for service manager and process commands.
const CMD_TIMEOUT: Duration = Duration::from_secs(30);
/// Short timeout for read-only inspection commands.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Exact header comment written by `scripts/get.sh` into `installer.conf`.
#[cfg(target_os = "linux")]
const INSTALLER_DROPIN_MARK: &str = "# Written by the Latchet install script";
/// Where the installer puts the binary the macOS system service runs. Homebrew
/// gives `/usr/local/bin` to a user account on Intel Macs, and root must not
/// run a file that account can replace.
#[cfg(target_os = "macos")]
const SYSTEM_DAEMON_FOLDER: &str = "/Library/Latchet";

/// LaunchDaemon label written by `packaging/launchd/com.latchet.daemon.plist`.
#[cfg(target_os = "macos")]
const SYSTEM_LAUNCHD_LABEL: &str = "com.latchet.daemon";
/// LaunchAgent label written by `scripts/get.sh --user`.
#[cfg(target_os = "macos")]
const USER_LAUNCHD_LABEL: &str = "com.latchet.agent";

/// Known files written by Latchet inside its state directory.
const KNOWN_STATE_FILES: &[&str] = &[
    naming::STATE_FILE,
    naming::NODE_KEY_FILE,
    naming::NODE_CONFIG_FILE,
    naming::LOCAL_NAMES_FILE,
    naming::PUBLISHED_FILE,
    naming::PROXY_FILE,
    naming::SERVER_KEY_NEXT_FILE,
    latchet_core::lock::LOCK_STATE_FILE,
    "cross-org-state.json",
    naming::NETWORKS_FILE,
    naming::CLAIMS_FILE,
    naming::FORMER_FILE,
    crate::sys::resolver::OPENRESOLV_RECORD,
    naming::DAEMON_SOCKET_FILE,
    "system-proxy.json",
    crate::tun::RULE_RECORD_FILE,
    "resolver-settings",
    "latchet.log",
    "daemon.log",
    "daemon.log.1",
    "join.env",
    "join.env.new",
    crate::sys::socket::OPERATOR_SID_FILE,
    crate::sys::state_dir::REMOVAL_FILE,
];

/// Returns true when the current process has root (Unix) or Administrator
/// (Windows) privileges.
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        current_uid() == Some(0)
    }
    #[cfg(windows)]
    {
        let script = "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 } else { exit 1 }";
        crate::sys::tool::run_command_timeout(
            &crate::sys::tun::powershell(),
            &["-NoProfile", "-NonInteractive", "-Command", script],
            PROBE_TIMEOUT,
        )
        .map(|res| res.success)
        .unwrap_or(false)
    }
}

/// Effective numeric user ID on Unix, or `None` on Windows.
pub fn current_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            if let Some(uid) = parse_proc_status_euid(&status) {
                return Some(uid);
            }
        }
        run_id_u()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        run_id_u()
    }
    #[cfg(windows)]
    {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_euid(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().nth(1)?.parse::<u32>().ok()
}

#[cfg(unix)]
fn run_id_u() -> Option<u32> {
    let out = crate::sys::tool::run_command_timeout("id", &["-u"], PROBE_TIMEOUT).ok()?;
    if !out.success {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .ok()
}

/// Actionable privilege message and hint when system uninstall runs unprivileged.
pub fn elevation_required_error(purge: bool) -> ErrorObject {
    let purge_flag = if purge { " --purge" } else { "" };
    #[cfg(unix)]
    {
        ErrorObject::new(
            ErrorCode::PermissionDenied,
            "Uninstalling the system-wide Latchet installation requires root privileges.",
        )
        .with_hint(format!(
            "Run the command again with sudo (for example, {} uninstall{purge_flag}), or pass --user to uninstall a per-user installation.",
            crate::sys::state_dir::sudo_latchet()
        ))
    }
    #[cfg(windows)]
    {
        ErrorObject::new(
            ErrorCode::PermissionDenied,
            "Uninstalling the system-wide Latchet installation requires administrator privileges.",
        )
        .with_hint(format!(
            "Open PowerShell as Administrator and run latchet uninstall{purge_flag} again, or pass --user to uninstall a per-user installation."
        ))
    }
}

/// True on Unix when running as root against a per-user layout whose `HOME`
/// belongs to a non-root user (for example, `sudo latchet uninstall --user`
/// or `sudo` preserving the caller's `HOME`).
pub fn is_root_with_foreign_home(layout: &InstallLayout) -> bool {
    #[cfg(unix)]
    {
        if layout.scope != InstallScope::User {
            return false;
        }
        let Some(effective_uid) = current_uid() else {
            return false;
        };
        if effective_uid != 0 {
            return false;
        }
        let home_uid = layout.base_root.as_deref().and_then(path_owner_uid);
        let sudo_uid = std::env::var("SUDO_UID").ok();
        is_foreign_home_for_uid(home_uid, sudo_uid.as_deref(), effective_uid)
    }
    #[cfg(not(unix))]
    {
        let _ = layout;
        false
    }
}

#[cfg(unix)]
fn path_owner_uid(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    // Follow a symlink on HOME only to inspect the target directory's owner;
    // symlink_metadata first so we still get an owner on broken links.
    std::fs::metadata(path)
        .or_else(|_| std::fs::symlink_metadata(path))
        .ok()
        .map(|meta| meta.uid())
}

#[cfg(any(unix, test))]
fn is_foreign_home_for_uid(
    home_uid: Option<u32>,
    sudo_uid: Option<&str>,
    effective_uid: u32,
) -> bool {
    if effective_uid != 0 {
        return false;
    }
    match home_uid {
        Some(uid) => uid != 0,
        None => sudo_uid.is_some_and(|s| !s.is_empty() && s != "0"),
    }
}

/// Verifies that the current process privileges match the target scope.
///
/// Refuses unprivileged system uninstalls (without escalating) and refuses
/// running a per-user uninstall as root when `HOME` belongs to another user.
pub fn check_scope_privilege(layout: &InstallLayout, purge: bool) -> Result<(), ErrorObject> {
    if layout.scope == InstallScope::System && !is_elevated() {
        return Err(elevation_required_error(purge));
    }
    if is_root_with_foreign_home(layout) {
        let purge_flag = if purge { " --purge" } else { "" };
        let home_display = layout
            .base_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| String::from("HOME"));
        return Err(ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!(
                "Refusing to uninstall the per-user Latchet installation under {home_display} while running as root because HOME belongs to another user."
            ),
        )
        .with_hint(format!(
            "Run latchet uninstall --user{purge_flag} without sudo, or pass --system to uninstall the system-wide installation."
        )));
    }
    Ok(())
}

/// Builds the real installation layout for `scope` on the current platform.
pub fn layout_for(scope: InstallScope) -> Result<InstallLayout, ErrorObject> {
    #[cfg(unix)]
    {
        let uid = current_uid();
        match scope {
            InstallScope::System => {
                #[cfg(target_os = "macos")]
                {
                    Ok(InstallLayout {
                        scope,
                        base_root: Some(PathBuf::from("/")),
                        install_dir: None,
                        binary: PathBuf::from("/usr/local/bin/latchet"),
                        service_file: Some(PathBuf::from(
                            "/Library/LaunchDaemons/com.latchet.daemon.plist",
                        )),
                        service_dropin_dir: None,
                        service_wants_link: None,
                        default_state_dir: PathBuf::from("/var/lib/latchet"),
                        config_dir: Some(PathBuf::from("/etc/latchet")),
                        log_file: Some(PathBuf::from("/var/log/latchet.log")),
                        companion_files: Vec::new(),
                        scheduled_task: None,
                        service_kind: Some("launchd daemon"),
                        expected_uid: Some(0),
                    })
                }
                #[cfg(not(target_os = "macos"))]
                {
                    Ok(InstallLayout {
                        scope,
                        base_root: Some(PathBuf::from("/")),
                        install_dir: None,
                        binary: PathBuf::from("/usr/local/bin/latchet"),
                        service_file: Some(PathBuf::from("/etc/systemd/system/latchet.service")),
                        service_dropin_dir: Some(PathBuf::from(
                            "/etc/systemd/system/latchet.service.d",
                        )),
                        service_wants_link: Some(PathBuf::from(
                            "/etc/systemd/system/multi-user.target.wants/latchet.service",
                        )),
                        default_state_dir: PathBuf::from("/var/lib/latchet"),
                        config_dir: Some(PathBuf::from("/etc/latchet")),
                        log_file: None,
                        companion_files: Vec::new(),
                        scheduled_task: None,
                        service_kind: Some("systemd service"),
                        expected_uid: Some(0),
                    })
                }
            }
            InstallScope::User => {
                let home = validated_unix_home()?;
                #[cfg(target_os = "macos")]
                {
                    Ok(InstallLayout {
                        scope,
                        base_root: Some(home.clone()),
                        install_dir: None,
                        binary: home.join(".local/bin/latchet"),
                        service_file: Some(
                            home.join("Library/LaunchAgents/com.latchet.agent.plist"),
                        ),
                        service_dropin_dir: None,
                        service_wants_link: None,
                        default_state_dir: home.join(".latchet"),
                        config_dir: None,
                        log_file: None,
                        companion_files: Vec::new(),
                        scheduled_task: None,
                        service_kind: Some("LaunchAgent"),
                        expected_uid: uid,
                    })
                }
                #[cfg(not(target_os = "macos"))]
                {
                    Ok(InstallLayout {
                        scope,
                        base_root: Some(home.clone()),
                        install_dir: None,
                        binary: home.join(".local/bin/latchet"),
                        service_file: Some(home.join(".config/systemd/user/latchet.service")),
                        service_dropin_dir: None,
                        service_wants_link: Some(
                            home.join(".config/systemd/user/default.target.wants/latchet.service"),
                        ),
                        default_state_dir: home.join(".latchet"),
                        config_dir: None,
                        log_file: None,
                        companion_files: Vec::new(),
                        scheduled_task: None,
                        service_kind: Some("systemd user service"),
                        expected_uid: uid,
                    })
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let root = match scope {
            InstallScope::System => std::env::var_os("ProgramFiles").ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    "ProgramFiles is not set, so the system-wide install folder could not be located.",
                )
                .with_hint("Run from a normal Windows shell or pass --state-dir explicitly.")
            })?,
            InstallScope::User => std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    "LOCALAPPDATA is not set, so the per-user install folder could not be located.",
                )
                .with_hint("Run from a normal Windows shell or pass --state-dir explicitly.")
            })?,
        };
        let raw_root_path = PathBuf::from(root);
        let raw_root_str = raw_root_path.to_string_lossy();
        let Some(clean_root) = sanitize_windows_root_str(&raw_root_str) else {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "The installation root {} is not a valid local directory.",
                    raw_root_path.display()
                ),
            )
            .with_hint("Check ProgramFiles / LOCALAPPDATA and try again."));
        };
        let root_path = PathBuf::from(clean_root);
        let install_dir = root_path.join("Latchet");
        let binary = install_dir.join("latchet.exe");
        // The program goes to Program Files, its state to the shared data folder.
        let default_state_dir = match scope {
            InstallScope::System => crate::sys::state_dir::system_state_dir().ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    "ProgramData is not set, so the system-wide state folder could not be located.",
                )
                .with_hint("Run from a normal Windows shell or pass --state-dir explicitly.")
            })?,
            InstallScope::User => install_dir.join("state"),
        };
        match scope {
            InstallScope::System => Ok(InstallLayout {
                scope,
                base_root: Some(root_path),
                install_dir: Some(install_dir.clone()),
                binary,
                service_file: Some(install_dir.join("daemon.ps1")),
                service_dropin_dir: None,
                service_wants_link: None,
                default_state_dir,
                config_dir: None,
                log_file: None,
                companion_files: vec![
                    // The program an update replaced while it ran.
                    install_dir.join("latchet.exe.old"),
                    install_dir.join("wintun.dll"),
                    install_dir.join("join.env"),
                    install_dir.join("first-start"),
                    install_dir.join("daemon.log"),
                    install_dir.join("daemon.log.1"),
                ],
                scheduled_task: Some(String::from("Latchet")),
                service_kind: Some("Windows scheduled task"),
                expected_uid: None,
            }),
            InstallScope::User => Ok(InstallLayout {
                scope,
                base_root: Some(root_path),
                install_dir: Some(install_dir.clone()),
                binary,
                service_file: None,
                service_dropin_dir: None,
                service_wants_link: None,
                default_state_dir,
                config_dir: None,
                log_file: None,
                companion_files: vec![
                    // The program an update replaced while it ran.
                    install_dir.join("latchet.exe.old"),
                    install_dir.join("daemon.log"),
                    install_dir.join("daemon.log.1"),
                ],
                scheduled_task: None,
                service_kind: None,
                expected_uid: None,
            }),
        }
    }
}

#[cfg(unix)]
fn validated_unix_home() -> Result<PathBuf, ErrorObject> {
    let raw = std::env::var_os("HOME").ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "HOME is not set, so the per-user Latchet installation cannot be located.",
        )
        .with_hint("Set HOME to your home directory and run latchet uninstall --user again.")
    })?;
    let text = raw.to_string_lossy();
    if text.is_empty() || text == "/" || text.contains('\n') || text.contains('\r') {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "HOME is not set to a usable directory.",
        )
        .with_hint("Set HOME to your home directory and run latchet uninstall --user again."));
    }
    let path = PathBuf::from(&raw);
    if !path.is_absolute() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("HOME ({}) must be an absolute path.", path.display()),
        )
        .with_hint("Set HOME to an absolute directory path and try again."));
    }
    Ok(path)
}

#[cfg(any(windows, test))]
fn sanitize_windows_root_str(text: &str) -> Option<&str> {
    if text.is_empty() || text.contains('\0') || text.contains('\r') || text.contains('\n') {
        return None;
    }
    // Accept local verbatim drive paths (`\\?\C:\...`) returned by Windows
    // canonicalize while still rejecting UNC network shares (`\\server\share`
    // and `\\?\UNC\...`).
    let candidate = text.strip_prefix(r"\\?\").unwrap_or(text);
    if candidate.starts_with(r"\\") {
        return None;
    }
    let bytes = candidate.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        Some(candidate)
    } else {
        None
    }
}

/// True when `path` exists (including as a dangling symbolic link).
pub fn path_exists_no_follow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// True when `path` is a symbolic link or Windows reparse point.
pub fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    is_meta_symlink_or_reparse(&meta)
}

fn is_meta_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True when `a` and `b` refer to the same file on disk.
pub fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => normalize_for_compare(&ca) == normalize_for_compare(&cb),
        _ => normalize_for_compare(a) == normalize_for_compare(b),
    }
}

/// Normalizes a path string for equality checks (collapses duplicate
/// separators and `.` segments; case-insensitive backslashes on Windows).
pub fn normalize_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        normalize_windows_path_str(&raw)
    }
    #[cfg(not(windows))]
    {
        normalize_unix_path_str(&raw)
    }
}

/// Normalizes a Unix path string by collapsing repeated `/` and skipping `.`
/// components.
#[cfg(any(not(windows), test))]
pub(crate) fn normalize_unix_path_str(raw: &str) -> String {
    let absolute = raw.starts_with('/');
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if absolute {
        if parts.is_empty() {
            String::from("/")
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        String::from(".")
    } else {
        parts.join("/")
    }
}

/// Normalizes a Windows path string: strips `\\?\`, unifies `/` to `\`,
/// collapses repeated separators, drops `.` segments, and lowercases ASCII.
#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_path_str(raw: &str) -> String {
    let unified = raw.replace('/', "\\");
    let stripped = if let Some(rest) = unified
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| unified.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else if let Some(rest) = unified.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        unified
    };
    let lower = stripped.to_ascii_lowercase();
    let bytes = lower.as_bytes();

    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = &lower[..2];
        let rest = &lower[2..];
        let rooted = rest.starts_with('\\');
        let parts: Vec<&str> = rest
            .split('\\')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if rooted {
            if parts.is_empty() {
                format!("{drive}\\")
            } else {
                format!("{drive}\\{}", parts.join("\\"))
            }
        } else if parts.is_empty() {
            drive.to_owned()
        } else {
            format!("{drive}{}", parts.join("\\"))
        }
    } else if let Some(unc_rest) = lower.strip_prefix(r"\\") {
        let parts: Vec<&str> = unc_rest
            .split('\\')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        format!(r"\\{}", parts.join("\\"))
    } else if lower.starts_with('\\') {
        let parts: Vec<&str> = lower
            .split('\\')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.is_empty() {
            String::from("\\")
        } else {
            format!("\\{}", parts.join("\\"))
        }
    } else {
        let parts: Vec<&str> = lower
            .split('\\')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.is_empty() {
            String::from(".")
        } else {
            parts.join("\\")
        }
    }
}

/// True when `ancestor` equals `descendant` or is a parent directory of
/// `descendant` along component boundaries separated by `sep`.
pub(crate) fn is_normalized_ancestor(ancestor: &str, descendant: &str, sep: char) -> bool {
    if ancestor.is_empty() || descendant.is_empty() {
        return false;
    }
    if ancestor == descendant {
        return true;
    }
    if ancestor.ends_with(sep) {
        descendant.starts_with(ancestor)
    } else {
        descendant.starts_with(ancestor)
            && descendant.as_bytes().get(ancestor.len()) == Some(&(sep as u8))
    }
}

/// Counts normal directory components after stripping any root/drive/UNC prefix
/// from an already-normalized Windows path.
#[cfg(any(windows, test))]
fn windows_normal_depth(norm: &str) -> usize {
    let bytes = norm.as_bytes();
    let tail = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        norm[2..].trim_start_matches('\\')
    } else if let Some(unc) = norm.strip_prefix(r"\\") {
        // UNC \\server\share\sub -> drop server & share
        let mut iter = unc.split('\\').filter(|s| !s.is_empty());
        let _server = iter.next();
        let _share = iter.next();
        return iter.count();
    } else {
        norm.trim_start_matches('\\')
    };
    if tail.is_empty() || tail == "." {
        0
    } else {
        tail.split('\\').filter(|s| !s.is_empty()).count()
    }
}

/// Pure Windows forbidden `--state-dir` check, usable on all platforms in tests.
#[cfg(any(windows, test))]
pub(crate) fn is_forbidden_windows_state_dir(
    raw: &str,
    env_dirs: &[&str],
    install_roots: &[&str],
    user_profile: Option<&str>,
) -> bool {
    if raw.is_empty() {
        return true;
    }
    // Reject any parent traversal segment regardless of separator style.
    if raw.split(['\\', '/']).any(|seg| seg == "..") {
        return true;
    }
    let norm = normalize_windows_path_str(raw);
    // Reject drive roots (C:\) and all top-level directories (C:\Users, C:\Windows,
    // C:\Program Files, C:\Temp, etc.), mirroring the Unix depth <= 1 guard.
    if windows_normal_depth(&norm) <= 1 {
        return true;
    }

    const FORBIDDEN_SUFFIXES: &[&str] = &[
        r"\windows\system32",
        r"\windows\syswow64",
        r"\program files\common files",
        r"\program files (x86)\common files",
        r"\users\public",
        r"\users\default",
    ];
    let tail_after_drive = if norm.len() >= 2
        && norm.as_bytes()[0].is_ascii_alphabetic()
        && norm.as_bytes()[1] == b':'
    {
        &norm[2..]
    } else {
        norm.as_str()
    };
    if FORBIDDEN_SUFFIXES.contains(&tail_after_drive) {
        return true;
    }

    for env_val in env_dirs {
        let env_norm = normalize_windows_path_str(env_val);
        if is_normalized_ancestor(&norm, &env_norm, '\\') {
            return true;
        }
    }

    if let Some(profile) = user_profile {
        let profile_norm = normalize_windows_path_str(profile);
        if is_normalized_ancestor(&norm, &profile_norm, '\\') {
            return true;
        }
        for sub in [
            r"appdata",
            r"appdata\local",
            r"appdata\roaming",
            r"desktop",
            r"documents",
            r"downloads",
            r".ssh",
            r".config",
        ] {
            let sub_norm = format!("{profile_norm}\\{sub}");
            if norm == sub_norm {
                return true;
            }
        }
    }

    // Reject the top-level Latchet install folders themselves (state lives in ...\Latchet\state).
    for root in install_roots {
        let latchet_norm = normalize_windows_path_str(&format!("{root}\\Latchet"));
        if norm == latchet_norm {
            return true;
        }
    }

    false
}

/// Standard state directories Latchet uses on this platform.
pub fn standard_state_dirs() -> Vec<PathBuf> {
    [
        crate::sys::state_dir::default_state_dir(),
        crate::sys::state_dir::user_installer_state_dir(),
        crate::sys::state_dir::system_state_dir(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// True when `path` is a known system or user root directory that must never
/// be accepted as a Latchet `--state-dir` for uninstall/purge.
pub fn is_forbidden_state_dir(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let raw = path.to_string_lossy();
        if raw.is_empty() || raw.split('/').any(|seg| seg == "..") {
            return true;
        }
        let norm = normalize_unix_path_str(&raw);
        let normal_count = norm
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .count();
        // Reject root and every top-level Unix directory (/etc, /var, /home, /Users, /tmp, ...).
        if normal_count <= 1 {
            return true;
        }
        const FORBIDDEN_EXACT: &[&str] = &[
            "/var/lib",
            "/var/tmp",
            "/var/log",
            "/var/run",
            "/usr/local",
            "/usr/local/bin",
            "/usr/bin",
            "/usr/lib",
            "/private/tmp",
            "/private/var",
            "/private/var/lib",
            "/private/etc",
            "/etc/systemd",
            "/etc/systemd/system",
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/Library/Application Support",
        ];
        if FORBIDDEN_EXACT.iter().any(|entry| norm == *entry) {
            return true;
        }
        if let Some(home) = std::env::var_os("HOME") {
            let home_norm = normalize_unix_path_str(&home.to_string_lossy());
            // Reject HOME itself and any ancestor of HOME (e.g. /Users or /home).
            if is_normalized_ancestor(&norm, &home_norm, '/') {
                return true;
            }
            for sub in [
                ".config",
                ".config/systemd",
                ".config/systemd/user",
                ".local",
                ".local/bin",
                ".local/state",
                ".ssh",
                "Desktop",
                "Documents",
                "Downloads",
                "Library",
                "Library/Application Support",
                "Library/LaunchAgents",
            ] {
                let sub_norm = normalize_unix_path_str(&format!("{home_norm}/{sub}"));
                if norm == sub_norm {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let env_vars = [
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
        ];
        let env_vals: Vec<String> = env_vars
            .iter()
            .filter_map(std::env::var_os)
            .map(|v| v.to_string_lossy().into_owned())
            .collect();
        let env_refs: Vec<&str> = env_vals.iter().map(String::as_str).collect();
        let install_vals: Vec<String> = ["ProgramFiles", "LOCALAPPDATA", "ProgramData"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|v| v.to_string_lossy().into_owned())
            .collect();
        let install_refs: Vec<&str> = install_vals.iter().map(String::as_str).collect();
        let user_profile =
            std::env::var_os("USERPROFILE").map(|v| v.to_string_lossy().into_owned());
        is_forbidden_windows_state_dir(&raw, &env_refs, &install_refs, user_profile.as_deref())
    }
}

/// Checks whether `name` is a file Latchet itself writes in a state directory.
pub fn is_known_state_file(name: &str) -> bool {
    if KNOWN_STATE_FILES.contains(&name) {
        return true;
    }
    // Atomic temporary files created next to known state files (e.g. `system-proxy.json.tmp.1234.0`).
    for known in KNOWN_STATE_FILES {
        if let Some(rest) = name
            .strip_prefix(known)
            .and_then(|s| s.strip_prefix(".tmp"))
        {
            if rest.is_empty()
                || (rest.starts_with('.')
                    && rest[1..].chars().all(|c| c.is_ascii_digit() || c == '.'))
            {
                return true;
            }
        }
    }
    false
}

/// Checks whether a directory contains at least one known Latchet state marker.
pub fn has_latchet_state_marker(dir: &Path) -> bool {
    for name in KNOWN_STATE_FILES {
        if path_exists_no_follow(&dir.join(name)) {
            return true;
        }
    }
    false
}

/// Checks whether the directory is empty.
pub fn is_dir_empty(dir: &Path) -> io::Result<bool> {
    Ok(std::fs::read_dir(dir)?.next().is_none())
}

/// Checks ownership on Unix; always passes on Windows (where reparse-point and
/// Windows ACLs guard system directories).
fn owner_matches(meta: &std::fs::Metadata, expected_uid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match expected_uid {
            Some(uid) => meta.uid() == uid,
            None => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, expected_uid);
        true
    }
}

/// True when `path` exists, is not a symlink or reparse point, and matches
/// `expected_uid` on Unix.
pub fn path_is_owned_non_symlink(path: &Path, expected_uid: Option<u32>) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !is_meta_symlink_or_reparse(&meta) && owner_matches(&meta, expected_uid)
}

/// Verifies that `state_dir` is a real directory (not a symlink/reparse point)
/// owned by `expected_uid` on Unix before reading or modifying files inside it.
pub fn verify_state_dir(state_dir: &Path, expected_uid: Option<u32>) -> VerifyStatus {
    let meta = match std::fs::symlink_metadata(state_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return VerifyStatus::Absent,
        Err(err) => {
            return VerifyStatus::Skipped(format!("could not inspect state directory ({err})"));
        }
    };
    if is_meta_symlink_or_reparse(&meta) {
        return VerifyStatus::Skipped(String::from("symbolic link is not followed"));
    }
    if !meta.is_dir() {
        return VerifyStatus::Skipped(String::from("not a directory"));
    }
    if !owner_matches(&meta, expected_uid) || !system_parent_is_trusted(state_dir) {
        return VerifyStatus::Skipped(String::from("owned by another user"));
    }
    VerifyStatus::Ours
}

/// Any account can create `%ProgramData%\Latchet` before the installer does.
/// The installer locks the folder it creates, so its owner tells the two apart.
fn system_parent_is_trusted(state_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let Some(system) = crate::sys::state_dir::system_state_dir() else {
            return true;
        };
        if normalize_for_compare(state_dir) != normalize_for_compare(&system) {
            return true;
        }
        state_dir.parent().is_some_and(|parent| {
            !is_symlink_or_reparse(parent)
                && latchet_core::sys::owned_by_administrators(parent).unwrap_or(false)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = state_dir;
        true
    }
}

/// Verifies that `state_dir` and `state_dir/file_name` are both real (not
/// symlinks/reparse points) and owned by `expected_uid` on Unix.
pub fn verify_state_file(
    state_dir: &Path,
    file_name: &str,
    expected_uid: Option<u32>,
) -> VerifyStatus {
    match verify_state_dir(state_dir, expected_uid) {
        VerifyStatus::Absent => return VerifyStatus::Absent,
        VerifyStatus::Skipped(reason) => return VerifyStatus::Skipped(reason),
        VerifyStatus::Ours => {}
    }
    let path = state_dir.join(file_name);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return VerifyStatus::Absent,
        Err(err) => {
            return VerifyStatus::Skipped(format!("could not inspect file ({err})"));
        }
    };
    if is_meta_symlink_or_reparse(&meta) {
        return VerifyStatus::Skipped(String::from("symbolic link is not followed"));
    }
    if !meta.is_file() {
        return VerifyStatus::Skipped(String::from("not a regular file"));
    }
    if !owner_matches(&meta, expected_uid) {
        return VerifyStatus::Skipped(String::from("owned by another user"));
    }
    VerifyStatus::Ours
}

/// Verifies every directory component from `base` down to `target_dir` is a
/// real directory (not a symlink/reparse point) and, when `check_owner` is
/// true on Unix, owned by `expected_uid`.
fn verify_dir_chain(
    base: &Path,
    target_dir: &Path,
    expected_uid: Option<u32>,
    check_owner: bool,
) -> Result<(), String> {
    let rel = target_dir
        .strip_prefix(base)
        .map_err(|_| String::from("path is outside the expected install root"))?;
    let mut cur = base.to_path_buf();
    check_one_dir(&cur, expected_uid, check_owner)?;
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                check_one_dir(&cur, expected_uid, check_owner)?;
            }
            Component::CurDir => {}
            _ => return Err(String::from("path contains unsafe directory traversal")),
        }
    }
    Ok(())
}

fn check_one_dir(dir: &Path, expected_uid: Option<u32>, check_owner: bool) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|err| format!("parent directory cannot be inspected ({err})"))?;
    if is_meta_symlink_or_reparse(&meta) {
        return Err(format!(
            "parent directory {} is a symbolic link and was not followed",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if check_owner && !owner_matches(&meta, expected_uid) {
        return Err(format!(
            "parent directory {} is owned by another user",
            dir.display()
        ));
    }
    Ok(())
}

/// Checks whether a regular file looks like a compiled Latchet binary without
/// executing it.
///
/// Requires a valid platform executable header (ELF, Mach-O, or PE) and both
/// stable Latchet environment variable strings embedded in the CLI binary.
pub fn is_latchet_binary_file(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut header = [0u8; 64];
    let Ok(n) = file.read(&mut header) else {
        return false;
    };
    if !has_executable_magic(&header[..n], &mut file) {
        return false;
    }
    file_contains_markers(path, &[b"LATCHET_STATE_DIR", b"LATCHET_JOIN"])
}

fn has_executable_magic(header: &[u8], file: &mut File) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = file;
        header.len() >= 4 && &header[..4] == b"\x7fELF"
    }
    #[cfg(target_os = "macos")]
    {
        let _ = file;
        if header.len() < 4 {
            return false;
        }
        matches!(
            &header[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
    }
    #[cfg(windows)]
    {
        is_pe_header(header, file)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = file;
        header.len() >= 4 && &header[..4] == b"\x7fELF"
    }
}

#[cfg(any(windows, test))]
fn is_pe_header(header: &[u8], file: &mut File) -> bool {
    use std::io::Seek;
    if header.len() < 64 || header[0] != 0x4D || header[1] != 0x5A {
        return false;
    }
    let pe_offset = u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as u64;
    if pe_offset < 64 {
        return false;
    }
    if file.seek(io::SeekFrom::Start(pe_offset)).is_err() {
        return false;
    }
    let mut sig = [0u8; 4];
    file.read_exact(&mut sig).is_ok() && sig == [0x50, 0x45, 0x00, 0x00]
}

fn file_contains_markers(path: &Path, markers: &[&[u8]]) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let max_len = markers.iter().map(|m| m.len()).max().unwrap_or(0);
    if max_len == 0 {
        return true;
    }
    let mut found = vec![false; markers.len()];
    let mut buf = vec![0u8; 64 * 1024 + max_len];
    let mut carry = 0usize;
    loop {
        let Ok(read) = file.read(&mut buf[carry..]) else {
            return false;
        };
        if read == 0 {
            break;
        }
        let window_len = carry + read;
        let window = &buf[..window_len];
        for (i, marker) in markers.iter().enumerate() {
            if !found[i] && contains_subslice(window, marker) {
                found[i] = true;
            }
        }
        if found.iter().all(|&f| f) {
            return true;
        }
        let keep = (max_len - 1).min(window_len);
        buf.copy_within(window_len - keep..window_len, 0);
        carry = keep;
    }
    found.iter().all(|&f| f)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Verifies whether `layout.binary` is a Latchet binary safe to remove.
pub fn check_binary(layout: &InstallLayout) -> VerifyStatus {
    let meta = match std::fs::symlink_metadata(&layout.binary) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return VerifyStatus::Absent,
        Err(err) => {
            return VerifyStatus::Skipped(format!("could not inspect binary ({err})"));
        }
    };
    if is_meta_symlink_or_reparse(&meta) {
        return VerifyStatus::Skipped(String::from("symbolic link is not followed"));
    }
    if !meta.is_file() {
        return VerifyStatus::Skipped(String::from("not a regular file"));
    }
    if let (Some(base), Some(parent)) = (&layout.base_root, layout.binary.parent()) {
        // On macOS, /usr/local/bin is often owned by an admin user (Homebrew),
        // so enforce strict parent ownership for user installs and check
        // non-symlink directory chain for system installs while still requiring
        // root ownership on the system binary itself.
        let check_parent_owner = layout.scope == InstallScope::User;
        if let Err(reason) = verify_dir_chain(base, parent, layout.expected_uid, check_parent_owner)
        {
            return VerifyStatus::Skipped(reason);
        }
    }
    if !owner_matches(&meta, layout.expected_uid) {
        return VerifyStatus::Skipped(String::from("owned by another user"));
    }
    let matches_self = std::env::current_exe()
        .map(|exe| same_file(&layout.binary, &exe))
        .unwrap_or(false);
    if matches_self || is_latchet_binary_file(&layout.binary) {
        VerifyStatus::Ours
    } else {
        VerifyStatus::Skipped(String::from("not a Latchet binary"))
    }
}

/// Verifies whether the service definition (unit / plist / Windows launcher
/// and task) belongs to Latchet.
pub fn check_service(layout: &InstallLayout) -> VerifyStatus {
    let file_status = match &layout.service_file {
        None => VerifyStatus::Absent,
        Some(path) => verify_service_file(layout, path),
    };
    #[cfg(windows)]
    {
        let task_status = if layout.scheduled_task.is_some() {
            check_windows_scheduled_task(layout)
        } else {
            VerifyStatus::Absent
        };
        combine_windows_service_status(file_status, task_status)
    }
    #[cfg(not(windows))]
    file_status
}

/// Combines verification statuses of `daemon.ps1` and the `\Latchet` scheduled
/// task on Windows so a tampered `daemon.ps1` never hides a legitimate task.
#[cfg(any(windows, test))]
pub(crate) fn combine_windows_service_status(
    file_status: VerifyStatus,
    task_status: VerifyStatus,
) -> VerifyStatus {
    match (file_status, task_status) {
        (VerifyStatus::Ours, _) | (_, VerifyStatus::Ours) => VerifyStatus::Ours,
        (VerifyStatus::Skipped(reason), _) | (_, VerifyStatus::Skipped(reason)) => {
            VerifyStatus::Skipped(reason)
        }
        (VerifyStatus::Absent, VerifyStatus::Absent) => VerifyStatus::Absent,
    }
}

/// Returns service-level items that will be left untouched in confirmation
/// previews (distinguishing `daemon.ps1` from `\Latchet` on Windows).
pub fn service_skipped_items(layout: &InstallLayout) -> Vec<SkippedItem> {
    let mut items = Vec::new();
    if let Some(path) = &layout.service_file {
        if let VerifyStatus::Skipped(reason) = verify_service_file(layout, path) {
            items.push(SkippedItem {
                path: path.display().to_string(),
                reason,
            });
        }
    }
    #[cfg(windows)]
    if let Some(task_name) = &layout.scheduled_task {
        if let VerifyStatus::Skipped(reason) = check_windows_scheduled_task(layout) {
            items.push(SkippedItem {
                path: format!("Scheduled Task \\{task_name}"),
                reason,
            });
        }
    }
    items
}

/// Human-readable target label for the service removal bullet in the
/// confirmation plan when `check_service(layout) == VerifyStatus::Ours`.
pub fn service_plan_target(layout: &InstallLayout) -> Option<String> {
    if let Some(path) = &layout.service_file {
        if verify_service_file(layout, path) == VerifyStatus::Ours {
            return Some(path.display().to_string());
        }
    }
    #[cfg(windows)]
    if let Some(task_name) = &layout.scheduled_task {
        if check_windows_scheduled_task(layout) == VerifyStatus::Ours {
            return Some(format!("Scheduled Task \\{task_name}"));
        }
    }
    None
}

fn verify_service_file(layout: &InstallLayout, path: &Path) -> VerifyStatus {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return VerifyStatus::Absent,
        Err(err) => {
            return VerifyStatus::Skipped(format!("could not inspect service file ({err})"));
        }
    };
    if is_meta_symlink_or_reparse(&meta) {
        return VerifyStatus::Skipped(String::from("symbolic link is not followed"));
    }
    if !meta.is_file() {
        return VerifyStatus::Skipped(String::from("not a regular file"));
    }
    if let (Some(base), Some(parent)) = (&layout.base_root, path.parent()) {
        if let Err(reason) = verify_dir_chain(base, parent, layout.expected_uid, true) {
            return VerifyStatus::Skipped(reason);
        }
    }
    if !owner_matches(&meta, layout.expected_uid) {
        return VerifyStatus::Skipped(String::from("owned by another user"));
    }
    let Ok(content) = std::fs::read_to_string(path) else {
        return VerifyStatus::Skipped(String::from("could not read service file"));
    };
    if service_content_matches(layout.scope, &content) {
        VerifyStatus::Ours
    } else {
        VerifyStatus::Skipped(String::from("not created by the Latchet installer"))
    }
}

/// Pure content matcher for service files across platforms.
pub fn service_content_matches(scope: InstallScope, content: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        let label = match scope {
            InstallScope::System => SYSTEM_LAUNCHD_LABEL,
            InstallScope::User => USER_LAUNCHD_LABEL,
        };
        content.contains(&format!("<string>{label}</string>"))
            && content.contains("latchet")
            && content.contains("up --state-dir")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        match scope {
            InstallScope::System => {
                content.contains("[Service]")
                    && content.contains("Description=Latchet")
                    && content.lines().any(|line| {
                        let t = line.trim();
                        t.starts_with("ExecStart=") && t.contains("latchet") && t.contains(" up ")
                    })
            }
            InstallScope::User => {
                content
                    .lines()
                    .any(|l| l.trim() == "Description=Latchet node")
                    && content.lines().any(|line| {
                        let t = line.trim();
                        t.starts_with("ExecStart=")
                            && t.contains("latchet")
                            && t.contains("up --state-dir")
                    })
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = scope;
        content.contains("latchet.exe")
            && (content.contains("Stop-LatchetDaemonsOf") || content.contains("LATCHET_JOIN"))
    }
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_task_probe_script(task_name: &str) -> String {
    let task_lit = crate::sys::nrpt::quote(task_name);
    format!(
        "$t = Get-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -ErrorAction SilentlyContinue; \
         if (-not $t) {{ exit 3 }}; \
         $acts = @($t.Actions | ForEach-Object {{ ($_.Execute + ' ' + $_.Arguments) }}) -join \"`n\"; \
         if ($acts -match 'Latchet(\\\\|/)(daemon\\.ps1|latchet\\.exe)') {{ exit 0 }} else {{ exit 2 }}"
    )
}

#[cfg(any(windows, test))]
pub(crate) fn classify_windows_task_probe(success: bool, exit_code: Option<i32>) -> VerifyStatus {
    if success {
        VerifyStatus::Ours
    } else if exit_code == Some(3) {
        VerifyStatus::Absent
    } else if exit_code == Some(2) {
        VerifyStatus::Skipped(String::from("scheduled task does not point to Latchet"))
    } else {
        VerifyStatus::Skipped(String::from("could not verify scheduled task"))
    }
}

/// Checks if a Windows scheduled task `\Latchet` exists and points to Latchet.
#[cfg(windows)]
fn check_windows_scheduled_task(layout: &InstallLayout) -> VerifyStatus {
    let Some(task_name) = &layout.scheduled_task else {
        return VerifyStatus::Absent;
    };
    let script = build_windows_task_probe_script(task_name);
    match crate::sys::tool::run_command_timeout(
        &crate::sys::tun::powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        PROBE_TIMEOUT,
    ) {
        Ok(res) => classify_windows_task_probe(res.success, res.exit_code),
        Err(_) => VerifyStatus::Absent,
    }
}

/// Stops, disables, and removes the verified Latchet service and companion
/// launcher files. Returns true if a service or autostart entry was removed.
pub fn remove_service(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg(windows)]
    {
        remove_windows_service(layout, removed, skipped, warnings)
    }
    #[cfg(not(windows))]
    {
        let status = check_service(layout);
        match status {
            VerifyStatus::Absent => {
                #[cfg(target_os = "linux")]
                {
                    return remove_systemd_dropins(layout, removed, skipped, warnings);
                }
                #[cfg(target_os = "macos")]
                {
                    // launchd keeps a loaded job, and the copy it ran stays,
                    // after somebody deleted the service file.
                    return remove_macos_launchd_service(layout, removed, skipped, warnings);
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let _ = (removed, skipped, warnings);
                    return false;
                }
            }
            VerifyStatus::Skipped(reason) => {
                if let Some(path) = &layout.service_file {
                    skipped.push(SkippedItem {
                        path: path.display().to_string(),
                        reason,
                    });
                }
                return false;
            }
            VerifyStatus::Ours => {}
        }

        #[cfg(target_os = "linux")]
        {
            remove_linux_systemd_service(layout, removed, skipped, warnings)
        }
        #[cfg(target_os = "macos")]
        {
            remove_macos_launchd_service(layout, removed, skipped, warnings)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (layout, removed, skipped, warnings);
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn remove_linux_systemd_service(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut changed = false;
    let has_systemctl = crate::sys::tool::find("systemctl").is_some();
    let systemd_active = match layout.scope {
        InstallScope::System => has_systemctl && Path::new("/run/systemd/system").is_dir(),
        InstallScope::User => {
            has_systemctl
                && crate::sys::tool::run_command_timeout(
                    "systemctl",
                    &["--user", "show-environment"],
                    PROBE_TIMEOUT,
                )
                .map(|r| r.success)
                .unwrap_or(false)
        }
    };

    if systemd_active {
        let args: &[&str] = match layout.scope {
            InstallScope::System => &["disable", "--now", "latchet.service"],
            InstallScope::User => &["--user", "disable", "--now", "latchet.service"],
        };
        if let Err(err) = crate::sys::tool::run_command_timeout("systemctl", args, CMD_TIMEOUT) {
            warnings.push(format!(
                "Could not stop latchet.service via systemctl: {err}."
            ));
        }
    }

    if let Some(wants_link) = &layout.service_wants_link {
        if remove_verified_wants_symlink(layout, wants_link, skipped) {
            removed.push(wants_link.display().to_string());
            changed = true;
        }
    }

    if remove_systemd_dropins(layout, removed, skipped, warnings) {
        changed = true;
    }

    if let Some(unit) = &layout.service_file {
        // Re-verify right before removing.
        if verify_service_file(layout, unit) == VerifyStatus::Ours {
            match std::fs::remove_file(unit) {
                Ok(()) => {
                    removed.push(unit.display().to_string());
                    changed = true;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => warnings.push(format!("Could not remove {}: {err}.", unit.display())),
            }
        }
    }

    if systemd_active {
        let reload_args: &[&str] = match layout.scope {
            InstallScope::System => &["daemon-reload"],
            InstallScope::User => &["--user", "daemon-reload"],
        };
        let _ = crate::sys::tool::run_command_timeout("systemctl", reload_args, CMD_TIMEOUT);
    }

    changed
}

#[cfg(target_os = "linux")]
fn remove_verified_wants_symlink(
    layout: &InstallLayout,
    wants_link: &Path,
    skipped: &mut Vec<SkippedItem>,
) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(wants_link) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        skipped.push(SkippedItem {
            path: wants_link.display().to_string(),
            reason: String::from("expected a systemd wants symlink"),
        });
        return false;
    }
    if let (Some(base), Some(parent)) = (&layout.base_root, wants_link.parent()) {
        if let Err(reason) = verify_dir_chain(base, parent, layout.expected_uid, true) {
            skipped.push(SkippedItem {
                path: wants_link.display().to_string(),
                reason,
            });
            return false;
        }
    }
    if !owner_matches(&meta, layout.expected_uid) {
        skipped.push(SkippedItem {
            path: wants_link.display().to_string(),
            reason: String::from("owned by another user"),
        });
        return false;
    }
    let Ok(target) = std::fs::read_link(wants_link) else {
        return false;
    };
    let points_to_ours = target == Path::new("../latchet.service")
        || (target.is_absolute()
            && layout
                .service_file
                .as_ref()
                .is_some_and(|unit| target == *unit || same_file(&target, unit)));
    if !points_to_ours {
        skipped.push(SkippedItem {
            path: wants_link.display().to_string(),
            reason: String::from("symlink points outside the Latchet unit"),
        });
        return false;
    }
    std::fs::remove_file(wants_link).is_ok()
}

#[cfg(target_os = "macos")]
fn remove_macos_launchd_service(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut changed = false;
    let target = match layout.scope {
        InstallScope::System => format!("system/{SYSTEM_LAUNCHD_LABEL}"),
        InstallScope::User => {
            let uid = layout.expected_uid.unwrap_or(0);
            format!("gui/{uid}/{USER_LAUNCHD_LABEL}")
        }
    };
    let _ = crate::sys::tool::run_command_timeout("launchctl", &["bootout", &target], CMD_TIMEOUT);
    // bootout returns before launchd finishes unloading the job; wait briefly.
    for _ in 0..20 {
        let still_loaded =
            crate::sys::tool::run_command_timeout("launchctl", &["print", &target], PROBE_TIMEOUT)
                .map(|r| r.success)
                .unwrap_or(false);
        if !still_loaded {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    if let Some(plist) = &layout.service_file {
        match verify_service_file(layout, plist) {
            VerifyStatus::Ours => match std::fs::remove_file(plist) {
                Ok(()) => {
                    removed.push(plist.display().to_string());
                    changed = true;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    warnings.push(format!("Could not remove {}: {err}.", plist.display()));
                }
            },
            VerifyStatus::Skipped(reason) => skipped.push(SkippedItem {
                path: plist.display().to_string(),
                reason,
            }),
            VerifyStatus::Absent => {}
        }
        // A service file that stays still needs its program.
        if layout.scope == InstallScope::System && !path_exists_no_follow(plist) {
            changed |= remove_macos_daemon_copy(layout, removed, skipped, warnings);
        }
    }
    changed
}

/// Removes the copy of the binary the system service runs, and its folder.
#[cfg(target_os = "macos")]
fn remove_macos_daemon_copy(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    let folder = Path::new(SYSTEM_DAEMON_FOLDER);
    let copy = folder.join("latchet");
    if !path_exists_no_follow(&copy) {
        return false;
    }
    if verify_dir_chain(Path::new("/"), folder, layout.expected_uid, true).is_err()
        || !path_is_owned_non_symlink(&copy, layout.expected_uid)
        || !is_latchet_binary_file(&copy)
    {
        skipped.push(SkippedItem {
            path: copy.display().to_string(),
            reason: String::from("not created by the Latchet installer"),
        });
        return false;
    }
    if let Err(err) = std::fs::remove_file(&copy) {
        warnings.push(format!("Could not remove {}: {err}.", copy.display()));
        return false;
    }
    removed.push(copy.display().to_string());
    // Fails when something else is in it, which then stays.
    let _ = std::fs::remove_dir(folder);
    true
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_task_remove_script(task_name: &str) -> String {
    let task_lit = crate::sys::nrpt::quote(task_name);
    format!(
        "Stop-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -ErrorAction SilentlyContinue; \
         Unregister-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -Confirm:$false -ErrorAction Stop"
    )
}

#[cfg(windows)]
fn remove_windows_service(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    let mut service_removed = false;

    if let Some(task_name) = &layout.scheduled_task {
        match check_windows_scheduled_task(layout) {
            VerifyStatus::Ours => {
                let script = build_windows_task_remove_script(task_name);
                match crate::sys::tool::run_command_timeout(
                    &crate::sys::tun::powershell(),
                    &["-NoProfile", "-NonInteractive", "-Command", &script],
                    CMD_TIMEOUT,
                ) {
                    Ok(res) if res.success => {
                        removed.push(format!("Scheduled Task \\{task_name}"));
                        service_removed = true;
                    }
                    Ok(res) => {
                        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                        warnings.push(format!(
                            "Could not remove scheduled task \\{task_name}: {stderr}."
                        ));
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "Could not remove scheduled task \\{task_name}: {err}."
                        ));
                    }
                }
            }
            VerifyStatus::Skipped(reason) => {
                skipped.push(SkippedItem {
                    path: format!("Scheduled Task \\{task_name}"),
                    reason,
                });
            }
            VerifyStatus::Absent => {}
        }
    }

    if let Some(launcher) = &layout.service_file {
        match verify_service_file(layout, launcher) {
            VerifyStatus::Ours => match std::fs::remove_file(launcher) {
                Ok(()) => {
                    removed.push(launcher.display().to_string());
                    service_removed = true;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    warnings.push(format!("Could not remove {}: {err}.", launcher.display()));
                }
            },
            VerifyStatus::Skipped(reason) => skipped.push(SkippedItem {
                path: launcher.display().to_string(),
                reason,
            }),
            VerifyStatus::Absent => {}
        }
    }

    // Companion files (wintun.dll, join.env, first-start, daemon.log*) are
    // cleaned independently and never flip `service_removed` on their own
    // (for example, Windows --user installs have no background service, only
    // daemon.log files).
    remove_windows_companion_files(layout, removed, skipped, warnings);
    service_removed
}

struct DirCleanupOutcome {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    files_removed: bool,
    dir_removed: bool,
}

/// Safely removes verified installer-owned files from `dir` and deletes `dir`
/// if it becomes empty, refusing to follow symlinks/reparse points or touch
/// paths owned by another user.
fn clean_owned_dir(
    dir: &Path,
    expected_uid: Option<u32>,
    ignore_not_found: bool,
    mut match_entry: impl FnMut(&Path, &str) -> Result<bool, &'static str>,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> DirCleanupOutcome {
    let mut outcome = DirCleanupOutcome {
        files_removed: false,
        dir_removed: false,
    };

    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if is_meta_symlink_or_reparse(&meta) || !meta.is_dir() {
            skipped.push(SkippedItem {
                path: dir.display().to_string(),
                reason: String::from("symbolic link or non-directory is not followed"),
            });
        } else if !owner_matches(&meta, expected_uid) {
            skipped.push(SkippedItem {
                path: dir.display().to_string(),
                reason: String::from("owned by another user"),
            });
        } else if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let Ok(emeta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if is_meta_symlink_or_reparse(&emeta) || !emeta.is_file() {
                    skipped.push(SkippedItem {
                        path: path.display().to_string(),
                        reason: String::from("symbolic link or non-file is not followed"),
                    });
                    continue;
                }
                if !owner_matches(&emeta, expected_uid) {
                    skipped.push(SkippedItem {
                        path: path.display().to_string(),
                        reason: String::from("owned by another user"),
                    });
                    continue;
                }
                match match_entry(&path, &name_str) {
                    Ok(true) => match std::fs::remove_file(&path) {
                        Ok(()) => {
                            removed.push(path.display().to_string());
                            outcome.files_removed = true;
                        }
                        Err(err) if ignore_not_found && err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => {
                            warnings.push(format!("Could not remove {}: {err}.", path.display()));
                        }
                    },
                    Ok(false) => skipped.push(SkippedItem {
                        path: path.display().to_string(),
                        reason: String::from("not created by the Latchet installer"),
                    }),
                    Err(reason) => skipped.push(SkippedItem {
                        path: path.display().to_string(),
                        reason: String::from(reason),
                    }),
                }
            }
            if is_dir_empty(dir).unwrap_or(false) && std::fs::remove_dir(dir).is_ok() {
                removed.push(dir.display().to_string());
                outcome.dir_removed = true;
            }
        }
    }

    outcome
}

/// Removes systemd drop-ins written by the Latchet installer on Linux.
#[cfg(target_os = "linux")]
fn remove_systemd_dropins(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    let Some(dropin_dir) = &layout.service_dropin_dir else {
        return false;
    };
    let outcome = clean_owned_dir(
        dropin_dir,
        layout.expected_uid,
        false,
        |path, name| {
            let Ok(text) = std::fs::read_to_string(path) else {
                return Err("could not read drop-in file");
            };
            Ok((name == "installer.conf"
                && text
                    .lines()
                    .any(|line| line.starts_with(INSTALLER_DROPIN_MARK)))
                || (name == "resolv-conf.conf"
                    && text.contains("ReadWritePaths=/etc")
                    && text.contains("resolv.conf")))
        },
        removed,
        skipped,
        warnings,
    );
    outcome.files_removed || outcome.dir_removed
}

/// Removes Windows companion installer/log files (`wintun.dll`, `join.env`,
/// `first-start`, `daemon.log*`).
#[cfg(windows)]
fn remove_windows_companion_files(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) {
    if layout.companion_files.is_empty() {
        return;
    }
    let dir_ok = match (&layout.base_root, &layout.install_dir) {
        (Some(base), Some(dir)) => verify_dir_chain(base, dir, None, false).is_ok(),
        _ => false,
    };
    if !dir_ok {
        return;
    }
    // The account that may control the service goes with it, even when the state
    // is kept.
    let operator = (layout.scope == InstallScope::System
        && verify_state_dir(&layout.default_state_dir, None) == VerifyStatus::Ours)
        .then(|| {
            layout
                .default_state_dir
                .join(crate::sys::socket::OPERATOR_SID_FILE)
        });
    for file in layout.companion_files.iter().chain(&operator) {
        let Ok(meta) = std::fs::symlink_metadata(file) else {
            continue;
        };
        if is_meta_symlink_or_reparse(&meta) || !meta.is_file() {
            skipped.push(SkippedItem {
                path: file.display().to_string(),
                reason: String::from("symbolic link or reparse point is not followed"),
            });
            continue;
        }
        if file.file_name().and_then(|n| n.to_str()) == Some("wintun.dll") {
            let is_pe = File::open(file)
                .ok()
                .and_then(|mut f| {
                    let mut hdr = [0u8; 64];
                    let n = f.read(&mut hdr).ok()?;
                    Some(is_pe_header(&hdr[..n], &mut f))
                })
                .unwrap_or(false);
            if !is_pe {
                skipped.push(SkippedItem {
                    path: file.display().to_string(),
                    reason: String::from("not a valid Wintun DLL"),
                });
                continue;
            }
        }
        match std::fs::remove_file(file) {
            Ok(()) => {
                removed.push(file.display().to_string());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                warnings.push(format!("Could not remove {}: {err}.", file.display()));
            }
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsResidualStop {
    Stopped,
    NoneRunning,
    Failed,
}

#[cfg(any(windows, test))]
pub(crate) fn classify_windows_residual_stop(
    success: bool,
    exit_code: Option<i32>,
) -> WindowsResidualStop {
    if success {
        WindowsResidualStop::Stopped
    } else if exit_code == Some(3) {
        WindowsResidualStop::NoneRunning
    } else {
        WindowsResidualStop::Failed
    }
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_residual_stop_script(state_dir: &Path, my_pid: u32) -> String {
    let dir_lit =
        crate::sys::nrpt::quote(state_dir.to_string_lossy().trim_end_matches(['\\', '/']));
    format!(
        "$dir = [regex]::Escape({dir_lit}); \
         $pat = '--state-dir(\\s+|=)\"?' + $dir + '[\\\\/]?\"?(\\s|$)'; \
         $procs = @(Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'latchet.exe'\" -ErrorAction SilentlyContinue | \
             Where-Object {{ $_.ProcessId -ne {my_pid} -and $_.CommandLine -and $_.CommandLine -match $pat -and $_.CommandLine -match '\\sup(\\s|$)' }}); \
         if ($procs.Count -eq 0) {{ exit 3 }}; \
         foreach ($p in $procs) {{ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }}; \
         $procs | ForEach-Object {{ Wait-Process -Id $_.ProcessId -Timeout 15 -ErrorAction SilentlyContinue }}; \
         exit 0"
    )
}

/// Stops any residual `latchet up` daemon processes holding `state_dir` that
/// did not exit through the daemon socket or service manager.
pub fn stop_residual_daemons(
    state_dir: &Path,
    expected_uid: Option<u32>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg(unix)]
    {
        let my_pid = std::process::id();
        let pids = match find_unix_daemon_pids(state_dir, expected_uid, my_pid) {
            Ok(pids) => pids,
            Err(err) => {
                warnings.push(format!(
                    "Could not check for a running Latchet daemon ({err}). Stop it manually if one is still running."
                ));
                return false;
            }
        };
        if pids.is_empty() {
            return false;
        }
        for pid in &pids {
            let pid_str = pid.to_string();
            let _ =
                crate::sys::tool::run_command_timeout("kill", &["-TERM", &pid_str], PROBE_TIMEOUT);
        }
        for _ in 0..30 {
            if !daemon_remains(state_dir, expected_uid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        warnings.push(format!(
            "A Latchet daemon for {} did not stop within 15 seconds. Stop it manually if it is still running.",
            state_dir.display()
        ));
        false
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        let my_pid = std::process::id();
        let script = build_windows_residual_stop_script(state_dir, my_pid);
        match crate::sys::tool::run_command_timeout(
            &crate::sys::tun::powershell(),
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            CMD_TIMEOUT,
        ) {
            Ok(res) => match classify_windows_residual_stop(res.success, res.exit_code) {
                WindowsResidualStop::Stopped => true,
                WindowsResidualStop::NoneRunning => false,
                WindowsResidualStop::Failed => {
                    warnings.push(format!(
                        "Could not verify that background Latchet processes for {} stopped.",
                        state_dir.display()
                    ));
                    false
                }
            },
            Err(err) => {
                warnings.push(format!(
                    "Could not check for background Latchet processes: {err}."
                ));
                false
            }
        }
    }
}

/// Whether a `latchet up` daemon of `state_dir` is still running. Windows only
/// learns this from the daemon's pipe, so it answers no.
pub fn daemon_remains(state_dir: &Path, expected_uid: Option<u32>) -> bool {
    #[cfg(unix)]
    {
        find_unix_daemon_pids(state_dir, expected_uid, std::process::id())
            .is_ok_and(|pids| !pids.is_empty())
    }
    #[cfg(windows)]
    {
        let _ = (state_dir, expected_uid);
        false
    }
}

#[cfg(unix)]
fn find_unix_daemon_pids(
    state_dir: &Path,
    expected_uid: Option<u32>,
    self_pid: u32,
) -> Result<Vec<u32>, String> {
    #[cfg(target_os = "linux")]
    let text = proc_process_list(Path::new("/proc")).map_err(|error| format!("/proc: {error}"))?;
    #[cfg(not(target_os = "linux"))]
    let text = {
        let out = crate::sys::tool::run_command_timeout(
            "ps",
            &["-axo", "pid=,uid=,args="],
            PROBE_TIMEOUT,
        )?;
        if !out.success {
            return Err(format!("ps: {}", out.status_text));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    Ok(parse_daemon_pids(
        &text,
        &state_dir.to_string_lossy(),
        expected_uid,
        self_pid,
    ))
}

/// The processes of this PID namespace as `ps -axo pid=,uid=,args=` prints
/// them, read from `/proc`: small systems have no `ps` that takes these
/// options. A host also lists the processes of its containers, whose root is
/// the host's root; their daemons are not this machine's.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn proc_process_list(proc_dir: &Path) -> io::Result<String> {
    let own = super::resolver::own_pid_namespace(proc_dir);
    let mut list = String::new();
    for entry in std::fs::read_dir(proc_dir)?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        let dir = entry.path();
        if !super::resolver::in_pid_namespace(own.as_deref(), &dir) {
            continue;
        }
        // A process that ends meanwhile, and a kernel thread, have nothing here.
        let (Ok(status), Ok(cmdline)) = (
            std::fs::read_to_string(dir.join("status")),
            std::fs::read(dir.join("cmdline")),
        ) else {
            continue;
        };
        let Some(uid) = parse_proc_status_euid(&status) else {
            continue;
        };
        let args = String::from_utf8_lossy(&cmdline).replace(['\0', '\n'], " ");
        list.push_str(&format!("{pid} {uid} {}\n", args.trim_end()));
    }
    Ok(list)
}

/// Parses `ps -axo pid=,uid=,args=` output for `latchet ... up ... --state-dir <dir>`
/// matching `scripts/get.sh`'s `daemon_pids`, restricted to `expected_uid` when given.
#[cfg(any(unix, test))]
pub(crate) fn parse_daemon_pids(
    ps_output: &str,
    state_dir: &str,
    expected_uid: Option<u32>,
    self_pid: u32,
) -> Vec<u32> {
    let target_dir = state_dir.trim_end_matches('/');
    let mut pids = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim_start();
        let Some((pid_str, rest_after_pid)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let rest_after_pid = rest_after_pid.trim_start();
        let Some((uid_str, args)) = rest_after_pid.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        if let Some(want_uid) = expected_uid {
            if uid != want_uid {
                continue;
            }
        }
        if pid == self_pid {
            continue;
        }
        let cmd = args.trim_start();
        let rest = if let Some(after) = cmd.strip_prefix("latchet ") {
            after
        } else if let Some(idx) = cmd.find("/latchet ") {
            &cmd[idx + "/latchet ".len()..]
        } else {
            continue;
        };
        let padded = format!(" {rest} ");
        let form1 = format!(" --state-dir {target_dir} ");
        let form2 = format!(" --state-dir={target_dir} ");
        let without_dir = if let Some(pos) = padded.find(&form1) {
            format!("{} {}", &padded[..pos], &padded[pos + form1.len()..])
        } else if let Some(pos) = padded.find(&form2) {
            format!("{} {}", &padded[..pos], &padded[pos + form2.len()..])
        } else {
            continue;
        };
        if without_dir.contains(" up ") {
            pids.push(pid);
        }
    }
    pids
}

/// Removes the verified Latchet binary. Returns `(removed, deferred)`.
///
/// On Windows, when uninstalling the currently executing `latchet.exe`,
/// removal is handed off to a detached system PowerShell process that waits
/// for this PID to exit before unlinking the verified binary.
pub fn remove_binary(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> (bool, bool) {
    match check_binary(layout) {
        VerifyStatus::Absent => return (false, false),
        VerifyStatus::Skipped(reason) => {
            skipped.push(SkippedItem {
                path: layout.binary.display().to_string(),
                reason,
            });
            return (false, false);
        }
        VerifyStatus::Ours => {}
    }

    #[cfg(unix)]
    {
        match std::fs::remove_file(&layout.binary) {
            Ok(()) => {
                removed.push(layout.binary.display().to_string());
                (true, false)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (false, false),
            Err(err) => {
                warnings.push(format!(
                    "Could not remove {}: {err}.",
                    layout.binary.display()
                ));
                (false, false)
            }
        }
    }
    #[cfg(windows)]
    {
        let is_self = std::env::current_exe()
            .map(|exe| same_file(&layout.binary, &exe))
            .unwrap_or(false);
        if !is_self {
            match std::fs::remove_file(&layout.binary) {
                Ok(()) => {
                    removed.push(layout.binary.display().to_string());
                    remove_windows_path_entry(layout, warnings);
                    return (true, false);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => return (false, false),
                Err(err) => {
                    warnings.push(format!(
                        "Could not remove {}: {err}.",
                        layout.binary.display()
                    ));
                    return (false, false);
                }
            }
        }
        match schedule_windows_self_delete(
            &layout.binary,
            // Goes only when empty: a per-user install keeps its state in it.
            layout.install_dir.as_deref(),
            std::process::id(),
        ) {
            Ok(()) => {
                removed.push(layout.binary.display().to_string());
                remove_windows_path_entry(layout, warnings);
                (true, true)
            }
            Err(err) => {
                warnings.push(format!(
                    "Could not schedule removal of {}: {err}. Delete it manually after this command exits.",
                    layout.binary.display()
                ));
                (false, false)
            }
        }
    }
}

/// Removes `dir` from the stored PATH of `scope`. The value is read and written
/// as it is in the registry: .NET would replace every %VARIABLE% in it with
/// today's value for good.
#[cfg(any(windows, test))]
fn build_windows_path_removal_script(scope: InstallScope, dir: &Path) -> String {
    let (root, key) = match scope {
        InstallScope::System => (
            "LocalMachine",
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
        InstallScope::User => ("CurrentUser", "Environment"),
    };
    let literal = crate::sys::nrpt::quote(&dir.to_string_lossy());
    // Removing a variable that is not there changes nothing, but tells open
    // programs that the environment changed.
    format!(
        r"$ErrorActionPreference = 'Stop';
          $key = [Microsoft.Win32.Registry]::{root}.OpenSubKey('{key}', $true);
          $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames');
          $keep = ($path -split ';' | Where-Object {{ $_.TrimEnd('\') -ine {literal} }}) -join ';';
          if ($path -and $keep -cne $path) {{
              $key.SetValue('Path', $keep, $key.GetValueKind('Path'));
              [Environment]::SetEnvironmentVariable('LATCHET_PATH_CHANGED', $null, 'User')
          }}"
    )
}

#[cfg(windows)]
fn remove_windows_path_entry(layout: &InstallLayout, warnings: &mut Vec<String>) {
    let Some(dir) = &layout.install_dir else {
        return;
    };
    let scope = match layout.scope {
        InstallScope::System => "Machine",
        InstallScope::User => "User",
    };
    // Update PATH before returning, even when the executable has to delete itself later.
    let script = build_windows_path_removal_script(layout.scope, dir);
    if !crate::sys::tool::run_command_timeout(
        &crate::sys::tun::powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        CMD_TIMEOUT,
    )
    .is_ok_and(|result| result.success)
    {
        warnings.push(format!(
            "Could not update the {scope} PATH. Remove {} from it manually.",
            dir.display()
        ));
    }
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_self_delete_script(
    binary: &Path,
    empty_parent: Option<&Path>,
    pid: u32,
) -> String {
    let bin_lit = crate::sys::nrpt::quote(&binary.to_string_lossy());
    let dir_cleanup = match empty_parent {
        Some(dir) => {
            let dir_lit = crate::sys::nrpt::quote(&dir.to_string_lossy());
            format!(
                "$d = Get-Item -LiteralPath {dir_lit} -Force -ErrorAction SilentlyContinue; \
                 if ($d -and -not ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -and \
                     @(Get-ChildItem -LiteralPath {dir_lit} -Force -ErrorAction SilentlyContinue).Count -eq 0) {{ \
                     Remove-Item -LiteralPath {dir_lit} -Force -ErrorAction SilentlyContinue \
                 }}"
            )
        }
        None => String::new(),
    };
    format!(
        "Wait-Process -Id {pid} -Timeout 15 -ErrorAction SilentlyContinue; \
         Start-Sleep -Milliseconds 200; \
         $item = Get-Item -LiteralPath {bin_lit} -Force -ErrorAction SilentlyContinue; \
         if ($item -and -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {{ \
             Remove-Item -LiteralPath {bin_lit} -Force -ErrorAction SilentlyContinue \
         }}; \
         {dir_cleanup}"
    )
}

#[cfg(windows)]
fn schedule_windows_self_delete(
    binary: &Path,
    empty_parent: Option<&Path>,
    pid: u32,
) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let script = build_windows_self_delete_script(binary, empty_parent, pid);
    crate::sys::tool::command(&crate::sys::tun::powershell())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // PowerShell exits at once without a console, so it gets a hidden one
        // and not DETACHED_PROCESS.
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// Safely purges known Latchet files inside `state_dir` and removes
/// `state_dir` itself only when empty. Never follows symlinks or deletes
/// unknown files.
pub fn purge_state_dir(
    state_dir: &Path,
    expected_uid: Option<u32>,
    preserve_proxy_backup: bool,
    sdk_lock: Option<std::fs::File>,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> Result<bool, ErrorObject> {
    let meta = match std::fs::symlink_metadata(state_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not inspect {}: {err}.", state_dir.display()),
            )
            .with_hint("Check directory permissions and try again."));
        }
    };
    if is_meta_symlink_or_reparse(&meta) {
        skipped.push(SkippedItem {
            path: state_dir.display().to_string(),
            reason: String::from("symbolic link is not followed"),
        });
        return Ok(false);
    }
    if !meta.is_dir() {
        skipped.push(SkippedItem {
            path: state_dir.display().to_string(),
            reason: String::from("not a directory"),
        });
        return Ok(false);
    }
    if !owner_matches(&meta, expected_uid) || !system_parent_is_trusted(state_dir) {
        skipped.push(SkippedItem {
            path: state_dir.display().to_string(),
            reason: String::from("owned by another user"),
        });
        return Ok(false);
    }

    for dir in latchet_tun::joined::further_dirs(state_dir) {
        purge_state_dir(&dir, expected_uid, false, None, removed, skipped, warnings)?;
    }
    // Stays, and is reported below, when something else is in it.
    let networks = state_dir.join(naming::NETWORKS_DIR);
    if !is_symlink_or_reparse(&networks) && std::fs::remove_dir(&networks).is_ok() {
        removed.push(networks.display().to_string());
    }

    let entries = std::fs::read_dir(state_dir).map_err(|err| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not read {}: {err}.", state_dir.display()),
        )
        .with_hint("Check directory permissions and try again.")
    })?;

    let mut lock_path = None;
    let mut remove = |path: &Path| match std::fs::remove_file(path) {
        Ok(()) => removed.push(path.display().to_string()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!("Could not remove {}: {err}.", path.display())),
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let Ok(emeta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_meta_symlink_or_reparse(&emeta) {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("symbolic link is not followed"),
            });
            continue;
        }
        if emeta.is_dir() {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("not a Latchet state file"),
            });
            continue;
        }
        if !owner_matches(&emeta, expected_uid) {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("owned by another user"),
            });
            continue;
        }
        // Successful TUN cleanup removes its records. Keep any it left for the next run.
        if matches!(
            name_str.as_ref(),
            crate::tun::RULE_RECORD_FILE
                | "resolver-settings"
                | crate::sys::resolver::OPENRESOLV_RECORD
        ) {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("TUN cleanup is incomplete. Run uninstall again after fixing the reported error."),
            });
            continue;
        }
        if preserve_proxy_backup && name_str == "system-proxy.json" {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("preserved because system proxy restore failed"),
            });
            continue;
        }
        // Keep the lock reachable until the identity is gone. Neither SDK
        // file alone identifies a directory as Latchet state.
        if name_str == naming::SDK_LOCK_FILE {
            lock_path = Some(path);
            continue;
        }
        if name_str != naming::SDK_PID_FILE && !is_known_state_file(&name_str) {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("not a Latchet state file"),
            });
            continue;
        }
        remove(&path);
    }
    if let Some(path) = lock_path {
        remove(&path);
    }
    drop(sdk_lock);

    if is_dir_empty(state_dir).unwrap_or(false) {
        match std::fs::remove_dir(state_dir) {
            Ok(()) => {
                removed.push(state_dir.display().to_string());
                Ok(true)
            }
            Err(err) => {
                warnings.push(format!(
                    "Could not remove directory {}: {err}.",
                    state_dir.display()
                ));
                Ok(false)
            }
        }
    } else {
        warnings.push(format!(
            "Kept {} because non-Latchet files remain inside it.",
            state_dir.display()
        ));
        Ok(false)
    }
}

/// Safely purges known installer files inside `/etc/latchet` (and
/// `/var/log/latchet.log` on macOS) for system installs.
pub fn purge_config_dir(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    let dir_removed = layout
        .config_dir
        .as_deref()
        .map(|config_dir| {
            clean_owned_dir(
                config_dir,
                layout.expected_uid,
                true,
                |_path, name| Ok(name == "join.env" || name.starts_with(".join.")),
                removed,
                skipped,
                warnings,
            )
            .dir_removed
        })
        .unwrap_or(false);

    if let Some(log_file) = &layout.log_file {
        if let Ok(meta) = std::fs::symlink_metadata(log_file) {
            if is_meta_symlink_or_reparse(&meta) || !meta.is_file() {
                skipped.push(SkippedItem {
                    path: log_file.display().to_string(),
                    reason: String::from("symbolic link or non-file is not followed"),
                });
            } else if !owner_matches(&meta, layout.expected_uid) {
                skipped.push(SkippedItem {
                    path: log_file.display().to_string(),
                    reason: String::from("owned by another user"),
                });
            } else if std::fs::remove_file(log_file).is_ok() {
                removed.push(log_file.display().to_string());
            }
        }
    }

    dir_removed
}

/// On Windows, removes the `Latchet` folder that holds the system state, when
/// `--purge` left it empty.
pub fn try_remove_empty_state_parent(layout: &InstallLayout, removed: &mut Vec<String>) {
    let parent = layout.default_state_dir.parent();
    if let (Some(install_dir), Some(parent)) = (&layout.install_dir, parent) {
        if install_dir != parent && system_parent_is_trusted(&layout.default_state_dir) {
            remove_empty_dir(parent, removed);
        }
    }
}

/// On Windows, removes the parent `Latchet` install folder when empty after
/// `--purge` (when binary removal was not deferred).
pub fn try_remove_empty_install_dir(layout: &InstallLayout, removed: &mut Vec<String>) {
    if let Some(dir) = &layout.install_dir {
        remove_empty_dir(dir, removed);
    }
}

fn remove_empty_dir(dir: &Path, removed: &mut Vec<String>) {
    if is_symlink_or_reparse(dir) {
        return;
    }
    if is_dir_empty(dir).unwrap_or(false) && std::fs::remove_dir(dir).is_ok() {
        removed.push(dir.display().to_string());
    }
}

/// The address the node's TUN runs answered DNS on, from its saved settings. A
/// logout forgets them, so an uninstall reads it before it logs out.
pub fn saved_answerer(state_dir: &Path) -> Option<std::net::Ipv4Addr> {
    let location = latchet_core::state::StateLocation::directory(state_dir.to_path_buf());
    latchet_core::state::load_preferences(&location)
        .ok()
        .and_then(|saved| saved.local_block)
        .and_then(latchet_tun::LocalBlock::candidate)
        .map(|block| block.dns())
}

/// Removes TUN leftovers (hosts block, resolv.conf backup, bypass routing
/// rules, per-domain resolver files / Windows NRPT rules) for `state_dir`.
/// Returns true if any TUN remnant was removed.
///
/// Refuses to follow symlinks/reparse points or read state files owned by
/// another user on Unix.
pub fn cleanup_tun_leftovers(
    state_dir: &Path,
    expected_uid: Option<u32>,
    answerer: Option<std::net::Ipv4Addr>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    if let VerifyStatus::Skipped(reason) = verify_state_dir(state_dir, expected_uid) {
        skipped.push(SkippedItem {
            path: state_dir.display().to_string(),
            reason: reason.clone(),
        });
        warnings.push(format!(
            "Skipped TUN cleanup for {}: {reason}.",
            state_dir.display()
        ));
        return false;
    }

    let location = latchet_core::state::StateLocation::directory(state_dir.to_path_buf());
    let tag = crate::tun::instance_tag(&location);
    let mut cleaned = false;

    let hosts_path = crate::sys::tun::default_hosts_path();
    match crate::tun::HostsBlock::new(hosts_path.clone())
        .with_instance(&tag)
        .remove()
    {
        Ok(true) => cleaned = true,
        Ok(false) => {}
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            // Unprivileged user installs never edit /etc/hosts; only warn if
            // the file actually had a Latchet block for this instance.
            if std::fs::read_to_string(&hosts_path)
                .map(|c| c.contains(&tag))
                .unwrap_or(false)
            {
                warnings.push(format!(
                    "Could not remove Latchet entries from {} ({err}).",
                    hosts_path.display()
                ));
            }
        }
        Err(err) => {
            warnings.push(format!("Could not clean {}: {err}.", hosts_path.display()));
        }
    }

    if crate::sys::tun::RESOLVER_FILE {
        let resolv_path = PathBuf::from("/etc/resolv.conf");
        match crate::tun::ResolvBlock::new(resolv_path.clone())
            .with_instance(&tag)
            .remove()
        {
            Ok(true) => cleaned = true,
            Ok(false) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                warnings.push(format!(
                    "Could not restore {}: {err}.",
                    resolv_path.display()
                ));
            }
        }
    }

    crate::tun::forget_ipv6(&crate::tun::SystemRunner);
    // Planning the routing removes what a killed daemon left of it, and leaves
    // that of a daemon whose device is still there.
    drop(crate::sys::tun_bridge::exit::ExitRules::new(
        "",
        crate::sys::tun_bridge::EXIT_MARK,
        false,
        &crate::tun::SystemRunner,
    ));
    let rules_file = state_dir.join(crate::tun::RULE_RECORD_FILE);
    match verify_state_file(state_dir, crate::tun::RULE_RECORD_FILE, expected_uid) {
        VerifyStatus::Ours => {
            crate::tun::remove_recorded_rules(state_dir, &crate::tun::SystemRunner);
            if !path_exists_no_follow(&rules_file) {
                cleaned = true;
            } else {
                warnings.push(
                    "Could not clear all TUN routing rules. Check ip rule and run uninstall again."
                        .into(),
                );
            }
        }
        VerifyStatus::Skipped(reason) => {
            skipped.push(SkippedItem {
                path: rules_file.display().to_string(),
                reason: reason.clone(),
            });
            warnings.push(format!(
                "Skipped TUN bypass rules in {}: {reason}.",
                rules_file.display()
            ));
        }
        VerifyStatus::Absent => {}
    }

    if verify_state_file(
        state_dir,
        crate::sys::resolver::OPENRESOLV_RECORD,
        expected_uid,
    ) == VerifyStatus::Ours
    {
        match crate::sys::resolver::remove_stale_openresolv(state_dir) {
            Ok(removed) => cleaned |= removed,
            Err(err) => {
                warnings.push(format!("Could not remove the openresolv entry: {err}."));
            }
        }
    }

    // OpenWrt keeps the forwarding entries across a power loss. Only those at
    // this node's answerer go, so another daemon's are left alone.
    let dnsmasq =
        crate::sys::resolver::DnsmasqLink::detect(std::sync::Arc::new(crate::tun::SystemRunner));
    if let (Some(link), Some(answerer)) = (dnsmasq, answerer) {
        match link.remove_stale(answerer) {
            Ok(removed) => cleaned |= removed,
            Err(err) => {
                warnings.push(format!("Could not remove the dnsmasq entries: {err}."));
            }
        }
    }

    // Remove macOS /etc/resolver files or Windows NRPT rules left by this instance.
    let mut removed_resolver = false;
    let mark_file = state_dir.join("resolver-settings");
    let mark_status = verify_state_file(state_dir, "resolver-settings", expected_uid);
    if let VerifyStatus::Skipped(ref reason) = mark_status {
        skipped.push(SkippedItem {
            path: mark_file.display().to_string(),
            reason: reason.clone(),
        });
        warnings.push(format!(
            "Skipped TUN resolver marker {}: {reason}.",
            mark_file.display()
        ));
    }

    #[cfg(not(windows))]
    {
        match crate::sys::resolver::remove_stale_own(&tag) {
            Ok(true) => {
                cleaned = true;
                removed_resolver = true;
                if mark_status == VerifyStatus::Ours {
                    let _ = std::fs::remove_file(&mark_file);
                }
            }
            Ok(false) => {
                if mark_status == VerifyStatus::Ours {
                    let _ = std::fs::remove_file(&mark_file);
                }
            }
            Err(err) => {
                warnings.push(format!("Could not remove TUN resolver settings: {err}."));
            }
        }
    }
    #[cfg(windows)]
    {
        let should_clean_nrpt = match mark_status {
            VerifyStatus::Ours => true,
            VerifyStatus::Absent => state_dir_had_tun(state_dir, expected_uid, skipped, warnings),
            VerifyStatus::Skipped(_) => false,
        };
        if should_clean_nrpt {
            match crate::sys::resolver::remove_stale_own(&tag) {
                Ok(true) => {
                    cleaned = true;
                    removed_resolver = true;
                    if mark_status == VerifyStatus::Ours {
                        let _ = std::fs::remove_file(&mark_file);
                    }
                }
                Ok(false) => {
                    if mark_status == VerifyStatus::Ours {
                        let _ = std::fs::remove_file(&mark_file);
                    }
                }
                Err(err) => {
                    warnings.push(format!("Could not remove Windows NRPT DNS rules: {err}."));
                }
            }
        }
    }

    if cleaned || removed_resolver {
        crate::sys::resolver::flush_dns_cache();
    }
    cleaned
}

#[cfg(any(windows, test))]
pub(crate) fn state_dir_had_tun(
    state_dir: &Path,
    expected_uid: Option<u32>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    let config_path = state_dir.join(naming::NODE_CONFIG_FILE);
    match verify_state_file(state_dir, naming::NODE_CONFIG_FILE, expected_uid) {
        VerifyStatus::Ours => {}
        VerifyStatus::Absent => return false,
        VerifyStatus::Skipped(reason) => {
            skipped.push(SkippedItem {
                path: config_path.display().to_string(),
                reason: reason.clone(),
            });
            warnings.push(format!(
                "Skipped inspecting {}: {reason}.",
                config_path.display()
            ));
            return false;
        }
    }
    let Ok(text) = std::fs::read_to_string(&config_path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("tun").and_then(|t| t.as_bool()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "latchet-sys-uninstall-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::canonicalize(&dir).unwrap_or(dir)
    }

    #[test]
    fn daemon_pid_parser_matches_exact_state_dir_and_skips_self() {
        let ps = "\
  100     0 /usr/local/bin/latchet up --state-dir /var/lib/latchet --json
  101     0 /usr/local/bin/latchet up --state-dir=/var/lib/latchet --json
  102     0 /usr/local/bin/latchet up --state-dir /var/lib/latchet2 --json
  103     0 /usr/local/bin/latchet status --state-dir /var/lib/latchet
  104     0 latchet --state-dir /var/lib/latchet up
  105     0 /usr/local/bin/other up --state-dir /var/lib/latchet
  106  1000 /usr/local/bin/latchet up --state-dir /var/lib/latchet --json
";
        assert_eq!(
            parse_daemon_pids(ps, "/var/lib/latchet", Some(0), 101),
            vec![100, 104]
        );
        assert_eq!(
            parse_daemon_pids(ps, "/var/lib/latchet", Some(1000), 101),
            vec![106]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_process_list_leaves_out_containers_and_needs_no_ps() {
        use std::os::unix::fs::symlink;
        let proc_dir = temp_dir("proc");
        std::fs::create_dir_all(proc_dir.join("self/ns")).expect("self");
        symlink("pid:[1]", proc_dir.join("self/ns/pid")).expect("own namespace");
        for (pid, namespace) in [(10, Some("pid:[1]")), (11, Some("pid:[2]")), (12, None)] {
            let dir = proc_dir.join(pid.to_string());
            std::fs::create_dir_all(dir.join("ns")).expect("process");
            if let Some(namespace) = namespace {
                symlink(namespace, dir.join("ns/pid")).expect("namespace");
            }
            std::fs::write(dir.join("status"), "Uid:\t0\t0\t0\t0\n").expect("status");
            std::fs::write(
                dir.join("cmdline"),
                "/usr/local/bin/latchet\0up\0--state-dir\0/var/lib/latchet\0",
            )
            .expect("command line");
        }
        let list = proc_process_list(&proc_dir).expect("list");
        let mut pids = parse_daemon_pids(&list, "/var/lib/latchet", Some(0), 1);
        pids.sort_unstable();
        assert_eq!(pids, vec![10, 12]);
        let _ = std::fs::remove_dir_all(&proc_dir);
    }

    /// Needs root, which the policy rules do.
    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_removes_the_exit_node_rules_of_a_killed_daemon() {
        let ip = |args: &[&str]| {
            std::process::Command::new("ip")
                .args(args)
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                .unwrap_or_default()
        };
        if !is_elevated() {
            return;
        }
        let table = crate::sys::tun_bridge::EXIT_MARK.to_string();
        ip(&["rule", "add", "pref", "32710", "table", &table]);
        if !ip(&["rule", "show"]).contains("32710:") {
            return;
        }
        let state_dir = temp_dir("exit-rules");
        cleanup_tun_leftovers(
            &state_dir,
            current_uid(),
            None,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(!ip(&["rule", "show"]).contains("32710:"));
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn path_removal_keeps_the_other_entries_as_they_are_stored() {
        let script = build_windows_path_removal_script(InstallScope::System, Path::new("C:\\L"));
        assert!(script.contains("'DoNotExpandEnvironmentNames'"));
        assert!(script.contains("GetValueKind('Path')"));
        assert!(!script.contains("GetEnvironmentVariable"));
    }

    #[test]
    fn known_state_file_allowlist_accepts_latchet_files_and_rejects_foreign() {
        assert!(is_known_state_file("state.json"));
        assert!(is_known_state_file("node.key"));
        assert!(is_known_state_file("node-config.json"));
        assert!(is_known_state_file("system-proxy.json"));
        assert!(is_known_state_file("system-proxy.json.tmp.1234.0"));
        assert!(is_known_state_file("daemon.sock"));
        assert!(is_known_state_file("bypass-rules"));
        assert!(is_known_state_file("resolver-settings"));
        assert!(!is_known_state_file("notes.txt"));
        assert!(!is_known_state_file("state.json.bak"));
        assert!(!is_known_state_file(".env"));
    }

    #[test]
    fn forbidden_state_dirs_are_rejected() {
        #[cfg(unix)]
        {
            assert!(is_forbidden_state_dir(Path::new("/")));
            assert!(is_forbidden_state_dir(Path::new("/.")));
            assert!(is_forbidden_state_dir(Path::new("/etc")));
            assert!(is_forbidden_state_dir(Path::new("/etc/.")));
            assert!(is_forbidden_state_dir(Path::new("/var")));
            assert!(is_forbidden_state_dir(Path::new("/var/lib")));
            assert!(is_forbidden_state_dir(Path::new("/var/lib/.")));
            assert!(is_forbidden_state_dir(Path::new("/var//lib")));
            assert!(is_forbidden_state_dir(Path::new("/var/./lib//.")));
            assert!(is_forbidden_state_dir(Path::new("/tmp")));
            assert!(is_forbidden_state_dir(Path::new("/var/lib/latchet/..")));
            if let Some(home) = std::env::var_os("HOME") {
                let home = PathBuf::from(home);
                assert!(is_forbidden_state_dir(&home));
                assert!(is_forbidden_state_dir(&home.join(".")));
                assert!(is_forbidden_state_dir(&home.join(".config")));
                assert!(is_forbidden_state_dir(&home.join(".local/bin")));
                assert!(!is_forbidden_state_dir(&home.join(".latchet")));
            }
            assert!(!is_forbidden_state_dir(Path::new("/var/lib/latchet")));
        }
    }

    #[test]
    fn sanitize_windows_root_accepts_verbatim_local_drives_and_rejects_unc() {
        assert_eq!(
            sanitize_windows_root_str(r"C:\Program Files"),
            Some(r"C:\Program Files")
        );
        assert_eq!(
            sanitize_windows_root_str(r"\\?\C:\Users\Alice\AppData\Local"),
            Some(r"C:\Users\Alice\AppData\Local")
        );
        assert_eq!(sanitize_windows_root_str(r"\\server\share"), None);
        assert_eq!(sanitize_windows_root_str(r"\\?\UNC\server\share"), None);
        assert_eq!(sanitize_windows_root_str(r"relative\path"), None);
        assert_eq!(sanitize_windows_root_str("C:\\Bad\nPath"), None);
        assert_eq!(sanitize_windows_root_str(""), None);
    }

    #[test]
    fn path_normalization_collapses_dots_and_separators_on_unix_and_windows() {
        assert_eq!(normalize_unix_path_str("/var/lib/."), "/var/lib");
        assert_eq!(normalize_unix_path_str("/var//lib/"), "/var/lib");
        assert_eq!(normalize_unix_path_str("/."), "/");
        assert_eq!(normalize_unix_path_str("/var/./lib//."), "/var/lib");

        assert_eq!(normalize_windows_path_str(r"C:\Users\."), r"c:\users");
        assert_eq!(
            normalize_windows_path_str(&r"c:\users\\".replace('\\', "/")),
            r"c:\users"
        );
        assert_eq!(
            normalize_windows_path_str(r"\\?\C:\Users\Alice\."),
            r"c:\users\alice"
        );
        assert_eq!(normalize_windows_path_str(r"C:\"), r"c:\");
        assert_eq!(
            normalize_windows_path_str(r"C:\Users\Alice\AppData\Local\Latchet\state\."),
            r"c:\users\alice\appdata\local\latchet\state"
        );
    }

    #[test]
    fn forbidden_windows_state_dirs_block_case_separator_and_top_level_bypasses() {
        let env_dirs = [
            r"C:\Users\Alice",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Roaming",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Windows",
            r"C:\Users\Alice\AppData\Local\Temp",
        ];
        let install_roots = [r"C:\Program Files", r"C:\Users\Alice\AppData\Local"];
        let profile = Some(r"C:\Users\Alice");

        let bad_slashes_users = r"c:\users\\.".replace('\\', "/");
        let bad_slashes_alice = r"c:\users\alice\.".replace('\\', "/");
        for bad in [
            r"C:\",
            r"c:\users",
            "C:/Users",
            r"C:\Users\.",
            bad_slashes_users.as_str(),
            r"C:\Windows",
            r"c:/windows/system32",
            r"C:\Program Files",
            r"C:\Program Files\Latchet",
            r"c:/program files/latchet/.",
            r"C:\Users\Alice",
            bad_slashes_alice.as_str(),
            r"C:\Users\Alice\AppData",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\Local\Latchet",
            r"C:\Users\Alice\AppData\Local\Temp",
            r"C:\Temp",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\..\Bob\.latchet",
        ] {
            assert!(
                is_forbidden_windows_state_dir(bad, &env_dirs, &install_roots, profile),
                "expected Windows state dir to be forbidden: {bad}"
            );
        }

        for good in [
            r"C:\Users\Alice\AppData\Local\Latchet\state",
            r"C:\Program Files\Latchet\state",
            r"C:\Users\Alice\.latchet",
            r"C:\Users\Alice\AppData\Local\Temp\latchet-test\state",
        ] {
            assert!(
                !is_forbidden_windows_state_dir(good, &env_dirs, &install_roots, profile),
                "expected Windows state dir to be allowed: {good}"
            );
        }
    }

    #[test]
    fn windows_powershell_scripts_escape_curly_quotes_and_control_chars() {
        let malicious_dir = PathBuf::from(
            "C:\\Users\\x\u{2019}); Write-Host pwned; #\n\r'a\u{2018}b\u{201A}c\u{201B}",
        );
        let stop_script = build_windows_residual_stop_script(&malicious_dir, 42);
        // Every single quote and curly quote must be doubled inside the literal.
        assert!(stop_script.contains("''"));
        assert!(stop_script.contains("\u{2018}\u{2018}"));
        assert!(stop_script.contains("\u{2019}\u{2019}"));
        assert!(stop_script.contains("\u{201A}\u{201A}"));
        assert!(stop_script.contains("\u{201B}\u{201B}"));
        assert!(!stop_script.contains('\n'));
        assert!(!stop_script.contains('\r'));
        assert!(stop_script.starts_with("$dir = [regex]::Escape('C:\\Users\\x\u{2019}\u{2019}); Write-Host pwned; #''a\u{2018}\u{2018}b\u{201A}\u{201A}c\u{201B}\u{201B}'); "));

        let bin = PathBuf::from("C:\\Users\\Alice\u{2019}\\Latchet\\latchet.exe");
        let dir = PathBuf::from("C:\\Users\\Alice\u{2019}\\Latchet");
        let self_del = build_windows_self_delete_script(&bin, Some(&dir), 99);
        assert!(self_del.contains("'C:\\Users\\Alice\u{2019}\u{2019}\\Latchet\\latchet.exe'"));
        assert!(self_del.contains("'C:\\Users\\Alice\u{2019}\u{2019}\\Latchet'"));

        let task_probe = build_windows_task_probe_script("Latchet\u{2019}Evil");
        assert!(task_probe.contains("'Latchet\u{2019}\u{2019}Evil'"));
        let task_remove = build_windows_task_remove_script("Latchet\u{2019}Evil");
        assert!(task_remove.contains("'Latchet\u{2019}\u{2019}Evil'"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_self_delete_helper_removes_the_binary_and_its_empty_folder() {
        let dir = temp_dir("self-delete");
        let bin = dir.join("latchet.exe");
        std::fs::write(&bin, b"x").expect("write");
        let mut exited = std::process::Command::new("cmd")
            .args(["/C", "exit"])
            .spawn()
            .expect("spawn");
        let pid = exited.id();
        exited.wait().expect("wait");
        schedule_windows_self_delete(&bin, Some(&dir), pid).expect("schedule");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while dir.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!bin.exists(), "the program file is still there");
        assert!(!dir.exists(), "the empty folder is still there");
    }

    #[test]
    fn windows_service_status_combines_file_and_task_independently() {
        assert_eq!(
            combine_windows_service_status(
                VerifyStatus::Skipped(String::from("tampered")),
                VerifyStatus::Ours,
            ),
            VerifyStatus::Ours
        );
        assert_eq!(
            combine_windows_service_status(
                VerifyStatus::Ours,
                VerifyStatus::Skipped(String::from("foreign task")),
            ),
            VerifyStatus::Ours
        );
        assert_eq!(
            combine_windows_service_status(VerifyStatus::Absent, VerifyStatus::Ours),
            VerifyStatus::Ours
        );
        assert_eq!(
            combine_windows_service_status(
                VerifyStatus::Skipped(String::from("tampered")),
                VerifyStatus::Absent,
            ),
            VerifyStatus::Skipped(String::from("tampered"))
        );
        assert_eq!(
            combine_windows_service_status(
                VerifyStatus::Absent,
                VerifyStatus::Skipped(String::from("foreign task")),
            ),
            VerifyStatus::Skipped(String::from("foreign task"))
        );
        assert_eq!(
            combine_windows_service_status(VerifyStatus::Absent, VerifyStatus::Absent),
            VerifyStatus::Absent
        );
    }

    #[test]
    fn windows_exit_code_classification_requires_exact_code_3() {
        assert_eq!(
            classify_windows_task_probe(true, Some(0)),
            VerifyStatus::Ours
        );
        assert_eq!(
            classify_windows_task_probe(false, Some(3)),
            VerifyStatus::Absent
        );
        assert!(matches!(
            classify_windows_task_probe(false, Some(2)),
            VerifyStatus::Skipped(_)
        ));
        // Exit codes containing digit '3' (13, 30, 0xc000013a) must NOT be treated as Absent (3).
        for code in [Some(1), Some(13), Some(30), Some(-1073741510), None] {
            assert!(
                matches!(
                    classify_windows_task_probe(false, code),
                    VerifyStatus::Skipped(_)
                ),
                "task probe exit code {code:?} must not be classified as Absent"
            );
        }

        assert_eq!(
            classify_windows_residual_stop(true, Some(0)),
            WindowsResidualStop::Stopped
        );
        assert_eq!(
            classify_windows_residual_stop(false, Some(3)),
            WindowsResidualStop::NoneRunning
        );
        for code in [Some(1), Some(13), Some(30), Some(-1073741510), None] {
            assert_eq!(
                classify_windows_residual_stop(false, code),
                WindowsResidualStop::Failed,
                "residual stop exit code {code:?} must not be classified as NoneRunning"
            );
        }
    }

    #[test]
    fn foreign_home_detection_rejects_root_with_non_root_home() {
        assert!(is_foreign_home_for_uid(Some(1000), None, 0));
        assert!(is_foreign_home_for_uid(Some(1000), Some("1000"), 0));
        assert!(is_foreign_home_for_uid(None, Some("1000"), 0));
        assert!(!is_foreign_home_for_uid(Some(0), Some("1000"), 0));
        assert!(!is_foreign_home_for_uid(Some(0), None, 0));
        assert!(!is_foreign_home_for_uid(Some(1000), Some("1000"), 1000));
    }

    #[cfg(unix)]
    #[test]
    fn verify_state_file_and_tun_cleanup_skip_symlinks_and_foreign_owners() {
        let root = temp_dir("tun-safety");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let uid = current_uid();
        let other_uid = uid.map(|u| u.wrapping_add(1));

        // Symlinked bypass-rules, resolver-settings, and node-config.json must be skipped.
        let target_rules = root.join("precious-rules");
        let target_mark = root.join("precious-mark");
        let target_cfg = root.join("precious-cfg");
        std::fs::write(&target_rules, "10.0.0.1/32\n").expect("write rules");
        std::fs::write(&target_mark, "mark\n").expect("write mark");
        std::fs::write(&target_cfg, r#"{"tun":true}"#).expect("write cfg");

        let rules_link = state_dir.join(crate::tun::RULE_RECORD_FILE);
        let mark_link = state_dir.join("resolver-settings");
        let cfg_link = state_dir.join(naming::NODE_CONFIG_FILE);
        std::os::unix::fs::symlink(&target_rules, &rules_link).expect("symlink rules");
        std::os::unix::fs::symlink(&target_mark, &mark_link).expect("symlink mark");
        std::os::unix::fs::symlink(&target_cfg, &cfg_link).expect("symlink cfg");

        assert!(matches!(
            verify_state_file(&state_dir, crate::tun::RULE_RECORD_FILE, uid),
            VerifyStatus::Skipped(_)
        ));
        assert!(matches!(
            verify_state_file(&state_dir, "resolver-settings", uid),
            VerifyStatus::Skipped(_)
        ));

        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        assert!(!state_dir_had_tun(
            &state_dir,
            uid,
            &mut skipped,
            &mut warnings
        ));
        assert!(skipped
            .iter()
            .any(|s| s.path.ends_with(naming::NODE_CONFIG_FILE)));

        let mut tun_skipped = Vec::new();
        let mut tun_warnings = Vec::new();
        let _ = cleanup_tun_leftovers(&state_dir, uid, None, &mut tun_skipped, &mut tun_warnings);
        assert!(target_rules.exists(), "rules symlink target must stay");
        assert!(
            target_mark.exists(),
            "resolver-settings symlink target must stay"
        );
        assert!(
            rules_link.symlink_metadata().is_ok(),
            "rules symlink must stay"
        );
        assert!(
            mark_link.symlink_metadata().is_ok(),
            "mark symlink must stay"
        );
        assert!(tun_skipped
            .iter()
            .any(|s| s.path.ends_with(crate::tun::RULE_RECORD_FILE)));
        assert!(tun_skipped
            .iter()
            .any(|s| s.path.ends_with("resolver-settings")));

        // Foreign-owned state directory must be refused completely before reading any files.
        assert!(matches!(
            verify_state_dir(&state_dir, other_uid),
            VerifyStatus::Skipped(_)
        ));
        let mut foreign_skipped = Vec::new();
        let mut foreign_warnings = Vec::new();
        assert!(!cleanup_tun_leftovers(
            &state_dir,
            other_uid,
            None,
            &mut foreign_skipped,
            &mut foreign_warnings
        ));
        assert!(foreign_skipped
            .iter()
            .any(|s| s.path == state_dir.display().to_string()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn binary_check_rejects_foreign_files_and_symlinks() {
        let root = temp_dir("bin-check");
        let bin_dir = root.join(".local/bin");
        std::fs::create_dir_all(&bin_dir).expect("bin dir");
        let foreign = bin_dir.join("latchet");
        std::fs::write(&foreign, "#!/bin/sh\necho not latchet\n").expect("write");

        let layout = InstallLayout {
            scope: InstallScope::User,
            base_root: Some(root.clone()),
            install_dir: None,
            binary: foreign.clone(),
            service_file: None,
            service_dropin_dir: None,
            service_wants_link: None,
            default_state_dir: root.join(".latchet"),
            config_dir: None,
            log_file: None,
            companion_files: Vec::new(),
            scheduled_task: None,
            service_kind: None,
            expected_uid: current_uid(),
        };
        assert!(matches!(check_binary(&layout), VerifyStatus::Skipped(_)));

        // A fake binary with valid magic + both markers passes.
        let mut fake_bin = Vec::new();
        #[cfg(target_os = "macos")]
        fake_bin.extend_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        #[cfg(target_os = "linux")]
        fake_bin.extend_from_slice(b"\x7fELF");
        #[cfg(windows)]
        {
            fake_bin.resize(68, 0);
            fake_bin[0] = 0x4D;
            fake_bin[1] = 0x5A;
            fake_bin[60..64].copy_from_slice(&64u32.to_le_bytes());
            fake_bin[64..68].copy_from_slice(&[0x50, 0x45, 0x00, 0x00]);
        }
        fake_bin.extend_from_slice(b"padding LATCHET_STATE_DIR middle LATCHET_JOIN end");
        std::fs::write(&foreign, &fake_bin).expect("write fake bin");
        assert_eq!(check_binary(&layout), VerifyStatus::Ours);

        // A symlink to even a real Latchet binary is refused.
        #[cfg(unix)]
        {
            let target = root.join("precious");
            std::fs::write(&target, &fake_bin).expect("write target");
            std::fs::remove_file(&foreign).expect("rm");
            std::os::unix::fs::symlink(&target, &foreign).expect("symlink");
            assert!(matches!(check_binary(&layout), VerifyStatus::Skipped(_)));
            let mut removed = Vec::new();
            let mut skipped = Vec::new();
            let mut warnings = Vec::new();
            let (did_remove, _) = remove_binary(&layout, &mut removed, &mut skipped, &mut warnings);
            assert!(!did_remove);
            assert!(target.exists(), "symlink target must remain untouched");
            assert_eq!(skipped.len(), 1);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn purge_keeps_records_left_by_tun_cleanup() {
        let dir = temp_dir("tun-purge");
        let rules = dir.join(crate::tun::RULE_RECORD_FILE);
        let resolver = dir.join("resolver-settings");
        std::fs::write(&rules, "192.0.2.1/32\n").unwrap();
        std::fs::write(&resolver, "dns").unwrap();
        purge_state_dir(
            &dir,
            current_uid(),
            false,
            None,
            &mut vec![],
            &mut vec![],
            &mut vec![],
        )
        .unwrap();
        assert!(rules.exists() && resolver.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn purge_removes_the_identity_in_every_network() {
        let root = temp_dir("purge-networks");
        let state_dir = root.join("latchet-state");
        let networks = state_dir.join(naming::NETWORKS_DIR);
        for dir in [&state_dir, &networks.join("2"), &networks.join("other")] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(naming::NODE_KEY_FILE), "key").unwrap();
        }
        std::fs::write(state_dir.join(naming::NETWORKS_FILE), "{}").unwrap();
        let purge = || {
            let mut warnings = Vec::new();
            let gone = purge_state_dir(
                &state_dir,
                current_uid(),
                false,
                None,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut warnings,
            )
            .unwrap();
            (gone, warnings.is_empty())
        };
        assert_eq!(purge(), (false, false));
        assert!(!networks.join("2").exists());
        assert!(networks.join("other").join(naming::NODE_KEY_FILE).exists());

        std::fs::remove_dir_all(networks.join("other")).unwrap();
        assert_eq!(purge(), (true, true));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn purge_state_dir_leaves_foreign_files_and_symlinks_untouched() {
        let root = temp_dir("purge-state");
        let state_dir = root.join("latchet-state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        std::fs::write(state_dir.join("state.json"), "{}").expect("state");
        std::fs::write(state_dir.join("node.key"), "key").expect("key");
        let precious = state_dir.join("user-notes.txt");
        std::fs::write(&precious, "keep me").expect("precious");

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let dir_removed = purge_state_dir(
            &state_dir,
            current_uid(),
            false,
            None,
            &mut removed,
            &mut skipped,
            &mut warnings,
        )
        .expect("purge");
        assert!(!dir_removed, "directory with foreign file must stay");
        assert!(!state_dir.join("state.json").exists());
        assert!(!state_dir.join("node.key").exists());
        assert!(precious.exists(), "foreign file must not be deleted");
        assert_eq!(skipped.len(), 1);

        // Once foreign file is gone, purge removes the empty state directory.
        std::fs::remove_file(&precious).expect("rm precious");
        let dir_removed = purge_state_dir(
            &state_dir,
            current_uid(),
            false,
            None,
            &mut removed,
            &mut skipped,
            &mut warnings,
        )
        .expect("purge empty");
        assert!(dir_removed);
        assert!(!state_dir.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pe_header_checker_accepts_pe_and_rejects_plain_text() {
        let root = temp_dir("pe-check");
        let valid = root.join("latchet.exe");
        let mut pe = vec![0u8; 80];
        pe[0] = 0x4D;
        pe[1] = 0x5A;
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(&[0x50, 0x45, 0x00, 0x00]);
        std::fs::write(&valid, &pe).expect("write pe");
        let mut f = File::open(&valid).expect("open pe");
        let mut hdr = [0u8; 64];
        f.read_exact(&mut hdr).expect("read hdr");
        assert!(is_pe_header(&hdr, &mut f));

        let invalid = root.join("not-pe.exe");
        std::fs::write(&invalid, b"not a windows executable at all").expect("write");
        let mut f2 = File::open(&invalid).expect("open");
        let mut hdr2 = [0u8; 64];
        let n = f2.read(&mut hdr2).expect("read");
        assert!(!is_pe_header(&hdr2[..n], &mut f2));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proc_status_euid_parser_reads_effective_uid() {
        assert_eq!(
            parse_proc_status_euid("Name:\tlatchet\nUid:\t1000\t0\t0\t0\n"),
            Some(0)
        );
        assert_eq!(
            parse_proc_status_euid("Name:\tlatchet\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_proc_status_euid("Name:\tlatchet\n"), None);
    }

    #[test]
    fn service_content_matcher_rejects_foreign_units() {
        assert!(!service_content_matches(
            InstallScope::User,
            "[Unit]\nDescription=Other\n[Service]\nExecStart=/usr/bin/other\n"
        ));
        assert!(!service_content_matches(
            InstallScope::System,
            "[Unit]\nDescription=Other\n[Service]\nExecStart=/usr/bin/other\n"
        ));
        #[cfg(target_os = "linux")]
        {
            assert!(service_content_matches(
                InstallScope::User,
                "[Unit]\nDescription=Latchet node\n[Service]\nExecStart=\"/home/u/.local/bin/latchet\" up --state-dir \"/home/u/.latchet\" --json\n"
            ));
            assert!(service_content_matches(
                InstallScope::System,
                "[Unit]\nDescription=Latchet private network daemon\n[Service]\nExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --tun --dns --json\n"
            ));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(service_content_matches(
                InstallScope::User,
                "<plist><dict><key>Label</key><string>com.latchet.agent</string><string>exec \"/home/u/.local/bin/latchet\" up --state-dir \"/home/u/.latchet\" --json</string></dict></plist>"
            ));
            assert!(service_content_matches(
                InstallScope::System,
                "<plist><dict><key>Label</key><string>com.latchet.daemon</string><string>exec /usr/local/bin/latchet up --state-dir /var/lib/latchet --json</string></dict></plist>"
            ));
        }
    }

    fn test_layout(root: &Path) -> InstallLayout {
        InstallLayout {
            scope: InstallScope::System,
            base_root: Some(root.to_path_buf()),
            install_dir: None,
            binary: root.join("latchet"),
            service_file: None,
            service_dropin_dir: None,
            service_wants_link: None,
            default_state_dir: root.join("state"),
            config_dir: None,
            log_file: None,
            companion_files: Vec::new(),
            scheduled_task: None,
            service_kind: None,
            expected_uid: current_uid(),
        }
    }

    #[test]
    fn purge_config_dir_removes_known_files_and_empty_dir() {
        let root = temp_dir("purge-config-empty");
        let config_dir = root.join("etc-latchet");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        let join_env = config_dir.join("join.env");
        let join_tmp = config_dir.join(".join.tmp");
        std::fs::write(&join_env, "LATCHET_JOIN=test\n").expect("write join.env");
        std::fs::write(&join_tmp, "temp\n").expect("write .join.tmp");

        let mut layout = test_layout(&root);
        layout.config_dir = Some(config_dir.clone());

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let dir_removed = purge_config_dir(&layout, &mut removed, &mut skipped, &mut warnings);

        assert!(dir_removed);
        assert!(!config_dir.exists());
        assert!(removed.contains(&join_env.display().to_string()));
        assert!(removed.contains(&join_tmp.display().to_string()));
        assert!(removed.contains(&config_dir.display().to_string()));
        assert!(skipped.is_empty());
        assert!(warnings.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn purge_config_dir_keeps_foreign_files_symlinks_and_returns_false_with_log_removed() {
        let root = temp_dir("purge-config-keep");
        let config_dir = root.join("etc-latchet");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        let join_env = config_dir.join("join.env");
        let foreign = config_dir.join("custom.conf");
        let log_file = root.join("latchet.log");
        std::fs::write(&join_env, "LATCHET_JOIN=test\n").expect("write join.env");
        std::fs::write(&foreign, "keep me\n").expect("write foreign");
        std::fs::write(&log_file, "log\n").expect("write log");

        #[cfg(unix)]
        let (target, link) = {
            let target = root.join("precious-target");
            std::fs::write(&target, "precious\n").expect("write target");
            let link = config_dir.join(".join.link");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            (target, link)
        };

        let mut layout = test_layout(&root);
        layout.config_dir = Some(config_dir.clone());
        layout.log_file = Some(log_file.clone());

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let dir_removed = purge_config_dir(&layout, &mut removed, &mut skipped, &mut warnings);

        assert!(
            !dir_removed,
            "removing matching files or log_file must not report config_dir removed while foreign entries remain"
        );
        assert!(!join_env.exists());
        assert!(!log_file.exists());
        assert!(config_dir.exists());
        assert!(foreign.exists());
        assert!(removed.contains(&join_env.display().to_string()));
        assert!(removed.contains(&log_file.display().to_string()));
        assert!(skipped.iter().any(|s| {
            s.path == foreign.display().to_string()
                && s.reason == "not created by the Latchet installer"
        }));
        #[cfg(unix)]
        {
            assert!(target.exists());
            assert!(link.symlink_metadata().is_ok());
            assert!(skipped.iter().any(|s| {
                s.path == link.display().to_string()
                    && s.reason == "symbolic link or non-file is not followed"
            }));
        }
        assert!(warnings.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn purge_config_dir_skips_symlinked_and_foreign_owned_dir() {
        let root = temp_dir("purge-config-dir-guards");
        let real_dir = root.join("real-config");
        std::fs::create_dir_all(&real_dir).expect("real dir");
        let join_env = real_dir.join("join.env");
        std::fs::write(&join_env, "LATCHET_JOIN=test\n").expect("write join.env");

        let link_dir = root.join("config-link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");

        let mut layout = test_layout(&root);
        layout.config_dir = Some(link_dir.clone());
        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        assert!(!purge_config_dir(
            &layout,
            &mut removed,
            &mut skipped,
            &mut warnings
        ));
        assert!(join_env.exists());
        assert!(skipped.iter().any(|s| {
            s.path == link_dir.display().to_string()
                && s.reason == "symbolic link or non-directory is not followed"
        }));

        layout.config_dir = Some(real_dir.clone());
        layout.expected_uid = current_uid().map(|u| u.wrapping_add(1));
        skipped.clear();
        assert!(!purge_config_dir(
            &layout,
            &mut removed,
            &mut skipped,
            &mut warnings
        ));
        assert!(join_env.exists());
        assert!(skipped.iter().any(|s| {
            s.path == real_dir.display().to_string() && s.reason == "owned by another user"
        }));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn remove_systemd_dropins_removes_matching_files_and_empty_dir() {
        let root = temp_dir("dropins-empty");
        let dropin_dir = root.join("latchet.service.d");
        std::fs::create_dir_all(&dropin_dir).expect("dropin dir");
        let installer_conf = dropin_dir.join("installer.conf");
        let resolv_conf = dropin_dir.join("resolv-conf.conf");
        std::fs::write(
            &installer_conf,
            format!("{INSTALLER_DROPIN_MARK}\n[Service]\n"),
        )
        .expect("write installer.conf");
        std::fs::write(
            &resolv_conf,
            "[Service]\nReadWritePaths=/etc /etc/resolv.conf\n",
        )
        .expect("write resolv-conf.conf");

        let mut layout = test_layout(&root);
        layout.service_dropin_dir = Some(dropin_dir.clone());

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let changed = remove_systemd_dropins(&layout, &mut removed, &mut skipped, &mut warnings);

        assert!(changed);
        assert!(!dropin_dir.exists());
        assert!(removed.contains(&installer_conf.display().to_string()));
        assert!(removed.contains(&resolv_conf.display().to_string()));
        assert!(removed.contains(&dropin_dir.display().to_string()));
        assert!(skipped.is_empty());
        assert!(warnings.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn remove_systemd_dropins_keeps_foreign_files_symlinks_and_tracks_changed() {
        let root = temp_dir("dropins-keep");
        let dropin_dir = root.join("latchet.service.d");
        std::fs::create_dir_all(&dropin_dir).expect("dropin dir");

        let installer_conf = dropin_dir.join("installer.conf");
        let foreign_conf = dropin_dir.join("override.conf");
        let invalid_utf8 = dropin_dir.join("unreadable.conf");
        let target = root.join("precious-dropin");
        let link = dropin_dir.join("resolv-conf.conf");

        std::fs::write(
            &installer_conf,
            format!("{INSTALLER_DROPIN_MARK}\n[Service]\n"),
        )
        .expect("write installer.conf");
        std::fs::write(&foreign_conf, "[Service]\nEnvironment=FOO=1\n").expect("write foreign");
        std::fs::write(&invalid_utf8, [0xff, 0xfe]).expect("write invalid utf8");
        std::fs::write(&target, "[Service]\nReadWritePaths=/etc /etc/resolv.conf\n")
            .expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let mut layout = test_layout(&root);
        layout.service_dropin_dir = Some(dropin_dir.clone());

        let mut removed = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let changed = remove_systemd_dropins(&layout, &mut removed, &mut skipped, &mut warnings);

        assert!(
            changed,
            "removing a matching drop-in must report changed even if the dir stays"
        );
        assert!(!installer_conf.exists());
        assert!(dropin_dir.exists());
        assert!(foreign_conf.exists());
        assert!(invalid_utf8.exists());
        assert!(target.exists());
        assert!(link.symlink_metadata().is_ok());
        assert_eq!(removed, vec![installer_conf.display().to_string()]);
        assert!(skipped.iter().any(|s| {
            s.path == foreign_conf.display().to_string()
                && s.reason == "not created by the Latchet installer"
        }));
        assert!(skipped.iter().any(|s| {
            s.path == invalid_utf8.display().to_string()
                && s.reason == "could not read drop-in file"
        }));
        assert!(skipped.iter().any(|s| {
            s.path == link.display().to_string()
                && s.reason == "symbolic link or non-file is not followed"
        }));
        assert!(warnings.is_empty());

        // Second pass has no matching files and dir is non-empty, so changed is false.
        removed.clear();
        skipped.clear();
        let changed_again =
            remove_systemd_dropins(&layout, &mut removed, &mut skipped, &mut warnings);
        assert!(!changed_again);
        assert!(removed.is_empty());

        // Symlinked or foreign-owned drop-in dir is refused.
        let link_dir = root.join("dropin-link");
        std::os::unix::fs::symlink(&dropin_dir, &link_dir).expect("symlink dir");
        layout.service_dropin_dir = Some(link_dir.clone());
        skipped.clear();
        assert!(!remove_systemd_dropins(
            &layout,
            &mut removed,
            &mut skipped,
            &mut warnings
        ));
        assert!(skipped.iter().any(|s| {
            s.path == link_dir.display().to_string()
                && s.reason == "symbolic link or non-directory is not followed"
        }));

        layout.service_dropin_dir = Some(dropin_dir.clone());
        layout.expected_uid = current_uid().map(|u| u.wrapping_add(1));
        skipped.clear();
        assert!(!remove_systemd_dropins(
            &layout,
            &mut removed,
            &mut skipped,
            &mut warnings
        ));
        assert!(skipped.iter().any(|s| {
            s.path == dropin_dir.display().to_string() && s.reason == "owned by another user"
        }));

        let _ = std::fs::remove_dir_all(&root);
    }
}
