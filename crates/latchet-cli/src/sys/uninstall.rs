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
    naming::DAEMON_SOCKET_FILE,
    "system-proxy.json",
    crate::tun::RULE_RECORD_FILE,
    "resolver-settings",
    "latchet.log",
    "daemon.log",
    "daemon.log.1",
    "join.env",
    "join.env.new",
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
            "Run the command again with sudo (for example, sudo latchet uninstall{purge_flag}), or pass --user to uninstall a per-user installation."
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
        let root_path = PathBuf::from(root);
        if !is_safe_windows_root(&root_path) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "The installation root {} is not a valid local directory.",
                    root_path.display()
                ),
            )
            .with_hint("Check ProgramFiles / LOCALAPPDATA and try again."));
        }
        let install_dir = root_path.join("Latchet");
        let binary = install_dir.join("latchet.exe");
        let default_state_dir = install_dir.join("state");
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

#[cfg(windows)]
fn is_safe_windows_root(path: &Path) -> bool {
    let text = path.to_string_lossy();
    if text.is_empty() || text.contains('\r') || text.contains('\n') || text.starts_with(r"\\") {
        return false;
    }
    let bytes = text.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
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

/// Normalizes a path string for equality checks (case-insensitive on Windows).
pub fn normalize_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() && raw.starts_with('/') {
            String::from("/")
        } else {
            trimmed.to_owned()
        }
    }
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
    // Reject root paths and shallow top-level directories on all platforms.
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => normal_count += 1,
            Component::ParentDir => return true,
            _ => {}
        }
    }
    if normal_count == 0 {
        return true;
    }

    #[cfg(unix)]
    {
        // Reject every top-level Unix directory (/etc, /var, /home, /Users, /tmp, ...).
        if normal_count <= 1 {
            return true;
        }
        let norm = normalize_for_compare(path);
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
            let home_path = PathBuf::from(home);
            let home_norm = normalize_for_compare(&home_path);
            if norm == home_norm {
                return true;
            }
            // Reject any ancestor of HOME as well (e.g. /Users or /home).
            if home_path.starts_with(path) {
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
                if norm == normalize_for_compare(&home_path.join(sub)) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(windows)]
    {
        let norm = normalize_for_compare(path);
        for var in [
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
        ] {
            if let Some(val) = std::env::var_os(var) {
                let p = PathBuf::from(val);
                if norm == normalize_for_compare(&p) || p.starts_with(path) {
                    return true;
                }
            }
        }
        // Reject the top-level Latchet install folders themselves (state lives in ...\Latchet\state).
        for var in ["ProgramFiles", "LOCALAPPDATA"] {
            if let Some(val) = std::env::var_os(var) {
                let latchet_dir = PathBuf::from(val).join("Latchet");
                if norm == normalize_for_compare(&latchet_dir) {
                    return true;
                }
            }
        }
        false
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
        if layout.scheduled_task.is_some() && file_status == VerifyStatus::Absent {
            return check_windows_scheduled_task(layout);
        }
    }
    file_status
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

/// Checks if a Windows scheduled task `\Latchet` exists and points to Latchet.
#[cfg(windows)]
fn check_windows_scheduled_task(layout: &InstallLayout) -> VerifyStatus {
    let Some(task_name) = &layout.scheduled_task else {
        return VerifyStatus::Absent;
    };
    let script = format!(
        "$t = Get-ScheduledTask -TaskName '{}' -TaskPath '\\' -ErrorAction SilentlyContinue; \
         if (-not $t) {{ exit 3 }}; \
         $acts = @($t.Actions | ForEach-Object {{ ($_.Execute + ' ' + $_.Arguments) }}) -join \"`n\"; \
         if ($acts -match 'Latchet(\\\\|/)(daemon\\.ps1|latchet\\.exe)') {{ exit 0 }} else {{ exit 2 }}",
        task_name
    );
    match crate::sys::tool::run_command_timeout(
        &crate::sys::tun::powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        PROBE_TIMEOUT,
    ) {
        Ok(res) if res.success => VerifyStatus::Ours,
        Ok(res) if res.status_text.contains("3") => VerifyStatus::Absent,
        Ok(_) => VerifyStatus::Skipped(String::from("scheduled task does not point to Latchet")),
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
    let status = check_service(layout);
    match status {
        VerifyStatus::Absent => {
            // Still remove any orphaned drop-ins or companion files owned by Latchet.
            let extra = remove_extra_service_artifacts(layout, removed, skipped, warnings);
            return extra;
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
    #[cfg(windows)]
    {
        remove_windows_service(layout, removed, skipped, warnings)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (layout, removed, skipped, warnings);
        false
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

    if remove_extra_service_artifacts(layout, removed, skipped, warnings) {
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
        || layout
            .service_file
            .as_ref()
            .is_some_and(|unit| target == *unit || same_file(&target, unit));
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
    }
    changed
}

#[cfg(windows)]
fn remove_windows_service(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut changed = false;
    if let Some(task_name) = &layout.scheduled_task {
        if check_windows_scheduled_task(layout) == VerifyStatus::Ours {
            let script = format!(
                "Stop-ScheduledTask -TaskName '{}' -TaskPath '\\' -ErrorAction SilentlyContinue; \
                 Unregister-ScheduledTask -TaskName '{}' -TaskPath '\\' -Confirm:$false -ErrorAction Stop",
                task_name, task_name
            );
            match crate::sys::tool::run_command_timeout(
                &crate::sys::tun::powershell(),
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                CMD_TIMEOUT,
            ) {
                Ok(res) if res.success => {
                    removed.push(format!("Scheduled Task \\{task_name}"));
                    changed = true;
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
    }

    if let Some(launcher) = &layout.service_file {
        match verify_service_file(layout, launcher) {
            VerifyStatus::Ours => match std::fs::remove_file(launcher) {
                Ok(()) => {
                    removed.push(launcher.display().to_string());
                    changed = true;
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

    if remove_extra_service_artifacts(layout, removed, skipped, warnings) {
        changed = true;
    }
    changed
}

/// Removes systemd drop-ins (Linux) or Windows companion installer files
/// (`wintun.dll`, `join.env`, `first-start`, `daemon.log*`).
fn remove_extra_service_artifacts(
    layout: &InstallLayout,
    removed: &mut Vec<String>,
    skipped: &mut Vec<SkippedItem>,
    warnings: &mut Vec<String>,
) -> bool {
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(unused_mut))]
    let mut changed = false;

    #[cfg(target_os = "linux")]
    if let Some(dropin_dir) = &layout.service_dropin_dir {
        if let Ok(meta) = std::fs::symlink_metadata(dropin_dir) {
            if is_meta_symlink_or_reparse(&meta) || !meta.is_dir() {
                skipped.push(SkippedItem {
                    path: dropin_dir.display().to_string(),
                    reason: String::from("symbolic link or non-directory is not followed"),
                });
            } else if !owner_matches(&meta, layout.expected_uid) {
                skipped.push(SkippedItem {
                    path: dropin_dir.display().to_string(),
                    reason: String::from("owned by another user"),
                });
            } else if let Ok(entries) = std::fs::read_dir(dropin_dir) {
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
                    if !owner_matches(&emeta, layout.expected_uid) {
                        skipped.push(SkippedItem {
                            path: path.display().to_string(),
                            reason: String::from("owned by another user"),
                        });
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(&path) else {
                        skipped.push(SkippedItem {
                            path: path.display().to_string(),
                            reason: String::from("could not read drop-in file"),
                        });
                        continue;
                    };
                    let is_ours = (name_str == "installer.conf"
                        && text
                            .lines()
                            .any(|line| line.starts_with(INSTALLER_DROPIN_MARK)))
                        || (name_str == "resolv-conf.conf"
                            && text.contains("ReadWritePaths=/etc")
                            && text.contains("resolv.conf"));
                    if is_ours {
                        match std::fs::remove_file(&path) {
                            Ok(()) => {
                                removed.push(path.display().to_string());
                                changed = true;
                            }
                            Err(err) => warnings
                                .push(format!("Could not remove {}: {err}.", path.display())),
                        }
                    } else {
                        skipped.push(SkippedItem {
                            path: path.display().to_string(),
                            reason: String::from("not created by the Latchet installer"),
                        });
                    }
                }
                if is_dir_empty(dropin_dir).unwrap_or(false)
                    && std::fs::remove_dir(dropin_dir).is_ok()
                {
                    removed.push(dropin_dir.display().to_string());
                    changed = true;
                }
            }
        }
    }

    #[cfg(windows)]
    if !layout.companion_files.is_empty() {
        let dir_ok = match (&layout.base_root, &layout.install_dir) {
            (Some(base), Some(dir)) => verify_dir_chain(base, dir, None, false).is_ok(),
            _ => false,
        };
        if dir_ok {
            for file in &layout.companion_files {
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
                        changed = true;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        warnings.push(format!("Could not remove {}: {err}.", file.display()));
                    }
                }
            }
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = (layout, removed, skipped, warnings);

    changed
}

/// Stops any residual `latchet up` daemon processes holding `state_dir` that
/// did not exit through the daemon socket or service manager.
pub fn stop_residual_daemons(state_dir: &Path, warnings: &mut Vec<String>) -> bool {
    #[cfg(unix)]
    {
        let my_pid = std::process::id();
        let pids = find_unix_daemon_pids(state_dir, my_pid);
        if pids.is_empty() {
            return false;
        }
        for pid in &pids {
            let pid_str = pid.to_string();
            let _ =
                crate::sys::tool::run_command_timeout("kill", &["-TERM", &pid_str], PROBE_TIMEOUT);
        }
        for _ in 0..30 {
            if find_unix_daemon_pids(state_dir, my_pid).is_empty() {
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
        let my_pid = std::process::id();
        let escaped = state_dir
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .replace('\'', "''");
        let script = format!(
            "$dir = [regex]::Escape('{escaped}'); \
             $pat = '--state-dir(\\s+|=)\"?' + $dir + '[\\\\/]?\"?(\\s|$)'; \
             $procs = @(Get-CimInstance -ClassName Win32_Process -Filter \"Name = 'latchet.exe'\" -ErrorAction SilentlyContinue | \
                 Where-Object {{ $_.ProcessId -ne {my_pid} -and $_.CommandLine -and $_.CommandLine -match $pat -and $_.CommandLine -match '\\sup(\\s|$)' }}); \
             if ($procs.Count -eq 0) {{ exit 3 }}; \
             foreach ($p in $procs) {{ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }}; \
             $procs | ForEach-Object {{ Wait-Process -Id $_.ProcessId -Timeout 15 -ErrorAction SilentlyContinue }}; \
             exit 0"
        );
        match crate::sys::tool::run_command_timeout(
            &crate::sys::tun::powershell(),
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            CMD_TIMEOUT,
        ) {
            Ok(res) if res.success => true,
            Ok(res) if res.status_text.contains("3") => false,
            Ok(_) => {
                warnings.push(format!(
                    "Could not verify that background Latchet processes for {} stopped.",
                    state_dir.display()
                ));
                false
            }
            Err(err) => {
                warnings.push(format!(
                    "Could not check for background Latchet processes: {err}."
                ));
                false
            }
        }
    }
}

#[cfg(unix)]
fn find_unix_daemon_pids(state_dir: &Path, self_pid: u32) -> Vec<u32> {
    let Ok(out) =
        crate::sys::tool::run_command_timeout("ps", &["-axo", "pid=,args="], PROBE_TIMEOUT)
    else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_daemon_pids(&text, &state_dir.to_string_lossy(), self_pid)
}

/// Parses `ps -axo pid=,args=` output for `latchet ... up ... --state-dir <dir>`
/// matching `scripts/get.sh`'s `daemon_pids`.
#[cfg(any(unix, test))]
pub(crate) fn parse_daemon_pids(ps_output: &str, state_dir: &str, self_pid: u32) -> Vec<u32> {
    let target_dir = state_dir.trim_end_matches('/');
    let mut pids = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim_start();
        let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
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
    purge: bool,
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
        let _ = purge;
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
            purge.then_some(layout.install_dir.as_deref()).flatten(),
        ) {
            Ok(()) => {
                removed.push(layout.binary.display().to_string());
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

#[cfg(windows)]
fn schedule_windows_self_delete(binary: &Path, empty_parent: Option<&Path>) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let pid = std::process::id();
    let bin_lit = ps_single_quoted(&binary.to_string_lossy());
    let dir_cleanup = match empty_parent {
        Some(dir) => {
            let dir_lit = ps_single_quoted(&dir.to_string_lossy());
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
    let script = format!(
        "Wait-Process -Id {pid} -Timeout 15 -ErrorAction SilentlyContinue; \
         Start-Sleep -Milliseconds 200; \
         $item = Get-Item -LiteralPath {bin_lit} -Force -ErrorAction SilentlyContinue; \
         if ($item -and -not $item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {{ \
             Remove-Item -LiteralPath {bin_lit} -Force -ErrorAction SilentlyContinue \
         }}; \
         {dir_cleanup}"
    );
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
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()?;
    Ok(())
}

#[cfg(windows)]
fn ps_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Safely purges known Latchet files inside `state_dir` and removes
/// `state_dir` itself only when empty. Never follows symlinks or deletes
/// unknown files.
pub fn purge_state_dir(
    state_dir: &Path,
    expected_uid: Option<u32>,
    preserve_proxy_backup: bool,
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
    if !owner_matches(&meta, expected_uid) {
        skipped.push(SkippedItem {
            path: state_dir.display().to_string(),
            reason: String::from("owned by another user"),
        });
        return Ok(false);
    }

    let entries = std::fs::read_dir(state_dir).map_err(|err| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not read {}: {err}.", state_dir.display()),
        )
        .with_hint("Check directory permissions and try again.")
    })?;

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
        if preserve_proxy_backup && name_str == "system-proxy.json" {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("preserved because system proxy restore failed"),
            });
            continue;
        }
        if !is_known_state_file(&name_str) {
            skipped.push(SkippedItem {
                path: path.display().to_string(),
                reason: String::from("not a Latchet state file"),
            });
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path.display().to_string()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => warnings.push(format!("Could not remove {}: {err}.", path.display())),
        }
    }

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
    let mut dir_removed = false;

    if let Some(config_dir) = &layout.config_dir {
        if let Ok(meta) = std::fs::symlink_metadata(config_dir) {
            if is_meta_symlink_or_reparse(&meta) || !meta.is_dir() {
                skipped.push(SkippedItem {
                    path: config_dir.display().to_string(),
                    reason: String::from("symbolic link or non-directory is not followed"),
                });
            } else if !owner_matches(&meta, layout.expected_uid) {
                skipped.push(SkippedItem {
                    path: config_dir.display().to_string(),
                    reason: String::from("owned by another user"),
                });
            } else if let Ok(entries) = std::fs::read_dir(config_dir) {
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
                    if !owner_matches(&emeta, layout.expected_uid) {
                        skipped.push(SkippedItem {
                            path: path.display().to_string(),
                            reason: String::from("owned by another user"),
                        });
                        continue;
                    }
                    let is_ours = name_str == "join.env" || name_str.starts_with(".join.");
                    if is_ours {
                        match std::fs::remove_file(&path) {
                            Ok(()) => removed.push(path.display().to_string()),
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                            Err(err) => warnings
                                .push(format!("Could not remove {}: {err}.", path.display())),
                        }
                    } else {
                        skipped.push(SkippedItem {
                            path: path.display().to_string(),
                            reason: String::from("not created by the Latchet installer"),
                        });
                    }
                }
                if is_dir_empty(config_dir).unwrap_or(false)
                    && std::fs::remove_dir(config_dir).is_ok()
                {
                    removed.push(config_dir.display().to_string());
                    dir_removed = true;
                }
            }
        }
    }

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

/// On Windows, removes the parent `Latchet` install folder when empty after
/// `--purge` (when binary removal was not deferred).
pub fn try_remove_empty_install_dir(layout: &InstallLayout, removed: &mut Vec<String>) {
    let Some(dir) = &layout.install_dir else {
        return;
    };
    if is_symlink_or_reparse(dir) {
        return;
    }
    if is_dir_empty(dir).unwrap_or(false) && std::fs::remove_dir(dir).is_ok() {
        removed.push(dir.display().to_string());
    }
}

/// Removes TUN leftovers (hosts block, resolv.conf backup, bypass routing
/// rules, per-domain resolver files / Windows NRPT rules) for `state_dir`.
/// Returns true if any TUN remnant was removed.
pub fn cleanup_tun_leftovers(state_dir: &Path, warnings: &mut Vec<String>) -> bool {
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

    let rules_file = state_dir.join(crate::tun::RULE_RECORD_FILE);
    let had_rules = rules_file.exists();
    if had_rules {
        crate::tun::remove_recorded_rules(state_dir, &crate::tun::SystemRunner);
        if !rules_file.exists() {
            cleaned = true;
        }
    }

    // Remove macOS /etc/resolver files or Windows NRPT rules left by this instance.
    let mut removed_resolver = false;
    match crate::sys::resolver::remove_stale_own_at_start(&tag, state_dir) {
        Ok(true) => {
            cleaned = true;
            removed_resolver = true;
        }
        Ok(false) => {
            // On Windows, also check directly when the node config enabled TUN
            // in case the resolver-settings marker was already deleted.
            #[cfg(windows)]
            if state_dir_had_tun(state_dir) {
                match crate::sys::resolver::remove_stale_own(&tag) {
                    Ok(true) => {
                        cleaned = true;
                        removed_resolver = true;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        warnings.push(format!("Could not remove Windows NRPT DNS rules: {err}."))
                    }
                }
            }
        }
        Err(err) => {
            warnings.push(format!("Could not remove TUN resolver settings: {err}."));
        }
    }

    if cleaned || removed_resolver {
        crate::sys::resolver::flush_dns_cache();
    }
    cleaned
}

#[cfg(windows)]
fn state_dir_had_tun(state_dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(state_dir.join(naming::NODE_CONFIG_FILE)) else {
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
  100 /usr/local/bin/latchet up --state-dir /var/lib/latchet --json
  101 /usr/local/bin/latchet up --state-dir=/var/lib/latchet --json
  102 /usr/local/bin/latchet up --state-dir /var/lib/latchet2 --json
  103 /usr/local/bin/latchet status --state-dir /var/lib/latchet
  104 latchet --state-dir /var/lib/latchet up
  105 /usr/local/bin/other up --state-dir /var/lib/latchet
";
        assert_eq!(
            parse_daemon_pids(ps, "/var/lib/latchet", 101),
            vec![100, 104]
        );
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
            assert!(is_forbidden_state_dir(Path::new("/etc")));
            assert!(is_forbidden_state_dir(Path::new("/var")));
            assert!(is_forbidden_state_dir(Path::new("/var/lib")));
            assert!(is_forbidden_state_dir(Path::new("/tmp")));
            assert!(is_forbidden_state_dir(Path::new("/var/lib/latchet/..")));
            if let Some(home) = std::env::var_os("HOME") {
                let home = PathBuf::from(home);
                assert!(is_forbidden_state_dir(&home));
                assert!(is_forbidden_state_dir(&home.join(".config")));
                assert!(is_forbidden_state_dir(&home.join(".local/bin")));
                assert!(!is_forbidden_state_dir(&home.join(".latchet")));
            }
            assert!(!is_forbidden_state_dir(Path::new("/var/lib/latchet")));
        }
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
            let (did_remove, _) =
                remove_binary(&layout, false, &mut removed, &mut skipped, &mut warnings);
            assert!(!did_remove);
            assert!(target.exists(), "symlink target must remain untouched");
            assert_eq!(skipped.len(), 1);
        }

        let _ = std::fs::remove_dir_all(&root);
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
}
