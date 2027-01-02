//! User-mode system PAC configuration for `--local-proxy`.
//!
//! When a non-root user runs a persistent node with `--local-proxy`, Latchet
//! points the system's automatic proxy setting (PAC URL) at
//! `http://<addr>/latchet/proxy.pac` so browsers reach private DNS names
//! without manual steps. System services, root/`sudo` runs, and `--ephemeral`
//! nodes never modify system proxy settings; they print a one-line instruction
//! instead.
//!
//! Scope note: Windows (HKCU) and Linux (GNOME dconf / KDE `kioslaverc`) are
//! per-user settings; macOS `networksetup` writes the system-wide network
//! service configuration, which affects all local users on the Mac.
//!
//! Safety invariants:
//! - An existing user proxy, PAC, WPAD, or KDE Kiosk lock is never overwritten.
//! - The previous setting is written to `<state_dir>/system-proxy.json` before
//!   any OS change is attempted.
//! - No failure during apply, port change, or restore ever deletes a backup
//!   that might still be needed to recover; a failed restore returns an
//!   executable one-line recovery command.

use std::path::Path;
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::sys::proxy_detect;
#[cfg(any(target_os = "macos", test))]
use crate::sys::proxy_detect::SystemProxy;

/// File name inside a node's state directory holding the system proxy setting
/// Latchet replaced.
const BACKUP_FILE: &str = "system-proxy.json";

/// Bounded timeout for OS proxy commands (`networksetup`, `gsettings`, `reg`, `id`).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Shorter timeout for best-effort desktop reload signals (`dbus-send`).
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);

/// Outcome of pointing the system's automatic proxy setting at Latchet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SystemProxyOutcome {
    /// Latchet set the automatic proxy URL to its PAC.
    Applied { backend: String, pac_url: String },
    /// The system proxy already pointed at Latchet's PAC.
    AlreadyLatchet { backend: String, pac_url: String },
    /// Another proxy, PAC, or WPAD is already active, so Latchet left it alone.
    Conflict { backend: String, existing: String },
    /// Automatic proxy setup does not apply in this mode or session.
    Unsupported { reason: String },
    /// Changing the setting was refused or failed.
    Failed { backend: String, reason: String },
}

impl SystemProxyOutcome {
    /// True when browsers on this machine can use Latchet's PAC directly.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Applied { .. } | Self::AlreadyLatchet { .. })
    }

    /// One-line explanation for a person: what happened and what to do.
    pub fn summary_line(&self, pac_url: &str) -> String {
        self.format_summary(pac_url, true)
    }

    /// One-line explanation for `latchet local-proxy` output, omitting the
    /// circular suggestion to run `latchet local-proxy` again.
    pub fn inline_summary(&self, pac_url: &str) -> String {
        self.format_summary(pac_url, false)
    }

    fn format_summary(&self, pac_url: &str, include_cli_hint: bool) -> String {
        let tail = if include_cli_hint {
            ", or run `latchet local-proxy`"
        } else {
            ""
        };
        let conflict_tail = if include_cli_hint {
            ", or run `latchet local-proxy` to see the addresses"
        } else {
            " using the addresses above"
        };
        match self {
            Self::Applied { .. } | Self::AlreadyLatchet { .. } => String::from(
                "Browsers on this machine can now open private DNS names through the local proxy.",
            ),
            Self::Conflict { existing, .. } => format!(
                "Your system already uses a proxy ({existing}), so Latchet left it unchanged. Add Latchet to your proxy app or PAC rules{conflict_tail}."
            ),
            Self::Unsupported { reason } if reason.contains("ephemeral") => format!(
                "Ephemeral nodes do not change system proxy settings. Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
            Self::Unsupported { reason }
                if reason.contains("root")
                    || reason.contains("system service")
                    || reason.contains("service account") =>
            {
                format!(
                    "System services and root runs do not change desktop proxy settings. Point your browser's automatic proxy URL at {pac_url}{tail}."
                )
            }
            Self::Unsupported { reason } if reason.contains("administrator") => format!(
                "The local proxy is running, but updating macOS network proxy settings requires an administrator account. Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
            Self::Unsupported { .. } => format!(
                "The local proxy is running, and no supported desktop proxy setting was found here, so nothing was changed. Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
            Self::Failed { reason, .. } => format!(
                "The local proxy is running, but Latchet could not update the system proxy automatically ({reason}). Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
        }
    }
}

/// Outcome of restoring a previously saved system proxy setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// No backup file existed.
    NothingToRestore,
    /// The previous system proxy setting was restored and the backup removed.
    Restored,
    /// The user had already replaced Latchet's PAC with another setting; the
    /// user's setting was left untouched and the stale backup was removed.
    SkippedUserChanged,
    /// Restoration could not complete; the backup file was preserved so the
    /// user can retry or run `manual_command`.
    Failed {
        reason: String,
        manual_command: String,
    },
}

/// The setting Latchet replaced, stored so it can be restored verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedSystemProxy {
    /// The PAC URL Latchet wrote.
    pub pac_url: String,
    /// Earlier Latchet PAC URLs from prior port changes, kept so a sequence of
    /// half-failed multi-service port changes still matches and restores every
    /// service cleanly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_pac_urls: Vec<String>,
    /// Legacy single-value field kept for reading backups written by older
    /// builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_pac_url: Option<String>,
    /// Platform-specific previous state.
    pub backend: SavedBackend,
    /// Set before a restore, so that the next one can finish a half-done one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restoring: bool,
}

impl SavedSystemProxy {
    fn matches_pac_url(&self, url: &str) -> bool {
        url == self.pac_url
            || self.previous_pac_url.as_deref() == Some(url)
            || self.previous_pac_urls.iter().any(|u| u == url)
    }

    /// One-line executable command a user can run to restore the system proxy
    /// manually if automatic restoration failed.
    pub fn manual_restore_command(&self) -> String {
        self.backend.manual_restore_command()
    }
}

fn collect_previous_pac_urls(
    existing: Option<&SavedSystemProxy>,
    extra_current: Option<&str>,
    new_pac_url: &str,
) -> Vec<String> {
    let mut urls = Vec::new();
    let mut push_unique = |candidate: &str| {
        if !candidate.is_empty()
            && candidate != new_pac_url
            && !urls.iter().any(|u: &String| u == candidate)
        {
            urls.push(candidate.to_owned());
        }
    };
    if let Some(prev) = existing {
        for u in &prev.previous_pac_urls {
            push_unique(u);
        }
        if let Some(u) = prev.previous_pac_url.as_deref() {
            push_unique(u);
        }
        push_unique(&prev.pac_url);
    }
    if let Some(cur) = extra_current {
        push_unique(cur);
    }
    urls
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SavedBackend {
    #[cfg(any(target_os = "macos", test))]
    MacOs { services: Vec<MacServiceBackup> },
    #[cfg(any(target_os = "windows", test))]
    Windows {
        had_auto_config_url: bool,
        auto_config_url: Option<String>,
    },
    #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
    Gnome {
        mode: String,
        autoconfig_url: String,
    },
    #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
    Kde {
        path: PathBuf,
        had_file: bool,
        proxy_type: Option<String>,
        proxy_config_script: Option<String>,
    },
    #[cfg(test)]
    Mock { previous_pac: Option<String> },
}

impl SavedBackend {
    fn backend_name(&self) -> &'static str {
        match self {
            #[cfg(any(target_os = "macos", test))]
            Self::MacOs { .. } => "macos",
            #[cfg(any(target_os = "windows", test))]
            Self::Windows { .. } => "windows",
            #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
            Self::Gnome { .. } => "gnome",
            #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
            Self::Kde { .. } => "kde",
            #[cfg(test)]
            Self::Mock { .. } => "mock",
        }
    }

    fn restore_on_none(&self) -> bool {
        #[cfg(any(target_os = "macos", test))]
        if matches!(self, Self::MacOs { .. }) {
            return true;
        }
        // GNOME may have a half-failed apply where mode is still 'none' while
        // autoconfig-url was already changed to Latchet's PAC URL.
        #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
        if matches!(self, Self::Gnome { .. }) {
            return true;
        }
        false
    }

    fn restore_on_other(&self) -> bool {
        #[cfg(any(target_os = "macos", test))]
        if matches!(self, Self::MacOs { .. }) {
            return true;
        }
        #[cfg(any(target_os = "windows", test))]
        if matches!(self, Self::Windows { .. }) {
            return true;
        }
        false
    }

    fn manual_restore_command(&self) -> String {
        match self {
            #[cfg(any(target_os = "macos", test))]
            Self::MacOs { services } => {
                let cmds: Vec<String> = services
                    .iter()
                    .map(|s| {
                        let svc = shell_quote(&s.service);
                        if s.auto_proxy_enabled {
                            if let Some(url) = s.auto_proxy_url.as_deref() {
                                return format!(
                                    "networksetup -setautoproxyurl {svc} {}",
                                    shell_quote(url)
                                );
                            }
                        }
                        format!("networksetup -setautoproxystate {svc} off")
                    })
                    .collect();
                if cmds.is_empty() {
                    String::from("networksetup -setautoproxystate \"Wi-Fi\" off")
                } else {
                    cmds.join(" && ")
                }
            }
            #[cfg(any(target_os = "windows", test))]
            Self::Windows {
                had_auto_config_url,
                auto_config_url,
            } => {
                if *had_auto_config_url {
                    if let Some(old) = auto_config_url.as_deref() {
                        return format!(
                            "reg add \"{WIN_INET_KEY}\" /v AutoConfigURL /t REG_SZ /d \"{old}\" /f"
                        );
                    }
                }
                format!("reg delete \"{WIN_INET_KEY}\" /v AutoConfigURL /f")
            }
            #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
            Self::Gnome {
                mode,
                autoconfig_url,
            } => format!(
                "gsettings set org.gnome.system.proxy mode {} && gsettings set org.gnome.system.proxy autoconfig-url {}",
                shell_quote(mode),
                shell_quote(autoconfig_url)
            ),
            #[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
            Self::Kde {
                path,
                proxy_type,
                proxy_config_script,
                ..
            } => kde_manual_restore_command(
                kde_write_config_tool(),
                path,
                proxy_type.as_deref(),
                proxy_config_script.as_deref(),
            ),
            #[cfg(test)]
            Self::Mock { .. } => String::from("mock-restore-command"),
        }
    }
}

#[cfg(any(target_os = "macos", not(target_os = "windows"), test))]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn kde_write_config_tool() -> &'static str {
    if crate::sys::tool::find("kwriteconfig6").is_some() {
        return "kwriteconfig6";
    }
    if crate::sys::tool::find("kwriteconfig5").is_some() {
        return "kwriteconfig5";
    }
    if std::env::var("KDE_SESSION_VERSION").as_deref() == Ok("6") {
        "kwriteconfig6"
    } else {
        "kwriteconfig5"
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn kde_manual_restore_command(
    tool: &str,
    path: &Path,
    proxy_type: Option<&str>,
    proxy_config_script: Option<&str>,
) -> String {
    let file = shell_quote(&path.to_string_lossy());
    let pt = proxy_type.unwrap_or("0");
    let set_type = format!(
        "{tool} --file {file} --group 'Proxy Settings' --key ProxyType {}",
        shell_quote(pt)
    );
    let set_script = match proxy_config_script {
        Some(url) => format!(
            "{tool} --file {file} --group 'Proxy Settings' --key 'Proxy Config Script' {}",
            shell_quote(url)
        ),
        None => format!(
            "{tool} --file {file} --group 'Proxy Settings' --key 'Proxy Config Script' --delete"
        ),
    };
    format!("{set_type} && {set_script}")
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacServiceBackup {
    pub service: String,
    pub auto_proxy_enabled: bool,
    pub auto_proxy_url: Option<String>,
}

/// The reason given where no desktop was found, which the daemon tries again.
pub const NO_DESKTOP: &str = "no supported desktop environment detected";

/// True when `url` is a Latchet local-proxy PAC URL on loopback.
///
/// Requires exact `http://<loopback-host>:<valid-port>/latchet/proxy.pac` with
/// no userinfo, path prefix, query string, whitespace, or control characters so
/// a foreign URL can never spoof Latchet or inject config lines.
pub fn is_latchet_pac_url(url: &str) -> bool {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let Some(authority) = rest.strip_suffix("/latchet/proxy.pac") else {
        return false;
    };
    let (host, port_str) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((h, tail)) = inner.split_once("]:") else {
            return false;
        };
        (h, tail)
    } else {
        let Some((h, p)) = authority.split_once(':') else {
            return false;
        };
        (h, p)
    };
    let host_ok = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    let port_ok = !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|port| port > 0);
    host_ok && port_ok
}

/// Applies the local proxy's PAC URL to the system proxy in user mode.
///
/// Ephemeral nodes (`state_dir == None`), system services, and root runs never
/// modify system proxy settings and return `SystemProxyOutcome::Unsupported`
/// with a clear manual instruction.
pub fn apply(
    state_dir: Option<&Path>,
    pac_url: &str,
) -> (SystemProxyOutcome, Option<SavedSystemProxy>) {
    let Some(dir) = state_dir else {
        return (
            SystemProxyOutcome::Unsupported {
                reason: String::from("ephemeral nodes do not change system proxy settings"),
            },
            None,
        );
    };
    let backend = platform_backend();
    let backup_path = dir.join(BACKUP_FILE);
    apply_with_backend(backend.as_ref(), &backup_path, pac_url)
}

/// Restores the system proxy setting saved in `state_dir` (if any), returning
/// a detailed outcome including a one-line recovery command on failure.
///
/// The backend is always chosen from `saved.backend` (never from current
/// desktop environment variables) so switching desktops or running over
/// SSH/TTY can never run the wrong backend and silently discard the backup.
pub fn restore_report(state_dir: Option<&Path>) -> RestoreOutcome {
    let Some(dir) = state_dir else {
        return RestoreOutcome::NothingToRestore;
    };
    let backup_path = dir.join(BACKUP_FILE);
    if !backup_path.exists() {
        return RestoreOutcome::NothingToRestore;
    }
    let Some(saved) = load_backup(&backup_path) else {
        return RestoreOutcome::Failed {
            reason: format!(
                "could not parse saved system proxy backup at {}",
                backup_path.display()
            ),
            manual_command: format!(
                "Inspect {} and restore your OS proxy settings manually, then remove the file.",
                backup_path.display()
            ),
        };
    };
    let backend = restore_backend_for(&saved.backend);
    restore_with_backend(backend.as_ref(), &backup_path)
}

/// Restores the system proxy setting saved in `state_dir` (if any) and logs
/// an actionable manual recovery command if restoration fails.
pub fn restore(state_dir: Option<&Path>) -> bool {
    match restore_report(state_dir) {
        RestoreOutcome::Restored => true,
        RestoreOutcome::Failed {
            reason,
            manual_command,
        } => {
            tracing::warn!(
                reason,
                manual_command,
                "could not restore the previous system proxy setting; backup preserved"
            );
            false
        }
        RestoreOutcome::NothingToRestore | RestoreOutcome::SkippedUserChanged => false,
    }
}

/// Restores a stale backup on daemon startup when `--local-proxy` is off.
pub fn restore_stale(state_dir: Option<&Path>) {
    let _ = restore(state_dir);
}

/// Returns the manual restore command if `<state_dir>/system-proxy.json` is
/// still present (indicating a previous restore failed and preserved the backup).
pub fn pending_manual_restore(state_dir: &Path) -> Option<String> {
    let saved = load_backup(&state_dir.join(BACKUP_FILE))?;
    Some(saved.manual_restore_command())
}

// --- backend abstraction (tested with fault injection) ----------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CurrentProxy {
    /// No active proxy or PAC is configured.
    None { previous: SavedBackend },
    /// Active PAC already points at a Latchet local proxy.
    Latchet {
        pac_url: String,
        previous: SavedBackend,
    },
    /// Another proxy, PAC, WPAD, or Kiosk lock is active.
    Other { summary: String },
    /// Automatic configuration is unavailable or disallowed in this session.
    Unsupported { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApplyError {
    reason: String,
    /// True only when the backend verified that nothing on the OS was left
    /// modified (either step 0 failed, or every rollback step succeeded).
    /// When false, the caller MUST keep the backup file on disk.
    rollback_complete: bool,
}

impl ApplyError {
    fn unchanged(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            rollback_complete: true,
        }
    }

    #[cfg(any(not(target_os = "windows"), test))]
    fn partial(reason: impl Into<String>, rollback_complete: bool) -> Self {
        Self {
            reason: reason.into(),
            rollback_complete,
        }
    }
}

trait ProxyBackend {
    fn name(&self) -> &'static str;
    fn read(&self) -> CurrentProxy;
    fn apply(&self, pac_url: &str, previous: &SavedBackend) -> Result<(), ApplyError>;
    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String>;
}

/// True when something serves a Latchet PAC at this loopback URL now.
fn pac_is_served(url: &str) -> bool {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;
    let Some(authority) = url
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/latchet/proxy.pac"))
    else {
        return false;
    };
    let wait = std::time::Duration::from_millis(500);
    let answer = || -> std::io::Result<String> {
        let address = authority
            .to_socket_addrs()?
            .next()
            .ok_or(std::io::ErrorKind::NotFound)?;
        let mut stream = std::net::TcpStream::connect_timeout(&address, wait)?;
        stream.set_read_timeout(Some(wait))?;
        stream.set_write_timeout(Some(wait))?;
        // One write: a server that answers the first part and closes would reset
        // the connection when the rest arrives.
        stream.write_all(
            format!(
                "GET /latchet/proxy.pac HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )?;
        let mut head = Vec::new();
        // The script is small; a reset after it is as good as its end.
        let _ = stream.take(64 * 1024).read_to_end(&mut head);
        Ok(String::from_utf8_lossy(&head).into_owned())
    };
    answer().is_ok_and(|text| text.contains("FindProxyForURL"))
}

fn apply_with_backend(
    backend: &dyn ProxyBackend,
    backup_path: &Path,
    pac_url: &str,
) -> (SystemProxyOutcome, Option<SavedSystemProxy>) {
    if !is_latchet_pac_url(pac_url) {
        return (
            SystemProxyOutcome::Failed {
                backend: backend.name().to_owned(),
                reason: String::from("PAC URL must be a loopback Latchet proxy URL"),
            },
            None,
        );
    }
    let existing_backup = load_backup(backup_path);
    if backend.name() != "none" {
        if let Some(prev) = existing_backup.as_ref() {
            if prev.backend.backend_name() != backend.name() {
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason: format!(
                            "found an un-restored {} system proxy backup; restore it first with: {}",
                            prev.backend.backend_name(),
                            prev.manual_restore_command()
                        ),
                    },
                    existing_backup,
                );
            }
        }
    }
    match backend.read() {
        // A backup from an earlier run is still to be restored.
        CurrentProxy::Unsupported { reason } => {
            (SystemProxyOutcome::Unsupported { reason }, existing_backup)
        }
        CurrentProxy::Other { summary } => (
            SystemProxyOutcome::Conflict {
                backend: backend.name().to_owned(),
                existing: summary,
            },
            existing_backup,
        ),
        CurrentProxy::Latchet {
            pac_url: current,
            previous,
        } => {
            let ours = existing_backup
                .as_ref()
                .is_some_and(|saved| saved.matches_pac_url(&current));
            if current != pac_url && !ours && pac_is_served(&current) {
                return (
                    SystemProxyOutcome::Conflict {
                        backend: backend.name().to_owned(),
                        existing: format!("pac {current} of another running Latchet node"),
                    },
                    existing_backup,
                );
            }
            if current == pac_url {
                let saved = match existing_backup {
                    Some(b) => b,
                    None => {
                        let recovered = SavedSystemProxy {
                            pac_url: current,
                            previous_pac_urls: Vec::new(),
                            previous_pac_url: None,
                            backend: previous,
                            restoring: false,
                        };
                        if let Err(error) = write_backup(backup_path, &recovered) {
                            return (
                                SystemProxyOutcome::Failed {
                                    backend: backend.name().to_owned(),
                                    reason: format!("could not save proxy backup: {error}"),
                                },
                                None,
                            );
                        }
                        recovered
                    }
                };
                return (
                    SystemProxyOutcome::AlreadyLatchet {
                        backend: backend.name().to_owned(),
                        pac_url: pac_url.to_owned(),
                    },
                    Some(saved),
                );
            }
            // Port change: keep the original pre-Latchet setting AND record both
            // the old and new Latchet PAC URLs BEFORE touching the OS. If writing
            // the backup fails, abort without touching the OS; if apply fails
            // halfway, keep the backup so restore can still revert cleanly.
            let original = existing_backup
                .as_ref()
                .map(|b| b.backend.clone())
                .unwrap_or(previous);
            let saved = SavedSystemProxy {
                pac_url: pac_url.to_owned(),
                previous_pac_urls: collect_previous_pac_urls(
                    existing_backup.as_ref(),
                    Some(&current),
                    pac_url,
                ),
                previous_pac_url: None,
                backend: original.clone(),
                restoring: false,
            };
            if let Err(error) = write_backup(backup_path, &saved) {
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason: format!("could not save proxy backup: {error}"),
                    },
                    existing_backup,
                );
            }
            if let Err(err) = backend.apply(pac_url, &original) {
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason: err.reason,
                    },
                    Some(saved),
                );
            }
            (
                SystemProxyOutcome::Applied {
                    backend: backend.name().to_owned(),
                    pac_url: pac_url.to_owned(),
                },
                Some(saved),
            )
        }
        CurrentProxy::None { previous } => {
            // Preserve the original backup if a previous run already saved it.
            let original = existing_backup
                .as_ref()
                .map(|b| b.backend.clone())
                .unwrap_or(previous);
            let saved = SavedSystemProxy {
                pac_url: pac_url.to_owned(),
                previous_pac_urls: collect_previous_pac_urls(
                    existing_backup.as_ref(),
                    None,
                    pac_url,
                ),
                previous_pac_url: None,
                backend: original.clone(),
                restoring: false,
            };
            let wrote_new_backup = existing_backup.is_none();
            if let Err(error) = write_backup(backup_path, &saved) {
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason: format!("could not save proxy backup: {error}"),
                    },
                    existing_backup,
                );
            }
            if let Err(err) = backend.apply(pac_url, &original) {
                // Only remove a freshly created backup if the backend confirmed
                // nothing was left changed on the OS.
                if wrote_new_backup && err.rollback_complete {
                    let _ = std::fs::remove_file(backup_path);
                }
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason: err.reason,
                    },
                    if wrote_new_backup && err.rollback_complete {
                        None
                    } else {
                        Some(saved)
                    },
                );
            }
            (
                SystemProxyOutcome::Applied {
                    backend: backend.name().to_owned(),
                    pac_url: pac_url.to_owned(),
                },
                Some(saved),
            )
        }
    }
}

fn restore_with_backend(backend: &dyn ProxyBackend, backup_path: &Path) -> RestoreOutcome {
    let Some(saved) = load_backup(backup_path) else {
        return RestoreOutcome::NothingToRestore;
    };
    // Never allow a mismatched backend to inspect or discard a backup belonging
    // to another desktop/platform backend.
    if backend.name() == "none" {
        if let CurrentProxy::Unsupported { reason } = backend.read() {
            return RestoreOutcome::Failed {
                reason,
                manual_command: saved.manual_restore_command(),
            };
        }
    }
    if backend.name() != saved.backend.backend_name() {
        return RestoreOutcome::Failed {
            reason: format!(
                "saved system proxy backup is for {}, which is not available in this session",
                saved.backend.backend_name()
            ),
            manual_command: saved.manual_restore_command(),
        };
    }
    let should_restore = match backend.read() {
        CurrentProxy::Latchet { pac_url, .. } => saved.matches_pac_url(&pac_url),
        // On macOS, a specific service may still hold our PAC or an enabled old
        // URL from a half-failed restore; on GNOME, a half-failed apply may
        // leave mode='none' with our PAC in autoconfig-url; on Windows,
        // `ProxyEnable=1` can be enabled while our `AutoConfigURL` is still set.
        // Every backend verifies before modifying anything.
        CurrentProxy::None { .. } if saved.backend.restore_on_none() => true,
        CurrentProxy::Other { .. } if saved.backend.restore_on_other() => true,
        // Never delete the backup when the backend cannot be read or accessed.
        CurrentProxy::Unsupported { reason } => {
            return RestoreOutcome::Failed {
                reason,
                manual_command: saved.manual_restore_command(),
            };
        }
        CurrentProxy::None { .. } | CurrentProxy::Other { .. } => false,
    };
    if should_restore {
        let marked = SavedSystemProxy {
            restoring: true,
            ..saved.clone()
        };
        if let Err(error) = write_backup(backup_path, &marked) {
            tracing::debug!(%error, "could not mark the proxy backup before restoring it");
        }
        if let Err(reason) = backend.restore(&saved) {
            // Preserve the backup file so the user can retry or run manual_command.
            return RestoreOutcome::Failed {
                reason,
                manual_command: saved.manual_restore_command(),
            };
        }
        let _ = std::fs::remove_file(backup_path);
        RestoreOutcome::Restored
    } else {
        let _ = std::fs::remove_file(backup_path);
        RestoreOutcome::SkippedUserChanged
    }
}

fn load_backup(path: &Path) -> Option<SavedSystemProxy> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_backup(path: &Path, saved: &SavedSystemProxy) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec(saved)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    // Write to a fresh owner-only temporary file (O_CREAT|O_EXCL, 0600 on Unix)
    // and atomically rename so a crash or symlink race cannot corrupt it.
    let mut seq = 0u32;
    loop {
        let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
        match crate::sys::private_file::write_new(&tmp, &bytes) {
            Ok(()) => {
                if let Err(err) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && seq < 100 => {
                seq += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

// --- platform selection -----------------------------------------------------

#[cfg(target_os = "macos")]
fn platform_backend() -> Box<dyn ProxyBackend> {
    Box::new(MacOsBackend::new(RealMacOsOps))
}

#[cfg(target_os = "macos")]
fn restore_backend_for(saved: &SavedBackend) -> Box<dyn ProxyBackend> {
    match saved {
        SavedBackend::MacOs { .. } => Box::new(MacOsBackend::new(RealMacOsOps)),
        #[cfg(test)]
        _ => Box::new(UnsupportedBackend(
            "saved system proxy backup belongs to a different platform",
        )),
    }
}

#[cfg(target_os = "windows")]
fn platform_backend() -> Box<dyn ProxyBackend> {
    Box::new(WindowsBackend)
}

#[cfg(target_os = "windows")]
fn restore_backend_for(saved: &SavedBackend) -> Box<dyn ProxyBackend> {
    match saved {
        SavedBackend::Windows { .. } => Box::new(WindowsBackend),
        #[cfg(test)]
        _ => Box::new(UnsupportedBackend(
            "saved system proxy backup belongs to a different platform",
        )),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_backend() -> Box<dyn ProxyBackend> {
    // Only non-root user runs modify desktop proxy settings. System services
    // and root/sudo/su runs never touch desktop configuration or D-Bus.
    if is_linux_root() {
        return Box::new(UnsupportedBackend(
            "running as root; system services do not change desktop proxy settings",
        ));
    }
    if is_kde_session() {
        if let Some(path) = kioslaverc_path() {
            return Box::new(KdeBackend { path });
        }
    }
    if is_gnome_session() && GnomeBackend::new(RealGnomeOps).available() {
        return Box::new(GnomeBackend::new(RealGnomeOps));
    }
    Box::new(UnsupportedBackend(NO_DESKTOP))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn restore_backend_for(saved: &SavedBackend) -> Box<dyn ProxyBackend> {
    if is_linux_root() {
        return Box::new(UnsupportedBackend(
            "running as root; system services do not change desktop proxy settings",
        ));
    }
    match saved {
        SavedBackend::Gnome { .. } => Box::new(GnomeBackend::new(RealGnomeOps)),
        SavedBackend::Kde { path, .. } => Box::new(KdeBackend { path: path.clone() }),
        #[cfg(test)]
        _ => Box::new(UnsupportedBackend(
            "saved system proxy backup belongs to a different platform",
        )),
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
struct UnsupportedBackend(&'static str);

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
impl ProxyBackend for UnsupportedBackend {
    fn name(&self) -> &'static str {
        "none"
    }
    fn read(&self) -> CurrentProxy {
        CurrentProxy::Unsupported {
            reason: self.0.to_owned(),
        }
    }
    fn apply(&self, _pac_url: &str, _previous: &SavedBackend) -> Result<(), ApplyError> {
        Err(ApplyError::unchanged(self.0))
    }
    fn restore(&self, _saved: &SavedSystemProxy) -> Result<(), String> {
        Err(self.0.to_owned())
    }
}

// --- macOS backend (networksetup) -------------------------------------------

#[cfg(any(target_os = "macos", test))]
trait MacOsOps {
    fn is_root(&self) -> bool;
    fn is_admin_user(&self) -> bool;
    fn scutil_proxy(&self) -> SystemProxy;
    fn list_services(&self) -> Option<String>;
    fn get_manual_proxy(&self, flag: &str, service: &str) -> Option<String>;
    fn get_auto_discovery(&self, service: &str) -> Option<String>;
    fn get_auto_proxy_url(&self, service: &str) -> Option<String>;
    fn set_auto_proxy_url(&self, service: &str, url: &str) -> Result<(), String>;
    fn set_auto_proxy_state(&self, service: &str, on: bool) -> Result<(), String>;
}

#[cfg(target_os = "macos")]
struct RealMacOsOps;

#[cfg(target_os = "macos")]
impl MacOsOps for RealMacOsOps {
    fn is_root(&self) -> bool {
        // Fail closed if either effective or real UID cannot be read or is 0.
        parse_unix_uid_is_root(run_stdout("id", &["-u"]).as_deref())
            || parse_unix_uid_is_root(run_stdout("id", &["-ru"]).as_deref())
    }

    fn is_admin_user(&self) -> bool {
        // Apple's `networksetup` carries the systemconfiguration.network
        // entitlement and updates proxy settings without prompting for accounts
        // in the local `admin` group; standard accounts would trigger blocking
        // GUI auth dialogs.
        run_stdout("id", &["-Gn"])
            .is_some_and(|groups| groups.split_whitespace().any(|g| g == "admin"))
    }

    fn scutil_proxy(&self) -> SystemProxy {
        proxy_detect::macos_scutil_proxy()
    }

    fn list_services(&self) -> Option<String> {
        run_stdout("networksetup", &["-listallnetworkservices"])
    }

    fn get_manual_proxy(&self, flag: &str, service: &str) -> Option<String> {
        run_stdout("networksetup", &[flag, service])
    }

    fn get_auto_discovery(&self, service: &str) -> Option<String> {
        run_stdout("networksetup", &["-getproxyautodiscovery", service])
    }

    fn get_auto_proxy_url(&self, service: &str) -> Option<String> {
        run_stdout("networksetup", &["-getautoproxyurl", service])
    }

    fn set_auto_proxy_url(&self, service: &str, url: &str) -> Result<(), String> {
        run_checked("networksetup", &["-setautoproxyurl", service, url])
    }

    fn set_auto_proxy_state(&self, service: &str, on: bool) -> Result<(), String> {
        let state = if on { "on" } else { "off" };
        run_checked("networksetup", &["-setautoproxystate", service, state])
    }
}

#[cfg(any(target_os = "macos", test))]
struct MacOsBackend<O: MacOsOps> {
    ops: O,
}

#[cfg(any(target_os = "macos", test))]
impl<O: MacOsOps> MacOsBackend<O> {
    fn new(ops: O) -> Self {
        Self { ops }
    }

    /// True for a saved service that still exists, disabled ones included. A
    /// removed or renamed one cannot be changed and must not stop the others.
    /// When the list cannot be read, every service counts as present.
    fn presence(&self) -> impl Fn(&MacServiceBackup) -> bool {
        let list = self.ops.list_services();
        move |entry| {
            list.as_deref().is_none_or(|list| {
                list.lines().any(|line| {
                    let line = line.trim();
                    line.strip_prefix('*').unwrap_or(line) == entry.service
                })
            })
        }
    }

    fn restore_service(&self, entry: &MacServiceBackup) -> Result<(), String> {
        if entry.auto_proxy_enabled {
            if let Some(old_url) = entry.auto_proxy_url.as_deref() {
                self.ops.set_auto_proxy_url(&entry.service, old_url)?;
                Ok(())
            } else {
                // Never leave a dead Latchet PAC enabled if a backup recorded
                // enabled=true with no URL.
                self.ops.set_auto_proxy_state(&entry.service, false)
            }
        } else {
            if let Some(old_url) = entry.auto_proxy_url.as_deref() {
                // On macOS `-setautoproxyurl` implicitly enables auto-proxy, so
                // `-setautoproxystate off` must follow. If the second call
                // fails, we return Err so the backup stays on disk and retry
                // matches `url == entry.auto_proxy_url && enabled` to finish
                // turning it off.
                self.ops.set_auto_proxy_url(&entry.service, old_url)?;
            }
            self.ops.set_auto_proxy_state(&entry.service, false)
        }
    }
}

#[cfg(any(target_os = "macos", test))]
impl<O: MacOsOps> ProxyBackend for MacOsBackend<O> {
    fn name(&self) -> &'static str {
        "macos"
    }

    fn read(&self) -> CurrentProxy {
        if self.ops.is_root() {
            return CurrentProxy::Unsupported {
                reason: String::from(
                    "running as root; system services do not change system proxy settings",
                ),
            };
        }
        if !self.ops.is_admin_user() {
            return CurrentProxy::Unsupported {
                reason: String::from(
                    "changing macOS system proxy requires an administrator account",
                ),
            };
        }
        let Some(list_out) = self.ops.list_services() else {
            return CurrentProxy::Unsupported {
                reason: String::from("networksetup is not available"),
            };
        };
        let services = parse_macos_services(&list_out);
        if services.is_empty() {
            return CurrentProxy::Unsupported {
                reason: String::from("no enabled macOS network services found"),
            };
        }
        // Read `scutil --proxy` directly (never falling back to shell HTTP_PROXY
        // env vars) so any global proxy app or WPAD is respected.
        let active = self.ops.scutil_proxy();
        if let Some(conflict) = non_latchet_setting(&active) {
            return CurrentProxy::Other { summary: conflict };
        }
        let mut backups = Vec::new();
        let mut latchet_pacs = Vec::new();
        for service in services {
            for (flag, label) in [
                ("-getwebproxy", "http"),
                ("-getsecurewebproxy", "https"),
                ("-getsocksfirewallproxy", "socks"),
            ] {
                let Some(out) = self.ops.get_manual_proxy(flag, &service) else {
                    return CurrentProxy::Unsupported {
                        reason: format!("could not read macOS {label} proxy for {service}"),
                    };
                };
                if let Some((host, port)) = parse_macos_manual_proxy(&out) {
                    return CurrentProxy::Other {
                        summary: format!("{label} {host}:{port}"),
                    };
                }
            }
            let Some(wpad_out) = self.ops.get_auto_discovery(&service) else {
                return CurrentProxy::Unsupported {
                    reason: format!("could not read macOS auto proxy discovery for {service}"),
                };
            };
            if parse_macos_auto_discovery(&wpad_out) {
                return CurrentProxy::Other {
                    summary: String::from("wpad"),
                };
            }
            let Some(auto_out) = self.ops.get_auto_proxy_url(&service) else {
                // Never skip a service whose PAC state could not be read: doing
                // so could overwrite an unreadable corporate PAC later.
                return CurrentProxy::Unsupported {
                    reason: format!("could not read macOS auto proxy URL for {service}"),
                };
            };
            let (enabled, url) = parse_macos_autoproxy(&auto_out);
            let is_latchet = enabled && url.as_deref().is_some_and(is_latchet_pac_url);
            if enabled && !is_latchet {
                let summary = match url.as_deref() {
                    Some(u) => format!("pac {}", proxy_detect::without_credentials(u)),
                    None => String::from("autoproxy enabled"),
                };
                return CurrentProxy::Other { summary };
            }
            if is_latchet {
                if let Some(u) = url.clone() {
                    latchet_pacs.push(u);
                }
                // Never record a Latchet PAC as the pre-Latchet setting to restore to.
                backups.push(MacServiceBackup {
                    service,
                    auto_proxy_enabled: false,
                    auto_proxy_url: None,
                });
            } else {
                backups.push(MacServiceBackup {
                    service,
                    auto_proxy_enabled: enabled,
                    auto_proxy_url: url,
                });
            }
        }
        let all_same_latchet = !latchet_pacs.is_empty()
            && latchet_pacs.len() == backups.len()
            && latchet_pacs
                .first()
                .is_some_and(|first| latchet_pacs.iter().all(|u| u == first));
        let previous = SavedBackend::MacOs { services: backups };
        if all_same_latchet {
            CurrentProxy::Latchet {
                pac_url: latchet_pacs.remove(0),
                previous,
            }
        } else {
            CurrentProxy::None { previous }
        }
    }

    fn apply(&self, pac_url: &str, previous: &SavedBackend) -> Result<(), ApplyError> {
        // Modify ONLY the exact services that `read()` checked and recorded in
        // `previous`; never re-enumerate and write to unbacked-up services.
        #[allow(irrefutable_let_patterns)]
        let SavedBackend::MacOs { services } = previous
        else {
            return Err(ApplyError::unchanged(
                "missing macOS network service backup",
            ));
        };
        if services.is_empty() {
            return Err(ApplyError::unchanged(
                "no macOS network services to configure",
            ));
        }
        let mut applied: Vec<&MacServiceBackup> = Vec::new();
        let present = self.presence();
        if !services.iter().any(&present) {
            return Err(ApplyError::unchanged(
                "none of the saved macOS network services exists now",
            ));
        }
        for entry in services.iter().filter(|entry| present(entry)) {
            if let Err(err) = self.ops.set_auto_proxy_url(&entry.service, pac_url) {
                let mut rollback_ok = true;
                for done in applied {
                    if self.restore_service(done).is_err() {
                        rollback_ok = false;
                    }
                }
                return Err(ApplyError::partial(err, rollback_ok));
            }
            applied.push(entry);
        }
        Ok(())
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        #[allow(irrefutable_let_patterns)]
        let SavedBackend::MacOs { services } = &saved.backend
        else {
            return Err(format!(
                "backup belongs to {} backend, not {}",
                saved.backend.backend_name(),
                self.name()
            ));
        };
        let mut first_err: Option<String> = None;
        let present = self.presence();
        for entry in services.iter().filter(|entry| present(entry)) {
            let Some(current_out) = self.ops.get_auto_proxy_url(&entry.service) else {
                if first_err.is_none() {
                    first_err = Some(format!(
                        "could not read macOS auto proxy URL for {}",
                        entry.service
                    ));
                }
                continue;
            };
            let (enabled, url) = parse_macos_autoproxy(&current_out);
            let points_to_latchet =
                enabled && url.as_deref().is_some_and(|u| saved.matches_pac_url(u));
            // Recover from a half-failed previous restore where we wrote back
            // a disabled old URL (which implicitly set Enabled: Yes) before
            // `-setautoproxystate off` failed.
            // Only after a restore of ours: the user may have turned that
            // address back on.
            let half_restored_disabled_old = saved.restoring
                && !entry.auto_proxy_enabled
                && enabled
                && entry.auto_proxy_url.is_some()
                && url == entry.auto_proxy_url;
            if !points_to_latchet && !half_restored_disabled_old {
                continue;
            }
            let res = if half_restored_disabled_old {
                self.ops.set_auto_proxy_state(&entry.service, false)
            } else {
                self.restore_service(entry)
            };
            if let Err(err) = res {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn non_latchet_setting(proxy: &SystemProxy) -> Option<String> {
    if !proxy.set {
        return None;
    }
    let others: Vec<&str> = proxy
        .settings
        .iter()
        .filter(|setting| !setting.strip_prefix("pac ").is_some_and(is_latchet_pac_url))
        .map(String::as_str)
        .collect();
    if others.is_empty() {
        None
    } else {
        Some(others.join(", "))
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_services(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('*')
                && !line.starts_with("An asterisk")
                && !line.contains("denotes that a network service is disabled")
        })
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_autoproxy(text: &str) -> (bool, Option<String>) {
    let mut enabled = false;
    let mut url: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Enabled:") {
            enabled = rest.trim().eq_ignore_ascii_case("yes");
        } else if let Some(rest) = line.strip_prefix("URL:") {
            let val = rest.trim();
            if !val.is_empty() && val != "(null)" {
                url = Some(val.to_owned());
            }
        }
    }
    (enabled, url)
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_manual_proxy(text: &str) -> Option<(String, String)> {
    let mut enabled = false;
    let mut host = String::new();
    let mut port = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Enabled:") {
            enabled = rest.trim().eq_ignore_ascii_case("yes");
        } else if let Some(rest) = line.strip_prefix("Server:") {
            host = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("Port:") {
            port = rest.trim().to_owned();
        }
    }
    if enabled && !host.is_empty() {
        Some((host, port))
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_auto_discovery(text: &str) -> bool {
    text.lines().any(|line| {
        line.strip_prefix("Auto Proxy Discovery:")
            .is_some_and(|rest| rest.trim().eq_ignore_ascii_case("on"))
    })
}

// --- Windows backend (HKCU Internet Settings + WinINet) ---------------------

#[cfg(any(target_os = "windows", test))]
const WIN_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(target_os = "windows")]
struct WindowsBackend;

#[cfg(target_os = "windows")]
impl ProxyBackend for WindowsBackend {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn read(&self) -> CurrentProxy {
        if is_windows_system_account() {
            return CurrentProxy::Unsupported {
                reason: String::from(
                    "running as a Windows service account; system services do not change user proxy settings",
                ),
            };
        }
        let Some(text) = run_stdout("reg", &["query", WIN_INET_KEY]) else {
            return CurrentProxy::Unsupported {
                reason: String::from("could not query Windows Internet Settings"),
            };
        };
        parse_windows_reg_state(&text)
    }

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), ApplyError> {
        run_checked(
            "reg",
            &[
                "add",
                WIN_INET_KEY,
                "/v",
                "AutoConfigURL",
                "/t",
                "REG_SZ",
                "/d",
                pac_url,
                "/f",
            ],
        )
        .map_err(ApplyError::unchanged)?;
        notify_wininet();
        Ok(())
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        #[allow(irrefutable_let_patterns)]
        let SavedBackend::Windows {
            had_auto_config_url,
            auto_config_url,
        } = &saved.backend
        else {
            return Err(format!(
                "backup belongs to {} backend, not {}",
                saved.backend.backend_name(),
                self.name()
            ));
        };
        // Re-check `AutoConfigURL` directly so we never touch a different PAC
        // URL the user configured later, and so we still clean up our PAC even
        // if a manual proxy (`ProxyEnable=1`) was enabled alongside it.
        let text = run_stdout("reg", &["query", WIN_INET_KEY])
            .ok_or_else(|| String::from("could not query Windows Internet Settings"))?;
        let current_auto = parse_windows_auto_config_url(&text);
        if !current_auto
            .as_deref()
            .is_some_and(|u| saved.matches_pac_url(u))
        {
            return Ok(());
        }
        if *had_auto_config_url {
            if let Some(old) = auto_config_url.as_deref() {
                run_checked(
                    "reg",
                    &[
                        "add",
                        WIN_INET_KEY,
                        "/v",
                        "AutoConfigURL",
                        "/t",
                        "REG_SZ",
                        "/d",
                        old,
                        "/f",
                    ],
                )?;
            }
        } else {
            run_checked(
                "reg",
                &["delete", WIN_INET_KEY, "/v", "AutoConfigURL", "/f"],
            )?;
        }
        notify_wininet();
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn is_windows_system_account() -> bool {
    let Some(output) = run_stdout("whoami", &["/user", "/fo", "csv", "/nh"]) else {
        // Conservative default when the process token SID cannot be queried.
        return true;
    };
    let Some(sid) = parse_windows_user_sid(&output) else {
        return true;
    };
    is_windows_service_sid(&sid)
}

/// Extracts the SID column from `whoami /user /fo csv /nh` output
/// (`"DOMAIN\User","S-1-5-..."`). Checking the token SID avoids relying on
/// localized account names or mutable environment variables.
#[cfg(any(target_os = "windows", test))]
fn parse_windows_user_sid(csv_output: &str) -> Option<String> {
    let line = csv_output.lines().find(|l| !l.trim().is_empty())?.trim();
    let (_, raw_sid) = line.rsplit_once(',')?;
    let sid = raw_sid.trim().trim_matches('"').trim();
    if sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    {
        Some(sid.to_owned())
    } else {
        None
    }
}

/// Returns true for built-in Windows service SIDs: LocalSystem (`S-1-5-18`),
/// LocalService (`S-1-5-19`), NetworkService (`S-1-5-20`), and virtual service
/// accounts (`S-1-5-80-*`).
#[cfg(any(target_os = "windows", test))]
fn is_windows_service_sid(sid: &str) -> bool {
    sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" || sid.starts_with("S-1-5-80-")
}

/// Notifies WinINet (Edge, Chrome, .NET, WinHTTP) that Internet Settings
/// changed so the updated PAC URL takes effect immediately without reopening
/// the browser.
#[cfg(target_os = "windows")]
fn notify_wininet() {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    type InternetSetOptionFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32;

    let dll: Vec<u16> = "wininet.dll\0".encode_utf16().collect();
    // SAFETY: `dll` is a valid NUL-terminated UTF-16 string and
    // LOAD_LIBRARY_SEARCH_SYSTEM32 restricts loading to System32, preventing
    // DLL search-order hijacking.
    let module = unsafe {
        LoadLibraryExW(
            dll.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return;
    }
    // SAFETY: `module` is a live handle returned by LoadLibraryExW and the proc
    // name is a valid NUL-terminated ASCII string.
    let proc = unsafe { GetProcAddress(module, c"InternetSetOptionW".as_ptr().cast()) };
    if let Some(symbol) = proc {
        // SAFETY: `InternetSetOptionW` in wininet.dll has the exact `stdcall`/
        // `system` ABI signature `(HINTERNET, DWORD, LPVOID, DWORD) -> BOOL`.
        let set_option: InternetSetOptionFn = unsafe { std::mem::transmute(symbol) };
        // SAFETY: Passing NULL handle/buffer with length 0 is the documented
        // call sequence for SETTINGS_CHANGED and REFRESH notifications.
        unsafe {
            let _ = set_option(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = set_option(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }
    // SAFETY: `module` was obtained from LoadLibraryExW above and is freed once.
    unsafe {
        let _ = FreeLibrary(module);
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_reg_state(text: &str) -> CurrentProxy {
    let mut proxy_enable = false;
    let mut proxy_server: Option<String> = None;
    let mut auto_config_url: Option<String> = None;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0];
        let kind = parts[1];
        let value = parts[2..].join(" ").trim().to_owned();
        if name.eq_ignore_ascii_case("ProxyEnable") && kind.eq_ignore_ascii_case("REG_DWORD") {
            proxy_enable = proxy_detect::is_reg_dword_nonzero(&value);
        } else if name.eq_ignore_ascii_case("ProxyServer")
            && (kind.eq_ignore_ascii_case("REG_SZ") || kind.eq_ignore_ascii_case("REG_EXPAND_SZ"))
            && !value.is_empty()
        {
            proxy_server = Some(value);
        } else if name.eq_ignore_ascii_case("AutoConfigURL")
            && (kind.eq_ignore_ascii_case("REG_SZ") || kind.eq_ignore_ascii_case("REG_EXPAND_SZ"))
            && !value.is_empty()
        {
            auto_config_url = Some(value);
        }
    }
    if proxy_enable {
        let summary = match proxy_server {
            Some(server) => format!("manual {}", proxy_detect::without_credentials(&server)),
            None => String::from("manual proxy"),
        };
        return CurrentProxy::Other { summary };
    }
    if let Some(url) = auto_config_url {
        if is_latchet_pac_url(&url) {
            return CurrentProxy::Latchet {
                pac_url: url,
                previous: SavedBackend::Windows {
                    had_auto_config_url: false,
                    auto_config_url: None,
                },
            };
        }
        return CurrentProxy::Other {
            summary: format!("pac {}", proxy_detect::without_credentials(&url)),
        };
    }
    CurrentProxy::None {
        previous: SavedBackend::Windows {
            had_auto_config_url: false,
            auto_config_url: None,
        },
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_auto_config_url(text: &str) -> Option<String> {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0].eq_ignore_ascii_case("AutoConfigURL")
            && (parts[1].eq_ignore_ascii_case("REG_SZ")
                || parts[1].eq_ignore_ascii_case("REG_EXPAND_SZ"))
        {
            let value = parts[2..].join(" ").trim().to_owned();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

// --- Linux backends (GNOME gsettings & KDE kioslaverc) ----------------------

/// Fail-closed parser for `id -u` / `id -ru` output: missing, empty,
/// unparseable, or `"0"` all count as root so unknown privilege states never
/// modify system proxy settings.
#[cfg(any(target_os = "macos", test))]
fn parse_unix_uid_is_root(output: Option<&str>) -> bool {
    let Some(raw) = output else {
        return true;
    };
    match raw.trim().parse::<u32>() {
        Ok(0) => true,
        Ok(_) => false,
        Err(_) => true,
    }
}

/// Fail-closed parser for `/proc/self/status`: treats missing/malformed `Uid:`
/// lines or a real/effective UID of 0 as root.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn parse_proc_status_is_root(status: &str) -> bool {
    let Some(uid_line) = status.lines().find_map(|l| l.strip_prefix("Uid:")) else {
        return true;
    };
    let mut parts = uid_line.split_whitespace();
    let Some(ruid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return true;
    };
    let Some(euid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return true;
    };
    ruid == 0 || euid == 0
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_linux_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| parse_proc_status_is_root(&s))
        .unwrap_or(true)
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn is_gnome_desktop_env(xdg_current_desktop: Option<&str>) -> bool {
    let Some(desktop) = xdg_current_desktop else {
        return false;
    };
    desktop.split(':').any(|part| {
        matches!(
            part.trim().to_ascii_lowercase().as_str(),
            "gnome" | "ubuntu" | "cinnamon" | "mate" | "unity" | "budgie" | "pantheon"
        )
    })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_gnome_session() -> bool {
    is_gnome_desktop_env(desktop_env("XDG_CURRENT_DESKTOP").as_deref())
}

/// A variable of the desktop session. A user service that started before the
/// desktop does not have it; the user's service manager gets it later.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn desktop_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            let shown = run_stdout("systemctl", &["--user", "show-environment"])?;
            shown_variable(&shown, name)
        })
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn shown_variable(shown: &str, name: &str) -> Option<String> {
    shown.lines().find_map(|line| {
        let value = line.strip_prefix(name)?.strip_prefix('=')?;
        (!value.is_empty()).then(|| value.to_owned())
    })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_kde_session() -> bool {
    desktop_env("KDE_FULL_SESSION").is_some()
        || desktop_env("XDG_CURRENT_DESKTOP")
            .is_some_and(|v| v.to_ascii_lowercase().contains("kde"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn kioslaverc_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("kioslaverc"));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".config").join("kioslaverc"))
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
trait GnomeOps {
    fn get(&self, key: &str) -> Option<String>;
    fn set(&self, key: &str, value: &str) -> Result<(), String>;
    fn manual_summary(&self) -> String;
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
struct RealGnomeOps;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl GnomeOps for RealGnomeOps {
    fn get(&self, key: &str) -> Option<String> {
        run_stdout("gsettings", &["get", "org.gnome.system.proxy", key])
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        run_checked("gsettings", &["set", "org.gnome.system.proxy", key, value])
    }

    fn manual_summary(&self) -> String {
        let detected = proxy_detect::system_proxy();
        if detected.set {
            detected.settings.join(", ")
        } else {
            String::from("manual proxy")
        }
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
struct GnomeBackend<O: GnomeOps> {
    ops: O,
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
impl<O: GnomeOps> GnomeBackend<O> {
    fn new(ops: O) -> Self {
        Self { ops }
    }

    /// `gsettings set` exits 0 even when dconf could not save, as without a
    /// session bus, so the values are read back.
    fn check_saved(&self, mode: &str, url: &str) -> Result<(), String> {
        let read = |key| self.ops.get(key).map(|raw| unquote_gsettings(&raw));
        if read("mode").as_deref() == Some(mode) && read("autoconfig-url").as_deref() == Some(url) {
            return Ok(());
        }
        Err(String::from("GNOME did not save the change"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    fn available(&self) -> bool {
        self.ops.get("mode").is_some()
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
impl<O: GnomeOps> ProxyBackend for GnomeBackend<O> {
    fn name(&self) -> &'static str {
        "gnome"
    }

    fn read(&self) -> CurrentProxy {
        let Some(mode_raw) = self.ops.get("mode") else {
            return CurrentProxy::Unsupported {
                reason: String::from("gsettings schema org.gnome.system.proxy is not available"),
            };
        };
        // Never treat a failed `autoconfig-url` read as empty (WPAD), which
        // would cause restore to drop the backup or apply to lose the old URL.
        let Some(pac_raw) = self.ops.get("autoconfig-url") else {
            return CurrentProxy::Unsupported {
                reason: String::from("could not read GNOME proxy autoconfig-url"),
            };
        };
        let mode = unquote_gsettings(&mode_raw);
        let pac = unquote_gsettings(&pac_raw);
        match mode.as_str() {
            "manual" => CurrentProxy::Other {
                summary: self.ops.manual_summary(),
            },
            "auto" if pac.is_empty() => CurrentProxy::Other {
                summary: String::from("wpad"),
            },
            "auto" => {
                if is_latchet_pac_url(&pac) {
                    CurrentProxy::Latchet {
                        pac_url: pac,
                        previous: SavedBackend::Gnome {
                            mode: String::from("none"),
                            autoconfig_url: String::new(),
                        },
                    }
                } else {
                    CurrentProxy::Other {
                        summary: format!("pac {}", proxy_detect::without_credentials(&pac)),
                    }
                }
            }
            _ => CurrentProxy::None {
                previous: SavedBackend::Gnome {
                    mode,
                    autoconfig_url: pac,
                },
            },
        }
    }

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), ApplyError> {
        // Capture the exact pre-step-1 state so a step-2 failure rolls back
        // both autoconfig-url and mode to what was active right before step 1.
        // On a port change that returns to the prior Latchet PAC URL (never
        // WPAD or an old disabled corporate PAC); on initial apply it returns
        // to the user's pre-Latchet setting.
        let Some(before_mode_raw) = self.ops.get("mode") else {
            return Err(ApplyError::unchanged("could not read GNOME proxy mode"));
        };
        let Some(before_url_raw) = self.ops.get("autoconfig-url") else {
            return Err(ApplyError::unchanged(
                "could not read GNOME proxy autoconfig-url",
            ));
        };
        let before_mode = unquote_gsettings(&before_mode_raw);
        let before_url = unquote_gsettings(&before_url_raw);

        self.ops
            .set("autoconfig-url", pac_url)
            .map_err(ApplyError::unchanged)?;
        if let Err(err) = self.ops.set("mode", "auto") {
            let url_ok = self.ops.set("autoconfig-url", &before_url).is_ok();
            let mode_ok = match self.ops.get("mode") {
                Some(now_raw) if unquote_gsettings(&now_raw) == before_mode => true,
                _ => self.ops.set("mode", &before_mode).is_ok(),
            };
            return Err(ApplyError::partial(err, url_ok && mode_ok));
        }
        self.check_saved("auto", pac_url)
            .map_err(ApplyError::unchanged)
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        let SavedBackend::Gnome {
            mode,
            autoconfig_url,
        } = &saved.backend
        else {
            return Err(format!(
                "backup belongs to {} backend, not {}",
                saved.backend.backend_name(),
                self.name()
            ));
        };
        // Verify we still hold our own PAC URL (either active in mode='auto', or
        // left in autoconfig-url after a half-failed apply) before writing back.
        let Some(cur_mode_raw) = self.ops.get("mode") else {
            return Err(String::from("could not read GNOME proxy mode"));
        };
        let Some(cur_url_raw) = self.ops.get("autoconfig-url") else {
            return Err(String::from("could not read GNOME proxy autoconfig-url"));
        };
        let cur_mode = unquote_gsettings(&cur_mode_raw);
        let cur_url = unquote_gsettings(&cur_url_raw);
        if !saved.matches_pac_url(&cur_url) {
            return Ok(());
        }
        if cur_mode != "auto" && cur_mode != "none" {
            return Ok(());
        }
        // Switch mode off before restoring autoconfig-url so a partial failure
        // never leaves GNOME in mode='auto' with an empty URL (WPAD).
        if mode != "auto" {
            self.ops.set("mode", mode)?;
            self.ops.set("autoconfig-url", autoconfig_url)?;
        } else {
            self.ops.set("autoconfig-url", autoconfig_url)?;
            self.ops.set("mode", mode)?;
        }
        self.check_saved(mode, autoconfig_url)
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn unquote_gsettings(text: &str) -> String {
    text.trim().trim_matches('\'').to_owned()
}

/// KDE `kioslaverc` backend (`[Proxy Settings]` section).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
struct KdeBackend {
    path: PathBuf,
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
impl ProxyBackend for KdeBackend {
    fn name(&self) -> &'static str {
        "kde"
    }

    fn read(&self) -> CurrentProxy {
        let (had_file, text) = match read_optional_text(&self.path) {
            Ok(Some(text)) => (true, text),
            Ok(None) => (false, String::new()),
            Err(error) => {
                return CurrentProxy::Unsupported {
                    reason: format!("could not read KDE proxy config: {error}"),
                }
            }
        };
        if !has_kde_proxy_type(&text) {
            let dirs = std::env::var("XDG_CONFIG_DIRS").unwrap_or_default();
            if let Some(found) = system_kde_proxy(&dirs) {
                return found;
            }
        }
        parse_kde_state(&self.path, had_file, &text)
    }

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), ApplyError> {
        let existing = read_optional_text(&self.path)
            .map_err(|error| {
                ApplyError::unchanged(format!("could not read KDE proxy config: {error}"))
            })?
            .unwrap_or_default();
        let updated = update_kioslaverc(&existing, Some("2"), Some(pac_url));
        write_text_atomic(&self.path, &updated)
            .map_err(|e| ApplyError::unchanged(e.to_string()))?;
        notify_kde();
        Ok(())
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        let SavedBackend::Kde {
            had_file,
            proxy_type,
            proxy_config_script,
            ..
        } = &saved.backend
        else {
            return Err(format!(
                "backup belongs to {} backend, not {}",
                saved.backend.backend_name(),
                self.name()
            ));
        };
        let existing = read_optional_text(&self.path)
            .map_err(|error| format!("could not read KDE proxy config: {error}"))?
            .unwrap_or_default();
        let updated = update_kioslaverc(
            &existing,
            proxy_type.as_deref(),
            proxy_config_script.as_deref(),
        );
        // Only remove the file if it did not exist originally (and is not a
        // symlink) AND removing our two keys left no other KDE configuration.
        let is_symlink =
            std::fs::symlink_metadata(&self.path).is_ok_and(|meta| meta.file_type().is_symlink());
        if !had_file && !is_symlink && is_empty_kioslaverc(&updated) {
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
            notify_kde();
            return Ok(());
        }
        write_text_atomic(&self.path, &updated).map_err(|e| e.to_string())?;
        notify_kde();
        Ok(())
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn read_optional_text(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn is_empty_kioslaverc(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .all(|line| line.is_empty() || line == "[Proxy Settings]")
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn has_kde_proxy_type(text: &str) -> bool {
    let mut in_proxy = false;
    text.lines().map(str::trim).any(|line| {
        if let Some((is_proxy, _)) = parse_kde_section(line) {
            in_proxy = is_proxy;
        }
        in_proxy
            && line
                .split_once('=')
                .is_some_and(|(key, _)| parse_kde_key(key).0 == "ProxyType")
    })
}

/// A proxy set for every user of a managed desktop, which the user's own file
/// does not mention: the first of `XDG_CONFIG_DIRS` that sets one decides.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn system_kde_proxy(dirs: &str) -> Option<CurrentProxy> {
    let dirs = if dirs.is_empty() { "/etc/xdg" } else { dirs };
    let (path, text) = dirs
        .split(':')
        .filter(|dir| !dir.is_empty())
        .find_map(|dir| {
            let path = Path::new(dir).join("kioslaverc");
            let text = std::fs::read_to_string(&path).ok()?;
            has_kde_proxy_type(&text).then_some((path, text))
        })?;
    match parse_kde_state(&path, true, &text) {
        CurrentProxy::None { .. } => None,
        // A Latchet address there is not ours to change either.
        CurrentProxy::Latchet { .. } => Some(CurrentProxy::Other {
            summary: String::from("kde system-wide pac"),
        }),
        other => Some(other),
    }
}

/// Parses a KDE KConfig section header like `[Proxy Settings]` or
/// `[Proxy Settings][$i]`, returning `(is_proxy_settings, is_immutable)`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn parse_kde_section(line: &str) -> Option<(bool, bool)> {
    if !line.starts_with('[') || !line.ends_with(']') {
        return None;
    }
    if line == "[Proxy Settings]" {
        return Some((true, false));
    }
    if let Some(rest) = line.strip_prefix("[Proxy Settings][$") {
        let flags = rest.strip_suffix(']').unwrap_or("");
        return Some((true, flags.contains('i')));
    }
    Some((false, false))
}

/// Splits a KDE KConfig key like `ProxyType[$i]` into `(base_key, is_immutable)`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn parse_kde_key(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if let Some((base, rest)) = trimmed.split_once("[$") {
        let flags = rest.strip_suffix(']').unwrap_or("");
        (base.trim(), flags.contains('i'))
    } else {
        (trimmed, false)
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn parse_kde_state(path: &Path, had_file: bool, text: &str) -> CurrentProxy {
    let mut in_proxy = false;
    let mut proxy_type: Option<String> = None;
    let mut proxy_script: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some((is_proxy, immutable)) = parse_kde_section(line) {
            if is_proxy && immutable {
                return CurrentProxy::Other {
                    summary: String::from("kde kiosk locked proxy settings"),
                };
            }
            in_proxy = is_proxy;
            continue;
        }
        if !in_proxy || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((raw_key, val)) = line.split_once('=') {
            let (key, immutable) = parse_kde_key(raw_key);
            match key {
                "ProxyType" => {
                    if immutable {
                        return CurrentProxy::Other {
                            summary: String::from("kde kiosk locked proxy settings"),
                        };
                    }
                    proxy_type = Some(val.trim().to_owned());
                }
                "Proxy Config Script" => {
                    if immutable {
                        return CurrentProxy::Other {
                            summary: String::from("kde kiosk locked proxy settings"),
                        };
                    }
                    proxy_script = Some(val.trim().to_owned());
                }
                _ => {}
            }
        }
    }
    match proxy_type.as_deref().unwrap_or("0") {
        "0" => CurrentProxy::None {
            previous: SavedBackend::Kde {
                path: path.to_path_buf(),
                had_file,
                proxy_type,
                proxy_config_script: proxy_script,
            },
        },
        "1" => CurrentProxy::Other {
            summary: String::from("kde manual proxy"),
        },
        "2" => match proxy_script.as_deref() {
            Some(url) if is_latchet_pac_url(url) => CurrentProxy::Latchet {
                pac_url: url.to_owned(),
                previous: SavedBackend::Kde {
                    path: path.to_path_buf(),
                    had_file,
                    proxy_type: Some(String::from("0")),
                    proxy_config_script: None,
                },
            },
            Some(url) if !url.is_empty() => CurrentProxy::Other {
                summary: format!("pac {}", proxy_detect::without_credentials(url)),
            },
            _ => CurrentProxy::Other {
                summary: String::from("kde pac"),
            },
        },
        "3" => CurrentProxy::Other {
            summary: String::from("wpad"),
        },
        "4" => CurrentProxy::Other {
            summary: String::from("kde system environment proxy"),
        },
        other => CurrentProxy::Other {
            summary: format!("kde proxy type {other}"),
        },
    }
}

/// Updates only `ProxyType` and `Proxy Config Script` inside `[Proxy Settings]`
/// while preserving all other sections and keys verbatim.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn update_kioslaverc(
    text: &str,
    proxy_type: Option<&str>,
    proxy_config_script: Option<&str>,
) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_proxy = false;
    let mut saw_proxy_section = false;
    let mut wrote_type = false;
    let mut wrote_script = false;

    let flush_missing = |out: &mut Vec<String>, wrote_type: &mut bool, wrote_script: &mut bool| {
        if !*wrote_type {
            if let Some(v) = proxy_type {
                out.push(format!("ProxyType={v}"));
            }
            *wrote_type = true;
        }
        if !*wrote_script {
            if let Some(v) = proxy_config_script {
                out.push(format!("Proxy Config Script={v}"));
            }
            *wrote_script = true;
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((is_proxy, _)) = parse_kde_section(trimmed) {
            if in_proxy {
                flush_missing(&mut out, &mut wrote_type, &mut wrote_script);
            }
            in_proxy = is_proxy;
            if in_proxy {
                saw_proxy_section = true;
            }
            out.push(line.to_owned());
            continue;
        }
        if in_proxy {
            if let Some((raw_key, _)) = trimmed.split_once('=') {
                let (key, _) = parse_kde_key(raw_key);
                match key {
                    "ProxyType" => {
                        if let Some(v) = proxy_type {
                            out.push(format!("ProxyType={v}"));
                        }
                        wrote_type = true;
                        continue;
                    }
                    "Proxy Config Script" => {
                        if let Some(v) = proxy_config_script {
                            out.push(format!("Proxy Config Script={v}"));
                        }
                        wrote_script = true;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(line.to_owned());
    }

    if in_proxy {
        flush_missing(&mut out, &mut wrote_type, &mut wrote_script);
    } else if !saw_proxy_section && (proxy_type.is_some() || proxy_config_script.is_some()) {
        if !out.is_empty() && !out.last().is_some_and(String::is_empty) {
            out.push(String::new());
        }
        out.push(String::from("[Proxy Settings]"));
        flush_missing(&mut out, &mut wrote_type, &mut wrote_script);
    }

    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

/// Resolves symlinks so an atomic rename replaces the symlink's target file
/// instead of destroying a NixOS/Home Manager/dotfiles symlink.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn resolve_write_target(path: &Path) -> PathBuf {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        if let Ok(resolved) = std::fs::canonicalize(path) {
            return resolved;
        }
        if let Ok(link) = std::fs::read_link(path) {
            return if link.is_absolute() {
                link
            } else {
                path.parent().unwrap_or_else(|| Path::new(".")).join(link)
            };
        }
    }
    path.to_path_buf()
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn write_text_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let target = resolve_write_target(path);
    let existing_perms = std::fs::metadata(&target).ok().map(|m| m.permissions());
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut seq = 0u32;
    loop {
        let tmp = target.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(mut file) => {
                if let Err(err) = file.write_all(text.as_bytes()).and_then(|()| file.flush()) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
                drop(file);
                if let Some(perms) = existing_perms.as_ref() {
                    let _ = std::fs::set_permissions(&tmp, perms.clone());
                }
                if let Err(err) = std::fs::rename(&tmp, &target) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && seq < 100 => {
                seq += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn notify_kde() {
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = run_command_timeout(
            "dbus-send",
            &[
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ],
            NOTIFY_TIMEOUT,
        );
    }
}

// --- shared command runner with timeout + concurrent pipe draining ----------

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    not(any(target_os = "macos", target_os = "windows")),
    test
))]
fn run_command_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<crate::sys::tool::CommandResult, String> {
    crate::sys::tool::run_command_timeout(program, args, timeout)
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    not(any(target_os = "macos", target_os = "windows"))
))]
fn run_stdout(program: &str, args: &[&str]) -> Option<String> {
    let result = run_command_timeout(program, args, COMMAND_TIMEOUT).ok()?;
    result
        .success
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    not(any(target_os = "macos", target_os = "windows"))
))]
fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
    let result = run_command_timeout(program, args, COMMAND_TIMEOUT)?;
    if result.success {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&result.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit status {}", result.status_text)
        };
        Err(detail)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    #[cfg(unix)]
    use std::time::Instant;

    use super::*;

    struct MockBackend {
        state: RefCell<MockState>,
        fail_apply: Option<ApplyError>,
        fail_restore: Option<String>,
        unsupported: bool,
        restore_calls: Cell<u32>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum MockState {
        None,
        Pac(String),
        Manual(String),
    }

    impl MockBackend {
        fn new(state: MockState) -> Self {
            Self {
                state: RefCell::new(state),
                fail_apply: None,
                fail_restore: None,
                unsupported: false,
                restore_calls: Cell::new(0),
            }
        }
    }

    impl ProxyBackend for MockBackend {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn read(&self) -> CurrentProxy {
            if self.unsupported {
                return CurrentProxy::Unsupported {
                    reason: String::from("no desktop session"),
                };
            }
            match &*self.state.borrow() {
                MockState::None => CurrentProxy::None {
                    previous: SavedBackend::Mock { previous_pac: None },
                },
                MockState::Pac(url) if is_latchet_pac_url(url) => CurrentProxy::Latchet {
                    pac_url: url.clone(),
                    previous: SavedBackend::Mock { previous_pac: None },
                },
                MockState::Pac(url) => CurrentProxy::Other {
                    summary: format!("pac {url}"),
                },
                MockState::Manual(addr) => CurrentProxy::Other {
                    summary: format!("http {addr}"),
                },
            }
        }

        fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), ApplyError> {
            if let Some(err) = &self.fail_apply {
                return Err(err.clone());
            }
            *self.state.borrow_mut() = MockState::Pac(pac_url.to_owned());
            Ok(())
        }

        fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
            self.restore_calls.set(self.restore_calls.get() + 1);
            if let Some(err) = &self.fail_restore {
                return Err(err.clone());
            }
            let SavedBackend::Mock { previous_pac } = &saved.backend else {
                return Ok(());
            };
            *self.state.borrow_mut() = match previous_pac {
                Some(url) => MockState::Pac(url.clone()),
                None => MockState::None,
            };
            Ok(())
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "latchet-sysproxy-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn ephemeral_node_never_modifies_system_proxy() {
        let (outcome, saved) = apply(None, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Unsupported { .. }));
        assert!(saved.is_none());
        assert!(outcome
            .summary_line("http://127.0.0.1:7378/latchet/proxy.pac")
            .contains("Ephemeral nodes do not change system proxy settings"));
    }

    #[test]
    fn apply_records_backup_and_restore_returns_original_setting() {
        let dir = temp_dir("apply-restore");
        let backup = dir.join(BACKUP_FILE);
        let backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, saved) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));
        assert!(saved.is_some());
        assert!(backup.exists());
        assert_eq!(*backend.state.borrow(), MockState::Pac(pac.to_owned()));

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.state.borrow(), MockState::None);
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_user_proxy_or_pac_is_never_overwritten() {
        let dir = temp_dir("conflict");
        let backup = dir.join(BACKUP_FILE);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let manual = MockBackend::new(MockState::Manual(String::from("127.0.0.1:7890")));
        let (outcome, saved) = apply_with_backend(&manual, &backup, pac);
        assert!(matches!(
            outcome,
            SystemProxyOutcome::Conflict { ref existing, .. } if existing.contains("7890")
        ));
        assert!(saved.is_none());
        assert!(!backup.exists());
        assert_eq!(
            *manual.state.borrow(),
            MockState::Manual(String::from("127.0.0.1:7890"))
        );

        let other_pac = MockBackend::new(MockState::Pac(String::from(
            "http://corp.example/proxy.pac",
        )));
        let (outcome, _) = apply_with_backend(&other_pac, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(
            *other_pac.state.borrow(),
            MockState::Pac(String::from("http://corp.example/proxy.pac"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_does_not_clobber_a_proxy_the_user_switched_to_later() {
        let dir = temp_dir("user-changed");
        let backup = dir.join(BACKUP_FILE);
        let backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));

        *backend.state.borrow_mut() = MockState::Manual(String::from("127.0.0.1:1080"));
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::SkippedUserChanged
        );
        assert_eq!(
            *backend.state.borrow(),
            MockState::Manual(String::from("127.0.0.1:1080"))
        );
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_change_updates_pac_and_keeps_original_backup() {
        let dir = temp_dir("port-change");
        let backup = dir.join(BACKUP_FILE);
        let backend = MockBackend::new(MockState::None);

        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        let (o2, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:9000/latchet/proxy.pac");
        assert!(matches!(o2, SystemProxyOutcome::Applied { .. }));
        assert_eq!(
            *backend.state.borrow(),
            MockState::Pac(String::from("http://127.0.0.1:9000/latchet/proxy.pac"))
        );

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.state.borrow(), MockState::None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_apply_with_clean_rollback_cleans_up_new_backup_while_partial_keeps_it() {
        let dir = temp_dir("fail-apply");
        let backup = dir.join(BACKUP_FILE);

        let mut clean_fail = MockBackend::new(MockState::None);
        clean_fail.fail_apply = Some(ApplyError::unchanged("permission denied"));
        let (outcome, saved) = apply_with_backend(
            &clean_fail,
            &backup,
            "http://127.0.0.1:7378/latchet/proxy.pac",
        );
        assert!(matches!(outcome, SystemProxyOutcome::Failed { .. }));
        assert!(saved.is_none());
        assert!(!backup.exists());

        // Partial failure where rollback did not complete MUST preserve backup.
        let mut partial_fail = MockBackend::new(MockState::None);
        partial_fail.fail_apply = Some(ApplyError::partial("step 2 timed out", false));
        let (outcome, saved) = apply_with_backend(
            &partial_fail,
            &backup,
            "http://127.0.0.1:7378/latchet/proxy.pac",
        );
        assert!(matches!(outcome, SystemProxyOutcome::Failed { .. }));
        assert!(saved.is_some());
        assert!(backup.exists(), "partial failure must preserve backup");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_failure_preserves_backup_and_returns_manual_command() {
        let dir = temp_dir("fail-restore");
        let backup = dir.join(BACKUP_FILE);
        let mut backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (o, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(o, SystemProxyOutcome::Applied { .. }));

        backend.fail_restore = Some(String::from("dbus timeout"));
        let res = restore_with_backend(&backend, &backup);
        assert!(matches!(
            res,
            RestoreOutcome::Failed { ref reason, ref manual_command }
                if reason.contains("dbus timeout") && !manual_command.is_empty()
        ));
        assert!(backup.exists(), "failed restore must preserve backup");

        // Retry after transient error succeeds and cleans up backup.
        backend.fail_restore = None;
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_session_never_deletes_backup_file() {
        let dir = temp_dir("unsupported-restore");
        let backup = dir.join(BACKUP_FILE);
        let mut backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));
        assert!(backup.exists());

        backend.unsupported = true;
        assert!(matches!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Failed { .. }
        ));
        assert!(
            backup.exists(),
            "backup must stay intact when session is unsupported"
        );

        backend.unsupported = false;
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.state.borrow(), MockState::None);
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- fault-injection tests for GNOME ----------------------------

    struct FakeGnome {
        mode: RefCell<String>,
        url: RefCell<String>,
        fail_get_mode: Cell<bool>,
        fail_get_url: Cell<bool>,
        fail_set_mode: Cell<bool>,
        drop_writes: Cell<bool>,
        fail_rollback_url: Cell<bool>,
        last_mode_failed: Cell<bool>,
    }

    impl FakeGnome {
        fn new(mode: &str, url: &str) -> Self {
            Self {
                mode: RefCell::new(mode.to_owned()),
                url: RefCell::new(url.to_owned()),
                fail_get_mode: Cell::new(false),
                fail_get_url: Cell::new(false),
                fail_set_mode: Cell::new(false),
                drop_writes: Cell::new(false),
                fail_rollback_url: Cell::new(false),
                last_mode_failed: Cell::new(false),
            }
        }
    }

    impl GnomeOps for FakeGnome {
        fn get(&self, key: &str) -> Option<String> {
            match key {
                "mode" => {
                    if self.fail_get_mode.get() {
                        None
                    } else {
                        Some(format!("'{}'", self.mode.borrow()))
                    }
                }
                "autoconfig-url" => {
                    if self.fail_get_url.get() {
                        None
                    } else {
                        Some(format!("'{}'", self.url.borrow()))
                    }
                }
                _ => None,
            }
        }

        fn set(&self, key: &str, value: &str) -> Result<(), String> {
            if self.drop_writes.get() {
                return Ok(());
            }
            match key {
                "mode" => {
                    if self.fail_set_mode.get() {
                        self.last_mode_failed.set(true);
                        return Err(String::from("dconf locked"));
                    }
                    self.last_mode_failed.set(false);
                    *self.mode.borrow_mut() = value.to_owned();
                    Ok(())
                }
                "autoconfig-url" => {
                    if self.last_mode_failed.replace(false) && self.fail_rollback_url.get() {
                        return Err(String::from("rollback failed"));
                    }
                    *self.url.borrow_mut() = value.to_owned();
                    Ok(())
                }
                _ => Err(String::from("unknown key")),
            }
        }

        fn manual_summary(&self) -> String {
            String::from("http 127.0.0.1:7890")
        }
    }

    #[test]
    fn gnome_step2_failure_rolls_back_url_and_preserves_backup_when_rollback_fails() {
        let dir = temp_dir("gnome-step2");
        let backup = dir.join(BACKUP_FILE);
        let old_url = "http://old.corp/p.pac";

        // Case 1: step 2 fails, rollback succeeds -> original inactive URL kept.
        let fake = FakeGnome::new("none", old_url);
        fake.fail_set_mode.set(true);
        let backend = GnomeBackend::new(fake);
        let (outcome, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Failed { .. }));
        assert_eq!(*backend.ops.url.borrow(), old_url);
        assert_eq!(*backend.ops.mode.borrow(), "none");
        assert!(!backup.exists());

        // Case 2: step 2 fails AND rollback fails -> backup MUST stay on disk
        // so a later restore reverts the half-written autoconfig-url.
        backend.ops.fail_rollback_url.set(true);
        let (outcome, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Failed { .. }));
        assert_eq!(
            *backend.ops.url.borrow(),
            "http://127.0.0.1:7378/latchet/proxy.pac"
        );
        assert!(backup.exists(), "must keep backup when rollback failed");

        // Now transient error clears; restore recovers the original old_url!
        backend.ops.fail_set_mode.set(false);
        backend.ops.fail_rollback_url.set(false);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.ops.url.borrow(), old_url);
        assert_eq!(*backend.ops.mode.borrow(), "none");
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gnome_port_change_step2_failure_with_successful_rollback_never_enters_wpad_or_enables_old_pac(
    ) {
        for (label, old_url) in [("empty-wpad", ""), ("old-corp", "http://old.corp/p.pac")] {
            let dir = temp_dir(&format!("port-step2-ok-rb-{label}"));
            let backup = dir.join(BACKUP_FILE);
            let backend = GnomeBackend::new(FakeGnome::new("none", old_url));

            let pac1 = "http://127.0.0.1:7378/latchet/proxy.pac";
            let pac2 = "http://127.0.0.1:9000/latchet/proxy.pac";
            let (o1, _) = apply_with_backend(&backend, &backup, pac1);
            assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

            // Fail ONLY step 2 (`mode=auto`), while URL rollback SUCCEEDS.
            backend.ops.fail_set_mode.set(true);
            backend.ops.fail_rollback_url.set(false);
            let (o2, _) = apply_with_backend(&backend, &backup, pac2);
            assert!(matches!(o2, SystemProxyOutcome::Failed { .. }));
            // Rollback must return to the pre-step-1 Latchet PAC URL (:7378),
            // NEVER to "" (which would activate WPAD) or old_url (which would
            // activate a previously disabled corporate PAC).
            assert_eq!(*backend.ops.mode.borrow(), "auto");
            assert_eq!(*backend.ops.url.borrow(), pac1);
            assert!(backup.exists(), "port-change failure must preserve backup");

            // Clearing the fault and restoring must revert to original (mode='none', old_url).
            backend.ops.fail_set_mode.set(false);
            assert_eq!(
                restore_with_backend(&backend, &backup),
                RestoreOutcome::Restored
            );
            assert_eq!(*backend.ops.mode.borrow(), "none");
            assert_eq!(*backend.ops.url.borrow(), old_url);
            assert!(!backup.exists());

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn cross_desktop_and_headless_restore_uses_saved_backend_and_preserves_backup_when_unavailable()
    {
        // 1. GNOME backup handed to KDE backend (cross-desktop mismatch) must
        //    NEVER silently return Restored or delete the backup.
        let dir = temp_dir("cross-desktop-gnome-in-kde");
        let backup = dir.join(BACKUP_FILE);
        let gnome = GnomeBackend::new(FakeGnome::new("none", ""));
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let (o1, _) = apply_with_backend(&gnome, &backup, pac);
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        let kde_rc = dir.join("kioslaverc");
        let kde = KdeBackend {
            path: kde_rc.clone(),
        };
        let cross_res = restore_with_backend(&kde, &backup);
        match cross_res {
            RestoreOutcome::Failed { manual_command, .. } => {
                assert!(
                    manual_command.contains("gsettings set org.gnome.system.proxy mode 'none'"),
                    "expected executable gsettings recovery command, got: {manual_command}"
                );
            }
            other => panic!("expected Failed on cross-desktop mismatch, got {other:?}"),
        }
        assert!(
            backup.exists(),
            "cross-desktop mismatch must preserve GNOME backup"
        );
        assert_eq!(*gnome.ops.mode.borrow(), "auto");

        // 2. GNOME backup in a headless/SSH session where gsettings cannot be
        //    reached must preserve backup and emit the gsettings recovery command.
        gnome.ops.fail_get_mode.set(true);
        let headless_res = restore_with_backend(&gnome, &backup);
        match headless_res {
            RestoreOutcome::Failed { manual_command, .. } => {
                assert!(
                    manual_command.contains("gsettings set org.gnome.system.proxy mode 'none'"),
                    "expected executable gsettings recovery command, got: {manual_command}"
                );
            }
            other => panic!("expected Failed when gsettings unavailable, got {other:?}"),
        }
        assert!(backup.exists(), "headless failure must preserve backup");

        // 3. Once GNOME backend is reachable again, restore succeeds cleanly.
        gnome.ops.fail_get_mode.set(false);
        assert_eq!(
            restore_with_backend(&gnome, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*gnome.ops.mode.borrow(), "none");
        assert!(!backup.exists());

        // 4. Reverse direction: KDE backup handed to GNOME backend must NEVER
        //    delete the backup, and must return a KDE recovery command.
        std::fs::write(&kde_rc, "[Proxy Settings]\nProxyType=0\n").unwrap();
        let (o2, _) = apply_with_backend(&kde, &backup, pac);
        assert!(matches!(o2, SystemProxyOutcome::Applied { .. }));
        let rev_res = restore_with_backend(&gnome, &backup);
        match rev_res {
            RestoreOutcome::Failed { manual_command, .. } => {
                assert!(
                    manual_command.contains("kwriteconfig")
                        && manual_command.contains("Proxy Config Script"),
                    "expected executable KDE recovery command, got: {manual_command}"
                );
            }
            other => panic!("expected Failed on KDE-in-GNOME mismatch, got {other:?}"),
        }
        assert!(
            backup.exists(),
            "KDE-in-GNOME mismatch must preserve backup"
        );

        // 5. Restoring KDE directly via saved.backend path works even with no
        //    desktop environment variables at all (SSH/TTY).
        let saved = load_backup(&backup).expect("KDE backup must load");
        let SavedBackend::Kde { path, .. } = &saved.backend else {
            panic!("expected SavedBackend::Kde");
        };
        let direct_kde = KdeBackend { path: path.clone() };
        assert_eq!(
            restore_with_backend(&direct_kde, &backup),
            RestoreOutcome::Restored
        );
        let rc_after = std::fs::read_to_string(&kde_rc).unwrap();
        assert!(rc_after.contains("ProxyType=0"));
        assert!(!rc_after.contains("Proxy Config Script="));
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_refuses_to_overwrite_when_existing_backup_belongs_to_another_backend() {
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        // 1. Stale GNOME backup present; starting --local-proxy under KDE must
        //    refuse, leave kioslaverc untouched, keep the GNOME backup, and
        //    report the GNOME manual recovery command.
        let dir = temp_dir("apply-cross-gnome-to-kde");
        let backup = dir.join(BACKUP_FILE);
        let gnome = GnomeBackend::new(FakeGnome::new("none", ""));
        let (o1, _) = apply_with_backend(&gnome, &backup, pac);
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        let kde_rc = dir.join("kioslaverc");
        std::fs::write(&kde_rc, "[Proxy Settings]\nProxyType=0\n").unwrap();
        let kde = KdeBackend {
            path: kde_rc.clone(),
        };
        let (o2, _) = apply_with_backend(&kde, &backup, pac);
        match &o2 {
            SystemProxyOutcome::Failed { backend, reason } => {
                assert_eq!(backend, "kde");
                assert!(
                    reason.contains("gsettings set org.gnome.system.proxy mode 'none'"),
                    "expected executable gsettings recovery command, got: {reason}"
                );
            }
            other => panic!("expected Failed on cross-desktop apply, got {other:?}"),
        }
        assert!(
            o2.summary_line(pac)
                .contains("gsettings set org.gnome.system.proxy mode 'none'"),
            "summary line must include recovery command"
        );
        let rc_text = std::fs::read_to_string(&kde_rc).unwrap();
        assert!(rc_text.contains("ProxyType=0"));
        assert!(!rc_text.contains("ProxyType=2"));
        assert!(!rc_text.contains("Proxy Config Script"));
        assert!(matches!(
            load_backup(&backup)
                .expect("GNOME backup preserved")
                .backend,
            SavedBackend::Gnome { .. }
        ));

        // Clean up GNOME backup and test reverse direction: KDE backup -> GNOME apply.
        assert_eq!(
            restore_with_backend(&gnome, &backup),
            RestoreOutcome::Restored
        );
        let (o3, _) = apply_with_backend(&kde, &backup, pac);
        assert!(matches!(o3, SystemProxyOutcome::Applied { .. }));

        let (o4, _) = apply_with_backend(&gnome, &backup, pac);
        match &o4 {
            SystemProxyOutcome::Failed { backend, reason } => {
                assert_eq!(backend, "gnome");
                assert!(
                    reason.contains("kwriteconfig") && reason.contains("Proxy Config Script"),
                    "expected executable KDE recovery command, got: {reason}"
                );
            }
            other => panic!("expected Failed on reverse cross-desktop apply, got {other:?}"),
        }
        assert_eq!(*gnome.ops.mode.borrow(), "none");
        assert_eq!(*gnome.ops.url.borrow(), "");
        assert!(matches!(
            load_backup(&backup).expect("KDE backup preserved").backend,
            SavedBackend::Kde { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_mode_root_and_gnome_session_checks_are_fail_closed() {
        // Linux /proc/self/status UID parser: fail closed on missing/malformed
        // lines, or if either real UID or effective UID is 0.
        assert!(!parse_proc_status_is_root(
            "Name:\tlatchet\nUid:\t1000\t1000\t1000\t1000\n"
        ));
        assert!(parse_proc_status_is_root("Uid:\t0\t0\t0\t0\n"));
        assert!(parse_proc_status_is_root("Uid:\t0\t1000\t1000\t1000\n"));
        assert!(parse_proc_status_is_root("Uid:\t1000\t0\t0\t0\n"));
        assert!(parse_proc_status_is_root("Name:\tlatchet\n"));
        assert!(parse_proc_status_is_root("Uid:\tnotanumber\t1000\n"));
        assert!(parse_proc_status_is_root(""));

        // macOS `id -u` / `id -ru` parser: fail closed when missing or invalid.
        assert!(!parse_unix_uid_is_root(Some("501\n")));
        assert!(parse_unix_uid_is_root(Some("0\n")));
        assert!(parse_unix_uid_is_root(None));
        assert!(parse_unix_uid_is_root(Some("")));
        assert!(parse_unix_uid_is_root(Some("invalid")));

        // GNOME session check relies strictly on XDG_CURRENT_DESKTOP, never on
        // GSETTINGS_BACKEND alone.
        assert!(is_gnome_desktop_env(Some("GNOME")));
        assert!(is_gnome_desktop_env(Some("ubuntu:GNOME")));
        assert!(!is_gnome_desktop_env(None));
        assert!(!is_gnome_desktop_env(Some("")));
        assert!(!is_gnome_desktop_env(Some("XFCE")));
        assert!(!is_gnome_desktop_env(Some("i3")));
    }

    #[test]
    fn kde_manual_restore_command_supports_plasma_5_and_6_and_clears_script() {
        let path = Path::new("/home/alice/.config/kioslaverc");
        let cmd6 = kde_manual_restore_command("kwriteconfig6", path, Some("0"), None);
        assert!(cmd6.starts_with("kwriteconfig6 --file '/home/alice/.config/kioslaverc'"));
        assert!(cmd6.contains("--key ProxyType '0'"));
        assert!(cmd6.contains("--key 'Proxy Config Script' --delete"));

        let cmd5 = kde_manual_restore_command(
            "kwriteconfig5",
            path,
            Some("0"),
            Some("http://old.corp/p.pac"),
        );
        assert!(cmd5.starts_with("kwriteconfig5 --file '/home/alice/.config/kioslaverc'"));
        assert!(cmd5.contains("--key 'Proxy Config Script' 'http://old.corp/p.pac'"));
    }

    #[test]
    fn port_change_half_failure_still_restores_original_setting() {
        let dir = temp_dir("port-half-fail");
        let backup = dir.join(BACKUP_FILE);
        let backend = GnomeBackend::new(FakeGnome::new("none", "http://old.corp/p.pac"));

        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Inject step-2 failure + rollback failure during port change to :9000.
        backend.ops.fail_set_mode.set(true);
        backend.ops.fail_rollback_url.set(true);
        let (o2, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:9000/latchet/proxy.pac");
        assert!(matches!(o2, SystemProxyOutcome::Failed { .. }));
        assert_eq!(
            *backend.ops.url.borrow(),
            "http://127.0.0.1:9000/latchet/proxy.pac"
        );
        assert!(backup.exists());

        // Clear fault and restore: backup matches :9000 and restores old_url + mode='none'.
        backend.ops.fail_set_mode.set(false);
        backend.ops.fail_rollback_url.set(false);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.ops.mode.borrow(), "none");
        assert_eq!(*backend.ops.url.borrow(), "http://old.corp/p.pac");
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_change_backup_write_failure_does_not_touch_os_or_lose_backup() {
        let dir = temp_dir("port-ro");
        let backup = dir.join(BACKUP_FILE);
        let backend = GnomeBackend::new(FakeGnome::new("none", ""));

        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Point backup_path at a non-writable path (a directory acting as file)
        // so write_backup fails.
        let bad_backup = dir.join("unwritable-dir");
        std::fs::create_dir_all(&bad_backup).unwrap();
        let (o2, _) = apply_with_backend(
            &backend,
            &bad_backup,
            "http://127.0.0.1:9000/latchet/proxy.pac",
        );
        assert!(matches!(o2, SystemProxyOutcome::Failed { .. }));
        // OS proxy must still point at :7378, not :9000.
        assert_eq!(
            *backend.ops.url.borrow(),
            "http://127.0.0.1:7378/latchet/proxy.pac"
        );
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.ops.mode.borrow(), "none");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gnome_failed_autoconfig_url_read_returns_unsupported_and_preserves_backup() {
        let dir = temp_dir("gnome-read-fail");
        let backup = dir.join(BACKUP_FILE);
        let backend = GnomeBackend::new(FakeGnome::new("none", ""));
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (o1, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Simulate transient gsettings autoconfig-url read failure while mode='auto'.
        backend.ops.fail_get_url.set(true);
        assert!(matches!(backend.read(), CurrentProxy::Unsupported { .. }));
        let res = restore_with_backend(&backend, &backup);
        assert!(matches!(res, RestoreOutcome::Failed { .. }));
        assert!(
            backup.exists(),
            "backup must not be deleted on read failure"
        );

        // Once D-Bus recovers, restore succeeds cleanly.
        backend.ops.fail_get_url.set(false);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(*backend.ops.mode.borrow(), "none");
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- fault-injection tests for macOS ----------------------------

    #[derive(Clone)]
    struct FakeMacService {
        enabled: bool,
        url: Option<String>,
        wpad: bool,
        fail_get_auto: bool,
        fail_set_url: bool,
    }

    struct FakeMacOs {
        is_root: Cell<bool>,
        is_admin: Cell<bool>,
        order: RefCell<Vec<String>>,
        services: RefCell<HashMap<String, FakeMacService>>,
        fail_set_state_off: Cell<bool>,
    }

    impl FakeMacOs {
        fn new(items: &[(&str, bool, Option<&str>)]) -> Self {
            let mut order = Vec::new();
            let mut map = HashMap::new();
            for (name, enabled, url) in items {
                order.push((*name).to_owned());
                map.insert(
                    (*name).to_owned(),
                    FakeMacService {
                        enabled: *enabled,
                        url: url.map(ToOwned::to_owned),
                        wpad: false,
                        fail_get_auto: false,
                        fail_set_url: false,
                    },
                );
            }
            Self {
                is_root: Cell::new(false),
                is_admin: Cell::new(true),
                order: RefCell::new(order),
                services: RefCell::new(map),
                fail_set_state_off: Cell::new(false),
            }
        }
    }

    impl MacOsOps for FakeMacOs {
        fn is_root(&self) -> bool {
            self.is_root.get()
        }
        fn is_admin_user(&self) -> bool {
            self.is_admin.get()
        }
        fn scutil_proxy(&self) -> SystemProxy {
            SystemProxy::default()
        }
        fn list_services(&self) -> Option<String> {
            let mut out =
                String::from("An asterisk (*) denotes that a network service is disabled.\n");
            for s in self.order.borrow().iter() {
                out.push_str(s);
                out.push('\n');
            }
            Some(out)
        }
        fn get_manual_proxy(&self, _flag: &str, _service: &str) -> Option<String> {
            Some(String::from("Enabled: No\nServer: \nPort: 0\n"))
        }
        fn get_auto_discovery(&self, service: &str) -> Option<String> {
            let map = self.services.borrow();
            let svc = map.get(service)?;
            Some(format!(
                "Auto Proxy Discovery: {}\n",
                if svc.wpad { "On" } else { "Off" }
            ))
        }
        fn get_auto_proxy_url(&self, service: &str) -> Option<String> {
            let map = self.services.borrow();
            let svc = map.get(service)?;
            if svc.fail_get_auto {
                return None;
            }
            Some(format!(
                "URL: {}\nEnabled: {}\n",
                svc.url.as_deref().unwrap_or("(null)"),
                if svc.enabled { "Yes" } else { "No" }
            ))
        }
        fn set_auto_proxy_url(&self, service: &str, url: &str) -> Result<(), String> {
            let mut map = self.services.borrow_mut();
            let svc = map
                .get_mut(service)
                .ok_or_else(|| String::from("missing service"))?;
            if svc.fail_set_url {
                return Err(format!("networksetup failed on {service}"));
            }
            // Real macOS networksetup implicitly enables auto-proxy on setautoproxyurl.
            svc.url = Some(url.to_owned());
            svc.enabled = true;
            Ok(())
        }
        fn set_auto_proxy_state(&self, service: &str, on: bool) -> Result<(), String> {
            if !on && self.fail_set_state_off.get() {
                return Err(String::from("networksetup timed out"));
            }
            let mut map = self.services.borrow_mut();
            let svc = map
                .get_mut(service)
                .ok_or_else(|| String::from("missing service"))?;
            svc.enabled = on;
            Ok(())
        }
    }

    #[test]
    fn macos_root_is_unsupported_and_read_failure_never_skips_service() {
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", false, None)]));
        backend.ops.is_root.set(true);
        assert!(matches!(backend.read(), CurrentProxy::Unsupported { .. }));

        backend.ops.is_root.set(false);
        backend
            .ops
            .services
            .borrow_mut()
            .get_mut("Wi-Fi")
            .unwrap()
            .fail_get_auto = true;
        assert!(matches!(backend.read(), CurrentProxy::Unsupported { .. }));
    }

    #[test]
    fn macos_new_service_after_backup_is_never_written_without_backup() {
        let dir = temp_dir("mac-new-svc");
        let backup = dir.join(BACKUP_FILE);
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", false, None)]));

        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Plug in a new USB NIC before port change to :9000.
        backend.ops.order.borrow_mut().push(String::from("USB LAN"));
        backend.ops.services.borrow_mut().insert(
            String::from("USB LAN"),
            FakeMacService {
                enabled: false,
                url: None,
                wpad: false,
                fail_get_auto: false,
                fail_set_url: false,
            },
        );
        let (o2, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:9000/latchet/proxy.pac");
        assert!(matches!(o2, SystemProxyOutcome::Applied { .. }));
        // USB LAN was not in the original backup, so apply must NOT touch it.
        assert!(!backend.ops.services.borrow()["USB LAN"].enabled);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backend.ops.services.borrow()["Wi-Fi"].enabled);
        assert!(!backend.ops.services.borrow()["USB LAN"].enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_restore_leaves_a_pac_the_user_turned_back_on() {
        let dir = temp_dir("mac-turned-on");
        let backup = dir.join(BACKUP_FILE);
        let old_url = "http://old.example/proxy.pac";
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", false, Some(old_url))]));
        apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        backend.ops.set_auto_proxy_url("Wi-Fi", old_url).unwrap();

        restore_with_backend(&backend, &backup);
        assert!(backend.ops.services.borrow()["Wi-Fi"].enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_a_removed_service_does_not_block_the_others() {
        let dir = temp_dir("mac-removed");
        let backup = dir.join(BACKUP_FILE);
        let backend = MacOsBackend::new(FakeMacOs::new(&[
            ("USB LAN", false, None),
            ("Wi-Fi", false, None),
        ]));
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        apply_with_backend(&backend, &backup, pac);
        backend
            .ops
            .order
            .borrow_mut()
            .retain(|name| name != "USB LAN");
        backend.ops.services.borrow_mut().remove("USB LAN");

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backend.ops.services.borrow()["Wi-Fi"].enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gnome_a_write_that_is_not_saved_keeps_the_backup() {
        let dir = temp_dir("gnome-unsaved");
        let backup = dir.join(BACKUP_FILE);
        let backend = GnomeBackend::new(FakeGnome::new("none", ""));
        apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        backend.ops.drop_writes.set(true);
        let outcome = restore_with_backend(&backend, &backup);
        assert!(matches!(outcome, RestoreOutcome::Failed { .. }));
        assert!(backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_desktop_variable_is_read_from_the_user_manager() {
        let shown = "HOME=/home/u\nXDG_CURRENT_DESKTOP=ubuntu:GNOME\n";
        assert_eq!(
            shown_variable(shown, "XDG_CURRENT_DESKTOP").as_deref(),
            Some("ubuntu:GNOME")
        );
        assert_eq!(shown_variable(shown, "KDE_FULL_SESSION"), None);
    }

    #[test]
    fn kde_a_proxy_of_the_whole_desktop_counts() {
        let dir = temp_dir("kde-system");
        // The list is split at colons, and KDE runs where paths have none.
        if dir.display().to_string().contains(':') {
            return;
        }
        let file = dir.join("kioslaverc");
        std::fs::write(&file, "[Proxy Settings]\nProxyType=1\n").unwrap();
        let dirs = format!("/nonexistent:{}", dir.display());
        assert!(matches!(
            system_kde_proxy(&dirs),
            Some(CurrentProxy::Other { .. })
        ));
        std::fs::write(&file, "[Proxy Settings]\nProxyType=0\n").unwrap();
        assert!(system_kde_proxy(&dirs).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pac_another_node_serves_is_not_taken_over() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = format!(
            "http://{}/latchet/proxy.pac",
            listener.local_addr().unwrap()
        );
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut part = [0; 512];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut part) {
                    Ok(read) if read > 0 => request.extend_from_slice(&part[..read]),
                    _ => return,
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nfunction FindProxyForURL(u, h) {}");
        });
        let dir = temp_dir("other-node");
        let backup = dir.join(BACKUP_FILE);
        let backend = GnomeBackend::new(FakeGnome::new("auto", &other));
        let (outcome, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:1/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(*backend.ops.url.borrow(), other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_half_failed_restore_of_disabled_old_pac_retries_and_turns_off() {
        let dir = temp_dir("mac-half-restore");
        let backup = dir.join(BACKUP_FILE);
        let old_url = "http://old.example/proxy.pac";
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", false, Some(old_url))]));

        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Inject failure on `-setautoproxystate off`: `-setautoproxyurl old_url`
        // runs first and flips Enabled -> Yes, then step 2 fails!
        backend.ops.fail_set_state_off.set(true);
        let r1 = restore_with_backend(&backend, &backup);
        assert!(matches!(r1, RestoreOutcome::Failed { .. }));
        assert!(
            backup.exists(),
            "must keep backup after half-failed restore"
        );
        assert!(backend.ops.services.borrow()["Wi-Fi"].enabled);
        assert_eq!(
            backend.ops.services.borrow()["Wi-Fi"].url.as_deref(),
            Some(old_url)
        );

        // Retry when networksetup recovers: MUST detect half-restored state and turn it off!
        backend.ops.fail_set_state_off.set(false);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backend.ops.services.borrow()["Wi-Fi"].enabled);
        assert_eq!(
            backend.ops.services.borrow()["Wi-Fi"].url.as_deref(),
            Some(old_url)
        );
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_wpad_autodiscovery_is_treated_as_conflict() {
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", false, None)]));
        backend
            .ops
            .services
            .borrow_mut()
            .get_mut("Wi-Fi")
            .unwrap()
            .wpad = true;
        assert!(matches!(
            backend.read(),
            CurrentProxy::Other { ref summary } if summary == "wpad"
        ));
        assert!(parse_macos_auto_discovery("Auto Proxy Discovery: On\n"));
        assert!(!parse_macos_auto_discovery("Auto Proxy Discovery: Off\n"));
    }

    #[test]
    fn macos_enabled_null_url_is_treated_as_conflict_and_never_left_active() {
        let dir = temp_dir("mac-enabled-null");
        let backup = dir.join(BACKUP_FILE);
        let backend = MacOsBackend::new(FakeMacOs::new(&[("Wi-Fi", true, None)]));

        // Enabled: Yes with URL: (null) must be treated as an existing proxy
        // conflict so Latchet refuses to overwrite it.
        assert!(matches!(backend.read(), CurrentProxy::Other { .. }));
        let (outcome, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));

        // Defense-in-depth: even if a legacy backup recorded enabled=true with
        // url=None while Wi-Fi holds Latchet's PAC, restore must turn it off
        // instead of silently leaving Latchet's dead PAC enabled.
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        backend
            .ops
            .services
            .borrow_mut()
            .get_mut("Wi-Fi")
            .unwrap()
            .url = Some(pac.to_owned());
        let legacy = SavedSystemProxy {
            pac_url: pac.to_owned(),
            previous_pac_urls: Vec::new(),
            previous_pac_url: None,
            backend: SavedBackend::MacOs {
                services: vec![MacServiceBackup {
                    service: String::from("Wi-Fi"),
                    auto_proxy_enabled: true,
                    auto_proxy_url: None,
                }],
            },
            restoring: false,
        };
        write_backup(&backup, &legacy).unwrap();
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backend.ops.services.borrow()["Wi-Fi"].enabled);
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_consecutive_port_changes_preserve_all_prior_pac_urls_for_restore() {
        let dir = temp_dir("mac-multi-port");
        let backup = dir.join(BACKUP_FILE);
        let backend = MacOsBackend::new(FakeMacOs::new(&[
            ("Wi-Fi", false, None),
            ("Ethernet", false, None),
        ]));
        let pac1 = "http://127.0.0.1:7378/latchet/proxy.pac";
        let pac2 = "http://127.0.0.1:9000/latchet/proxy.pac";
        let pac3 = "http://127.0.0.1:9001/latchet/proxy.pac";

        let (o1, _) = apply_with_backend(&backend, &backup, pac1);
        assert!(matches!(o1, SystemProxyOutcome::Applied { .. }));

        // Switch to :9000: Wi-Fi succeeds, Ethernet fails, Wi-Fi rollback fails.
        backend
            .ops
            .services
            .borrow_mut()
            .get_mut("Ethernet")
            .unwrap()
            .fail_set_url = true;
        backend.ops.fail_set_state_off.set(true);
        let (o2, _) = apply_with_backend(&backend, &backup, pac2);
        assert!(matches!(o2, SystemProxyOutcome::Failed { .. }));
        assert_eq!(
            backend.ops.services.borrow()["Wi-Fi"].url.as_deref(),
            Some(pac2)
        );
        assert_eq!(
            backend.ops.services.borrow()["Ethernet"].url.as_deref(),
            Some(pac1)
        );

        // Switch again to :9001 while Ethernet still fails: backup must keep
        // BOTH :7378 and :9000 alongside :9001.
        let (o3, _) = apply_with_backend(&backend, &backup, pac3);
        assert!(matches!(o3, SystemProxyOutcome::Failed { .. }));

        // Recover faults and restore: BOTH Wi-Fi (:9001) and Ethernet (:7378)
        // must be matched and turned off cleanly.
        backend
            .ops
            .services
            .borrow_mut()
            .get_mut("Ethernet")
            .unwrap()
            .fail_set_url = false;
        backend.ops.fail_set_state_off.set(false);
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(!backend.ops.services.borrow()["Wi-Fi"].enabled);
        assert!(!backend.ops.services.borrow()["Ethernet"].enabled);
        assert!(!backup.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- KDE symlink, permissions, and Kiosk [$i] tests ------------------

    #[test]
    fn kde_backend_preserves_other_sections_and_restores_verbatim() {
        let dir = temp_dir("kde");
        let rc = dir.join("kioslaverc");
        let backup = dir.join(BACKUP_FILE);
        std::fs::write(&rc, "[General]\nFoo=bar\n\n[Proxy Settings]\nProxyType=0\n").unwrap();

        let backend = KdeBackend { path: rc.clone() };
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let (outcome, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));

        let after_apply = std::fs::read_to_string(&rc).unwrap();
        assert!(after_apply.contains("Foo=bar"));
        assert!(after_apply.contains("ProxyType=2"));
        assert!(after_apply.contains(&format!("Proxy Config Script={pac}")));

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        let after_restore = std::fs::read_to_string(&rc).unwrap();
        assert!(after_restore.contains("Foo=bar"));
        assert!(after_restore.contains("ProxyType=0"));
        assert!(!after_restore.contains("Proxy Config Script="));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_respects_existing_manual_or_pac_proxy() {
        let dir = temp_dir("kde-conflict");
        let rc = dir.join("kioslaverc");
        let backup = dir.join(BACKUP_FILE);
        std::fs::write(
            &rc,
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 7890\n",
        )
        .unwrap();

        let backend = KdeBackend { path: rc.clone() };
        let (outcome, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert!(std::fs::read_to_string(&rc)
            .unwrap()
            .contains("ProxyType=1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_keeps_file_if_user_added_other_keys_after_initial_creation() {
        let dir = temp_dir("kde-had-no-file");
        let rc = dir.join("kioslaverc");
        let backup = dir.join(BACKUP_FILE);
        let backend = KdeBackend { path: rc.clone() };
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, _) = apply_with_backend(&backend, &backup, pac);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));
        assert!(rc.exists());

        let mut text = std::fs::read_to_string(&rc).unwrap();
        text.push_str("\n[General]\nUserAdded=1\n");
        std::fs::write(&rc, text).unwrap();

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(
            rc.exists(),
            "must not delete kioslaverc containing user keys"
        );
        let restored = std::fs::read_to_string(&rc).unwrap();
        assert!(restored.contains("UserAdded=1"));
        assert!(!restored.contains("ProxyType=2"));
        assert!(!restored.contains("Proxy Config Script="));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_preserves_non_utf8_kioslaverc_without_overwriting() {
        let dir = temp_dir("kde-non-utf8");
        let rc = dir.join("kioslaverc");
        let original = b"[General]\nNote=\xff\xfe\n[Proxy Settings]\nProxyType=1\n";
        std::fs::write(&rc, original).unwrap();
        let backend = KdeBackend { path: rc.clone() };
        assert!(matches!(backend.read(), CurrentProxy::Unsupported { .. }));
        assert!(backend
            .apply(
                "http://127.0.0.1:7378/latchet/proxy.pac",
                &SavedBackend::Kde {
                    path: rc.clone(),
                    had_file: true,
                    proxy_type: None,
                    proxy_config_script: None,
                },
            )
            .is_err());
        assert_eq!(std::fs::read(&rc).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_detects_kiosk_immutable_lock() {
        let dir = temp_dir("kde-kiosk");
        let rc = dir.join("kioslaverc");
        let backup = dir.join(BACKUP_FILE);
        let backend = KdeBackend { path: rc.clone() };

        // Immutable section header
        let locked_section = "[Proxy Settings][$i]\nProxyType=0\n";
        std::fs::write(&rc, locked_section).unwrap();
        let (o1, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o1, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), locked_section);

        // Immutable key
        let locked_key = "[Proxy Settings]\nProxyType[$i]=1\nhttpProxy=http://127.0.0.1 7890\n";
        std::fs::write(&rc, locked_key).unwrap();
        let (o2, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o2, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), locked_key);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn kde_backend_preserves_symlink_and_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("kde-symlink");
        let real = dir.join("real-kioslaverc");
        let link = dir.join("kioslaverc");
        let backup = dir.join(BACKUP_FILE);
        std::fs::write(&real, "[Proxy Settings]\nProxyType=0\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let backend = KdeBackend { path: link.clone() };
        let (o, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o, SystemProxyOutcome::Applied { .. }));
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink must be preserved"
        );
        assert_eq!(
            std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600,
            "target file permissions must be preserved"
        );
        assert!(std::fs::read_to_string(&real)
            .unwrap()
            .contains("ProxyType=2"));

        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::read_to_string(&real)
            .unwrap()
            .contains("ProxyType=0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Windows case-insensitive registry tests -------------------------

    #[test]
    fn windows_reg_parser_is_case_insensitive_and_detects_conflicts() {
        assert!(matches!(
            parse_windows_reg_state("    proxyenable    reg_dword    0x0\n"),
            CurrentProxy::None { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    proxyenable    REG_DWORD    0x1\n    proxyserver    reg_sz    127.0.0.1:7890\n"
            ),
            CurrentProxy::Other { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    ProxyEnable    REG_DWORD    0x0\n    autoconfigurl    REG_SZ    http://corp.example/proxy.pac\n"
            ),
            CurrentProxy::Other { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    ProxyEnable    REG_DWORD    0x0\n    AUTOCONFIGURL    REG_EXPAND_SZ    http://127.0.0.1:7378/latchet/proxy.pac\n"
            ),
            CurrentProxy::Latchet { .. }
        ));
    }

    #[test]
    fn windows_restore_runs_even_when_manual_proxy_is_enabled_alongside_pac() {
        let dir = temp_dir("win-other-restore");
        let backup = dir.join(BACKUP_FILE);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let saved = SavedSystemProxy {
            pac_url: pac.to_owned(),
            previous_pac_urls: Vec::new(),
            previous_pac_url: None,
            backend: SavedBackend::Windows {
                had_auto_config_url: false,
                auto_config_url: None,
            },
            restoring: false,
        };
        write_backup(&backup, &saved).unwrap();
        struct NamedWindowsMock(MockBackend);
        impl ProxyBackend for NamedWindowsMock {
            fn name(&self) -> &'static str {
                "windows"
            }
            fn read(&self) -> CurrentProxy {
                self.0.read()
            }
            fn apply(&self, pac_url: &str, previous: &SavedBackend) -> Result<(), ApplyError> {
                self.0.apply(pac_url, previous)
            }
            fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
                self.0.restore(saved)
            }
        }
        let backend = NamedWindowsMock(MockBackend::new(MockState::Manual(
            "127.0.0.1:7890".to_owned(),
        )));
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert_eq!(backend.0.restore_calls.get(), 1);
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_auto_config_url_parser_reads_sz_and_expand_sz() {
        assert_eq!(
            parse_windows_auto_config_url(
                "    ProxyEnable    REG_DWORD    0x1\n    autoconfigurl    REG_EXPAND_SZ    http://127.0.0.1:7378/latchet/proxy.pac\n"
            )
            .as_deref(),
            Some("http://127.0.0.1:7378/latchet/proxy.pac")
        );
        assert_eq!(
            parse_windows_auto_config_url("    ProxyEnable    REG_DWORD    0x1\n"),
            None
        );
    }

    #[test]
    fn macos_parsers_handle_services_and_proxy_outputs() {
        let services = "An asterisk (*) denotes that a network service is disabled.\nEthernet\n*Bluetooth PAN\nWi-Fi\n";
        assert_eq!(parse_macos_services(services), ["Ethernet", "Wi-Fi"]);
        assert_eq!(
            parse_macos_autoproxy("URL: (null)\nEnabled: No\n"),
            (false, None)
        );
        assert_eq!(
            parse_macos_autoproxy("URL: http://127.0.0.1:7378/latchet/proxy.pac\nEnabled: Yes\n"),
            (
                true,
                Some(String::from("http://127.0.0.1:7378/latchet/proxy.pac"))
            )
        );
        assert_eq!(
            parse_macos_manual_proxy("Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n"),
            Some((String::from("127.0.0.1"), String::from("7890")))
        );
        assert_eq!(
            parse_macos_manual_proxy("Enabled: No\nServer: 127.0.0.1\nPort: 7890\n"),
            None
        );
    }

    #[test]
    fn latchet_pac_url_rejects_spoofing_and_injection() {
        assert!(is_latchet_pac_url(
            "http://127.0.0.1:7378/latchet/proxy.pac"
        ));
        assert!(is_latchet_pac_url("http://[::1]:9000/latchet/proxy.pac"));
        assert!(is_latchet_pac_url(
            "http://localhost:7378/latchet/proxy.pac"
        ));

        for bad in [
            "http://10.0.0.1:7378/latchet/proxy.pac",
            "http://127.0.0.1:7378/other.pac",
            "https://127.0.0.1:7378/latchet/proxy.pac",
            "http://127.0.0.1:0/latchet/proxy.pac",
            "http://127.0.0.1:99999/latchet/proxy.pac",
            "http://127.0.0.1:7378.evil.com/latchet/proxy.pac",
            "http://localhost:80/foo/latchet/proxy.pac",
            "http://evil.com?@127.0.0.1:7378/latchet/proxy.pac",
            "http://user:pass@127.0.0.1:7378/latchet/proxy.pac",
            "http://127.0.0.1:7378\nProxyType=1\n#/latchet/proxy.pac",
            " http://127.0.0.1:7378/latchet/proxy.pac",
        ] {
            assert!(!is_latchet_pac_url(bad), "must reject {bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_kills_hung_process_and_drains_large_stdout() {
        let started = Instant::now();
        let err = run_command_timeout("sleep", &["4"], Duration::from_millis(150))
            .expect_err("must time out");
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));

        // Large output (>128 KiB, larger than OS pipe buffer) must not deadlock.
        let res = run_command_timeout(
            "sh",
            &[
                "-c",
                "dd if=/dev/zero bs=1024 count=200 2>/dev/null | tr '\\0' 'x'",
            ],
            Duration::from_secs(3),
        )
        .expect("large output should complete without pipe deadlock");
        assert!(res.success);
        assert_eq!(res.stdout.len(), 200 * 1024);
    }

    #[test]
    fn restore_report_uses_state_dir_backup() {
        let dir = temp_dir("state-dir");
        let backup = dir.join(BACKUP_FILE);
        assert_eq!(restore_report(Some(&dir)), RestoreOutcome::NothingToRestore);

        // Save a mock backup inside state_dir and verify restore_with_backend
        // reads and removes it from state_dir.
        let backend = MockBackend::new(MockState::None);
        let (o, _) =
            apply_with_backend(&backend, &backup, "http://127.0.0.1:7378/latchet/proxy.pac");
        assert!(matches!(o, SystemProxyOutcome::Applied { .. }));
        assert!(pending_manual_restore(&dir).is_some());
        assert_eq!(
            restore_with_backend(&backend, &backup),
            RestoreOutcome::Restored
        );
        assert!(pending_manual_restore(&dir).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_service_sid_detection_ignores_localized_names() {
        for (line, expected_service) in [
            (r#""NT-AUTORITAET\SYSTEM","S-1-5-18""#, true),
            (r#""NT AUTHORITY\LOCAL SERVICE","S-1-5-19""#, true),
            (r#""AUTORITE NT\SERVICE RESEAU","S-1-5-20""#, true),
            (r#""NT SERVICE\Latchet","S-1-5-80-123456-789012""#, true),
            (
                r#""WIN-LAB\labadmin","S-1-5-21-511996010-3469070518-3523490040-1000""#,
                false,
            ),
        ] {
            let sid = parse_windows_user_sid(line).expect("valid SID");
            assert_eq!(is_windows_service_sid(&sid), expected_service, "{line}");
        }
        assert_eq!(parse_windows_user_sid(""), None);
        assert_eq!(parse_windows_user_sid("not-csv"), None);
        assert_eq!(parse_windows_user_sid(r#""user","not-a-sid""#), None);
    }
}
