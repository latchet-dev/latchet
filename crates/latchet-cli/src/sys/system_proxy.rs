//! Current-user system PAC configuration for `--local-proxy`.
//!
//! When the local proxy runs, Latchet points the current user's automatic
//! proxy setting (PAC URL) at `http://<addr>/latchet/proxy.pac` so browsers
//! reach private DNS names without manual steps. An existing user proxy or PAC
//! is never overwritten, and the previous setting is recorded so stopping the
//! daemon, turning off `local-proxy`, or uninstalling restores it verbatim.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sys::proxy_detect;
#[cfg(target_os = "macos")]
use crate::sys::proxy_detect::SystemProxy;

/// File name inside a node's state directory (or user config directory) holding
/// the system proxy setting Latchet replaced.
const BACKUP_FILE: &str = "system-proxy.json";

/// Outcome of pointing the current user's automatic proxy setting at Latchet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SystemProxyOutcome {
    /// Latchet set the current user's automatic proxy URL to its PAC.
    Applied { backend: String, pac_url: String },
    /// The system proxy already pointed at Latchet's PAC.
    AlreadyLatchet { backend: String, pac_url: String },
    /// Another proxy or PAC is already active, so Latchet left it alone.
    Conflict { backend: String, existing: String },
    /// No supported user desktop proxy setting is available in this session.
    Unsupported { reason: String },
    /// Changing the setting was refused or failed.
    Failed { backend: String, reason: String },
}

impl SystemProxyOutcome {
    /// True when browsers on this machine can use Latchet's PAC directly.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Applied { .. } | Self::AlreadyLatchet { .. })
    }

    /// True when the daemon could not touch a user desktop session (for example
    /// a root systemd service or Windows SYSTEM task) and a user-session CLI or
    /// installer should try instead.
    pub fn needs_user_session(&self) -> bool {
        matches!(self, Self::Unsupported { .. })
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
            Self::Unsupported { reason }
                if reason.contains("root") || reason.contains("SYSTEM") =>
            {
                format!(
                    "The local proxy is running, but this process is running as a system account without access to your desktop proxy setting. Point your browser's automatic proxy URL at {pac_url}{tail}."
                )
            }
            Self::Unsupported { .. } => format!(
                "The local proxy is running, and no desktop proxy setting was found here, so nothing was changed. Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
            Self::Failed { reason, .. } => format!(
                "The local proxy is running, but Latchet could not update the system proxy automatically ({reason}). Point your browser's automatic proxy URL at {pac_url}{tail}."
            ),
        }
    }
}

/// The setting Latchet replaced, stored so it can be restored verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedSystemProxy {
    /// The PAC URL Latchet wrote.
    pub pac_url: String,
    /// Platform-specific previous state.
    pub backend: SavedBackend,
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
    fn restore_on_none(&self) -> bool {
        #[cfg(any(target_os = "macos", test))]
        if matches!(self, Self::MacOs { .. }) {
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
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacServiceBackup {
    pub service: String,
    pub auto_proxy_enabled: bool,
    pub auto_proxy_url: Option<String>,
}

/// True only when `url` is strictly `http://(127.0.0.1|[::1]|localhost):<port>/latchet/proxy.pac`
/// with a valid non-zero TCP port and no credentials, extra path segments, query,
/// fragment, whitespace, or control characters.
pub fn is_latchet_pac_url(url: &str) -> bool {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let Some(host_port) = rest.strip_suffix("/latchet/proxy.pac") else {
        return false;
    };
    let port_str = if let Some(p) = host_port.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = host_port.strip_prefix("[::1]:") {
        p
    } else if let Some(p) = host_port.strip_prefix("localhost:") {
        p
    } else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|port| port > 0)
}

/// Path of the state-directory backup file.
pub fn state_backup_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BACKUP_FILE)
}

/// Path of the current-user backup file, used when the CLI or installer sets
/// the desktop user's PAC while the daemon runs as root or SYSTEM.
pub fn user_backup_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(base).join("Latchet").join(BACKUP_FILE))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("latchet").join(BACKUP_FILE));
        }
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
        Some(
            PathBuf::from(home)
                .join(".config")
                .join("latchet")
                .join(BACKUP_FILE),
        )
    }
}

/// Points the current user's system PAC at `pac_url`, backing up the previous
/// setting in `state_dir` when one is provided.
pub fn apply(
    state_dir: Option<&Path>,
    pac_url: &str,
) -> (SystemProxyOutcome, Option<SavedSystemProxy>) {
    let backup_path = state_dir.map(state_backup_path);
    let backend = platform_backend();
    apply_with_backend(backend.as_ref(), backup_path.as_deref(), pac_url)
}

/// Applies the PAC using the current user's own config directory for the backup.
pub fn apply_user_scoped(pac_url: &str) -> SystemProxyOutcome {
    let backup_path = user_backup_path();
    let backend = platform_backend();
    apply_with_backend(backend.as_ref(), backup_path.as_deref(), pac_url).0
}

/// Restores the system proxy setting backed up in `state_dir` (or in memory).
/// Returns `true` when a saved setting was restored.
pub fn restore(state_dir: Option<&Path>, in_memory: Option<&SavedSystemProxy>) -> bool {
    let backup_path = state_dir.map(state_backup_path);
    let backend = platform_backend();
    restore_with_backend(backend.as_ref(), backup_path.as_deref(), in_memory)
}

/// Restores a leftover backup from an earlier run whose daemon exited without
/// cleaning up, when `local-proxy` is now off.
pub fn restore_stale(state_dir: Option<&Path>) {
    let Some(path) = state_dir.map(state_backup_path) else {
        return;
    };
    if path.exists() {
        let backend = platform_backend();
        let _ = restore_with_backend(backend.as_ref(), Some(&path), None);
    }
}

/// Restores any user-scoped backup created by the CLI or installer.
/// Returns `true` when a saved setting was restored.
pub fn restore_user_scoped() -> bool {
    let Some(path) = user_backup_path() else {
        return false;
    };
    if path.exists() {
        let backend = platform_backend();
        return restore_with_backend(backend.as_ref(), Some(&path), None);
    }
    false
}

// --- backend abstraction (tested without touching the real host) ------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CurrentProxy {
    None {
        previous: SavedBackend,
    },
    Latchet {
        pac_url: String,
        previous: SavedBackend,
    },
    Other {
        summary: String,
    },
    Unsupported {
        reason: String,
    },
}

trait ProxyBackend {
    fn name(&self) -> &'static str;
    fn read(&self) -> CurrentProxy;
    fn apply(&self, pac_url: &str, previous: &SavedBackend) -> Result<(), String>;
    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String>;
}

fn apply_with_backend(
    backend: &dyn ProxyBackend,
    backup_path: Option<&Path>,
    pac_url: &str,
) -> (SystemProxyOutcome, Option<SavedSystemProxy>) {
    if !is_latchet_pac_url(pac_url) {
        return (
            SystemProxyOutcome::Failed {
                backend: backend.name().to_owned(),
                reason: String::from("invalid Latchet PAC URL"),
            },
            None,
        );
    }
    let existing_backup = backup_path.and_then(load_backup);
    match backend.read() {
        CurrentProxy::Unsupported { reason } => (SystemProxyOutcome::Unsupported { reason }, None),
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
            if current == pac_url {
                let saved = existing_backup.unwrap_or_else(|| {
                    let recovered = SavedSystemProxy {
                        pac_url: current,
                        backend: previous,
                    };
                    if let Some(path) = backup_path {
                        let _ = write_backup(path, &recovered);
                    }
                    recovered
                });
                return (
                    SystemProxyOutcome::AlreadyLatchet {
                        backend: backend.name().to_owned(),
                        pac_url: pac_url.to_owned(),
                    },
                    Some(saved),
                );
            }
            // Keep the user's original pre-Latchet setting when updating the port.
            let original = existing_backup
                .as_ref()
                .map(|b| b.backend.clone())
                .unwrap_or(previous);
            let saved = SavedSystemProxy {
                pac_url: pac_url.to_owned(),
                backend: original.clone(),
            };
            if let Err(reason) = backend.apply(pac_url, &original) {
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason,
                    },
                    existing_backup,
                );
            }
            if let Some(path) = backup_path {
                let _ = write_backup(path, &saved);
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
                backend: original.clone(),
            };
            let wrote_new_backup = existing_backup.is_none();
            if let Some(path) = backup_path {
                if let Err(error) = write_backup(path, &saved) {
                    return (
                        SystemProxyOutcome::Failed {
                            backend: backend.name().to_owned(),
                            reason: format!("could not save proxy backup: {error}"),
                        },
                        None,
                    );
                }
            }
            if let Err(reason) = backend.apply(pac_url, &original) {
                if wrote_new_backup {
                    if let Some(path) = backup_path {
                        let _ = std::fs::remove_file(path);
                    }
                }
                return (
                    SystemProxyOutcome::Failed {
                        backend: backend.name().to_owned(),
                        reason,
                    },
                    existing_backup,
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

fn restore_with_backend(
    backend: &dyn ProxyBackend,
    backup_path: Option<&Path>,
    in_memory: Option<&SavedSystemProxy>,
) -> bool {
    let from_disk = backup_path.and_then(load_backup);
    let Some(saved) = from_disk.as_ref().or(in_memory) else {
        return false;
    };
    let should_restore = match backend.read() {
        CurrentProxy::Latchet { pac_url, .. } => pac_url == saved.pac_url,
        // On macOS, a specific service may still hold our PAC even when another
        // service switched to a different proxy or is inactive; on Windows,
        // `ProxyEnable=1` can be enabled while our `AutoConfigURL` is still set.
        // Both backends verify our exact PAC URL before modifying anything.
        CurrentProxy::None { .. } if saved.backend.restore_on_none() => true,
        CurrentProxy::Other { .. } if saved.backend.restore_on_other() => true,
        // Keep the backup intact when this process cannot access the user's
        // desktop session (for example, `sudo latchet logout`), so a later
        // user-session restore can still recover the original setting.
        CurrentProxy::Unsupported { .. } => return false,
        CurrentProxy::None { .. } | CurrentProxy::Other { .. } => false,
    };
    let mut restored = false;
    if should_restore {
        match backend.restore(saved) {
            Ok(()) => restored = true,
            Err(reason) => {
                tracing::warn!(
                    reason,
                    "could not restore the previous system proxy setting"
                );
                return false;
            }
        }
    }
    if let Some(path) = backup_path {
        let _ = std::fs::remove_file(path);
    }
    restored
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

/// True when this process runs as a system/root account without access to a
/// user desktop proxy session (used to give accurate CLI restore guidance).
pub fn cannot_access_user_desktop() -> bool {
    #[cfg(target_os = "windows")]
    {
        is_windows_system_account()
    }
    #[cfg(target_os = "macos")]
    {
        false
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        is_root_without_own_desktop()
    }
}

// --- platform selection -----------------------------------------------------

#[cfg(target_os = "macos")]
fn platform_backend() -> Box<dyn ProxyBackend> {
    Box::new(MacOsBackend)
}

#[cfg(target_os = "windows")]
fn platform_backend() -> Box<dyn ProxyBackend> {
    Box::new(WindowsBackend)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_backend() -> Box<dyn ProxyBackend> {
    // Never touch a desktop user's dconf or ~/.config/kioslaverc as root
    // (including under `sudo -E`), which would change file ownership to root.
    if is_root_without_own_desktop() {
        return Box::new(UnsupportedBackend(
            "running as root without a user desktop session",
        ));
    }
    if is_kde_session() {
        if let Some(path) = kioslaverc_path() {
            return Box::new(KdeBackend { path });
        }
    }
    if is_gnome_session() && GnomeBackend::available() {
        return Box::new(GnomeBackend);
    }
    Box::new(UnsupportedBackend(
        "no supported desktop environment detected",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
struct UnsupportedBackend(&'static str);

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl ProxyBackend for UnsupportedBackend {
    fn name(&self) -> &'static str {
        "none"
    }
    fn read(&self) -> CurrentProxy {
        CurrentProxy::Unsupported {
            reason: self.0.to_owned(),
        }
    }
    fn apply(&self, _pac_url: &str, _previous: &SavedBackend) -> Result<(), String> {
        Err(self.0.to_owned())
    }
    fn restore(&self, _saved: &SavedSystemProxy) -> Result<(), String> {
        Ok(())
    }
}

// --- macOS backend (networksetup) -------------------------------------------

#[cfg(target_os = "macos")]
struct MacOsBackend;

#[cfg(target_os = "macos")]
impl ProxyBackend for MacOsBackend {
    fn name(&self) -> &'static str {
        "macos"
    }

    fn read(&self) -> CurrentProxy {
        if !macos_can_modify_proxy() {
            return CurrentProxy::Unsupported {
                reason: String::from(
                    "changing macOS system proxy requires an administrator account",
                ),
            };
        }
        let Some(list_out) = run_stdout("networksetup", &["-listallnetworkservices"]) else {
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
        // env vars) so any global proxy app is respected without false positives.
        let active = proxy_detect::macos_scutil_proxy();
        if let Some(conflict) = non_latchet_setting(&active) {
            return CurrentProxy::Other { summary: conflict };
        }
        let mut backups = Vec::new();
        let mut latchet_pacs = Vec::new();
        for service in services {
            if let Some(conflict) = macos_service_manual_proxy(&service) {
                return CurrentProxy::Other { summary: conflict };
            }
            let Some(auto_out) = run_stdout("networksetup", &["-getautoproxyurl", &service]) else {
                continue;
            };
            let (enabled, url) = parse_macos_autoproxy(&auto_out);
            let is_latchet = enabled && url.as_deref().is_some_and(is_latchet_pac_url);
            if enabled && !is_latchet {
                if let Some(u) = url.as_deref() {
                    return CurrentProxy::Other {
                        summary: format!("pac {}", proxy_detect::without_credentials(u)),
                    };
                }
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
        if backups.is_empty() {
            return CurrentProxy::Unsupported {
                reason: String::from("could not read macOS network proxy settings"),
            };
        }
        let all_same_latchet = latchet_pacs.len() == backups.len()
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

    fn apply(&self, pac_url: &str, previous: &SavedBackend) -> Result<(), String> {
        // Always enumerate currently enabled services so a port change does not
        // fail on a removed or disabled service from an older backup.
        #[allow(unreachable_patterns)]
        let prev_map: std::collections::HashMap<&str, &MacServiceBackup> = match previous {
            SavedBackend::MacOs { services } => services
                .iter()
                .map(|entry| (entry.service.as_str(), entry))
                .collect(),
            _ => std::collections::HashMap::new(),
        };
        let list_out = run_stdout("networksetup", &["-listallnetworkservices"])
            .ok_or_else(|| String::from("networksetup is not available"))?;
        let live_services = parse_macos_services(&list_out);
        #[allow(irrefutable_let_patterns)]
        let services: Vec<MacServiceBackup> = if !live_services.is_empty() {
            live_services
                .into_iter()
                .map(|service| {
                    prev_map
                        .get(service.as_str())
                        .map(|entry| (*entry).clone())
                        .unwrap_or(MacServiceBackup {
                            service,
                            auto_proxy_enabled: false,
                            auto_proxy_url: None,
                        })
                })
                .collect()
        } else if let SavedBackend::MacOs { services } = previous {
            services.clone()
        } else {
            Vec::new()
        };
        let mut applied: Vec<&MacServiceBackup> = Vec::new();
        for entry in &services {
            if let Err(err) = run_checked(
                "networksetup",
                &["-setautoproxyurl", &entry.service, pac_url],
            ) {
                for done in applied {
                    let _ = restore_macos_service(done);
                }
                return Err(err);
            }
            applied.push(entry);
        }
        Ok(())
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        #[allow(irrefutable_let_patterns)]
        let SavedBackend::MacOs { services } = &saved.backend
        else {
            return Ok(());
        };
        let mut first_err: Option<String> = None;
        for entry in services {
            let Some(current_out) =
                run_stdout("networksetup", &["-getautoproxyurl", &entry.service])
            else {
                continue;
            };
            let (enabled, url) = parse_macos_autoproxy(&current_out);
            // Only restore a service that still points at our PAC URL.
            if !enabled || url.as_deref() != Some(saved.pac_url.as_str()) {
                continue;
            }
            if let Err(err) = restore_macos_service(entry) {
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

#[cfg(target_os = "macos")]
fn macos_can_modify_proxy() -> bool {
    if run_stdout("id", &["-u"]).as_deref().map(str::trim) == Some("0") {
        return true;
    }
    // Apple's `networksetup` binary carries the systemconfiguration.network
    // entitlement and updates proxy settings without prompting for accounts in
    // the local `admin` group; standard accounts would trigger blocking GUI
    // authentication prompts per service.
    run_stdout("id", &["-Gn"]).is_some_and(|groups| groups.split_whitespace().any(|g| g == "admin"))
}

#[cfg(target_os = "macos")]
fn restore_macos_service(entry: &MacServiceBackup) -> Result<(), String> {
    if entry.auto_proxy_enabled {
        if let Some(old_url) = entry.auto_proxy_url.as_deref() {
            run_checked(
                "networksetup",
                &["-setautoproxyurl", &entry.service, old_url],
            )?;
        }
    } else {
        if let Some(old_url) = entry.auto_proxy_url.as_deref() {
            run_checked(
                "networksetup",
                &["-setautoproxyurl", &entry.service, old_url],
            )?;
        }
        run_checked(
            "networksetup",
            &["-setautoproxystate", &entry.service, "off"],
        )?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_service_manual_proxy(service: &str) -> Option<String> {
    for (flag, label) in [
        ("-getwebproxy", "http"),
        ("-getsecurewebproxy", "https"),
        ("-getsocksfirewallproxy", "socks"),
    ] {
        if let Some(out) = run_stdout("networksetup", &[flag, service]) {
            if let Some((host, port)) = parse_macos_manual_proxy(&out) {
                return Some(format!("{label} {host}:{port}"));
            }
        }
    }
    None
}

/// Parses `networksetup -listallnetworkservices` into enabled service names.
pub fn parse_macos_services(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with('*') && !line.starts_with("An asterisk")
        })
        .map(str::to_owned)
        .collect()
}

/// Parses `networksetup -getautoproxyurl <service>`.
pub fn parse_macos_autoproxy(text: &str) -> (bool, Option<String>) {
    let mut url = None;
    let mut enabled = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("URL:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && trimmed != "(null)" {
                url = Some(trimmed.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("Enabled:") {
            enabled = rest.trim().eq_ignore_ascii_case("yes");
        }
    }
    (enabled, url)
}

/// Parses `networksetup -getwebproxy` / `-getsecurewebproxy` / `-getsocksfirewallproxy`.
pub fn parse_macos_manual_proxy(text: &str) -> Option<(String, String)> {
    let mut enabled = false;
    let mut server = String::new();
    let mut port = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Enabled:") {
            enabled = rest.trim().eq_ignore_ascii_case("yes");
        } else if let Some(rest) = line.strip_prefix("Server:") {
            server = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("Port:") {
            port = rest.trim().to_owned();
        }
    }
    if enabled && !server.is_empty() {
        Some((server, port))
    } else {
        None
    }
}

// --- Windows backend (HKCU Internet Settings + InternetSetOptionW) ----------

#[cfg(target_os = "windows")]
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
                reason: String::from("running as the SYSTEM service account"),
            };
        }
        let Some(text) = run_stdout("reg", &["query", WIN_INET_KEY]) else {
            return CurrentProxy::Unsupported {
                reason: String::from("could not query Windows Internet Settings"),
            };
        };
        parse_windows_reg_state(&text)
    }

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), String> {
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
        )?;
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
            return Ok(());
        };
        // Re-check `AutoConfigURL` directly so we never touch a different PAC
        // URL the user configured later, and so we still clean up our PAC even
        // if a manual proxy (`ProxyEnable=1`) was enabled alongside it.
        let text = run_stdout("reg", &["query", WIN_INET_KEY])
            .ok_or_else(|| String::from("could not query Windows Internet Settings"))?;
        let current_auto = parse_windows_auto_config_url(&text);
        if current_auto.as_deref() != Some(saved.pac_url.as_str()) {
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
    match std::env::var("USERNAME") {
        Ok(name) => {
            let upper = name.trim().to_ascii_uppercase();
            upper.is_empty()
                || upper == "SYSTEM"
                || upper == "LOCAL SERVICE"
                || upper == "NETWORK SERVICE"
                || upper.ends_with('$')
        }
        // Conservative default when USERNAME is absent (common in service contexts).
        Err(_) => true,
    }
}

#[cfg(target_os = "windows")]
fn notify_wininet() {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    type InternetSetOptionW =
        unsafe extern "system" fn(*mut std::ffi::c_void, u32, *mut std::ffi::c_void, u32) -> i32;

    let dll: Vec<u16> = "wininet.dll\0".encode_utf16().collect();
    // SAFETY: `dll` is NUL-terminated UTF-16 and loaded strictly from System32.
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
    // SAFETY: `module` is a valid WinINet handle and `c"InternetSetOptionW"` is NUL-terminated ASCII.
    let proc = unsafe { GetProcAddress(module, c"InternetSetOptionW".as_ptr().cast()) };
    if let Some(raw) = proc {
        // SAFETY: WinINet exports `InternetSetOptionW` with the documented stdcall signature.
        let func: InternetSetOptionW = unsafe { std::mem::transmute(raw) };
        // SAFETY: NULL handle + NULL buffer + length 0 broadcasts system-wide settings refresh.
        unsafe {
            func(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            func(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }
    // SAFETY: `module` was returned by `LoadLibraryExW` above and is not used afterwards.
    unsafe {
        FreeLibrary(module);
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_reg_state(text: &str) -> CurrentProxy {
    let mut proxy_enable = false;
    let mut proxy_server = None;
    let mut auto_config_url = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(kind)) = (parts.next(), parts.next()) else {
            continue;
        };
        let value = line
            .split_once(kind)
            .map(|(_, rest)| rest.trim())
            .unwrap_or_default();
        match (name, kind) {
            ("ProxyEnable", "REG_DWORD") => {
                proxy_enable = proxy_detect::is_reg_dword_nonzero(value)
            }
            ("ProxyServer", "REG_SZ" | "REG_EXPAND_SZ") if !value.is_empty() => {
                proxy_server = Some(value.to_owned());
            }
            ("AutoConfigURL", "REG_SZ" | "REG_EXPAND_SZ") if !value.is_empty() => {
                auto_config_url = Some(value.to_owned());
            }
            _ => {}
        }
    }
    if proxy_enable {
        let summary = proxy_server
            .as_deref()
            .map(|s| format!("manual {}", proxy_detect::without_credentials(s)))
            .unwrap_or_else(|| String::from("manual proxy"));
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

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_root_without_own_desktop() -> bool {
    let is_root = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|rest| rest.split_whitespace().nth(1))
                .map(|euid| euid == "0")
        })
        .unwrap_or(false);
    if !is_root {
        return false;
    }
    // Never touch a non-root user's desktop files under sudo/doas/pkexec/su.
    for var in ["SUDO_USER", "DOAS_USER", "PKEXEC_UID"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }
    for dir_var in ["HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"] {
        if let Some(dir) = std::env::var_os(dir_var).filter(|v| !v.is_empty()) {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(dir).is_ok_and(|meta| meta.uid() != 0) {
                return true;
            }
        }
    }
    !is_gnome_session() && !is_kde_session()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn is_gnome_session() -> bool {
    if std::env::var("GSETTINGS_BACKEND").is_ok_and(|v| !v.trim().is_empty()) {
        return true;
    }
    let Ok(desktop) = std::env::var("XDG_CURRENT_DESKTOP") else {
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
fn is_kde_session() -> bool {
    if std::env::var("KDE_FULL_SESSION").is_ok_and(|v| !v.trim().is_empty()) {
        return true;
    }
    std::env::var("XDG_CURRENT_DESKTOP")
        .map(|v| v.to_ascii_lowercase().contains("kde"))
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn kioslaverc_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("kioslaverc"));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".config").join("kioslaverc"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
struct GnomeBackend;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl GnomeBackend {
    fn available() -> bool {
        run_stdout("gsettings", &["get", "org.gnome.system.proxy", "mode"]).is_some()
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl ProxyBackend for GnomeBackend {
    fn name(&self) -> &'static str {
        "gnome"
    }

    fn read(&self) -> CurrentProxy {
        let Some(mode_raw) = run_stdout("gsettings", &["get", "org.gnome.system.proxy", "mode"])
        else {
            return CurrentProxy::Unsupported {
                reason: String::from("gsettings schema org.gnome.system.proxy is not available"),
            };
        };
        let pac_raw = run_stdout(
            "gsettings",
            &["get", "org.gnome.system.proxy", "autoconfig-url"],
        )
        .unwrap_or_default();
        let mode = unquote_gsettings(&mode_raw);
        let pac = unquote_gsettings(&pac_raw);
        match mode.as_str() {
            "manual" => {
                let detected = proxy_detect::system_proxy();
                let summary = if detected.set {
                    detected.settings.join(", ")
                } else {
                    String::from("manual proxy")
                };
                CurrentProxy::Other { summary }
            }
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

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), String> {
        run_checked(
            "gsettings",
            &["set", "org.gnome.system.proxy", "autoconfig-url", pac_url],
        )?;
        run_checked(
            "gsettings",
            &["set", "org.gnome.system.proxy", "mode", "auto"],
        )
    }

    fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
        let SavedBackend::Gnome {
            mode,
            autoconfig_url,
        } = &saved.backend
        else {
            return Ok(());
        };
        // Switch mode off before clearing autoconfig-url so a partial failure
        // never leaves GNOME in mode='auto' with an empty URL (WPAD).
        if mode != "auto" {
            run_checked(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", mode],
            )?;
            run_checked(
                "gsettings",
                &[
                    "set",
                    "org.gnome.system.proxy",
                    "autoconfig-url",
                    autoconfig_url,
                ],
            )
        } else {
            run_checked(
                "gsettings",
                &[
                    "set",
                    "org.gnome.system.proxy",
                    "autoconfig-url",
                    autoconfig_url,
                ],
            )?;
            run_checked(
                "gsettings",
                &["set", "org.gnome.system.proxy", "mode", mode],
            )
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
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
        match read_optional_text(&self.path) {
            Ok(Some(text)) => parse_kde_state(&self.path, true, &text),
            Ok(None) => parse_kde_state(&self.path, false, ""),
            Err(error) => CurrentProxy::Unsupported {
                reason: format!("could not read KDE proxy config: {error}"),
            },
        }
    }

    fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), String> {
        let existing = read_optional_text(&self.path)
            .map_err(|error| format!("could not read KDE proxy config: {error}"))?
            .unwrap_or_default();
        let updated = update_kioslaverc(&existing, Some("2"), Some(pac_url));
        write_text_atomic(&self.path, &updated).map_err(|e| e.to_string())?;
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
            return Ok(());
        };
        let existing = read_optional_text(&self.path)
            .map_err(|error| format!("could not read KDE proxy config: {error}"))?
            .unwrap_or_default();
        let updated = update_kioslaverc(
            &existing,
            proxy_type.as_deref(),
            proxy_config_script.as_deref(),
        );
        // Only remove the file if it did not exist originally AND removing our
        // two keys left no other KDE configuration behind.
        if !had_file && is_empty_kioslaverc(&updated) {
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
fn parse_kde_state(path: &Path, had_file: bool, text: &str) -> CurrentProxy {
    let mut in_proxy = false;
    let mut proxy_type: Option<String> = None;
    let mut proxy_script: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy = line == "[Proxy Settings]";
            continue;
        }
        if !in_proxy || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            match key.trim() {
                "ProxyType" => proxy_type = Some(val.trim().to_owned()),
                "Proxy Config Script" => proxy_script = Some(val.trim().to_owned()),
                _ => {}
            }
        }
    }
    match proxy_type.as_deref().unwrap_or("0") {
        "0" | "" => CurrentProxy::None {
            previous: SavedBackend::Kde {
                path: path.to_path_buf(),
                had_file,
                proxy_type,
                proxy_config_script: proxy_script,
            },
        },
        "2" => match proxy_script.as_deref().filter(|s| !s.is_empty()) {
            Some(url) if is_latchet_pac_url(url) => CurrentProxy::Latchet {
                pac_url: url.to_owned(),
                previous: SavedBackend::Kde {
                    path: path.to_path_buf(),
                    had_file,
                    proxy_type: Some(String::from("0")),
                    proxy_config_script: None,
                },
            },
            Some(url) => CurrentProxy::Other {
                summary: format!("pac {}", proxy_detect::without_credentials(url)),
            },
            None => CurrentProxy::None {
                previous: SavedBackend::Kde {
                    path: path.to_path_buf(),
                    had_file,
                    proxy_type,
                    proxy_config_script: proxy_script,
                },
            },
        },
        other => {
            let detected = proxy_detect::parse_kioslaverc(text);
            let summary = if detected.set {
                detected.settings.join(", ")
            } else {
                format!("kde proxy type {other}")
            };
            CurrentProxy::Other { summary }
        }
    }
}

/// Updates `ProxyType` and `Proxy Config Script` inside `[Proxy Settings]`,
/// keeping every other section and key in `kioslaverc` untouched.
pub fn update_kioslaverc(
    text: &str,
    proxy_type: Option<&str>,
    proxy_config_script: Option<&str>,
) -> String {
    let mut out = Vec::new();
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
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_proxy {
                flush_missing(&mut out, &mut wrote_type, &mut wrote_script);
            }
            in_proxy = trimmed == "[Proxy Settings]";
            if in_proxy {
                saw_proxy_section = true;
            }
            out.push(line.to_owned());
            continue;
        }
        if in_proxy {
            if let Some((key, _)) = trimmed.split_once('=') {
                match key.trim() {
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

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn write_text_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut seq = 0u32;
    loop {
        let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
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

#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn notify_kde() {
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = crate::sys::tool::command("dbus-send")
            .args([
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ])
            .output();
    }
}

// --- shared helpers ---------------------------------------------------------

#[cfg(target_os = "macos")]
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

fn run_stdout(program: &str, args: &[&str]) -> Option<String> {
    let result = crate::sys::tool::command(program)
        .args(args)
        .output()
        .ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
    let mut child = crate::sys::tool::command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program}: timed out waiting for response"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program}: {error}"));
            }
        }
    }
    let result = child
        .wait_with_output()
        .map_err(|error| format!("{program}: {error}"))?;
    if result.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&result.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit status {}", result.status)
        };
        Err(detail)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    struct MockBackend {
        state: RefCell<MockState>,
        fail_apply: Option<String>,
        unsupported: bool,
        restore_calls: std::cell::Cell<u32>,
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
                unsupported: false,
                restore_calls: std::cell::Cell::new(0),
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

        fn apply(&self, pac_url: &str, _previous: &SavedBackend) -> Result<(), String> {
            if let Some(err) = &self.fail_apply {
                return Err(err.clone());
            }
            *self.state.borrow_mut() = MockState::Pac(pac_url.to_owned());
            Ok(())
        }

        fn restore(&self, saved: &SavedSystemProxy) -> Result<(), String> {
            self.restore_calls.set(self.restore_calls.get() + 1);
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
    fn apply_records_backup_and_restore_returns_original_setting() {
        let dir = temp_dir("apply-restore");
        let backup = state_backup_path(&dir);
        let backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, saved) = apply_with_backend(&backend, Some(&backup), pac);
        assert_eq!(
            outcome,
            SystemProxyOutcome::Applied {
                backend: String::from("mock"),
                pac_url: pac.to_owned(),
            }
        );
        assert!(saved.is_some());
        assert!(backup.exists());
        assert_eq!(*backend.state.borrow(), MockState::Pac(pac.to_owned()));

        assert!(restore_with_backend(&backend, Some(&backup), None));
        assert_eq!(*backend.state.borrow(), MockState::None);
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_session_never_deletes_backup_file() {
        let dir = temp_dir("unsupported-keeps-backup");
        let backup = state_backup_path(&dir);
        let mut backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        apply_with_backend(&backend, Some(&backup), pac);
        assert!(backup.exists());

        // Simulates `sudo latchet logout` running without a desktop session.
        backend.unsupported = true;
        assert!(!restore_with_backend(&backend, Some(&backup), None));
        assert!(
            backup.exists(),
            "backup must survive an unsupported restore"
        );

        // Later restore from the desktop session succeeds cleanly.
        backend.unsupported = false;
        assert!(restore_with_backend(&backend, Some(&backup), None));
        assert_eq!(*backend.state.borrow(), MockState::None);
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_user_proxy_or_pac_is_never_overwritten() {
        let dir = temp_dir("conflict");
        let backup = state_backup_path(&dir);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let manual = MockBackend::new(MockState::Manual(String::from("127.0.0.1:7890")));
        let (outcome, _) = apply_with_backend(&manual, Some(&backup), pac);
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(
            *manual.state.borrow(),
            MockState::Manual(String::from("127.0.0.1:7890"))
        );
        assert!(!backup.exists());

        let other_pac = MockBackend::new(MockState::Pac(String::from(
            "http://corp.example/proxy.pac",
        )));
        let (outcome, _) = apply_with_backend(&other_pac, Some(&backup), pac);
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(
            *other_pac.state.borrow(),
            MockState::Pac(String::from("http://corp.example/proxy.pac"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_does_not_clobber_a_proxy_the_user_switched_to_later() {
        let dir = temp_dir("user-switched");
        let backup = state_backup_path(&dir);
        let backend = MockBackend::new(MockState::None);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, _) = apply_with_backend(&backend, Some(&backup), pac);
        assert!(outcome.is_active());

        *backend.state.borrow_mut() = MockState::Manual(String::from("127.0.0.1:7890"));
        assert!(!restore_with_backend(&backend, Some(&backup), None));
        assert_eq!(
            *backend.state.borrow(),
            MockState::Manual(String::from("127.0.0.1:7890"))
        );
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_change_updates_pac_and_keeps_original_backup() {
        let dir = temp_dir("port-change");
        let backup = state_backup_path(&dir);
        let backend = MockBackend::new(MockState::None);
        let pac1 = "http://127.0.0.1:7378/latchet/proxy.pac";
        let pac2 = "http://127.0.0.1:9000/latchet/proxy.pac";

        apply_with_backend(&backend, Some(&backup), pac1);
        let (outcome, _) = apply_with_backend(&backend, Some(&backup), pac2);
        assert!(matches!(outcome, SystemProxyOutcome::Applied { .. }));
        assert_eq!(*backend.state.borrow(), MockState::Pac(pac2.to_owned()));

        assert!(restore_with_backend(&backend, Some(&backup), None));
        assert_eq!(*backend.state.borrow(), MockState::None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_apply_cleans_up_new_backup() {
        let dir = temp_dir("fail-apply");
        let backup = state_backup_path(&dir);
        let mut backend = MockBackend::new(MockState::None);
        backend.fail_apply = Some(String::from("permission denied"));

        let (outcome, _) = apply_with_backend(
            &backend,
            Some(&backup),
            "http://127.0.0.1:7378/latchet/proxy.pac",
        );
        assert!(matches!(outcome, SystemProxyOutcome::Failed { .. }));
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_preserves_other_sections_and_restores_verbatim() {
        let dir = temp_dir("kde");
        let path = dir.join("kioslaverc");
        let backup = state_backup_path(&dir);
        let initial = "[General]\nPersistentProxyConnection=false\n\n[Proxy Settings]\nProxyType=0\nNoProxyFor=localhost\n";
        std::fs::write(&path, initial).expect("write");

        let backend = KdeBackend { path: path.clone() };
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let (outcome, _) = apply_with_backend(&backend, Some(&backup), pac);
        assert_eq!(
            outcome,
            SystemProxyOutcome::Applied {
                backend: String::from("kde"),
                pac_url: pac.to_owned(),
            }
        );
        let applied = std::fs::read_to_string(&path).expect("read");
        assert!(applied.contains("PersistentProxyConnection=false"));
        assert!(applied.contains("NoProxyFor=localhost"));
        assert!(applied.contains("ProxyType=2"));
        assert!(applied.contains(&format!("Proxy Config Script={pac}")));

        assert!(restore_with_backend(&backend, Some(&backup), None));
        let restored = std::fs::read_to_string(&path).expect("read");
        assert_eq!(restored, initial);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_keeps_file_if_user_added_other_keys_after_initial_creation() {
        let dir = temp_dir("kde-added-later");
        let path = dir.join("kioslaverc");
        let backup = state_backup_path(&dir);
        let backend = KdeBackend { path: path.clone() };
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";

        let (outcome, _) = apply_with_backend(&backend, Some(&backup), pac);
        assert!(outcome.is_active());

        // User or KDE writes an unrelated section while Latchet is running.
        let mut current = std::fs::read_to_string(&path).expect("read");
        current.push_str("\n[General]\nUserPref=1\n");
        std::fs::write(&path, current).expect("write");

        assert!(restore_with_backend(&backend, Some(&backup), None));
        let after = std::fs::read_to_string(&path).expect("must keep user section");
        assert!(after.contains("UserPref=1"));
        assert!(!after.contains("Proxy Config Script="));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kde_backend_respects_existing_manual_or_pac_proxy() {
        let dir = temp_dir("kde-conflict");
        let path = dir.join("kioslaverc");
        let backup = state_backup_path(&dir);
        let existing = "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 7890\n";
        std::fs::write(&path, existing).expect("write");

        let backend = KdeBackend { path: path.clone() };
        let (outcome, _) = apply_with_backend(
            &backend,
            Some(&backup),
            "http://127.0.0.1:7378/latchet/proxy.pac",
        );
        assert!(matches!(outcome, SystemProxyOutcome::Conflict { .. }));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), existing);
        let _ = std::fs::remove_dir_all(&dir);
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
    fn windows_reg_parser_detects_none_latchet_and_conflicts() {
        assert!(matches!(
            parse_windows_reg_state("    ProxyEnable    REG_DWORD    0x0\n"),
            CurrentProxy::None { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:7890\n"
            ),
            CurrentProxy::Other { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    ProxyEnable    REG_DWORD    0x0\n    AutoConfigURL    REG_EXPAND_SZ    http://127.0.0.1:7378/latchet/proxy.pac\n"
            ),
            CurrentProxy::Latchet { .. }
        ));
        assert!(matches!(
            parse_windows_reg_state(
                "    ProxyEnable    REG_DWORD    0x0\n    AutoConfigURL    REG_SZ    http://corp.example/proxy.pac\n"
            ),
            CurrentProxy::Other { .. }
        ));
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
    fn already_latchet_without_backup_recovers_backup_for_shutdown_restore() {
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let backend = MockBackend::new(MockState::Pac(pac.to_owned()));
        let (outcome, saved) = apply_with_backend(&backend, None, pac);
        assert!(matches!(outcome, SystemProxyOutcome::AlreadyLatchet { .. }));
        let saved = saved.expect("should synthesize backup for shutdown restore");
        assert!(restore_with_backend(&backend, None, Some(&saved)));
        assert_eq!(*backend.state.borrow(), MockState::None);
    }

    #[test]
    fn windows_restore_runs_even_when_manual_proxy_is_enabled_alongside_pac() {
        let dir = temp_dir("win-other-restore");
        let backup = dir.join(BACKUP_FILE);
        let pac = "http://127.0.0.1:7378/latchet/proxy.pac";
        let saved = SavedSystemProxy {
            pac_url: pac.to_owned(),
            backend: SavedBackend::Windows {
                had_auto_config_url: false,
                auto_config_url: None,
            },
        };
        write_backup(&backup, &saved).unwrap();
        let backend = MockBackend::new(MockState::Manual("127.0.0.1:7890".to_owned()));
        assert!(restore_with_backend(&backend, Some(&backup), None));
        assert_eq!(backend.restore_calls.get(), 1);
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_auto_config_url_parser_reads_sz_and_expand_sz() {
        assert_eq!(
            parse_windows_auto_config_url(
                "    ProxyEnable    REG_DWORD    0x1\n    AutoConfigURL    REG_EXPAND_SZ    http://127.0.0.1:7378/latchet/proxy.pac\n"
            )
            .as_deref(),
            Some("http://127.0.0.1:7378/latchet/proxy.pac")
        );
        assert_eq!(
            parse_windows_auto_config_url("    ProxyEnable    REG_DWORD    0x1\n"),
            None
        );
    }
}
