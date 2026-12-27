//! `latchet update`: replaces this program with the latest release by running
//! the installer of that release, which restarts the node. The release keys in
//! this program decide which installer that can be.

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use latchet_proto::control::{is_newer_release, is_release_version};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use serde_json::json;

use crate::release::{sha256_hex, ReleaseList};
use crate::sys::uninstall::{self as install, InstallScope};
use crate::sys::update::{self as sys_update, Running, StartError};

const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// External package manager that owns the running `latchet` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageManager {
    Homebrew,
    WinGet,
}

impl PackageManager {
    fn name(self) -> &'static str {
        match self {
            PackageManager::Homebrew => "Homebrew",
            PackageManager::WinGet => "WinGet",
        }
    }

    fn upgrade_command(self) -> &'static str {
        match self {
            PackageManager::Homebrew => "brew upgrade latchet-dev/tap/latchet",
            PackageManager::WinGet => "winget upgrade Latchet.Latchet",
        }
    }
}

/// Classifies a binary or symlink target path as Homebrew or WinGet managed.
fn classify_package_manager_path(path: &Path) -> Option<PackageManager> {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if normalized.contains("/cellar/latchet/")
        || normalized.starts_with("/usr/local/opt/latchet/")
        || normalized.contains("/linuxbrew/.linuxbrew/")
    {
        return Some(PackageManager::Homebrew);
    }
    if normalized.contains("/winget/packages/") || normalized.contains("/winget/links/") {
        return Some(PackageManager::WinGet);
    }
    None
}

/// Detects whether `exe` (or its resolved symlink target) belongs to Homebrew
/// or WinGet, including Intel Mac `/usr/local/bin/latchet` symlinks into Cellar.
fn detect_package_manager_for_exe(exe: &Path) -> Option<PackageManager> {
    if let Some(pm) = classify_package_manager_path(exe) {
        return Some(pm);
    }
    if let Ok(canonical) = std::fs::canonicalize(exe) {
        if let Some(pm) = classify_package_manager_path(&canonical) {
            return Some(pm);
        }
    }
    None
}

fn detected_package_manager() -> Option<PackageManager> {
    let exe = std::env::current_exe().ok()?;
    detect_package_manager_for_exe(&exe)
}

fn package_manager_update_error(pm: PackageManager) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Unsupported,
        format!(
            "This latchet was installed with {}, so it cannot update itself.",
            pm.name()
        ),
    )
    .with_hint(format!("Run: {}", pm.upgrade_command()))
}

fn installed_scope_for<F>(exe: &Path, layout_binary: F) -> Option<InstallScope>
where
    F: Fn(InstallScope) -> Option<PathBuf>,
{
    // Check package managers before matching installer paths so an Intel Mac
    // Homebrew symlink at /usr/local/bin/latchet is never treated as a system install.
    if detect_package_manager_for_exe(exe).is_some() {
        return None;
    }
    [InstallScope::System, InstallScope::User]
        .into_iter()
        .find(|scope| layout_binary(*scope).is_some_and(|binary| install::same_file(exe, &binary)))
}

fn upgrade_command_for<F>(packaged: bool, exe: &Path, layout_binary: F) -> Option<&'static str>
where
    F: Fn(InstallScope) -> Option<PathBuf>,
{
    if packaged {
        return None;
    }
    if let Some(pm) = detect_package_manager_for_exe(exe) {
        return Some(pm.upgrade_command());
    }
    installed_scope_for(exe, layout_binary).map(|_| "latchet update")
}

/// The command to upgrade this installation, if it is managed by the Latchet
/// installer or a known package manager. None for containers or custom builds.
pub fn upgrade_command() -> Option<&'static str> {
    if sys_update::is_packaged() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    upgrade_command_for(false, &exe, |scope| {
        install::layout_for(scope).ok().map(|layout| layout.binary)
    })
}

/// Which installer-made install this program is. None for a container, a
/// package or a build of one's own, which cannot update themselves.
pub fn installed_scope() -> Option<InstallScope> {
    // Our container image has the program where the installer would put it.
    if sys_update::is_packaged() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    installed_scope_for(&exe, |scope| {
        install::layout_for(scope).ok().map(|layout| layout.binary)
    })
}

fn parse_requested_version(version: Option<String>) -> Result<Option<String>, ErrorObject> {
    match version {
        Some(version) => {
            let version = version.trim_start_matches('v').to_owned();
            if !is_release_version(&version) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The version is not a release number.",
                )
                .with_hint("Pass one such as 0.2.7, or leave --version out for the latest."));
            }
            Ok(Some(version))
        }
        None => Ok(None),
    }
}

fn resolve_target_version<C, F>(
    version: Option<String>,
    check: C,
    fetch_latest: F,
) -> Result<Option<String>, ErrorObject>
where
    C: FnOnce() -> Result<(), ErrorObject>,
    F: FnOnce() -> Result<String, ErrorObject>,
{
    let requested = parse_requested_version(version)?;
    check()?;
    match requested {
        Some(version) => Ok((version != CURRENT).then_some(version)),
        None => {
            let latest = fetch_latest()?;
            Ok(is_newer_release(&latest, CURRENT).then_some(latest))
        }
    }
}

/// Runs `latchet update`.
pub fn run(version: Option<String>, json: bool) -> Result<ExitCode, ErrorObject> {
    let given_base = std::env::var("LATCHET_DOWNLOAD_BASE")
        .ok()
        .filter(|base| !base.is_empty());
    let base = given_base
        .clone()
        .unwrap_or_else(|| naming::download_base().to_owned());
    let base = base.trim_end_matches('/');
    if !is_web_address(base) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "LATCHET_DOWNLOAD_BASE is not a usable http:// or https:// address.",
        )
        .with_hint("Unset it to update from the Latchet download site."));
    }
    let scope = installed_scope().ok_or_else(|| {
        if !sys_update::is_packaged() {
            if let Some(pm) = detected_package_manager() {
                return package_manager_update_error(pm);
            }
        }
        ErrorObject::new(
            ErrorCode::Unsupported,
            "This latchet was not installed by the Latchet installer, so it cannot update itself.",
        )
        .with_hint(format!(
            "Update it the way it was installed; for a container, pull the new image. See {}/operator/install",
            naming::docs_base()
        ))
    })?;
    let target = resolve_target_version(
        version,
        || check_target(scope),
        || {
            if !json && io::stderr().is_terminal() {
                eprintln!("Checking for the latest release.");
            }
            let text = sys_update::fetch(&format!("{base}/VERSION"))
                .map_err(|reason| download_error(base, &reason))?;
            published_version(&text)
                .ok_or_else(|| download_error(base, "the download site did not name a release"))
        },
    )?;
    let Some(target) = target else {
        if json {
            println!(
                "{}",
                json!({"from": CURRENT, "to": CURRENT, "updated": false})
            );
        } else {
            println!("Latchet {CURRENT} is up to date.");
        }
        return Ok(ExitCode::SUCCESS);
    };

    if cfg!(unix) && scope == InstallScope::System && !install::is_elevated() {
        // As the installer does, ask for the password here. A script gets an
        // answer instead of a prompt, and sudo would drop a given address.
        if !json && given_base.is_none() && io::stdin().is_terminal() {
            if let Some(status) = sys_update::run_with_sudo(&target) {
                return Ok(match status {
                    true => ExitCode::SUCCESS,
                    false => ExitCode::FAILURE,
                });
            }
        }
        return Err(ErrorObject::new(
            ErrorCode::PermissionDenied,
            "Updating the system-wide Latchet needs root.",
        )
        .with_hint("Run the command again with sudo or as root."));
    }

    if !json {
        println!(
            "Updating Latchet {CURRENT} to {target}. The node restarts, which ends connections through it."
        );
    }
    let running = start_verified_installer(base, &target, scope == InstallScope::User, json)?;
    let finished = follow(running, json)
        .map_err(|error| ErrorObject::new(ErrorCode::IoError, error.to_string()))?;
    if !finished {
        // The installer has said what went wrong.
        if json {
            println!(
                "{}",
                json!({"from": CURRENT, "to": target, "updated": false})
            );
        }
        return Ok(ExitCode::FAILURE);
    }
    if json {
        println!(
            "{}",
            json!({"from": CURRENT, "to": target, "updated": true})
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Starts the installer of release `version` after checking it against the list
/// that the release keys signed. The installer gets the checksum of that list,
/// so it installs from the same one on machines that cannot check signatures.
fn start_verified_installer(
    base: &str,
    version: &str,
    user: bool,
    quiet: bool,
) -> Result<Running, ErrorObject> {
    let release = format!("{base}/{version}");
    let fetch = |file: &str| {
        sys_update::fetch(&format!("{release}/{file}"))
            .map_err(|reason| download_error(base, &reason))
    };
    let list = fetch("SHA256SUMS")?;
    if !list.contains(sys_update::INSTALLER) {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            format!("latchet update cannot install {version}, which is an older release."),
        )
        .with_hint(format!(
            "Use the installer for it: {}/operator/install",
            naming::docs_base()
        )));
    }
    let signature = fetch("SHA256SUMS.sig")?;
    let installer = ReleaseList::verified(&list, &signature, version)
        .and_then(|release| release.sha256(sys_update::INSTALLER))
        .ok_or_else(|| {
            untrusted(format!(
                "The signature of Latchet {version} did not verify, so nothing was changed."
            ))
        })?;
    sys_update::start_installer(&sys_update::Installer {
        base,
        version,
        sha256: installer,
        list_sha256: &sha256_hex(list.as_bytes()),
        user,
        quiet,
    })
    .map_err(|error| match error {
        StartError::Changed => untrusted(format!(
            "The installer of Latchet {version} did not match its checksum, so nothing was changed."
        )),
        StartError::Failed(reason) => download_error(base, &reason),
    })
}

/// A download that is not what the release keys signed.
fn untrusted(message: String) -> ErrorObject {
    ErrorObject::new(ErrorCode::IoError, message)
        .with_hint("Try again later. If it keeps failing, do not install this release another way.")
}

/// Refuses an update that the installer would turn into something else: a node
/// of another account that starts as root, or a sign-in that waits for someone
/// while the node is stopped.
fn check_target(scope: InstallScope) -> Result<(), ErrorObject> {
    let layout = install::layout_for(scope)?;
    check_target_state(
        &layout.default_state_dir,
        install::is_root_with_foreign_home(&layout),
    )
}

fn check_target_state(state_dir: &Path, foreign_home: bool) -> Result<(), ErrorObject> {
    if foreign_home {
        return Err(ErrorObject::new(
            ErrorCode::PermissionDenied,
            "This Latchet belongs to a user account, so root cannot update it.",
        )
        .with_hint("Run latchet update without sudo."));
    }
    // A folder this account cannot read says nothing about the node.
    if matches!(state_dir.join("state.json").try_exists(), Ok(false)) {
        return Err(ErrorObject::new(
            ErrorCode::NotRunning,
            "This machine is not signed in to a network, so there is no node to update.",
        )
        .with_hint(format!(
            "Run latchet login first. To replace only the program, install it again: {}/operator/install",
            naming::docs_base()
        )));
    }
    Ok(())
}

/// Shows what the installer prints until it ends, and whether it succeeded.
fn follow(mut running: Running, json: bool) -> io::Result<bool> {
    let mut log = match &running.log {
        Some(path) => Some(std::fs::File::open(path)?),
        None => None,
    };
    let status = loop {
        let status = running.child.try_wait()?;
        if let Some(log) = &mut log {
            let mut text = Vec::new();
            log.read_to_end(&mut text)?;
            // A closed terminal must not stop the installer or its cleanup.
            let _ = if json {
                io::stderr().write_all(&text)
            } else {
                io::stdout()
                    .write_all(&text)
                    .and_then(|()| io::stdout().flush())
            };
        }
        if let Some(status) = status {
            break status;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if let Some(folder) = &running.folder {
        let _ = std::fs::remove_dir_all(folder);
    }
    Ok(status.success())
}

fn download_error(base: &str, reason: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not get the update from {base}: {reason}"),
    )
    .with_hint("Check the network connection, then run the command again.")
}

/// The release named by the download site's VERSION file.
fn published_version(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("version "))
        .map(str::trim)
        .filter(|version| is_release_version(version))
        .map(str::to_owned)
}

/// An address that can go on a command line and into a PowerShell literal.
fn is_web_address(text: &str) -> bool {
    text.strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]%".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_file_names_one_release() {
        let text = "tag v0.2.7\ncommit abc\nversion 0.2.7\nbuilt 2026-12-23T08:20:25Z\n";
        assert_eq!(published_version(text).as_deref(), Some("0.2.7"));
        assert_eq!(published_version("<html>not found</html>"), None);
        assert_eq!(published_version("version 0.2.7;reboot\n"), None);
    }

    #[test]
    fn only_a_plain_web_address_is_used() {
        assert!(is_web_address("https://get.latchet.dev"));
        assert!(is_web_address("http://10.0.0.1:8088/real"));
        for bad in [
            "https://",
            "file:///etc",
            "-o/x",
            "https://a/'; calc; '",
            "https://a b",
        ] {
            assert!(!is_web_address(bad), "{bad}");
        }
    }

    #[test]
    fn homebrew_and_winget_paths_are_detected() {
        for path in [
            "/opt/homebrew/Cellar/latchet/0.2.7/bin/latchet",
            "/usr/local/Cellar/latchet/0.2.7/bin/latchet",
            "/usr/local/opt/latchet/bin/latchet",
            "/home/linuxbrew/.linuxbrew/Cellar/latchet/0.2.7/bin/latchet",
            "../Cellar/latchet/0.2.7/bin/latchet",
        ] {
            assert_eq!(
                classify_package_manager_path(Path::new(path)),
                Some(PackageManager::Homebrew),
                "{path}"
            );
        }

        for path in [
            r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Packages\Latchet.Latchet_Microsoft.Winget.Source_8wekyb3d8bbwe\latchet.exe",
            r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Links\latchet.exe",
            r"C:\Program Files\WinGet\Packages\Latchet.Latchet_Microsoft.Winget.Source_8wekyb3d8bbwe\latchet.exe",
            r"C:\Program Files\WinGet\Links\latchet.exe",
        ] {
            assert_eq!(
                classify_package_manager_path(Path::new(path)),
                Some(PackageManager::WinGet),
                "{path}"
            );
        }

        for path in [
            "/usr/local/bin/latchet",
            "/opt/homebrew/bin/latchet",
            "/Library/Latchet/latchet",
            "/home/user/.local/bin/latchet",
            r"C:\Program Files\Latchet\latchet.exe",
            r"C:\Users\user\AppData\Local\Latchet\latchet.exe",
        ] {
            assert_eq!(
                classify_package_manager_path(Path::new(path)),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn package_manager_errors_include_upgrade_commands() {
        let brew = package_manager_update_error(PackageManager::Homebrew);
        assert_eq!(brew.code, ErrorCode::Unsupported);
        assert!(brew.message.contains("Homebrew"));
        assert!(brew.hint.contains("brew upgrade latchet-dev/tap/latchet"));

        let winget = package_manager_update_error(PackageManager::WinGet);
        assert_eq!(winget.code, ErrorCode::Unsupported);
        assert!(winget.message.contains("WinGet"));
        assert!(winget.hint.contains("winget upgrade Latchet.Latchet"));
    }

    #[cfg(unix)]
    #[test]
    fn intel_mac_homebrew_symlink_is_detected() {
        use std::os::unix::fs::symlink;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let root =
            std::env::temp_dir().join(format!("latchet-brew-test.{}.{stamp}", std::process::id()));
        let cellar_bin = root.join("Cellar/latchet/0.2.7/bin");
        let usr_local_bin = root.join("bin");
        std::fs::create_dir_all(&cellar_bin).unwrap();
        std::fs::create_dir_all(&usr_local_bin).unwrap();
        let target = cellar_bin.join("latchet");
        std::fs::write(&target, b"binary").unwrap();
        let link = usr_local_bin.join("latchet");
        symlink("../Cellar/latchet/0.2.7/bin/latchet", &link).unwrap();

        assert_eq!(
            detect_package_manager_for_exe(&link),
            Some(PackageManager::Homebrew)
        );
        // Even when the symlink sits at the system installer's binary path,
        // installed_scope must reject it rather than classifying it as System.
        assert_eq!(
            installed_scope_for(&link, |scope| (scope == InstallScope::System)
                .then(|| link.clone())),
            None
        );
        // A regular binary at the same layout path is still recognized as System.
        let plain = usr_local_bin.join("latchet-plain");
        std::fs::write(&plain, b"binary").unwrap();
        assert_eq!(
            installed_scope_for(&plain, |scope| (scope == InstallScope::System)
                .then(|| plain.clone())),
            Some(InstallScope::System)
        );
        assert_eq!(
            upgrade_command_for(false, &link, |scope| (scope == InstallScope::System)
                .then(|| link.clone())),
            Some("brew upgrade latchet-dev/tap/latchet")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_target_version_validates_version_before_check_and_checks_before_fetch() {
        let mut checked = false;
        let mut fetched = false;
        let err = resolve_target_version(
            Some("not-a-version".to_owned()),
            || {
                checked = true;
                Ok(())
            },
            || {
                fetched = true;
                Ok("9.9.9".to_owned())
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!checked);
        assert!(!fetched);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let state_dir = std::env::temp_dir().join(format!(
            "latchet-update-precheck.{}.{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&state_dir).unwrap();

        let err = resolve_target_version(
            None,
            || check_target_state(&state_dir, false),
            || panic!("VERSION must not be fetched when check_target fails"),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotRunning);

        std::fs::write(state_dir.join("state.json"), b"{}").unwrap();
        let target = resolve_target_version(
            None,
            || check_target_state(&state_dir, false),
            || Ok("99.0.0".to_owned()),
        )
        .unwrap();
        assert_eq!(target.as_deref(), Some("99.0.0"));

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[cfg(unix)]
    #[test]
    fn check_target_state_treats_unreadable_state_dir_as_inconclusive() {
        use std::os::unix::fs::PermissionsExt;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let state_dir = std::env::temp_dir().join(format!(
            "latchet-update-unreadable.{}.{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&state_dir).unwrap();

        let foreign = check_target_state(&state_dir, true).unwrap_err();
        assert_eq!(foreign.code, ErrorCode::PermissionDenied);

        if install::current_uid() != Some(0) {
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = check_target_state(&state_dir, false);
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                result.is_ok(),
                "unreadable state dir should be inconclusive"
            );
        }

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn upgrade_command_matches_installer_package_managers_and_unmanaged_paths() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let root = std::env::temp_dir().join(format!(
            "latchet-upgrade-cmd-test.{}.{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let system_bin = root.join("system-latchet");
        let user_bin = root.join("user-latchet");
        let custom_bin = root.join("custom-latchet");
        std::fs::write(&system_bin, b"bin").unwrap();
        std::fs::write(&user_bin, b"bin").unwrap();
        std::fs::write(&custom_bin, b"bin").unwrap();

        let layout = |scope: InstallScope| match scope {
            InstallScope::System => Some(system_bin.clone()),
            InstallScope::User => Some(user_bin.clone()),
        };

        assert_eq!(
            upgrade_command_for(false, &system_bin, layout),
            Some("latchet update")
        );
        assert_eq!(
            upgrade_command_for(false, &user_bin, layout),
            Some("latchet update")
        );
        assert_eq!(
            upgrade_command_for(
                false,
                Path::new("/opt/homebrew/Cellar/latchet/0.2.7/bin/latchet"),
                layout,
            ),
            Some("brew upgrade latchet-dev/tap/latchet")
        );
        assert_eq!(
            upgrade_command_for(
                false,
                Path::new(r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Links\latchet.exe"),
                layout,
            ),
            Some("winget upgrade Latchet.Latchet")
        );
        assert_eq!(upgrade_command_for(false, &custom_bin, layout), None);
        // Container/packaged images never show an upgrade command.
        assert_eq!(upgrade_command_for(true, &system_bin, layout), None);
        assert_eq!(
            upgrade_command_for(
                true,
                Path::new("/opt/homebrew/Cellar/latchet/0.2.7/bin/latchet"),
                layout,
            ),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
