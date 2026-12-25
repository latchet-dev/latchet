//! Platform-specific staging, extraction, atomic binary swap, and detached
//! service restart for `latchet update`.
//!
//! All `cfg(unix)` / `cfg(windows)` / OS-specific logic for self-updates lives
//! here so `crate::update` remains platform-independent.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;

use super::tool;
use super::uninstall::{self as install, InstallLayout, InstallScope};

const EXTRACT_TIMEOUT: Duration = Duration::from_secs(60);
const SERVICE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns the release archive filename for this compiled target platform.
pub fn archive_name() -> Result<&'static str, String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        Ok("latchet-linux-amd64-musl.tar.gz")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "musl")))]
    {
        Ok("latchet-linux-amd64.tar.gz")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        Ok("latchet-linux-arm64-musl.tar.gz")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", not(target_env = "musl")))]
    {
        Ok("latchet-linux-arm64.tar.gz")
    }
    #[cfg(all(target_os = "linux", target_arch = "riscv64"))]
    {
        Ok("latchet-linux-riscv64.tar.gz")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Ok("latchet-darwin-amd64.tar.gz")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok("latchet-darwin-arm64.tar.gz")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Ok("latchet-windows-amd64.zip")
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        Ok("latchet-windows-arm64.zip")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "riscv64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        Err("self-update is not supported on this platform architecture".to_owned())
    }
}

/// Expected executable filename inside the release archive.
pub fn binary_entry_name() -> &'static str {
    #[cfg(windows)]
    {
        "latchet.exe"
    }
    #[cfg(not(windows))]
    {
        "latchet"
    }
}

/// Runs `latchet update` again as root, asking for the password on this
/// terminal, and says whether it succeeded. None without sudo on this machine.
#[cfg(unix)]
pub fn run_with_sudo(version: &str) -> Option<bool> {
    let program = std::env::current_exe().ok()?;
    let mut command = std::process::Command::new(tool::find("sudo")?);
    command
        .arg("--")
        .arg(program)
        .args(["update", "--version", version]);
    Some(command.status().ok()?.success())
}

/// Windows does not use `sudo`; system updates require an elevated Administrator shell.
#[cfg(windows)]
pub fn run_with_sudo(_version: &str) -> Option<bool> {
    None
}

fn private_dir_builder() -> std::fs::DirBuilder {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new()
    }
}

/// Creates a new private staging directory (`0700` on Unix) that fails if the
/// path already exists so no local user can pre-create or hijack it.
pub fn create_staging_dir() -> io::Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let base = std::env::temp_dir();
    for attempt in 0u32..16 {
        let folder = base.join(format!(
            "latchet-update.{}.{stamp}.{attempt}",
            std::process::id()
        ));
        match private_dir_builder().create(&folder) {
            Ok(()) => return Ok(folder),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique staging directory",
    ))
}

/// Extracts only the `latchet` / `latchet.exe` binary from `archive` into
/// `dest_dir` using native OS tools and verifies it is a regular non-symlink
/// file that can execute `--version`.
pub fn extract_binary(archive: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    let extract_dir = dest_dir.join("extracted");
    private_dir_builder()
        .create(&extract_dir)
        .map_err(|error| format!("{}: {error}", extract_dir.display()))?;

    let entry = binary_entry_name();
    extract_entry(archive, &extract_dir, entry)?;

    let binary = extract_dir.join(entry);
    let meta = std::fs::symlink_metadata(&binary)
        .map_err(|error| format!("extracted binary missing at {}: {error}", binary.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("the release archive did not contain a regular executable file".to_owned());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("could not mark binary executable: {error}"))?;
    }

    // Sanity-check that the extracted binary runs on this machine before swapping.
    let probe = std::process::Command::new(&binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("extracted binary could not run: {error}"))?;
    if !probe.status.success() {
        return Err(format!(
            "extracted binary failed --version check ({})",
            probe.status
        ));
    }
    Ok(binary)
}

#[cfg(unix)]
fn extract_entry(archive: &Path, extract_dir: &Path, entry: &str) -> Result<(), String> {
    let archive_str = archive
        .to_str()
        .ok_or_else(|| "staging archive path is not valid UTF-8".to_owned())?;
    let dest_str = extract_dir
        .to_str()
        .ok_or_else(|| "staging extract path is not valid UTF-8".to_owned())?;
    let res = tool::run_command_timeout(
        "tar",
        &["-xzf", archive_str, "-C", dest_str, entry],
        EXTRACT_TIMEOUT,
    )?;
    if !res.success {
        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
        return Err(format!("tar failed to extract {entry}: {stderr}"));
    }
    Ok(())
}

#[cfg(windows)]
fn extract_entry(archive: &Path, extract_dir: &Path, entry: &str) -> Result<(), String> {
    let archive_str = archive
        .to_str()
        .ok_or_else(|| "staging archive path is not valid UTF-8".to_owned())?;
    let dest_str = extract_dir
        .to_str()
        .ok_or_else(|| "staging extract path is not valid UTF-8".to_owned())?;

    // Windows 10 1803+ and Windows 11 include bsdtar at System32\tar.exe which extracts .zip directly.
    if let Ok(res) = tool::run_command_timeout(
        "tar.exe",
        &["-xf", archive_str, "-C", dest_str, entry],
        EXTRACT_TIMEOUT,
    ) {
        if res.success && extract_dir.join(entry).is_file() {
            return Ok(());
        }
    }

    // Fallback to .NET ZipFile via local PowerShell (zero remote code, local file extraction only).
    let dest_file = extract_dir.join(entry);
    let dest_file_str = dest_file
        .to_str()
        .ok_or_else(|| "staging destination path is not valid UTF-8".to_owned())?;
    let archive_lit = super::nrpt::quote(archive_str);
    let entry_lit = super::nrpt::quote(entry);
    let dest_lit = super::nrpt::quote(dest_file_str);
    let script = format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         $z = [IO.Compression.ZipFile]::OpenRead({archive_lit}); \
         try {{ \
             $e = $z.GetEntry({entry_lit}); \
             if (-not $e) {{ throw 'archive missing entry' }}; \
             [IO.Compression.ZipFileExtensions]::ExtractToFile($e, {dest_lit}, $true) \
         }} finally {{ $z.Dispose() }}"
    );
    let res = tool::run_command_timeout(
        &super::tun::powershell(),
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        EXTRACT_TIMEOUT,
    )?;
    if !res.success {
        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
        return Err(format!("could not extract {entry} from archive: {stderr}"));
    }
    Ok(())
}

/// A detached apply process running in its own process group (Unix).
pub struct RunningApply {
    pub child: Child,
    /// Log file written by the detached apply process.
    pub log: Option<PathBuf>,
    /// Private staging folder to remove after the apply process exits.
    pub folder: PathBuf,
}

/// Starts the detached apply step that atomically replaces the installed binary
/// and restarts the service so a dropped SSH session cannot leave the node stopped.
///
/// On Unix, spawns this binary in a detached process group (immune to `SIGHUP`).
/// On Windows, performs the safe rename-aside swap and spawns a detached service
/// restart, returning `Ok(None)` when already complete.
#[cfg(unix)]
pub fn start_apply(
    staging_dir: &Path,
    scope: InstallScope,
    _quiet: bool,
) -> Result<Option<RunningApply>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;

    let program = std::env::current_exe().map_err(|error| error.to_string())?;
    let scope_arg = match scope {
        InstallScope::System => "system",
        InstallScope::User => "user",
    };
    let log = staging_dir.join("log");
    let output = std::fs::OpenOptions::new()
        .create_new(true)
        .append(true)
        .mode(0o600)
        .open(&log)
        .map_err(|error| format!("{}: {error}", log.display()))?;

    let mut command = if let Some(nohup) = tool::find("nohup") {
        let mut cmd = std::process::Command::new(nohup);
        cmd.arg(&program);
        cmd
    } else {
        std::process::Command::new(&program)
    };
    command
        .arg("update")
        .arg("--apply-staged")
        .arg(staging_dir)
        .arg("--apply-scope")
        .arg(scope_arg)
        .stdin(Stdio::null())
        .stdout(output.try_clone().map_err(|error| error.to_string())?)
        .stderr(output)
        .process_group(0);

    let child = command.spawn().map_err(|error| error.to_string())?;
    Ok(Some(RunningApply {
        child,
        log: Some(log),
        folder: staging_dir.to_path_buf(),
    }))
}

/// On Windows, replaces the running executable safely via rename-aside and
/// restarts the service from a detached process.
#[cfg(windows)]
pub fn start_apply(
    staging_dir: &Path,
    scope: InstallScope,
    _quiet: bool,
) -> Result<Option<RunningApply>, String> {
    let layout = install::layout_for(scope).map_err(|error| error.message)?;
    apply_staged_to_layout(staging_dir, &layout, true)?;
    let _ = std::fs::remove_dir_all(staging_dir);
    Ok(None)
}

/// Registers a `SIGHUP` handler on Unix so the detached apply process continues
/// even if the controlling terminal / SSH session disconnects mid-restart.
pub fn ignore_hangup() {
    #[cfg(unix)]
    {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            tokio::spawn(async move { while sig.recv().await.is_some() {} });
        }
    }
}

/// Executes the staged binary replacement and service restart for `scope`.
pub fn apply_staged(staging_dir: &Path, scope: InstallScope) -> Result<(), String> {
    ignore_hangup();
    if scope == InstallScope::System && !install::is_elevated() {
        return Err("applying a system-wide update requires elevated privileges".to_owned());
    }
    validate_staging_dir(staging_dir)?;
    let layout = install::layout_for(scope).map_err(|error| error.message)?;
    let result = apply_staged_to_layout(staging_dir, &layout, true);
    let _ = std::fs::remove_dir_all(staging_dir);
    result
}

/// Validates that `staging_dir` is a private directory owned by the current user.
fn validate_staging_dir(staging_dir: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(staging_dir)
        .map_err(|error| format!("{}: {error}", staging_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("staging path is not a directory".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = install::current_uid() {
            if meta.uid() != uid {
                return Err("staging directory is not owned by the current user".to_owned());
            }
        }
        if (meta.mode() & 0o077) != 0 {
            return Err("staging directory permissions are too open".to_owned());
        }
    }
    Ok(())
}

/// Replaces `layout.binary` with `<staging_dir>/extracted/<binary>` and
/// optionally restarts the installed service.
pub fn apply_staged_to_layout(
    staging_dir: &Path,
    layout: &InstallLayout,
    restart_service: bool,
) -> Result<(), String> {
    let staged_binary = staging_dir.join("extracted").join(binary_entry_name());
    let meta = std::fs::symlink_metadata(&staged_binary)
        .map_err(|error| format!("staged binary missing: {error}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("staged binary is not a regular file".to_owned());
    }

    #[cfg(unix)]
    {
        atomic_replace_binary_unix(&staged_binary, &layout.binary)?;
        // On macOS system installs, launchd runs a root-owned copy in /Library/Latchet/latchet.
        #[cfg(target_os = "macos")]
        if layout.scope == InstallScope::System {
            let daemon_copy = Path::new("/Library/Latchet/latchet");
            if daemon_copy.exists() {
                atomic_replace_binary_unix(&staged_binary, daemon_copy)?;
            }
        }
        if restart_service {
            restart_unix_service(layout)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let was_running = if restart_service {
            stop_windows_service(layout)?
        } else {
            false
        };
        replace_binary_windows(&staged_binary, &layout.binary)?;
        if restart_service && (layout.scope == InstallScope::System || was_running) {
            start_windows_service_detached(layout)?;
        }
        Ok(())
    }
}

/// Atomically replaces `target` on Unix by writing a sibling temp file in the
/// same directory, setting mode `0o755`, syncing to disk, and renaming over `target`.
#[cfg(unix)]
pub fn atomic_replace_binary_unix(staged: &Path, target: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let parent = target
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has an invalid file name", target.display()))?;
    let temp = parent.join(format!(".{file_name}.new.{}", std::process::id()));
    let _ = std::fs::remove_file(&temp);

    std::fs::copy(staged, &temp)
        .map_err(|error| format!("could not stage new binary at {}: {error}", temp.display()))?;
    if let Err(error) = (|| -> io::Result<()> {
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o755))?;
        let file = std::fs::File::open(&temp)?;
        file.sync_all()?;
        std::fs::rename(&temp, target)?;
        Ok(())
    })() {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("could not replace {}: {error}", target.display()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restart_unix_service(layout: &InstallLayout) -> Result<(), String> {
    let has_systemctl = tool::find("systemctl").is_some();
    match layout.scope {
        InstallScope::System => {
            let systemd_active = has_systemctl && Path::new("/run/systemd/system").is_dir();
            if systemd_active && layout.service_file.as_ref().is_some_and(|p| p.exists()) {
                let res = tool::run_command_timeout(
                    "systemctl",
                    &["restart", "latchet.service"],
                    SERVICE_TIMEOUT,
                )?;
                if !res.success {
                    let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                    return Err(format!(
                        "systemctl restart latchet.service failed: {stderr}"
                    ));
                }
            }
            Ok(())
        }
        InstallScope::User => {
            let user_systemd = has_systemctl
                && tool::run_command_timeout(
                    "systemctl",
                    &["--user", "show-environment"],
                    PROBE_TIMEOUT,
                )
                .map(|r| r.success)
                .unwrap_or(false);
            if user_systemd && layout.service_file.as_ref().is_some_and(|p| p.exists()) {
                let res = tool::run_command_timeout(
                    "systemctl",
                    &["--user", "restart", "latchet.service"],
                    SERVICE_TIMEOUT,
                )?;
                if !res.success {
                    let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
                    return Err(format!(
                        "systemctl --user restart latchet.service failed: {stderr}"
                    ));
                }
                return Ok(());
            }
            restart_unix_background_daemon(layout)
        }
    }
}

#[cfg(target_os = "macos")]
fn restart_unix_service(layout: &InstallLayout) -> Result<(), String> {
    let Some(plist) = &layout.service_file else {
        return restart_unix_background_daemon(layout);
    };
    if !plist.exists() {
        return restart_unix_background_daemon(layout);
    }
    let plist_str = plist
        .to_str()
        .ok_or_else(|| "service plist path is not valid UTF-8".to_owned())?;
    let (domain, target) = match layout.scope {
        InstallScope::System => (
            String::from("system"),
            String::from("system/com.latchet.daemon"),
        ),
        InstallScope::User => {
            let uid = layout.expected_uid.unwrap_or(0);
            (format!("gui/{uid}"), format!("gui/{uid}/com.latchet.agent"))
        }
    };
    let _ = tool::run_command_timeout("launchctl", &["bootout", &target], SERVICE_TIMEOUT);
    for _ in 0..20 {
        let still_loaded =
            tool::run_command_timeout("launchctl", &["print", &target], PROBE_TIMEOUT)
                .map(|r| r.success)
                .unwrap_or(false);
        if !still_loaded {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let res = tool::run_command_timeout(
        "launchctl",
        &["bootstrap", &domain, plist_str],
        SERVICE_TIMEOUT,
    )?;
    if !res.success {
        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
        return Err(format!("launchctl bootstrap failed: {stderr}"));
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn restart_unix_service(layout: &InstallLayout) -> Result<(), String> {
    restart_unix_background_daemon(layout)
}

#[cfg(unix)]
fn restart_unix_background_daemon(layout: &InstallLayout) -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    let socket = layout
        .default_state_dir
        .join(latchet_proto::naming::DAEMON_SOCKET_FILE);
    if !socket.exists() {
        return Ok(());
    }
    let _ = std::process::Command::new(&layout.binary)
        .arg("--state-dir")
        .arg(&layout.default_state_dir)
        .arg("down")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let log_path = layout.default_state_dir.join("latchet.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|error| format!("{}: {error}", log_path.display()))?;
    let log_err = log_file.try_clone().map_err(|error| error.to_string())?;
    std::process::Command::new(&layout.binary)
        .arg("up")
        .arg("--state-dir")
        .arg(&layout.default_state_dir)
        .arg("--json")
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_err)
        .process_group(0)
        .spawn()
        .map_err(|error| format!("could not restart background daemon: {error}"))?;
    Ok(())
}

#[cfg(windows)]
fn replace_binary_windows(staged: &Path, target: &Path) -> Result<(), String> {
    let old = PathBuf::from(format!("{}.old", target.display()));
    let _ = std::fs::remove_file(&old);

    if target.exists() {
        std::fs::rename(target, &old).map_err(|error| {
            format!("could not move running {} aside: {error}", target.display())
        })?;
    }
    if let Err(error) = std::fs::copy(staged, target) {
        if old.exists() {
            let _ = std::fs::rename(&old, target);
        }
        return Err(format!("could not install {}: {error}", target.display()));
    }
    // Best-effort cleanup; if this process itself is executing from `old`, the
    // next start or update removes it.
    let _ = std::fs::remove_file(&old);
    Ok(())
}

#[cfg(windows)]
fn stop_windows_service(layout: &InstallLayout) -> Result<bool, String> {
    match layout.scope {
        InstallScope::System => {
            let Some(task_name) = &layout.scheduled_task else {
                return Ok(false);
            };
            let _ = std::process::Command::new(&layout.binary)
                .arg("--state-dir")
                .arg(&layout.default_state_dir)
                .arg("down")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let task_lit = super::nrpt::quote(task_name);
            let script = format!(
                "$t = Get-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -ErrorAction SilentlyContinue; \
                 if ($t -and $t.State -eq 'Running') {{ \
                     Stop-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -ErrorAction SilentlyContinue; \
                     exit 0 \
                 }} else {{ exit 0 }}"
            );
            let _ = tool::run_command_timeout(
                &super::tun::powershell(),
                &["-NoProfile", "-NonInteractive", "-Command", &script],
                SERVICE_TIMEOUT,
            );
            Ok(true)
        }
        InstallScope::User => {
            let status = std::process::Command::new(&layout.binary)
                .arg("--state-dir")
                .arg(&layout.default_state_dir)
                .arg("down")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            Ok(status.is_ok_and(|s| s.success()))
        }
    }
}

#[cfg(windows)]
fn start_windows_service_detached(layout: &InstallLayout) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let flags = CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_NO_WINDOW;

    match layout.scope {
        InstallScope::System => {
            let Some(task_name) = &layout.scheduled_task else {
                return Ok(());
            };
            let task_lit = super::nrpt::quote(task_name);
            let script = format!(
                "Start-ScheduledTask -TaskName {task_lit} -TaskPath '\\' -ErrorAction Stop"
            );
            tool::command(&super::tun::powershell())
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(flags)
                .spawn()
                .map_err(|error| format!("could not restart scheduled task: {error}"))?;
            Ok(())
        }
        InstallScope::User => {
            std::process::Command::new(&layout.binary)
                .arg("--json")
                .arg("up")
                .arg("--state-dir")
                .arg(&layout.default_state_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(flags)
                .spawn()
                .map_err(|error| format!("could not restart background daemon: {error}"))?;
            Ok(())
        }
    }
}

/// Removes any leftover `latchet.exe.old` from a prior Windows self-update.
pub fn cleanup_stale_old_binary() {
    #[cfg(windows)]
    if let Ok(exe) = std::env::current_exe() {
        let old = PathBuf::from(format!("{}.old", exe.display()));
        let _ = std::fs::remove_file(old);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn atomic_replace_swaps_binary_and_leaves_no_temp_files() {
        let dir = create_staging_dir().expect("staging dir");
        let target_dir = create_staging_dir().expect("target dir");
        let staged = dir.join("latchet");
        let target = target_dir.join("latchet");
        std::fs::write(&target, b"old-binary").expect("write old");
        std::fs::write(&staged, b"new-binary").expect("write new");

        atomic_replace_binary_unix(&staged, &target).expect("atomic replace");
        assert_eq!(std::fs::read(&target).expect("read"), b"new-binary");

        let entries: Vec<_> = std::fs::read_dir(&target_dir)
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "latchet");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }
}
