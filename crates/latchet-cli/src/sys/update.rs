//! Fetches and runs the published installer for `latchet update`.

use std::io;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::Duration;

use super::tool;

const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// The text of `address`, fetched with the system's curl.
pub fn fetch(address: &str) -> Result<String, String> {
    let result = tool::run_command_timeout(
        "curl",
        &["-fsSL", "--max-time", "50", "--", address],
        FETCH_TIMEOUT,
    )?;
    if !result.success {
        return Err(String::from_utf8_lossy(&result.stderr).trim().to_owned());
    }
    String::from_utf8(result.stdout).map_err(|_| String::from("the answer is not text"))
}

/// True in our container image, which is replaced as a whole. The image carries
/// this file, because the program itself is where the installer would put it.
pub fn is_packaged() -> bool {
    cfg!(unix) && std::path::Path::new("/usr/local/share/latchet/packaged").exists()
}

/// The proxy settings of this session, as `NAME=value`. sudo drops them, and
/// the download would then fail on a network that needs the proxy.
#[cfg(unix)]
fn proxy_settings(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    // curl reads http_proxy only in lower case.
    [
        "http_proxy",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ]
    .into_iter()
    .filter_map(|name| {
        let value = get(name).filter(|value| !value.is_empty())?;
        let mut setting = std::ffi::OsString::from(format!("{name}="));
        setting.push(value);
        Some(setting)
    })
    .collect()
}

/// Runs `latchet update` again as root, asking for the password on this
/// terminal, and says whether it succeeded. None without sudo on this machine.
#[cfg(unix)]
pub fn run_with_sudo(version: &str) -> Option<bool> {
    let program = std::env::current_exe().ok()?;
    let mut command = std::process::Command::new(tool::find("sudo")?);
    command.arg("--");
    let proxy = proxy_settings(|name| std::env::var_os(name));
    if !proxy.is_empty() {
        command.arg("env").args(proxy);
    }
    command.arg(program).args(["update", "--version", version]);
    Some(command.status().ok()?.success())
}

/// The installer asks for administrator rights itself on Windows.
#[cfg(windows)]
pub fn run_with_sudo(_version: &str) -> Option<bool> {
    None
}

/// An installer that is running.
pub struct Running {
    pub child: Child,
    /// What it prints goes to this file; without one it prints to the terminal.
    pub log: Option<PathBuf>,
    /// Private folder to remove when the installer has ended.
    pub folder: Option<PathBuf>,
}

/// Starts the shell installer so that it outlives this process and its
/// terminal. Stopping the node ends an SSH session that runs through it, and
/// an installer that died with the session would leave the node stopped.
#[cfg(unix)]
pub fn start_installer(
    base: &str,
    version: &str,
    user: bool,
    _quiet: bool,
) -> Result<Running, String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;

    let script = fetch(&format!("{base}/get.sh"))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let folder =
        std::env::temp_dir().join(format!("latchet-update.{}.{stamp}", std::process::id()));
    // Creating it fails when the name exists, so nobody can prepare the folder.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(|error| format!("{}: {error}", folder.display()))?;
    let start = || -> io::Result<Running> {
        let file = folder.join("get.sh");
        std::fs::write(&file, script)?;
        let log = folder.join("log");
        let output = std::fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(0o600)
            .open(&log)?;
        let mut command = tool::command("nohup");
        command.arg(tool::resolve("sh")).arg(&file);
        command.args(["--version", version]);
        if user {
            command.arg("--user");
        }
        let child = command
            .env("LATCHET_DOWNLOAD_BASE", base)
            .env_remove("LATCHET_JOIN")
            .env_remove("LATCHET_VERSION")
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .process_group(0)
            .spawn()?;
        Ok(Running {
            child,
            log: Some(log),
            folder: Some(folder.clone()),
        })
    };
    start().map_err(|error| {
        let _ = std::fs::remove_dir_all(&folder);
        error.to_string()
    })
}

/// Starts the PowerShell installer in this console. For a system-wide install
/// it asks for administrator rights itself.
#[cfg(windows)]
pub fn start_installer(
    base: &str,
    version: &str,
    user: bool,
    quiet: bool,
) -> Result<Running, String> {
    let scope = if user { " -User" } else { "" };
    let script = format!(
        "& ([scriptblock]::Create((irm '{base}/windows'))) -Version '{version}'{scope}; \
         if ($global:LatchetFailed) {{ exit 1 }}"
    );
    let mut command = tool::command(&super::tun::powershell());
    command
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .env("LATCHET_DOWNLOAD_BASE", base)
        // The installer waits for the programs that run the old file to end,
        // and this one ends only after the installer.
        .env("LATCHET_UPDATE_PID", std::process::id().to_string())
        .env_remove("LATCHET_JOIN")
        .env_remove("LATCHET_VERSION");
    if quiet {
        command.stdout(Stdio::from(io::stderr()));
    }
    command
        .spawn()
        .map(|child| Running {
            child,
            log: None,
            folder: None,
        })
        .map_err(|error| error.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn root_gets_the_proxy_settings_that_are_set() {
        let settings = proxy_settings(|name| match name {
            "https_proxy" => Some("http://proxy.example:3128".into()),
            "NO_PROXY" => Some("localhost,.example".into()),
            "all_proxy" => Some("".into()),
            _ => None,
        });
        assert_eq!(
            settings,
            [
                "https_proxy=http://proxy.example:3128",
                "NO_PROXY=localhost,.example"
            ]
        );
    }
}
