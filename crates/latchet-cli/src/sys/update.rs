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
/// the download would then fail on a network that needs the proxy. One with a
/// user name is given by name alone, so that sudo passes it on from the
/// environment: a command line is logged and other users can read it.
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
        if value.as_encoded_bytes().contains(&b'@') {
            return Some(name.into());
        }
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
    let proxy = proxy_settings(|name| std::env::var_os(name));
    let mut command = tool::sudo_self(&proxy, ["update", "--version", version])?;
    Some(command.status().ok()?.success())
}

/// The installer asks for administrator rights itself on Windows.
#[cfg(windows)]
pub fn run_with_sudo(_version: &str) -> Option<bool> {
    None
}

/// What a preview says when a system-wide update needs more rights.
#[cfg(unix)]
pub const ELEVATION_NOTE: &str =
    "Updating the system-wide Latchet needs root (run with sudo or as root).\n";
#[cfg(windows)]
pub const ELEVATION_NOTE: &str =
    "Updating the system-wide Latchet needs administrator rights; Windows will ask for them.\n";

/// The installer to run, and what it installs.
pub struct Installer<'a> {
    pub base: &'a str,
    pub version: &'a str,
    /// The checksum the installer itself must have.
    pub sha256: &'a str,
    /// The checksum of the release list whose signature was checked.
    pub list_sha256: &'a str,
    pub user: bool,
    pub quiet: bool,
}

/// The installer's file name in a release.
#[cfg(unix)]
pub const INSTALLER: &str = "get.sh";
#[cfg(windows)]
pub const INSTALLER: &str = "get.ps1";

/// An installer that is running.
pub struct Running {
    pub child: Child,
    /// What it prints goes to this file; without one it prints to the terminal.
    pub log: Option<PathBuf>,
    /// Private folder to remove when the installer has ended.
    pub folder: Option<PathBuf>,
}

/// Why the installer did not start.
pub enum StartError {
    /// The downloaded installer is not the one in the signed list.
    Changed,
    Failed(String),
}

impl From<String> for StartError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
    }
}

/// Starts the shell installer so that it outlives this process and its
/// terminal. Stopping the node ends an SSH session that runs through it, and
/// an installer that died with the session would leave the node stopped.
#[cfg(unix)]
pub fn start_installer(installer: &Installer<'_>) -> Result<Running, StartError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;

    let Installer { base, version, .. } = *installer;
    let script = fetch(&format!("{base}/{version}/{INSTALLER}"))?;
    if crate::release::sha256_hex(script.as_bytes()) != installer.sha256 {
        return Err(StartError::Changed);
    }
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
        let file = folder.join(INSTALLER);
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
        if installer.user {
            command.arg("--user");
        }
        let child = command
            .env("LATCHET_DOWNLOAD_BASE", base)
            .env("LATCHET_VERIFIED_LIST", installer.list_sha256)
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
        StartError::Failed(error.to_string())
    })
}

/// Starts the PowerShell installer in this console. For a system-wide install
/// it asks for administrator rights itself.
#[cfg(windows)]
pub fn start_installer(installer: &Installer<'_>) -> Result<Running, StartError> {
    let Installer {
        base,
        version,
        sha256,
        ..
    } = *installer;
    let scope = if installer.user { " -User" } else { "" };
    // PowerShell checks the bytes it is about to run. A file on the way there
    // could be changed by a program without administrator rights.
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; \
         $data = (New-Object Net.WebClient).DownloadData('{base}/{version}/{INSTALLER}'); \
         $sum = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($data)) -replace '-'; \
         if ($sum -ne '{sha256}') {{ [Console]::Error.WriteLine('The installer did not match its checksum, so nothing was changed.'); exit 1 }}; \
         & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString($data))) -Version '{version}'{scope}; \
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
        .env("LATCHET_VERIFIED_LIST", installer.list_sha256)
        // The installer waits for the programs that run the old file to end,
        // and this one ends only after the installer.
        .env("LATCHET_UPDATE_PID", std::process::id().to_string())
        .env_remove("LATCHET_JOIN")
        .env_remove("LATCHET_VERSION");
    if installer.quiet {
        command.stdout(Stdio::from(io::stderr()));
    }
    command
        .spawn()
        .map(|child| Running {
            child,
            log: None,
            folder: None,
        })
        .map_err(|error| StartError::Failed(error.to_string()))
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
        let secret = proxy_settings(|name| {
            (name == "https_proxy").then(|| concat!("http://u:p", "@proxy.example:3128").into())
        });
        assert_eq!(secret, ["https_proxy"]);
    }
}
