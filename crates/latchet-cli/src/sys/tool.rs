//! Locates the system tools this program runs with elevated rights.
//!
//! The daemon usually runs as root or Administrator while its environment
//! belongs to whoever started it, so a bare tool name must never be resolved
//! through `PATH` or the current directory first.

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

/// Output of a bounded external system tool invocation.
#[derive(Debug)]
pub struct CommandResult {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub status_text: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Runs a system tool with a hard timeout while concurrently draining stdout
/// and stderr pipes so large output cannot deadlock.
pub fn run_command_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandResult, String> {
    let mut child = command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{program}: timed out waiting for response"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{program}: {error}"));
            }
        }
    };

    // Return immediately on timeout or wait failure without joining the pipe
    // reader threads, so a grandchild holding stdout/stderr open cannot extend
    // the timeout.
    let status = status?;
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(CommandResult {
        success: status.success(),
        exit_code: status.code(),
        status_text: status.to_string(),
        stdout,
        stderr,
    })
}

/// Directories only an administrator can write to, searched in order. After
/// the usual four: where NixOS keeps its system tools and setuid wrappers,
/// the default Nix profile of other distributions, and the system profile of
/// Guix.
#[cfg(not(windows))]
const TRUSTED_DIRECTORIES: [&str; 9] = [
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/run/current-system/sw/bin",
    "/run/wrappers/bin",
    "/nix/var/nix/profiles/default/bin",
    "/run/current-system/profile/sbin",
    "/run/current-system/profile/bin",
];

/// A command for a system tool, started by its full path where one is known.
pub fn command(program: &str) -> Command {
    Command::new(resolve(program))
}

/// The full path of a system tool. A tool that cannot be found becomes a path
/// that does not exist, so starting it fails with "not found" and never falls
/// back to `execvp` searching `PATH`, which a privileged process must not do.
pub fn resolve(program: &str) -> PathBuf {
    find(program).unwrap_or_else(|| PathBuf::from(MISSING_DIRECTORY).join(program))
}

/// A directory that does not exist, to hold the path of a tool that is missing.
const MISSING_DIRECTORY: &str = "/nonexistent-latchet-tool-directory";

/// Looks for a tool in the trusted directories. Only when none of them has it
/// and this process has no rights beyond its user's is `PATH` used, with a
/// warning: a privileged process that took `PATH` from whoever started it
/// (`sudo -E`, for one) would otherwise run whatever that user put there under
/// the name of a tool the machine does not have.
#[cfg(not(windows))]
pub fn find(program: &str) -> Option<PathBuf> {
    use super::resolver::find_in_path;

    if program.contains('/') {
        return find_in_path(program, None);
    }
    let trusted = std::env::join_paths(TRUSTED_DIRECTORIES).ok();
    if let Some(found) = find_in_path(program, trusted) {
        return Some(found);
    }
    if privileged() {
        return None;
    }
    let found = find_in_path(program, std::env::var_os("PATH"))?;
    tracing::warn!(
        program,
        path = %found.display(),
        "the tool is not in a system directory, so the one found on PATH is used"
    );
    Some(found)
}

/// True when this process runs as root or holds any capability. Where that
/// cannot be read (no /proc), it counts as privileged.
#[cfg(not(windows))]
fn privileged() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|status| privileged_status(&status))
        .unwrap_or(true)
}

/// Reads [privileged] from the text of `/proc/self/status`: the effective user
/// id is the second field of `Uid:`, the effective capabilities `CapEff:`.
#[cfg(not(windows))]
fn privileged_status(status: &str) -> bool {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::split_whitespace)
    };
    let root = field("Uid:")
        .and_then(|mut ids| ids.nth(1))
        .is_none_or(|id| id == "0");
    let capable = field("CapEff:")
        .and_then(|mut caps| caps.next())
        .is_none_or(|caps| !caps.trim_start_matches('0').is_empty());
    root || capable
}

/// On Windows the tools come from the system directory only, never from
/// `PATH`, the current directory or the folder of this program.
#[cfg(windows)]
pub fn find(program: &str) -> Option<PathBuf> {
    if program.contains(['\\', '/']) {
        return Some(PathBuf::from(program));
    }
    let file = if program.to_ascii_lowercase().ends_with(".exe") {
        program.to_owned()
    } else {
        format!("{program}.exe")
    };
    Some(super::tun::system_directory().join(file))
}

/// Re-runs this executable with `args` through `sudo`, printing `notice` to
/// stderr first. Returns `None` on Windows, when already root, when `sudo` is
/// unavailable, or if `sudo` could not be started.
#[cfg(unix)]
pub fn rerun_with_sudo(args: &[OsString], notice: &str) -> Option<ExitCode> {
    rerun_with_sudo_using(
        super::uninstall::is_elevated(),
        find("sudo"),
        std::env::current_exe().ok(),
        args,
        notice,
        |line| eprintln!("{line}"),
    )
}

/// Windows does not use `sudo`.
#[cfg(windows)]
pub fn rerun_with_sudo(_args: &[OsString], _notice: &str) -> Option<ExitCode> {
    None
}

#[cfg(unix)]
fn rerun_with_sudo_using(
    elevated: bool,
    sudo: Option<PathBuf>,
    program: Option<PathBuf>,
    args: &[OsString],
    notice: &str,
    on_notice: impl FnOnce(&str),
) -> Option<ExitCode> {
    if elevated {
        return None;
    }
    let sudo = sudo?;
    let program = program?;
    on_notice(notice);
    let status = Command::new(sudo)
        .arg("--")
        .arg(program)
        .args(args)
        .status()
        .ok()?;
    Some(exit_code_from_status(status))
}

#[cfg(unix)]
fn exit_code_from_status(status: std::process::ExitStatus) -> ExitCode {
    if status.success() {
        return ExitCode::SUCCESS;
    }
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map(ExitCode::from)
        .unwrap_or(ExitCode::FAILURE)
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn a_system_tool_resolves_to_a_trusted_directory() {
        let path = resolve("sh");
        assert!(
            TRUSTED_DIRECTORIES
                .iter()
                .any(|directory| path.starts_with(directory)),
            "{path:?}"
        );
    }

    /// Runs `find` with `PATH` naming a directory of planted tools: one with
    /// the name of a system tool, and one the system does not have. The test
    /// starts itself again with that `PATH`, since `PATH` is the process's.
    #[test]
    fn a_planted_tool_on_path_is_never_used_over_a_system_one_or_when_privileged() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "LATCHET_TEST_PLANTED_PATH";
        const NAME: &str = "sys::tool::tests::a_planted_tool_on_path_is_never_used_over_a_system_one_or_when_privileged";
        const PLANTED: &str = "latchet-planted-tool";
        let Some(dir) = std::env::var_os(CHILD) else {
            let dir = std::env::temp_dir().join(format!("latchet-tool-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("directory");
            for name in ["sh", PLANTED] {
                let fake = dir.join(name);
                std::fs::write(&fake, "#!/bin/sh\n").expect("tool");
                std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
                    .expect("mode");
            }
            let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", NAME, "--test-threads=1"])
                .env(CHILD, &dir)
                .env("PATH", &dir)
                .status()
                .expect("run the test with the planted PATH");
            std::fs::remove_dir_all(&dir).expect("clean up");
            assert!(status.success(), "the test failed with the planted PATH");
            return;
        };
        let dir = PathBuf::from(dir);
        let system = find("sh").expect("a system shell");
        assert!(!system.starts_with(&dir), "{system:?}");
        assert_eq!(resolve("sh"), system);
        let planted = find(PLANTED);
        if privileged() {
            assert_eq!(planted, None);
            assert_eq!(
                command(PLANTED).output().expect_err("must not run").kind(),
                std::io::ErrorKind::NotFound
            );
        } else {
            assert_eq!(planted, Some(dir.join(PLANTED)));
        }
    }

    #[test]
    fn root_or_any_capability_is_privileged() {
        let status = |uid: &str, caps: &str| {
            format!("Name:\tlatchet\nUid:\t{uid}\nGid:\t0\t0\t0\t0\nCapEff:\t{caps}\n")
        };
        assert!(privileged_status(&status("0\t0\t0\t0", "0000000000000000")));
        assert!(privileged_status(&status(
            "1000\t0\t0\t0",
            "0000000000000000"
        )));
        assert!(privileged_status(&status(
            "1000\t1000\t1000\t1000",
            "0000000000001000"
        )));
        assert!(!privileged_status(&status(
            "1000\t1000\t1000\t1000",
            "0000000000000000"
        )));
        assert!(privileged_status("Name:\tlatchet\n"));
    }

    #[test]
    fn a_missing_tool_resolves_to_a_path_that_does_not_exist() {
        let path = resolve("latchet-no-such-tool");
        assert!(path.is_absolute() && !path.exists(), "{path:?}");
        assert_eq!(
            command("latchet-no-such-tool")
                .output()
                .expect_err("must not run")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn rerun_with_sudo_skips_when_elevated_or_unavailable_without_printing_notice() {
        let mut noticed = false;
        let args = [OsString::from("status")];
        assert_eq!(
            rerun_with_sudo_using(
                true,
                Some(PathBuf::from("/usr/bin/sudo")),
                Some(PathBuf::from("/usr/local/bin/latchet")),
                &args,
                "notice",
                |_| noticed = true,
            ),
            None
        );
        assert!(!noticed, "must not print notice when already elevated");

        assert_eq!(
            rerun_with_sudo_using(
                false,
                None,
                Some(PathBuf::from("/usr/local/bin/latchet")),
                &args,
                "notice",
                |_| noticed = true,
            ),
            None
        );
        assert!(!noticed, "must not print notice when sudo is missing");

        assert_eq!(
            rerun_with_sudo_using(
                false,
                Some(PathBuf::from("/usr/bin/sudo")),
                None,
                &args,
                "notice",
                |_| noticed = true,
            ),
            None
        );
        assert!(!noticed, "must not print notice when current_exe fails");
    }

    #[cfg(unix)]
    #[test]
    fn rerun_with_sudo_passes_separator_program_args_and_propagates_exit_code() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "latchet-sudo-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let log_file = dir.join("argv.txt");
        let fake_sudo = dir.join("fake-sudo");
        let script = format!(
            "#!/bin/sh\n: > '{}'\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> '{}'; done\nexit \"${{FAKE_SUDO_EXIT:-0}}\"\n",
            log_file.display(),
            log_file.display(),
        );
        std::fs::write(&fake_sudo, script).expect("write fake sudo");
        std::fs::set_permissions(&fake_sudo, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake sudo");

        let program = PathBuf::from("/usr/local/bin/latchet");
        let args = [
            OsString::from("--state-dir"),
            OsString::from("/var/lib/latchet"),
            OsString::from("status"),
            OsString::from("--live"),
        ];
        let mut printed = None;
        let code = rerun_with_sudo_using(
            false,
            Some(fake_sudo.clone()),
            Some(program.clone()),
            &args,
            "The daemon socket needs root; running again with sudo.",
            |line| printed = Some(line.to_owned()),
        );
        assert_eq!(code, Some(ExitCode::SUCCESS));
        assert_eq!(
            printed.as_deref(),
            Some("The daemon socket needs root; running again with sudo.")
        );
        let recorded: Vec<String> = std::fs::read_to_string(&log_file)
            .expect("read recorded args")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            recorded,
            vec![
                "--",
                "/usr/local/bin/latchet",
                "--state-dir",
                "/var/lib/latchet",
                "status",
                "--live",
            ]
        );

        let failing_sudo = dir.join("fake-sudo-fail");
        std::fs::write(&failing_sudo, "#!/bin/sh\nexit 1\n").expect("write failing sudo");
        std::fs::set_permissions(&failing_sudo, std::fs::Permissions::from_mode(0o755))
            .expect("chmod failing sudo");
        let fail_code = rerun_with_sudo_using(
            false,
            Some(failing_sudo),
            Some(program),
            &[OsString::from("peers")],
            "notice",
            |_| {},
        );
        assert_eq!(fail_code, Some(ExitCode::FAILURE));

        std::fs::remove_dir_all(&dir).expect("clean up temp dir");
    }
}
