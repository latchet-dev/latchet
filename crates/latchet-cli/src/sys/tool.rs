//! Locates the system tools this program runs with elevated rights.
//!
//! The daemon usually runs as root or Administrator while its environment
//! belongs to whoever started it, so a bare tool name must never be resolved
//! through `PATH` or the current directory first.

use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
    let mut command = command(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // A hangup goes to the terminal's process group. The tool must finish
    // its step when the session that started this program ends.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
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

/// Builds a `sudo -- [env ...] <current_exe> <args...>` command for this
/// executable, or `None` if already root or `sudo` is unavailable.
#[cfg(unix)]
pub fn sudo_self(
    env: &[OsString],
    args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
) -> Option<Command> {
    if super::uninstall::is_elevated() {
        return None;
    }
    Some(sudo_command(
        find("sudo")?,
        std::env::current_exe().ok()?,
        env,
        args,
    ))
}

#[cfg(unix)]
fn sudo_command(
    sudo: PathBuf,
    program: PathBuf,
    env: &[OsString],
    args: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
) -> Command {
    let mut command = Command::new(sudo);
    // A setting without a value is kept from this environment by sudo itself.
    let (set, kept): (Vec<&OsString>, Vec<&OsString>) = env
        .iter()
        .partition(|setting| setting.as_encoded_bytes().contains(&b'='));
    if !kept.is_empty() {
        let mut option = OsString::from("--preserve-env=");
        option.push(
            kept.into_iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(std::ffi::OsStr::new(",")),
        );
        command.arg(option);
    }
    command.arg("--");
    if !set.is_empty() {
        command.arg("env").args(set);
    }
    command.arg(program).args(args);
    command
}

#[cfg(unix)]
fn exec_sudo(mut command: Command, notice: &str) {
    use std::io::Write as _;
    use std::os::unix::process::CommandExt as _;

    let _ = writeln!(std::io::stderr(), "{notice}");
    let _ = command.exec();
}

/// Replaces this process with `sudo -- <current_exe> <args...>`, printing
/// `notice` to stderr first. Returns only if `sudo` cannot be started.
#[cfg(unix)]
pub fn exec_with_sudo(args: &[OsString], notice: &str) {
    if let Some(command) = sudo_self(&[], args) {
        exec_sudo(command, notice);
    }
}

/// Windows does not use `sudo`.
#[cfg(windows)]
pub fn exec_with_sudo(_args: &[OsString], _notice: &str) {}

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
    fn exec_with_sudo_forwards_args_prints_notice_and_preserves_exit_code() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "LATCHET_TEST_EXEC_SUDO";
        const NAME: &str =
            "sys::tool::tests::exec_with_sudo_forwards_args_prints_notice_and_preserves_exit_code";
        const NOTICE: &str =
            "The system daemon can only be read as root. Running this command again with sudo.";

        if let Some(fake_sudo) = std::env::var_os(CHILD) {
            exec_sudo(
                sudo_command(
                    PathBuf::from(fake_sudo),
                    PathBuf::from("/usr/local/bin/latchet"),
                    &[],
                    ["--state-dir", "/var/lib/latchet", "status", "--live"],
                ),
                NOTICE,
            );
            panic!("exec_sudo returned");
        }

        let dir = std::env::temp_dir().join(format!("latchet-sudo-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fake = dir.join("fake-sudo");
        std::fs::write(&fake, "#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 42\n").expect("write");
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", NAME, "--test-threads=1"])
            .env(CHILD, &fake)
            .output()
            .expect("run child");
        std::fs::remove_dir_all(&dir).expect("clean up");

        assert_eq!(out.status.code(), Some(42));
        assert_eq!(String::from_utf8_lossy(&out.stderr), format!("{NOTICE}\n"));
        assert!(
            String::from_utf8_lossy(&out.stdout).ends_with(
                "--\n/usr/local/bin/latchet\n--state-dir\n/var/lib/latchet\nstatus\n--live\n"
            ),
            "stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
