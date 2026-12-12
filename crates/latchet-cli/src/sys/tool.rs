//! Locates the system tools this program runs with elevated rights.
//!
//! The daemon usually runs as root or Administrator while its environment
//! belongs to whoever started it, so a bare tool name must never be resolved
//! through `PATH` or the current directory first.

use std::path::PathBuf;
use std::process::Command;

/// Directories only an administrator can write to, searched in order. The
/// last two are where NixOS keeps its system tools and setuid wrappers.
#[cfg(not(windows))]
const TRUSTED_DIRECTORIES: [&str; 6] = [
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/run/current-system/sw/bin",
    "/run/wrappers/bin",
];

/// A command for a system tool, started by its full path where one is known.
pub fn command(program: &str) -> Command {
    Command::new(resolve(program))
}

/// The full path of a system tool. A name that cannot be found is returned as
/// it is, so the caller sees the ordinary "not found" error when it starts it.
pub fn resolve(program: &str) -> PathBuf {
    find(program).unwrap_or_else(|| PathBuf::from(program))
}

/// Looks for a tool in the trusted directories first. Only when none of them
/// has it (a distribution with tools elsewhere) is `PATH` used, with a warning.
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
    let found = find_in_path(program, std::env::var_os("PATH"))?;
    tracing::warn!(
        program,
        path = %found.display(),
        "the tool is not in a system directory, so the one found on PATH is used"
    );
    Some(found)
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

    #[test]
    fn a_planted_tool_on_path_does_not_shadow_the_system_one() {
        let dir = std::env::temp_dir().join(format!("latchet-tool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("sh");
        std::fs::write(&fake, "#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let trusted = std::env::join_paths(TRUSTED_DIRECTORIES).unwrap();
        let path = std::env::join_paths([dir.as_path()]).unwrap();
        let found = super::super::resolver::find_in_path("sh", Some(trusted.clone()));
        assert!(found.is_some_and(|found| !found.starts_with(&dir)));
        // PATH alone would have picked the planted file.
        let shadow = super::super::resolver::find_in_path("sh", Some(path));
        assert_eq!(shadow, Some(fake));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_tool_keeps_its_name() {
        assert_eq!(
            resolve("latchet-no-such-tool"),
            PathBuf::from("latchet-no-such-tool")
        );
    }
}
