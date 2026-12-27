// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! The customer-connector example launcher.
//!
//! A connector is one node: it joins the vendor network with the router role
//! and runs the cross-organization mode over a directory of signed
//! authorizations and revocations. This launcher exists so an operator or a
//! lab scenario starts the whole deployment with one command instead of
//! remembering the flags; it holds no logic of its own and every flag maps
//! one to one onto the latchet daemon's own flags.

use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> &'static str {
    "usage:
  customer-connector --join KEY_FILE --cross-org-dir DIR [options]

Starts the latchet daemon as a cross-organization connector: one node that
joins the vendor network with the router role and serves routed requests
only when a doubly signed authorization covers them.

Options:
  --join FILE         Join key file (or set LATCHET_JOIN); the token must
                      belong to the vendor network.
  --cross-org-dir DIR The watched directory: the two pinned public keys, the
                      network pair file, and the signed objects.
  --state-dir DIR     This node's state directory (default: ./connector-state).
  --name NAME         Node name to request in the vendor network.
  --latchet BINARY     The latchet binary to run (default: latchet on PATH).
  --foreground-arg A  Extra argument passed to latchet up, repeatable.

The deployment files in --cross-org-dir are documented in the protocol
specification: cross-org.json names the two networks, the two .pub files pin
the customer and vendor authorization keys, .coa files are signed
authorizations, and customer/ or vendor/ subdirectories hold .corev
revocation lists."
}

struct Options {
    join: Option<PathBuf>,
    cross_org_dir: PathBuf,
    state_dir: PathBuf,
    name: Option<String>,
    latchet: PathBuf,
    extra: Vec<String>,
}

fn fail(message: &str) -> ExitCode {
    eprintln!("customer-connector: {message}");
    eprintln!("{}", usage());
    ExitCode::from(2)
}

fn parse_args() -> Result<Options, ExitCode> {
    let mut options = Options {
        join: None,
        cross_org_dir: PathBuf::new(),
        state_dir: PathBuf::from("connector-state"),
        name: None,
        latchet: PathBuf::from("latchet"),
        extra: Vec::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |options: &mut Options, field: &mut Option<String>| {
            match args.next() {
                Some(value) => {
                    *field = Some(value);
                    Ok(())
                }
                None => {
                    let _ = options;
                    Err(format!("{arg} needs a value"))
                }
            }
        };
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", usage());
                std::process::exit(0);
            }
            "--join" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.join = path.map(PathBuf::from);
            }
            "--cross-org-dir" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.cross_org_dir = path.map(PathBuf::from).unwrap_or_default();
            }
            "--state-dir" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.state_dir = path.map(PathBuf::from).unwrap_or_default();
            }
            "--name" => {
                let mut name = None;
                value(&mut options, &mut name).map_err(|error| fail(&error))?;
                options.name = name;
            }
            "--latchet" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.latchet = path.map(PathBuf::from).unwrap_or_default();
            }
            "--foreground-arg" => {
                let mut value_text = None;
                value(&mut options, &mut value_text).map_err(|error| fail(&error))?;
                options.extra.push(value_text.unwrap_or_default());
            }
            other => {
                return Err(fail(&format!("unknown flag {other}")));
            }
        }
    }
    if options.cross_org_dir.as_os_str().is_empty() {
        return Err(fail("--cross-org-dir is required"));
    }
    if options.join.is_none() && std::env::var_os("LATCHET_JOIN").is_none() {
        return Err(fail("a join key is required: pass --join FILE or set LATCHET_JOIN"));
    }
    Ok(options)
}

fn is_bare_binary_name(path: &std::path::Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none()
        && !path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&byte| std::path::is_separator(byte as char))
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolves a binary path for spawning the `latchet` daemon.
///
/// Explicit paths (containing a parent directory component or path separator)
/// bypass `PATH` lookup and succeed only when they refer to an existing file.
/// Bare binary names are searched across non-empty entries in `path_env`,
/// returning the first existing executable file (falling back to the platform
/// executable suffix such as `.exe` on Windows when no extension is given).
fn resolve_binary(path: &std::path::Path, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    resolve_binary_with_exe_suffix(path, path_env, std::env::consts::EXE_SUFFIX)
}

fn resolve_binary_with_exe_suffix(
    path: &std::path::Path,
    path_env: Option<&std::ffi::OsStr>,
    exe_suffix: &str,
) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if !is_bare_binary_name(path) {
        return std::fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file())
            .then(|| path.to_path_buf());
    }
    let path_env = path_env?;
    let name_with_suffix = if !exe_suffix.is_empty() && path.extension().is_none() {
        let mut name = path.as_os_str().to_os_string();
        name.push(exe_suffix);
        Some(name)
    } else {
        None
    };
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(path);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        if let Some(ref suffixed_name) = name_with_suffix {
            let suffixed = dir.join(suffixed_name);
            if is_executable_file(&suffixed) {
                return Some(suffixed);
            }
        }
    }
    None
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(code) => return code,
    };
    let Some(latchet) = resolve_binary(&options.latchet, std::env::var_os("PATH").as_deref())
    else {
        eprintln!(
            "customer-connector: the latchet binary {} was not found on PATH or at the given path; install it on PATH or pass --latchet <path>",
            options.latchet.display()
        );
        return ExitCode::from(2);
    };
    let mut command = std::process::Command::new(&latchet);
    command.arg("up").arg("--router").arg("--cross-org-dir").arg(&options.cross_org_dir);
    command.arg("--state-dir").arg(&options.state_dir);
    if let Some(name) = &options.name {
        command.arg("--name").arg(name);
    }
    // The token file never lands on a command line: the daemon reads the
    // environment, and the launcher feeds the file into it.
    let mut join_taken = false;
    if let Some(join) = &options.join {
        match std::fs::read_to_string(join) {
            Ok(token) => {
                command.env("LATCHET_JOIN", token.trim());
                join_taken = true;
            }
            Err(error) => {
                eprintln!(
                    "customer-connector: the join key file {} could not be read: {error}",
                    join.display()
                );
                return ExitCode::from(2);
            }
        }
    }
    let _ = join_taken;
    for extra in &options.extra {
        command.arg(extra);
    }
    let args: Vec<_> = command
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // Never debug-format `command`: that prints `.env("LATCHET_JOIN", ...)` in plaintext.
    println!(
        "starting the connector daemon: {} {}",
        command.get_program().to_string_lossy(),
        args.join(" ")
    );
    match command.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(error) => {
            eprintln!("customer-connector: the daemon could not start: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_binary, resolve_binary_with_exe_suffix};
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "customer-connector-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, executable: bool) {
        std::fs::write(path, b"#!/bin/sh\nexit 0\n").expect("write test file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("set permissions");
        }
        #[cfg(not(unix))]
        let _ = executable;
    }

    #[test]
    fn resolves_bare_binary_from_path() {
        let dir1 = TempDir::new("bare-1");
        let dir2 = TempDir::new("bare-2");
        let expected = dir2.path().join("latchet");
        write_file(&expected, true);

        let path_env = std::env::join_paths([dir1.path(), dir2.path()]).expect("join paths");
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));
    }

    #[test]
    fn missing_binary_on_path_or_missing_path_env_returns_none() {
        let dir = TempDir::new("missing");
        let path_env = std::env::join_paths([dir.path()]).expect("join paths");

        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), None);
        assert_eq!(resolve_binary(Path::new("latchet"), None), None);
        assert_eq!(resolve_binary(Path::new(""), Some(&path_env)), None);
    }

    #[test]
    fn skips_empty_path_entries() {
        let dir = TempDir::new("empty-entries");
        let expected = dir.path().join("latchet");
        write_file(&expected, true);

        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut path_env = OsString::from(sep);
        path_env.push(dir.path());
        path_env.push(sep);
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));

        // Empty PATH entries must not fall back to searching the current directory.
        let empty_only = format!("{sep}{sep}{sep}");
        assert_eq!(resolve_binary(Path::new("build.sh"), Some(OsStr::new(""))), None);
        assert_eq!(resolve_binary(Path::new("build.sh"), Some(OsStr::new(&empty_only))), None);
    }

    #[test]
    fn explicit_path_bypasses_path_lookup() {
        let dir = TempDir::new("explicit");
        let path_bin_dir = TempDir::new("explicit-path-env");
        write_file(&path_bin_dir.path().join("latchet"), true);
        let path_env = std::env::join_paths([path_bin_dir.path()]).expect("join paths");

        let explicit_file = dir.path().join("custom-latchet");
        write_file(&explicit_file, true);
        assert_eq!(
            resolve_binary(&explicit_file, Some(&path_env)),
            Some(explicit_file.clone())
        );

        let missing_explicit = dir.path().join("latchet");
        assert_eq!(resolve_binary(&missing_explicit, Some(&path_env)), None);

        // An explicit path pointing to a directory must be rejected.
        assert_eq!(resolve_binary(dir.path(), Some(&path_env)), None);

        // A relative path with a parent directory component must bypass PATH.
        assert_eq!(resolve_binary(Path::new("./latchet"), Some(&path_env)), None);
    }

    #[test]
    fn skips_directories_and_non_executable_files_on_path() {
        let dir_with_subdir = TempDir::new("skip-dir");
        let dir_with_non_exec = TempDir::new("skip-non-exec");
        let dir_with_exec = TempDir::new("skip-exec");

        std::fs::create_dir(dir_with_subdir.path().join("latchet")).expect("create subdir");
        write_file(&dir_with_non_exec.path().join("latchet"), false);
        let expected = dir_with_exec.path().join("latchet");
        write_file(&expected, true);

        let path_env = std::env::join_paths([
            dir_with_subdir.path(),
            dir_with_non_exec.path(),
            dir_with_exec.path(),
        ])
        .expect("join paths");

        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));

        // When only a directory and a non-executable file exist on PATH, resolution fails.
        let invalid_only =
            std::env::join_paths([dir_with_subdir.path(), dir_with_non_exec.path()])
                .expect("join paths");
        #[cfg(unix)]
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&invalid_only)), None);
        #[cfg(not(unix))]
        assert_eq!(
            resolve_binary(Path::new("latchet"), Some(&invalid_only)),
            Some(dir_with_non_exec.path().join("latchet"))
        );
    }

    #[test]
    fn resolves_bare_binary_with_exe_suffix() {
        let dir1 = TempDir::new("exe-1");
        let dir2 = TempDir::new("exe-2");
        std::fs::create_dir(dir1.path().join("latchet")).expect("create subdir");
        let expected = dir1.path().join("latchet.exe");
        write_file(&expected, true);
        write_file(&dir2.path().join("latchet"), true);

        let path_env = std::env::join_paths([dir1.path(), dir2.path()]).expect("join paths");

        // Bare name resolves to `latchet.exe` in the earlier PATH directory,
        // skipping a directory named `latchet`.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet"), Some(&path_env), ".exe"),
            Some(expected.clone())
        );
        // Explicit `.exe` extension still resolves without doubling the suffix.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet.exe"), Some(&path_env), ".exe"),
            Some(expected)
        );
        // Empty suffix does not fall back to `.exe`, so it finds `dir2/latchet`.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet"), Some(&path_env), ""),
            Some(dir2.path().join("latchet"))
        );
        // A bare name that already has an extension does not append `.exe`.
        write_file(&dir1.path().join("latchet.cmd.exe"), true);
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet.cmd"), Some(&path_env), ".exe"),
            None
        );
    }
}
