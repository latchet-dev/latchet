//! Named profile storage and legacy single-node migration for the CLI daemon.
//!
//! Each profile keeps its own `node.key`, `state.json`, `node-config.json`,
//! `published.json`, `proxy.json`, and removal marker inside a private
//! `<state_dir>/profiles/<name>/` subdirectory (`0700` on Unix). The root
//! `<state_dir>` holds daemon-level files (`daemon.sock`, `sdk.lock`, and the
//! small `active-profile` marker file).
//!
//! Legacy single-node state directories that hold root `state.json` or
//! `node.key` without a `profiles/` directory are treated as the `default`
//! profile on read and migrated atomically into `profiles/default/` on the
//! first profile write.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use latchet_core::state::{self, StateLocation};
use latchet_core::sys;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;

use crate::daemon::view::{NetworkView, ProfileInfoView, ProfileListView};

/// Name of the default profile used for legacy and single-profile installs.
pub const DEFAULT_PROFILE: &str = "default";
/// Subdirectory under the daemon state directory holding isolated profiles.
pub const PROFILES_DIR: &str = "profiles";
/// Marker file under the daemon state directory naming the active profile.
pub const ACTIVE_PROFILE_FILE: &str = "active-profile";
/// Maximum length of a profile name in bytes.
pub const MAX_PROFILE_NAME_LEN: usize = 32;

/// Legacy per-node files moved from `<state_dir>/` into
/// `<state_dir>/profiles/default/` on first profile write.
const LEGACY_PROFILE_FILES: &[&str] = &[
    naming::NODE_KEY_FILE,
    naming::STATE_FILE,
    naming::NODE_CONFIG_FILE,
    naming::PUBLISHED_FILE,
    naming::PROXY_FILE,
    crate::sys::state_dir::REMOVAL_FILE,
    latchet_core::lock::LOCK_STATE_FILE,
    naming::SERVER_KEY_NEXT_FILE,
    naming::LOCAL_NAMES_FILE,
];

/// Validates a profile name before joining it to any filesystem path.
///
/// Allowed names are 1 to 32 ASCII bytes consisting only of lowercase letters,
/// digits, hyphens, and underscores.
pub fn validate_name(name: &str) -> Result<(), ErrorObject> {
    if name.is_empty()
        || name.len() > MAX_PROFILE_NAME_LEN
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Profile name {name:?} is not valid."),
        )
        .with_hint(
            "Use 1 to 32 lowercase letters, digits, hyphens, or underscores (for example: work, home, prod-eu).",
        ));
    }
    Ok(())
}

/// True when `root` already has a `profiles/` directory.
pub fn has_profiles_dir(root: &Path) -> bool {
    root.join(PROFILES_DIR).is_dir()
}

/// True when `root` holds legacy single-node state directly in the root
/// directory (`state.json` or `node.key`).
pub fn has_legacy_root_state(root: &Path) -> bool {
    fs::symlink_metadata(root.join(naming::STATE_FILE)).is_ok()
        || fs::symlink_metadata(root.join(naming::NODE_KEY_FILE)).is_ok()
}

/// Reads the active profile name from `<root>/active-profile`, defaulting to
/// [`DEFAULT_PROFILE`] when the marker does not exist.
pub fn active_profile_name(root: &Path) -> Result<String, ErrorObject> {
    let path = root.join(ACTIVE_PROFILE_FILE);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(DEFAULT_PROFILE.to_owned());
        }
        Err(error) => return Err(io_error(root, "read", &path, error)),
    };
    let name = raw.trim();
    if validate_name(name).is_err() {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The active profile marker {} does not contain a valid profile name.",
                path.display()
            ),
        )
        .with_hint("Run latchet switch <profile> or delete the active-profile file."));
    }
    Ok(name.to_owned())
}

/// Writes `<root>/active-profile` with private (`0600`) permissions.
pub fn set_active_profile(root: &Path, name: &str) -> Result<(), ErrorObject> {
    validate_name(name)?;
    sys::create_private_dir(root)
        .map_err(|error| io_error(root, "create the state directory", root, error))?;
    let path = root.join(ACTIVE_PROFILE_FILE);
    let content = format!("{name}\n");
    sys::write_atomic_private(&path, content.as_bytes())
        .map_err(|error| io_error(root, "write", &path, error))
}

/// Returns the on-disk directory for `name` under `root`.
///
/// When `root` is still an unmigrated legacy single-node directory and `name`
/// is `"default"`, returns `root` directly so existing single-profile installs
/// keep working without touching disk on read.
pub fn profile_dir(root: &Path, name: &str) -> Result<PathBuf, ErrorObject> {
    validate_name(name)?;
    if !has_profiles_dir(root) && name == DEFAULT_PROFILE {
        return Ok(root.to_path_buf());
    }
    Ok(root.join(PROFILES_DIR).join(name))
}

/// Resolves the currently active profile name and its state directory.
pub fn active_profile_dir(root: &Path) -> Result<(String, PathBuf), ErrorObject> {
    let name = active_profile_name(root)?;
    let dir = profile_dir(root, &name)?;
    Ok((name, dir))
}

/// Best-effort resolution of the active profile directory for non-fatal probes
/// such as `has_registration` and `has_saved_state`.
pub fn active_profile_dir_best_effort(root: &Path) -> PathBuf {
    active_profile_dir(root)
        .map(|(_, dir)| dir)
        .unwrap_or_else(|_| root.to_path_buf())
}

/// Migrates a legacy single-node state directory into `profiles/default/` on
/// the first profile write.
///
/// Returns `Ok(true)` if legacy files were moved, or `Ok(false)` if `root`
/// already uses `profiles/` or has no legacy root state.
pub fn migrate_legacy_if_needed(root: &Path) -> Result<bool, ErrorObject> {
    if has_profiles_dir(root) {
        return Ok(false);
    }
    let has_any = LEGACY_PROFILE_FILES
        .iter()
        .any(|file| fs::symlink_metadata(root.join(file)).is_ok());
    if !has_any {
        return Ok(false);
    }
    let profiles_root = root.join(PROFILES_DIR);
    let default_dir = profiles_root.join(DEFAULT_PROFILE);
    sys::create_private_dir(root)
        .map_err(|error| io_error(root, "create the state directory", root, error))?;
    sys::create_private_dir(&profiles_root)
        .map_err(|error| io_error(root, "create the profiles directory", &profiles_root, error))?;
    sys::create_private_dir(&default_dir).map_err(|error| {
        io_error(
            root,
            "create the default profile directory",
            &default_dir,
            error,
        )
    })?;

    for file in LEGACY_PROFILE_FILES {
        let src = root.join(file);
        if fs::symlink_metadata(&src).is_ok() {
            let dst = default_dir.join(file);
            fs::rename(&src, &dst).map_err(|error| {
                let code = if error.kind() == io::ErrorKind::PermissionDenied {
                    ErrorCode::PermissionDenied
                } else {
                    ErrorCode::IoError
                };
                let hint =
                    crate::sys::tun::state_dir_permission_hint(root, &error).unwrap_or_else(|| {
                        String::from("Check permissions on the state directory and try again.")
                    });
                ErrorObject::new(
                    code,
                    format!(
                        "Could not migrate {} into {}: {error}.",
                        src.display(),
                        dst.display()
                    ),
                )
                .with_hint(hint)
            })?;
        }
    }
    if fs::symlink_metadata(root.join(ACTIVE_PROFILE_FILE)).is_err() {
        set_active_profile(root, DEFAULT_PROFILE)?;
    }
    Ok(true)
}

/// Ensures `profiles/<name>/` exists with `0700` permissions, migrating any
/// legacy root state into `profiles/default/` first.
pub fn ensure_profile_dir(root: &Path, name: &str) -> Result<PathBuf, ErrorObject> {
    validate_name(name)?;
    migrate_legacy_if_needed(root)?;
    let profiles_root = root.join(PROFILES_DIR);
    let dir = profiles_root.join(name);
    sys::create_private_dir(root)
        .map_err(|error| io_error(root, "create the state directory", root, error))?;
    sys::create_private_dir(&profiles_root)
        .map_err(|error| io_error(root, "create the profiles directory", &profiles_root, error))?;
    sys::create_private_dir(&dir)
        .map_err(|error| io_error(root, "create the profile directory", &dir, error))?;
    Ok(dir)
}

/// True when the named profile exists (either under `profiles/<name>/` or as
/// unmigrated legacy root state for `"default"`).
pub fn profile_exists(root: &Path, name: &str) -> Result<bool, ErrorObject> {
    validate_name(name)?;
    if has_profiles_dir(root) {
        return Ok(root.join(PROFILES_DIR).join(name).is_dir());
    }
    Ok(name == DEFAULT_PROFILE && has_legacy_root_state(root))
}

/// Lists all saved profiles under `root`.
///
/// When `running_profile` is `Some`, it overrides the active marker so the
/// live daemon's active profile is always authoritative.
pub fn list_profiles(
    root: &Path,
    running_profile: Option<&str>,
    switch_error: Option<ErrorObject>,
) -> Result<ProfileListView, ErrorObject> {
    let active = match running_profile {
        Some(name) => name.to_owned(),
        None => active_profile_name(root)?,
    };
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let profiles_root = root.join(PROFILES_DIR);
    if profiles_root.is_dir() {
        let read = fs::read_dir(&profiles_root)
            .map_err(|error| io_error(root, "read", &profiles_root, error))?;
        for entry in read {
            let entry = entry.map_err(|error| io_error(root, "read", &profiles_root, error))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if validate_name(&name).is_ok() {
                entries.push((name, path));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
    } else if has_legacy_root_state(root) {
        entries.push((DEFAULT_PROFILE.to_owned(), root.to_path_buf()));
    }

    let profiles = entries
        .into_iter()
        .map(|(name, dir)| {
            let saved = state::load(&StateLocation::directory(dir)).ok().flatten();
            let (registered, node, node_name, network) = match saved {
                Some(state) => (
                    true,
                    Some(state.node_id.to_hex()),
                    Some(state.name.as_str().to_owned()),
                    Some(NetworkView {
                        id: state.network.id.to_string(),
                        suffix: state.network.suffix,
                    }),
                ),
                None => (false, None, None, None),
            };
            ProfileInfoView {
                active: name == active,
                name,
                registered,
                node,
                node_name,
                network,
            }
        })
        .collect();

    Ok(ProfileListView {
        active,
        profiles,
        error: switch_error,
    })
}

/// Removes one profile's files and directory, leaving all other profiles
/// intact. Updates `active-profile` if the removed profile was active.
///
/// Returns the next active profile name, if any profiles remain.
pub fn remove_profile_files(root: &Path, name: &str) -> Result<Option<String>, ErrorObject> {
    validate_name(name)?;
    if !profile_exists(root, name)? {
        return Err(ErrorObject::new(
            ErrorCode::NotFound,
            format!("Profile {name:?} does not exist."),
        )
        .with_hint("Run latchet profile list to see saved profiles."));
    }
    if has_profiles_dir(root) {
        let dir = root.join(PROFILES_DIR).join(name);
        fs::remove_dir_all(&dir).map_err(|error| io_error(root, "remove", &dir, error))?;
    } else if name == DEFAULT_PROFILE {
        for file in LEGACY_PROFILE_FILES {
            let path = root.join(file);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(root, "remove", &path, error)),
            }
        }
    }

    let current_active = active_profile_name(root).unwrap_or_else(|_| DEFAULT_PROFILE.to_owned());
    let remaining = list_profiles(root, None, None)?;
    if current_active == name {
        if let Some(next) = remaining.profiles.first() {
            set_active_profile(root, &next.name)?;
            return Ok(Some(next.name.clone()));
        }
        let marker = root.join(ACTIVE_PROFILE_FILE);
        let _ = fs::remove_file(marker);
        return Ok(None);
    }
    Ok(remaining
        .profiles
        .iter()
        .find(|p| p.name == current_active)
        .map(|p| p.name.clone()))
}

fn io_error(root: &Path, action: &str, path: &Path, error: io::Error) -> ErrorObject {
    let hint = crate::sys::tun::state_dir_permission_hint(root, &error);
    io_error_with_hint(action, path, error, hint)
}

fn io_error_with_hint(
    action: &str,
    path: &Path,
    error: io::Error,
    permission_hint: Option<String>,
) -> ErrorObject {
    let code = if error.kind() == io::ErrorKind::PermissionDenied {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::IoError
    };
    let hint = permission_hint.unwrap_or_else(|| {
        String::from("Check that the state directory is writable by this user.")
    });
    ErrorObject::new(
        code,
        format!("Could not {action} {}: {error}.", path.display()),
    )
    .with_hint(hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "latchet-profiles-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn validates_profile_names_and_rejects_traversal() {
        for valid in ["default", "work", "home-1", "prod_eu_2", &"a".repeat(32)] {
            assert!(validate_name(valid).is_ok(), "should accept {valid:?}");
        }
        for invalid in [
            "",
            "Work",
            "../etc",
            "a/b",
            "a\\b",
            "..",
            ".",
            "foo.bar",
            "with space",
            &"a".repeat(33),
        ] {
            let err = validate_name(invalid).expect_err(&format!("should reject {invalid:?}"));
            assert_eq!(err.code, ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn migrates_legacy_root_state_into_default_profile() {
        let root = temp_dir("migrate");
        fs::write(root.join(naming::NODE_KEY_FILE), [7u8; 32]).expect("key");
        fs::write(root.join(naming::STATE_FILE), b"{}").expect("state");
        fs::write(root.join(naming::PUBLISHED_FILE), b"{}").expect("published");

        // Before migration, default resolves to root and list reports default.
        assert_eq!(profile_dir(&root, DEFAULT_PROFILE).unwrap(), root);
        let listed = list_profiles(&root, None, None).unwrap();
        assert_eq!(listed.active, DEFAULT_PROFILE);
        assert_eq!(listed.profiles.len(), 1);
        assert_eq!(listed.profiles[0].name, DEFAULT_PROFILE);

        // Creating a second profile migrates legacy files into profiles/default/.
        let work_dir = ensure_profile_dir(&root, "work").unwrap();
        assert_eq!(work_dir, root.join("profiles/work"));
        assert!(!root.join(naming::NODE_KEY_FILE).exists());
        assert!(!root.join(naming::STATE_FILE).exists());
        assert!(root
            .join("profiles/default")
            .join(naming::NODE_KEY_FILE)
            .exists());
        assert!(root
            .join("profiles/default")
            .join(naming::STATE_FILE)
            .exists());
        assert!(root
            .join("profiles/default")
            .join(naming::PUBLISHED_FILE)
            .exists());
        assert_eq!(active_profile_name(&root).unwrap(), DEFAULT_PROFILE);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&work_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "profile directory must be 0700");
            let marker_mode = fs::metadata(root.join(ACTIVE_PROFILE_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o077;
            assert_eq!(marker_mode, 0, "active-profile must be 0600");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn remove_profile_leaves_other_profiles_intact_and_updates_active() {
        let root = temp_dir("remove");
        let work = ensure_profile_dir(&root, "work").unwrap();
        let home = ensure_profile_dir(&root, "home").unwrap();
        fs::write(work.join(naming::NODE_KEY_FILE), [1u8; 32]).unwrap();
        fs::write(home.join(naming::NODE_KEY_FILE), [2u8; 32]).unwrap();
        set_active_profile(&root, "work").unwrap();

        let next = remove_profile_files(&root, "work").unwrap();
        assert_eq!(next.as_deref(), Some("home"));
        assert!(!work.exists());
        assert!(home.join(naming::NODE_KEY_FILE).exists());
        assert_eq!(active_profile_name(&root).unwrap(), "home");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn io_error_uses_container_permission_hint_when_present() {
        let path = Path::new("/var/lib/latchet/active-profile");
        let err = io_error_with_hint(
            "read",
            path,
            io::Error::from(io::ErrorKind::PermissionDenied),
            Some(String::from(
                "Set -e LATCHET_STATE_DIR=/var/lib/latchet-tun",
            )),
        );
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(err.hint.contains("LATCHET_STATE_DIR=/var/lib/latchet-tun"));

        let fallback = io_error_with_hint(
            "read",
            path,
            io::Error::from(io::ErrorKind::PermissionDenied),
            None,
        );
        assert_eq!(fallback.code, ErrorCode::PermissionDenied);
        assert!(fallback.hint.contains("writable by this user"));
    }
}
