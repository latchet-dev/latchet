//! Writing a file only its owner can read.

use std::io::Write;
use std::path::Path;

/// Creates `path`, failing if it exists, readable by its owner only.
///
/// Windows keeps such files in the user profile, where the default access
/// list is already limited to the user.
pub fn write_new(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.flush()
}

/// Creates or replaces `path`, readable by its owner only (0600 on Unix).
///
/// Tightens permissions on an existing file as well, so replacing a file that
/// had looser permissions never leaves it readable by other local users.
pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.flush()
}

/// Creates or replaces `path`, readable by its owner only (0600 on Unix), and
/// transfers ownership to the invoking `sudo` user when running as `root`.
///
/// Refuses to follow symlinks (`O_NOFOLLOW`) or overwrite non-regular files,
/// and refuses to overwrite an existing file owned by another user when running
/// under `sudo`, so an elevated process cannot clobber root-only files on
/// behalf of an unprivileged caller.
pub fn write_private_for_invoker(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        write_private_unix(path, contents, sudo_invoker())
    }
    #[cfg(not(unix))]
    {
        write_private(path, contents)
    }
}

#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SudoOwner {
    uid: u32,
    gid: u32,
}

#[cfg(unix)]
fn sudo_invoker() -> Option<SudoOwner> {
    if super::uninstall::current_uid()? != 0 {
        return None;
    }
    let uid = std::env::var("SUDO_UID").ok()?;
    let gid = std::env::var("SUDO_GID").ok()?;
    let name = std::env::var("SUDO_USER").ok()?;
    sudo_owner_from(
        &uid,
        &gid,
        &name,
        |user| lookup_user_id("-u", user),
        |user| lookup_user_id("-g", user),
    )
}

#[cfg(unix)]
fn lookup_user_id(flag: &str, name: &str) -> Option<u32> {
    let out =
        super::tool::run_command_timeout("id", &[flag, name], std::time::Duration::from_secs(5))
            .ok()?;
    if !out.success {
        return None;
    }
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// Accepts `sudo` ownership variables only when the account name is plain, the
/// UID is non-root, and the system confirms the account owns both UID and GID.
#[cfg(any(unix, test))]
fn sudo_owner_from(
    uid: &str,
    gid: &str,
    name: &str,
    lookup_uid: impl Fn(&str) -> Option<u32>,
    lookup_gid: impl Fn(&str) -> Option<u32>,
) -> Option<SudoOwner> {
    let uid: u32 = uid.parse().ok().filter(|uid| *uid != 0)?;
    let gid: u32 = gid.parse().ok()?;
    let plain = !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'));
    if !plain || lookup_uid(name)? != uid || lookup_gid(name)? != gid {
        return None;
    }
    Some(SudoOwner { uid, gid })
}

#[cfg(unix)]
fn write_private_unix(
    path: &Path,
    contents: &[u8],
    owner: Option<SudoOwner>,
) -> std::io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut create_opts = std::fs::OpenOptions::new();
    create_opts
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);

    match create_opts.open(path) {
        Ok(mut file) => {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            if let Some(owner) = owner {
                fchown(&file, Some(owner.uid), Some(owner.gid))?;
            }
            file.write_all(contents)?;
            file.flush()
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.write(true).custom_flags(libc::O_NOFOLLOW);
            let mut file = open_opts.open(path)?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to write to a non-regular file",
                ));
            }
            if let Some(owner) = owner {
                if meta.uid() != owner.uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing to overwrite a file owned by another user",
                    ));
                }
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.set_len(0)?;
            file.write_all(contents)?;
            file.flush()?;
            if let Some(owner) = owner {
                fchown(&file, Some(owner.uid), Some(owner.gid))?;
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Restricts an existing file to owner-only permissions (0600 on Unix; no-op on
/// Windows where files inside the user profile inherit the user's ACL).
pub fn restrict_to_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_file_is_private_and_not_replaced() {
        let dir = std::env::temp_dir().join(format!("latchet-private-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("secret");
        super::write_new(&path, b"one").expect("create");
        assert!(super::write_new(&path, b"two").is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_private_sets_0600_for_new_and_existing_files() {
        let dir = std::env::temp_dir().join(format!("latchet-private-rep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("report.json");
        std::fs::write(&path, b"old").expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen");
        }
        super::write_private(&path, b"new").expect("write_private");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn write_private_for_invoker_sets_0600_for_new_and_existing_files() {
        let dir =
            std::env::temp_dir().join(format!("latchet-private-invoker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("report.json");
        super::write_private_for_invoker(&path, b"first").expect("create");
        assert_eq!(std::fs::read(&path).expect("read"), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen");
        }
        super::write_private_for_invoker(&path, b"second").expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_for_invoker_refuses_symlinks_and_foreign_owners() {
        let dir =
            std::env::temp_dir().join(format!("latchet-private-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");

        let target = dir.join("target.json");
        std::fs::write(&target, b"original").expect("seed target");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(super::write_private_for_invoker(&link, b"clobber").is_err());
        assert_eq!(std::fs::read(&target).expect("read target"), b"original");

        let dangling = dir.join("dangling.json");
        let absent = dir.join("absent.json");
        std::os::unix::fs::symlink(&absent, &dangling).expect("dangling symlink");
        assert!(super::write_private_for_invoker(&dangling, b"clobber").is_err());
        assert!(!absent.exists());

        // Existing file owned by the current user must be refused if the sudo
        // invoker UID does not match the file's owner.
        let other_uid = super::super::uninstall::current_uid()
            .unwrap_or(1000)
            .wrapping_add(1)
            .max(1);
        let err = super::write_private_unix(
            &target,
            b"clobber",
            Some(super::SudoOwner {
                uid: other_uid,
                gid: other_uid,
            }),
        )
        .expect_err("foreign owner must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&target).expect("read target"), b"original");

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn sudo_owner_validation_rejects_root_and_mismatches() {
        let lookup_uid = |name: &str| match name {
            "alice" => Some(1000),
            "root" => Some(0),
            _ => None,
        };
        let lookup_gid = |name: &str| match name {
            "alice" => Some(1000),
            "root" => Some(0),
            _ => None,
        };
        assert_eq!(
            super::sudo_owner_from("1000", "1000", "alice", lookup_uid, lookup_gid),
            Some(super::SudoOwner {
                uid: 1000,
                gid: 1000
            })
        );
        assert_eq!(
            super::sudo_owner_from("0", "0", "root", lookup_uid, lookup_gid),
            None
        );
        assert_eq!(
            super::sudo_owner_from("1000", "999", "alice", lookup_uid, lookup_gid),
            None
        );
        assert_eq!(
            super::sudo_owner_from("1001", "1000", "alice", lookup_uid, lookup_gid),
            None
        );
        assert_eq!(
            super::sudo_owner_from("1000", "1000", "-alice", lookup_uid, lookup_gid),
            None
        );
        assert_eq!(
            super::sudo_owner_from("1000", "1000", "alice;id", lookup_uid, lookup_gid),
            None
        );
        assert_eq!(
            super::sudo_owner_from("1000", "1000", "", lookup_uid, lookup_gid),
            None
        );
    }
}
