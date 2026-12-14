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
}
