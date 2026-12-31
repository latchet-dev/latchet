//! Hardened owner-only Unix domain socket binding and peer UID verification.
//!
//! Binding a Unix domain socket directly inside a shared directory (such as
//! `/tmp`) creates the socket inode under the process umask before `chmod 0600`
//! runs, leaving a window where another local user can connect into the kernel
//! listen backlog. When the parent directory is not already private (`0700`) to
//! the current user, this module binds and restricts the socket inside an
//! ephemeral `0700` staging directory before publishing it to the target path.
//! Every accepted connection is also checked with `peer_cred` before any I/O.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};

use tokio::net::{UnixListener, UnixStream};

/// Longest Unix socket path the platform accepts, in bytes.
///
/// `sun_path` is 104 bytes on macOS and the BSDs and 108 bytes on Linux, and
/// the kernel needs one byte for the terminating NUL.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub const SUN_PATH_LIMIT: usize = 103;

/// Longest Unix socket path the platform accepts, in bytes.
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
pub const SUN_PATH_LIMIT: usize = 107;

/// Staging directory prefix (`/.l-xxxxxxxx/s` adds 14 bytes to the parent path).
const STAGING_PREFIX: &str = ".l-";
const STAGING_SOCKET_NAME: &str = "s";
const STAGING_OVERHEAD: usize = 1 + STAGING_PREFIX.len() + 8 + 1 + STAGING_SOCKET_NAME.len();
const STAGING_ATTEMPTS: usize = 16;

/// How [`bind_owner_only`] treats an entry that already exists at the target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExistingPolicy {
    /// Never overwrite any existing file or socket; fail with `AddrInUse`.
    RefuseExisting,
    /// Refuse non-socket files (`AlreadyExists`) and live sockets (`AddrInUse`),
    /// but atomically replace a verified-stale socket left by an earlier crash.
    ReplaceStaleSocket,
}

/// Which peer UIDs are permitted to communicate over an owner-only Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerUidPolicy {
    /// Only peers running with the listener's effective UID.
    OwnerOnly,
    /// Peers running with the listener's effective UID or root (UID 0),
    /// matching POSIX `0600` file permission semantics.
    OwnerOrRoot,
}

impl PeerUidPolicy {
    /// Returns whether `peer_uid` is authorized when the listener runs as `owner_uid`.
    pub fn allows(self, peer_uid: u32, owner_uid: u32) -> bool {
        match self {
            Self::OwnerOnly => peer_uid == owner_uid,
            Self::OwnerOrRoot => peer_uid == owner_uid || peer_uid == 0,
        }
    }
}

/// Verifies the kernel-reported peer UID of an accepted Unix stream.
///
/// Returns the verified peer UID on success, or `PermissionDenied` when peer
/// credentials are unavailable or the UID is not permitted by `policy`.
pub fn verify_peer_uid(stream: &UnixStream, policy: PeerUidPolicy) -> io::Result<u32> {
    let cred = stream.peer_cred()?;
    let peer_uid = cred.uid();
    let owner_uid = latchet_sys::effective_uid();
    if policy.allows(peer_uid, owner_uid) {
        Ok(peer_uid)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unauthorized unix socket peer uid {peer_uid} (expected {owner_uid})"),
        ))
    }
}

/// Binds an owner-only (`0600`) Unix domain socket listener at `path`.
///
/// When the parent directory is already owned by the current effective UID with
/// no group/other permissions (`mode & 0o077 == 0`), this binds directly and
/// applies mode `0600`. Otherwise, when the staged path fits within
/// [`SUN_PATH_LIMIT`], this binds and restricts the socket inside an ephemeral
/// `0700` staging directory in the same parent directory before publishing it to
/// `path`. If the staged path would exceed [`SUN_PATH_LIMIT`], this falls back
/// to direct bind plus `chmod 0600` (accept-time [`verify_peer_uid`] still
/// rejects unauthorized peers).
pub fn bind_owner_only(path: &Path, policy: ExistingPolicy) -> io::Result<UnixListener> {
    if policy == ExistingPolicy::ReplaceStaleSocket {
        ensure_replaceable(path)?;
    }

    let parent = parent_dir(path);
    let uid = latchet_sys::effective_uid();
    if is_private_dir(parent, uid) {
        return bind_direct(path, policy);
    }

    let parent_len = parent.as_os_str().as_bytes().len();
    if parent_len.saturating_add(STAGING_OVERHEAD) > SUN_PATH_LIMIT {
        return bind_direct(path, policy);
    }

    bind_staged(parent, path, policy)
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn is_private_dir(dir: &Path, uid: u32) -> bool {
    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    meta.is_dir() && meta.uid() == uid && (meta.permissions().mode() & 0o077 == 0)
}

/// Checks whether `path` can be replaced under [`ExistingPolicy::ReplaceStaleSocket`].
///
/// Returns `Ok(true)` if a stale socket exists at `path`, `Ok(false)` if `path`
/// does not exist, or an error if `path` is not a socket or has a live listener.
fn ensure_replaceable(path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "path exists and is not a unix socket",
        ));
    }
    if StdUnixStream::connect(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "another process is already listening on this socket",
        ));
    }
    Ok(true)
}

fn bind_direct(path: &Path, policy: ExistingPolicy) -> io::Result<UnixListener> {
    if policy == ExistingPolicy::ReplaceStaleSocket && ensure_replaceable(path)? {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let listener = UnixListener::bind(path)?;
    if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

struct StagingDirGuard {
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir(&self.dir);
    }
}

fn create_staging_dir(parent: &Path) -> io::Result<StagingDirGuard> {
    let mut last_error = None;
    for _ in 0..STAGING_ATTEMPTS {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes)
            .map_err(|_| io::Error::other("system random unavailable"))?;
        let suffix = u32::from_ne_bytes(bytes);
        let dir = parent.join(format!("{STAGING_PREFIX}{suffix:08x}"));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let socket = dir.join(STAGING_SOCKET_NAME);
                return Ok(StagingDirGuard { dir, socket });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique unix socket staging directory",
        )
    }))
}

fn bind_staged(parent: &Path, path: &Path, policy: ExistingPolicy) -> io::Result<UnixListener> {
    let guard = create_staging_dir(parent)?;
    let listener = UnixListener::bind(&guard.socket)?;
    fs::set_permissions(&guard.socket, fs::Permissions::from_mode(0o600))?;

    match policy {
        ExistingPolicy::RefuseExisting => {
            fs::hard_link(&guard.socket, path).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    io::Error::new(io::ErrorKind::AddrInUse, "socket path already exists")
                } else {
                    error
                }
            })?;
        }
        ExistingPolicy::ReplaceStaleSocket => {
            fs::rename(&guard.socket, path)?;
        }
    }

    // `guard` drops here, unlinking the staged hard link (if still present)
    // and removing the ephemeral staging directory.
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str, mode: u32) -> PathBuf {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes).expect("random");
        let dir = std::env::temp_dir().join(format!(
            "latchet-usock-{name}-{:08x}",
            u32::from_ne_bytes(bytes)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("set dir mode");
        dir
    }

    fn staging_entries(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(STAGING_PREFIX))
            })
            .collect()
    }

    #[tokio::test]
    async fn binds_owner_only_in_private_and_shared_directories_and_cleans_staging() {
        for (label, dir_mode) in [("private", 0o700), ("shared", 0o755)] {
            let dir = scratch_dir(label, dir_mode);
            let path = dir.join("test.sock");
            let listener =
                bind_owner_only(&path, ExistingPolicy::RefuseExisting).expect("bind socket");

            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{label} socket must be 0600");
            assert!(
                staging_entries(&dir).is_empty(),
                "{label} bind must not leave staging directories behind"
            );

            // Verify the published socket accepts connections and passes peer UID check.
            let (client, server) = tokio::join!(UnixStream::connect(&path), listener.accept());
            let _client = client.expect("connect");
            let (server_stream, _) = server.expect("accept");
            let peer_uid = verify_peer_uid(&server_stream, PeerUidPolicy::OwnerOnly)
                .expect("owner peer is authorized");
            assert_eq!(peer_uid, latchet_sys::effective_uid());

            drop(listener);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn refuse_existing_keeps_file_and_cleans_staging_dir() {
        let dir = scratch_dir("refuse", 0o755);
        let path = dir.join("existing.sock");
        fs::write(&path, b"keep").expect("write existing file");

        let error = bind_owner_only(&path, ExistingPolicy::RefuseExisting)
            .expect_err("must refuse existing file");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(fs::read(&path).expect("file kept"), b"keep");
        assert!(
            staging_entries(&dir).is_empty(),
            "failed bind must still remove staging directory"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replace_stale_socket_refuses_non_socket_and_live_socket_but_replaces_stale() {
        let dir = scratch_dir("replace", 0o755);

        // Non-socket file is refused.
        let regular = dir.join("regular");
        fs::write(&regular, b"keep").expect("write regular");
        let error = bind_owner_only(&regular, ExistingPolicy::ReplaceStaleSocket)
            .expect_err("must refuse non-socket");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&regular).expect("kept"), b"keep");
        assert!(staging_entries(&dir).is_empty());

        // Live socket is refused.
        let sock = dir.join("service.sock");
        let live = bind_owner_only(&sock, ExistingPolicy::ReplaceStaleSocket).expect("first bind");
        let error = bind_owner_only(&sock, ExistingPolicy::ReplaceStaleSocket)
            .expect_err("must refuse live socket");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(staging_entries(&dir).is_empty());

        // After dropping the live listener, the stale socket is replaced atomically.
        drop(live);
        assert!(sock.exists());
        let replaced =
            bind_owner_only(&sock, ExistingPolicy::ReplaceStaleSocket).expect("replace stale");
        let mode = fs::metadata(&sock).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(staging_entries(&dir).is_empty());
        StdUnixStream::connect(&sock).expect("replaced socket accepts");

        drop(replaced);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn falls_back_to_direct_bind_when_staging_path_exceeds_sun_path_limit() {
        let base = scratch_dir("long", 0o755);
        // Build a nested directory whose length leaves room for `/s` (2 bytes)
        // within SUN_PATH_LIMIT, but NOT for `/.l-xxxxxxxx/s` (14 bytes).
        let base_len = base.as_os_str().as_bytes().len();
        let target_parent_len = SUN_PATH_LIMIT - 4;
        if target_parent_len > base_len + 1 {
            let pad = "d".repeat(target_parent_len - base_len - 1);
            let deep = base.join(pad);
            fs::create_dir_all(&deep).expect("deep dir");
            fs::set_permissions(&deep, fs::Permissions::from_mode(0o755)).expect("shared mode");
            let path = deep.join("s");
            assert!(path.as_os_str().as_bytes().len() <= SUN_PATH_LIMIT);
            assert!(deep.as_os_str().as_bytes().len() + STAGING_OVERHEAD > SUN_PATH_LIMIT);

            let listener =
                bind_owner_only(&path, ExistingPolicy::RefuseExisting).expect("fallback bind");
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            assert!(staging_entries(&deep).is_empty());
            drop(listener);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn peer_uid_policy_enforces_owner_and_root_rules() {
        assert!(PeerUidPolicy::OwnerOnly.allows(1000, 1000));
        assert!(!PeerUidPolicy::OwnerOnly.allows(0, 1000));
        assert!(!PeerUidPolicy::OwnerOnly.allows(1001, 1000));

        assert!(PeerUidPolicy::OwnerOrRoot.allows(1000, 1000));
        assert!(PeerUidPolicy::OwnerOrRoot.allows(0, 1000));
        assert!(!PeerUidPolicy::OwnerOrRoot.allows(1001, 1000));
        assert!(!PeerUidPolicy::OwnerOrRoot.allows(65534, 0));
    }
}
