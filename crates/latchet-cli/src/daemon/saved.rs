//! The ports and forwards that the `expose` and `forward` commands added.
//!
//! They are kept in the state directory so the next start restores them, the
//! way the router setting is kept. A node without persistent state (ephemeral)
//! never writes the file. Ports and forwards declared with flags or a config
//! file are not stored here: they apply from the declaration on every start.

use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use latchet_core::sys;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming::{PROXY_FILE, PUBLISHED_FILE};
use serde::{Deserialize, Serialize};

use crate::daemon::publications::{MAX_EXPOSE, MAX_FORWARD};
use crate::daemon::view::{ExposeView, ForwardView};

/// Largest published file the daemon reads; the entry limits keep a real file
/// far below it.
const MAX_BYTES: u64 = 128 * 1024;

/// What the commands added, as the daemon reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPublications {
    /// Ports published by `latchet expose`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose: Vec<ExposeView>,
    /// Forwards started by `latchet forward`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward: Vec<ForwardView>,
    /// Whether `latchet expose add all` published every TCP port.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_tcp: bool,
}

impl SavedPublications {
    /// True when nothing is saved.
    pub fn is_empty(&self) -> bool {
        self.expose.is_empty() && self.forward.is_empty() && !self.all_tcp
    }

    /// Reads the file; a missing file means nothing is saved.
    pub fn load(state_dir: &Path) -> Result<Self, ErrorObject> {
        let path = state_dir.join(PUBLISHED_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(io_error("read", &path, error)),
        };
        let corrupt = |why: String| {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!(
                    "The saved ports and forwards in {} could not be used: {why}.",
                    path.display()
                ),
            )
            .with_hint("Delete the file to start without them, then publish them again.")
        };
        if bytes.len() as u64 > MAX_BYTES {
            return Err(corrupt(format!("it is larger than {MAX_BYTES} bytes")));
        }
        let saved: Self =
            serde_json::from_slice(&bytes).map_err(|error| corrupt(error.to_string()))?;
        if saved.expose.len() > MAX_EXPOSE || saved.forward.len() > MAX_FORWARD {
            return Err(corrupt(String::from("it lists too many entries")));
        }
        Ok(saved)
    }

    /// Moves the forwards that name no address to `bind`, where they run now,
    /// so that removing one also removes it from this set.
    pub fn follow_bind(&mut self, bind: IpAddr) {
        for view in &mut self.forward {
            if view.unix || view.address.is_some() {
                continue;
            }
            if let Ok(local) = view.local.parse::<SocketAddr>() {
                view.local = SocketAddr::new(bind, local.port()).to_string();
            }
        }
    }

    /// Writes the file, or removes it when nothing is saved.
    pub fn store(&self, state_dir: &Path) -> Result<(), ErrorObject> {
        let path = state_dir.join(PUBLISHED_FILE);
        // A file over the limits would stop the next start.
        if self.expose.len() > MAX_EXPOSE || self.forward.len() > MAX_FORWARD {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("At most {MAX_EXPOSE} ports and {MAX_FORWARD} forwards can be saved, counting those that are not running."),
            )
            .with_hint("Remove some with latchet expose del or latchet forward del, then try again."));
        }
        // What a file that cannot be read has would be lost.
        Self::load(state_dir)?;
        if self.is_empty() {
            return match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(io_error("remove", &path, error)),
            };
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| {
            ErrorObject::new(ErrorCode::Internal, "The saved ports could not be encoded.")
        })?;
        sys::create_private_dir(state_dir)
            .map_err(|error| io_error("create the state directory", state_dir, error))?;
        sys::write_atomic_private(&path, &bytes).map_err(|error| io_error("write", &path, error))
    }

    /// True when the port is saved.
    pub fn has_expose(&self, proto: &str, overlay_port: u16) -> bool {
        self.expose
            .iter()
            .any(|view| view.proto == proto && view.overlay_port == overlay_port)
    }

    /// True when the local endpoint is saved.
    pub fn has_forward(&self, local: &str, udp: bool, unix: bool) -> bool {
        self.forward
            .iter()
            .any(|view| view.local == local && view.udp == udp && view.unix == unix)
    }

    /// Forgets one port.
    pub fn remove_expose(&mut self, proto: &str, overlay_port: u16) {
        self.expose
            .retain(|view| !(view.proto == proto && view.overlay_port == overlay_port));
    }

    /// Forgets one forward.
    pub fn remove_forward(&mut self, local: &str, udp: bool, unix: bool) {
        self.forward
            .retain(|view| !(view.local == local && view.udp == udp && view.unix == unix));
    }
}

/// The address of the token protected proxy: its loopback port and token.
///
/// The token is a bearer credential, so the file has the same permissions as
/// `node.key`. A node without persistent state never writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProxy {
    /// The loopback port the proxy listens on.
    pub port: u16,
    /// The token the proxy requires.
    pub token: String,
}

impl SavedProxy {
    /// Reads the file; a missing file means no address was handed out yet.
    pub fn load(state_dir: &Path) -> Result<Option<Self>, ErrorObject> {
        let path = state_dir.join(PROXY_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error("read", &path, error)),
        };
        let corrupt = |why: String| {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!(
                    "The saved proxy address in {} could not be used: {why}.",
                    path.display()
                ),
            )
            .with_hint("Delete the file to get a new proxy address with latchet proxy.")
        };
        if bytes.len() as u64 > MAX_BYTES {
            return Err(corrupt(format!("it is larger than {MAX_BYTES} bytes")));
        }
        let saved: Self =
            serde_json::from_slice(&bytes).map_err(|error| corrupt(error.to_string()))?;
        if saved.port == 0 || !latchet_core::services::is_proxy_token(&saved.token) {
            return Err(corrupt(String::from("the port or token is not valid")));
        }
        Ok(Some(saved))
    }

    /// Writes the file with private permissions.
    pub fn store(&self, state_dir: &Path) -> Result<(), ErrorObject> {
        let path = state_dir.join(PROXY_FILE);
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The proxy address could not be encoded.",
            )
        })?;
        sys::create_private_dir(state_dir)
            .map_err(|error| io_error("create the state directory", state_dir, error))?;
        sys::write_atomic_private(&path, &bytes).map_err(|error| io_error("write", &path, error))
    }
}

fn io_error(action: &str, path: &Path, error: io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not {action} {}: {error}.", path.display()),
    )
    .with_hint("Check that the state directory is writable by this user.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a file that cannot be read holds is not replaced by what the
    /// daemon has now, which is less.
    #[test]
    fn saved_ports_that_cannot_be_read_are_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("latchet-saved-kept-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("directory");
        SavedPublications::default().store(&dir).expect("no file");
        for damaged in ["{", "null"] {
            fs::write(dir.join(PUBLISHED_FILE), damaged).expect("write");
            let error = SavedPublications::default().store(&dir).expect_err("kept");
            assert_eq!(error.code, ErrorCode::StateCorrupt);
            let kept = fs::read_to_string(dir.join(PUBLISHED_FILE)).expect("read");
            assert_eq!(kept, damaged);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_proxy_address_round_trips_stays_private_and_rejects_damage() {
        let dir = std::env::temp_dir().join(format!("latchet-saved-proxy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(SavedProxy::load(&dir).expect("load"), None);
        let saved = SavedProxy {
            port: 41001,
            token: "ab".repeat(16),
        };
        saved.store(&dir).expect("store");
        assert_eq!(SavedProxy::load(&dir).expect("load"), Some(saved));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(PROXY_FILE))
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "the token file must be private");
        }
        for damaged in [
            &b"{\"port\":0,\"token\":\"0123456789abcdef0123456789abcdef\"}"[..],
            b"{\"port\":41001,\"token\":\"short\"}",
            b"{\"port\":41001,\"token\":\"0123456789abcdef0123456789abcdef\",\"x\":1}",
            b"not json",
        ] {
            fs::write(dir.join(PROXY_FILE), damaged).expect("write");
            let error = SavedProxy::load(&dir).expect_err("damaged file");
            assert_eq!(error.code, ErrorCode::StateCorrupt);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn view(port: u16) -> ExposeView {
        ExposeView {
            proto: "tcp".to_owned(),
            overlay_port: port,
            local: format!("127.0.0.1:{port}"),
            proxy_protocol: false,
            not_running: None,
        }
    }

    #[test]
    fn round_trips_removes_and_rejects_damage() {
        let dir = std::env::temp_dir().join(format!("latchet-saved-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        assert!(SavedPublications::load(&dir).expect("missing").is_empty());
        let mut saved = SavedPublications {
            all_tcp: true,
            ..SavedPublications::default()
        };
        saved.store(&dir).expect("store");
        assert!(SavedPublications::load(&dir).expect("load").all_tcp);
        saved.all_tcp = false;
        saved.expose.push(view(8080));
        saved.store(&dir).expect("store");
        assert_eq!(SavedPublications::load(&dir).expect("load"), saved);
        assert!(saved.has_expose("tcp", 8080));
        saved.remove_expose("tcp", 8080);
        saved.store(&dir).expect("store empty");
        assert!(!dir.join(PUBLISHED_FILE).exists());
        // A newer release's extra member is ignored, so a rollback still starts.
        fs::write(dir.join(PUBLISHED_FILE), b"{\"expose\":[],\"x\":1}").expect("write");
        assert!(SavedPublications::load(&dir)
            .expect("newer file")
            .is_empty());
        fs::write(dir.join(PUBLISHED_FILE), b"{\"expose\":7}").expect("write");
        assert_eq!(
            SavedPublications::load(&dir).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        fs::write(dir.join(PUBLISHED_FILE), vec![b' '; 140_000]).expect("write");
        assert_eq!(
            SavedPublications::load(&dir).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_saved_forward_keeps_its_address_and_ranges_and_an_older_entry_reads() {
        let dir = std::env::temp_dir().join(format!("latchet-saved-lan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        fs::write(
            dir.join(PUBLISHED_FILE),
            br#"{"forward":[{"local":"127.0.0.1:1","node":"db","port":2}]}"#,
        )
        .expect("write");
        let mut saved = SavedPublications::load(&dir).expect("an entry without an address");
        assert_eq!(saved.forward[0].address, None);
        assert!(saved.forward[0].from.is_empty());
        saved.forward.push(ForwardView {
            local: String::from("10.0.1.10:1"),
            address: Some("10.0.1.10".parse().unwrap()),
            from: vec![String::from("10.0.1.20/32")],
            ..saved.forward[0].clone()
        });
        saved.store(&dir).expect("store");
        assert_eq!(SavedPublications::load(&dir).expect("load"), saved);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A set the next start would refuse is not written, and a forward saved
    /// without an address follows the bind address of the daemon.
    #[test]
    fn saved_forwards_stay_within_the_limit_and_follow_the_bind_address() {
        let dir = std::env::temp_dir().join(format!("latchet-saved-limit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let forward = |port: u16| ForwardView {
            local: format!("127.0.0.1:{port}"),
            node: "db".to_owned(),
            port,
            via: None,
            target: None,
            unix: false,
            udp: false,
            address: None,
            from: Vec::new(),
            sources: Vec::new(),
            not_running: None,
        };
        let mut saved = SavedPublications {
            forward: (1..=MAX_FORWARD as u16 + 1).map(forward).collect(),
            ..SavedPublications::default()
        };
        let error = saved.store(&dir).expect_err("over the limit");
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        assert!(!dir.join(PUBLISHED_FILE).exists());
        saved.follow_bind("127.0.0.2".parse().expect("address"));
        assert_eq!(saved.forward[0].local, "127.0.0.2:1");
    }
}
