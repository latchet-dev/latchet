// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The relay's long lived key file.
//!
//! The relay is known to nodes by its public key, which the network map
//! publishes and a node pins when it opens the TLS fallback connection. The key
//! therefore has to survive restarts: it is stored as the canonical 32 byte
//! ed25519 seed in one hexadecimal line, created with owner-only permissions,
//! and read back into the identity that also builds the certificate. The
//! public key is not a secret and is printed at startup so an operator can
//! register the relay.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use latchet_core::tls::Identity;

use crate::error::RelayError;

/// The key file the binary uses when no path is given.
pub const DEFAULT_KEY_FILE: &str = "latchet-relay.key";

/// Length of the ed25519 seed a key file holds.
const SEED_LEN: usize = 32;

/// Loads the relay identity from a key file, creating the file on first start.
///
/// The returned flag says whether the file was created, so the caller can tell
/// the operator about the new public key once.
pub fn load_or_create_identity(path: &Path) -> Result<(Identity, bool), RelayError> {
    // A first write cut short leaves an empty file, which nothing has used.
    if fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == 0) {
        fs::remove_file(path).map_err(RelayError::KeyFile)?;
    }
    match fs::read_to_string(path) {
        Ok(text) => {
            let seed = parse_seed(&text)?;
            let identity = Identity::from_seed(&seed)?;
            Ok((identity, false))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let identity = Identity::generate()?;
            write_seed(path, &identity.to_seed())?;
            Ok((identity, true))
        }
        Err(error) => Err(RelayError::KeyFile(error)),
    }
}

fn parse_seed(text: &str) -> Result<[u8; SEED_LEN], RelayError> {
    let bytes = hex::decode(text.trim()).map_err(|_| RelayError::BadKeyFile)?;
    if bytes.len() != SEED_LEN {
        return Err(RelayError::BadKeyFile);
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn write_seed(path: &Path, seed: &[u8; SEED_LEN]) -> Result<(), RelayError> {
    // create_new refuses to overwrite: two operators starting at the same time
    // must not silently replace each other's key.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(RelayError::KeyFile)?;
    let text = format!("{}\n", hex::encode(seed));
    file.write_all(text.as_bytes())
        .map_err(RelayError::KeyFile)?;
    file.sync_all().map_err(RelayError::KeyFile)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_directory() -> std::path::PathBuf {
        // The clock alone can give two tests the same name.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = format!(
            "latchet-relay-key-test-{}-{:?}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&directory).expect("temporary directory");
        directory
    }

    #[test]
    fn a_new_key_file_is_created_and_reused() {
        let directory = temporary_directory();
        let path = directory.join("relay.key");
        let (first, created) = load_or_create_identity(&path).expect("first start");
        assert!(created);
        let (second, created) = load_or_create_identity(&path).expect("second start");
        assert!(!created);
        assert_eq!(first.node_key(), second.node_key());
        let text = std::fs::read_to_string(&path).expect("key file");
        assert_eq!(text.trim().len(), 64);
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn an_empty_key_file_left_by_a_cut_short_write_is_replaced() {
        let directory = temporary_directory();
        let path = directory.join("relay.key");
        std::fs::write(&path, "").expect("write");
        let (_, created) = load_or_create_identity(&path).expect("start");
        assert!(created);
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn a_broken_key_file_is_rejected() {
        let directory = temporary_directory();
        let path = directory.join("relay.key");
        std::fs::write(&path, "not a key\n").expect("write");
        assert!(matches!(
            load_or_create_identity(&path),
            Err(RelayError::BadKeyFile)
        ));
        std::fs::write(&path, "00\n").expect("write");
        assert!(matches!(
            load_or_create_identity(&path),
            Err(RelayError::BadKeyFile)
        ));
        std::fs::remove_dir_all(&directory).ok();
    }
}
