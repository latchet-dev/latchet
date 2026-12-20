//! Small helpers shared by the command line tests.
//!
//! Tests create and remove their own directories instead of depending on a
//! temporary directory crate.

#![allow(dead_code)]

pub mod sys;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory that is removed when the value is dropped.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh directory below the system temporary directory.
    ///
    /// The name is short on purpose: the daemon socket lives inside it and
    /// macOS caps socket paths at 104 bytes with a temp directory that is
    /// already about 50.
    pub fn new(_label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("lc{}-{counter}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create the test directory");
        Self { path }
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
