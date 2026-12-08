//! Captures the short git commit identifier at build time without adding dependencies.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn sanitize(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }
    // One length on every host: `git rev-parse --short` picks 8 or 9 characters
    // depending on the clone, and binaries of one release must print the same.
    Some(trimmed.chars().take(8).collect())
}

fn main() {
    println!("cargo:rerun-if-env-changed=LATCHET_BUILD_COMMIT");

    if let Ok(explicit) = env::var("LATCHET_BUILD_COMMIT") {
        if let Some(commit) = sanitize(&explicit) {
            println!("cargo:rustc-env=LATCHET_BUILD_COMMIT={commit}");
            return;
        }
    }

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    // Source SDK tarballs unpack without .git metadata, so read an optional stamp file.
    for rel in ["../../.latchet-commit", "../../../.latchet-commit"] {
        let stamp = manifest_dir.join(rel);
        if let Ok(raw) = std::fs::read_to_string(&stamp) {
            println!("cargo:rerun-if-changed={}", stamp.display());
            if let Some(commit) = sanitize(&raw) {
                println!("cargo:rustc-env=LATCHET_BUILD_COMMIT={commit}");
                return;
            }
        }
    }

    // Emit rerun watches on HEAD and its resolved branch ref so a new commit
    // refreshes the build metadata without forcing rebuilds on unrelated edits.
    if let Some(git_dir_raw) = git(&manifest_dir, &["rev-parse", "--git-dir"]) {
        let git_dir = PathBuf::from(&git_dir_raw);
        let git_dir = if git_dir.is_absolute() {
            git_dir
        } else {
            manifest_dir.join(git_dir)
        };
        let head = git_dir.join("HEAD");
        if head.exists() {
            println!("cargo:rerun-if-changed={}", head.display());
        }
        if let Some(symref) = git(&manifest_dir, &["symbolic-ref", "-q", "HEAD"]) {
            if let Some(ref_path) = git(&manifest_dir, &["rev-parse", "--git-path", &symref]) {
                let path = PathBuf::from(ref_path);
                let path = if path.is_absolute() {
                    path
                } else {
                    manifest_dir.join(path)
                };
                if path.exists() {
                    println!("cargo:rerun-if-changed={}", path.display());
                }
            }
        }
        if let Some(packed) = git(&manifest_dir, &["rev-parse", "--git-path", "packed-refs"]) {
            let path = PathBuf::from(packed);
            let path = if path.is_absolute() {
                path
            } else {
                manifest_dir.join(path)
            };
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }

    let commit = git(&manifest_dir, &["rev-parse", "--short=8", "HEAD"])
        .and_then(|value| sanitize(&value))
        .unwrap_or_else(|| String::from("unknown"));
    println!("cargo:rustc-env=LATCHET_BUILD_COMMIT={commit}");
}
