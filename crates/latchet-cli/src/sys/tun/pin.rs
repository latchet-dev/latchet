//! The checksum of the wintun.dll this program accepts.
//!
//! The daemon usually runs as Administrator and loads this library into its own
//! process, so it loads only the build the installer downloads: the digests are
//! those of the files in the pinned Wintun 0.14.1 archive, the same release the
//! installer checks by archive checksum and WireGuard LLC signature.

use std::io;

use ring::digest;

/// SHA-256 of `bin/amd64/wintun.dll` in wintun-0.14.1.zip.
pub const AMD64: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
/// SHA-256 of `bin/arm64/wintun.dll` in wintun-0.14.1.zip.
pub const ARM64: &str = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";

/// The digest this build of the program accepts, if its architecture has one.
pub fn expected() -> Option<&'static str> {
    if cfg!(target_arch = "x86_64") {
        Some(AMD64)
    } else if cfg!(target_arch = "aarch64") {
        Some(ARM64)
    } else {
        None
    }
}

/// Checks the bytes of a library against a lowercase hex SHA-256.
pub fn verify(bytes: &[u8], expected: &str) -> io::Result<()> {
    let actual: String = digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual == expected {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "wintun.dll is not the file the installer puts there",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_library_that_is_not_the_pinned_build_is_refused() {
        let planted = b"MZ this is not wintun";
        let error = verify(planted, AMD64).expect_err("planted file");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_library_with_the_expected_digest_is_accepted() {
        let bytes = b"abc";
        let sha256_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        verify(bytes, sha256_abc).expect("matching digest");
    }

    #[test]
    fn the_pinned_digests_are_sha256_hex() {
        for pinned in [AMD64, ARM64] {
            assert_eq!(pinned.len(), 64);
            assert!(pinned
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        }
    }
}
