//! Checks what `latchet update` downloads against the release keys in this
//! program: the signed list of a release, and the files the list names.

use base64::Engine as _;
use ring::digest::{digest, SHA256, SHA512};
use ring::signature::{UnparsedPublicKey, ED25519};

/// The keys that sign releases, one `allowed_signers` line each. A build for
/// another download site names its own in `LATCHET_RELEASE_SIGNERS`.
const SIGNERS: &str = match option_env!("LATCHET_RELEASE_SIGNERS") {
    Some(signers) => signers,
    None => include_str!("release-signers"),
};
const NAMESPACE: &[u8] = b"latchet-release";
const PLAIN_KEY: &[u8] = b"ssh-ed25519";
/// A key on a security key, which signs its own statement about the message.
const HARDWARE_KEY: &[u8] = b"sk-ssh-ed25519@openssh.com";
/// Set in that statement when the person touched the security key.
const TOUCHED: u8 = 1;

/// The signed list of one release.
pub struct ReleaseList<'a>(&'a str);

impl<'a> ReleaseList<'a> {
    /// The list, when a release key signed it and it belongs to `version`.
    pub fn verified(list: &'a str, signature: &str, version: &str) -> Option<Self> {
        Self::signed_by(SIGNERS, list, signature, version)
    }

    fn signed_by(signers: &str, list: &'a str, signature: &str, version: &str) -> Option<Self> {
        let trusted = signers
            .lines()
            .filter_map(|line| base64(line.split_whitespace().last()?))
            .any(|key| is_signed_by(&key, list.as_bytes(), signature).is_some());
        let list = Self(list);
        // Only this file has the version in its name. Without it the site could
        // serve an old release, signed as it is, under a newer number.
        (trusted
            && list
                .sha256(&format!("latchet-{version}.cdx.json"))
                .is_some())
        .then_some(list)
    }

    /// The checksum of a file in the list, as lowercase hex.
    pub fn sha256(&self, file: &str) -> Option<&'a str> {
        let mut sums = self.0.lines().filter_map(|line| {
            let (sum, name) = line.split_once("  ")?;
            (name == file).then_some(sum)
        });
        let sum = sums.next()?;
        let valid = sum.len() == 64
            && sum
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        (valid && sums.next().is_none()).then_some(sum)
    }
}

/// The SHA-256 of `data` as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    digest(&SHA256, data)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Checks an OpenSSH signature file (PROTOCOL.sshsig) made with `key`.
fn is_signed_by(key: &[u8], message: &[u8], signature: &str) -> Option<()> {
    let armored = signature
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")?
        .strip_suffix("-----END SSH SIGNATURE-----")?;
    let raw = base64(&armored.split_whitespace().collect::<String>())?;
    let mut rest = raw.strip_prefix(b"SSHSIG\0\0\0\x01")?;
    let signer = field(&mut rest)?;
    let namespace = field(&mut rest)?;
    let reserved = field(&mut rest)?;
    let hash = field(&mut rest)?;
    let mut signed = field(&mut rest)?;
    if !rest.is_empty() || signer != key || namespace != NAMESPACE || hash != b"sha512" {
        return None;
    }
    let mut statement = b"SSHSIG".to_vec();
    for part in [namespace, reserved, hash, digest(&SHA512, message).as_ref()] {
        statement.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
        statement.extend_from_slice(part);
    }

    let mut key = key;
    let kind = field(&mut key)?;
    let public = field(&mut key)?;
    if field(&mut signed)? != kind {
        return None;
    }
    let bytes = field(&mut signed)?;
    if kind == HARDWARE_KEY {
        // PROTOCOL.u2f: a flag byte and a counter follow the signature.
        let application = field(&mut key)?;
        if signed.len() != 5 || signed[0] & TOUCHED == 0 {
            return None;
        }
        statement = [
            digest(&SHA256, application).as_ref(),
            signed,
            digest(&SHA256, &statement).as_ref(),
        ]
        .concat();
    } else if kind != PLAIN_KEY || !signed.is_empty() {
        return None;
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(&statement, bytes)
        .ok()
}

/// Takes one length-prefixed field from the front of `rest`.
fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, tail) = rest.split_first_chunk::<4>()?;
    let (value, tail) =
        tail.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
    *rest = tail;
    Some(value)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list and signature of release 0.2.6, made with a security key.
    const LIST: &str = "\
6ead04a509fa1618fc4a4813bfae3520ed1a405dcbfb8c334f4c81741b61e1aa  latchet-linux-amd64.tar.gz
1cd8db3f09a6df2a8e336ba03fe663b53a70b133b7fe9724de608cc7a805b405  latchet-linux-arm64.tar.gz
a10378aedffc4b32e7279800d59deb5b1cb8f61e1584227a029d9a287d6caa51  latchet-linux-riscv64.tar.gz
ec40c5410222eaf503cfe31ce262613c0013f4c8ec8f9a9c3162629a69f09fdf  latchet-linux-amd64-musl.tar.gz
014f8e54cbef6848dcff49a086907c3fdbbca5a6bd19f9c6d642ca2cd36ee2f9  latchet-linux-arm64-musl.tar.gz
2351ebe2d173f4429b743e885a37c0f5aedd1ecfe320e26acc9a5bba620460e6  latchet-darwin-amd64.tar.gz
f531c99c77e1ac15b8f6dd40991ed7f4375787c5c3b4a13017e1ebf7c6ce2005  latchet-darwin-arm64.tar.gz
fae2affb6e6237ff8b3fefe29a0fbc2e9696c6d285687c23d4b7d141e17f9cd5  latchet-windows-amd64.zip
47f107c5357385d86f51b1a01a2bbfc73d880014c963ab84df2a5054e9c5455a  latchet-windows-arm64.zip
ec7fd114f022509b336dfa76309208d081c805d6b2c204fef9e54d565ef3a6f8  latchet-skill.tar.gz
a0ba7cf2f03309ede0c7d466cfcd1fd591a4aef280d2ba9cb2633226f1ced41b  latchet-0.2.6.cdx.json
";
    const SIGNATURE: &str = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAFkAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgh0/6Vk
nnkrhsOS9H0xF+avRCig2rK5UmqzTbvBt6l9sAAAATc3NoOmxhdGNoZXQtcmVsZWFzZQAA
AA9sYXRjaGV0LXJlbGVhc2UAAAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MT
lAb3BlbnNzaC5jb20AAABAWN9z+sDVaulnz+3Rl7CY6j7zhUx/XrYt6RjDB7U9ivM7JKkd
p1uOIYN6HBpBiKWRhhyIpg3rFdebODY6RgrNAwUAAAA9
-----END SSH SIGNATURE-----
";
    /// A plain key, a list it signed, and that list signed for another use.
    const PLAIN: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIeBhq4+ggJO6A7PdUP29lyUV2Ks52ArRUM6FZZOTKNb";
    const PLAIN_SIGNATURE: &str = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgh4GGrj6CAk7oDs91Q/b2XJRXYq
znYCtFQzoVlk5Mo1sAAAAPbGF0Y2hldC1yZWxlYXNlAAAAAAAAAAZzaGE1MTIAAABTAAAA
C3NzaC1lZDI1NTE5AAAAQGtybQeItwr/o5M65/vrVscnKBlU6rxcUoVWCPq6giOtq9HYMl
0Jf7Sb05GqqvsT8CZRjO/CtFqtmHOWDPxzmwY=
-----END SSH SIGNATURE-----
";
    const OTHER_USE: &str = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgh4GGrj6CAk7oDs91Q/b2XJRXYq
znYCtFQzoVlk5Mo1sAAAAFb3RoZXIAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1
MTkAAABASLSDoFv6CkkrF4Wt4HClgO0C47elNCaRmN/n35KIP50Yh1XLtX4X57joi7PqHJ
LLE6G85coXGGLFKhGUOnEDBg==
-----END SSH SIGNATURE-----
";

    #[test]
    fn a_published_release_is_accepted() {
        let release = ReleaseList::verified(LIST, SIGNATURE, "0.2.6").unwrap();
        assert_eq!(
            release.sha256("latchet-darwin-arm64.tar.gz"),
            Some("f531c99c77e1ac15b8f6dd40991ed7f4375787c5c3b4a13017e1ebf7c6ce2005")
        );
        assert_eq!(release.sha256("get.sh"), None);
    }

    #[test]
    fn an_old_release_does_not_pass_as_a_newer_one() {
        assert!(ReleaseList::verified(LIST, SIGNATURE, "0.2.7").is_none());
    }

    #[test]
    fn a_changed_list_or_signature_is_refused() {
        let list = LIST.replacen('6', "7", 1);
        assert!(ReleaseList::verified(&list, SIGNATURE, "0.2.6").is_none());
        let longer = format!("{LIST}\n");
        assert!(ReleaseList::verified(&longer, SIGNATURE, "0.2.6").is_none());
        for (at, byte) in SIGNATURE.char_indices() {
            let other = if byte == 'A' { "B" } else { "A" };
            let mut signature = SIGNATURE.to_owned();
            signature.replace_range(at..at + 1, other);
            // A line break inside the text carries nothing.
            if byte != '\n' || at < 30 {
                assert!(
                    ReleaseList::verified(LIST, &signature, "0.2.6").is_none(),
                    "character {at}"
                );
            }
            assert!(
                ReleaseList::verified(LIST, &SIGNATURE[..at], "0.2.6").is_none()
                    || at + 1 >= SIGNATURE.len()
            );
        }
    }

    #[test]
    fn only_a_trusted_key_signing_a_release_counts() {
        let list = format!("{:064}  latchet-1.2.3.cdx.json\n", 0);
        let check = |signers, signature| {
            ReleaseList::signed_by(signers, &list, signature, "1.2.3").is_some()
        };
        assert!(check(PLAIN, PLAIN_SIGNATURE));
        assert!(!check(SIGNERS, PLAIN_SIGNATURE));
        assert!(!check(PLAIN, OTHER_USE));
        assert!(!check("", PLAIN_SIGNATURE));
    }

    #[test]
    fn a_file_is_listed_once_with_a_whole_checksum() {
        let sum = "0a".repeat(32);
        let twice = format!("{sum}  a\n{sum}  a\n{sum}  b\nshort  c\n");
        assert_eq!(ReleaseList(&twice).sha256("a"), None);
        assert_eq!(ReleaseList(&twice).sha256("b"), Some(sum.as_str()));
        assert_eq!(ReleaseList(&twice).sha256("c"), None);
    }
}
