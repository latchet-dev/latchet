#![no_main]
//! Parses short join keys and verifies discovery documents against one.

use latchet_proto::discovery::{DiscoveryDocument, ShortJoinKey};
use latchet_proto::identity::JoinToken;
use libfuzzer_sys::fuzz_target;

/// The fixed key the document half verifies against: the spec example.
const KEY: &str = "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.join.example.com";

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(key) = ShortJoinKey::parse(text) {
            // One spelling per key: the canonical form reads back the same,
            // and the redacted form never carries the secret.
            let encoded = key.encode();
            assert_eq!(ShortJoinKey::parse(&encoded).expect("re-decode"), key);
            assert!(!key.redacted().contains(&encoded[9..35]));
        }
    }
    let key = ShortJoinKey::parse(KEY).expect("the fixed key parses");
    if let Ok(document) = DiscoveryDocument::verify(data, &key) {
        // Only the server key the fingerprint pins can have signed it, and the
        // token it resolves to must be one the full format can carry.
        assert!(key.pins(&document.server_key()));
        let token = document.join_token(&key);
        assert_eq!(JoinToken::parse(&token.encode()).expect("token"), token);
    }
});
