#![no_main]
//! Parses and validates a policy document.

use latchet_proto::policy::PolicyDocument;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(document) = PolicyDocument::parse_json(data) {
        let encoded = serde_json::to_vec(&document).expect("validated policy serialises");
        let again = PolicyDocument::parse_json(&encoded).expect("re-encoded policy validates");
        assert_eq!(again, document);
    }
});
