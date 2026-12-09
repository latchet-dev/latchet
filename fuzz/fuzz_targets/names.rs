#![no_main]
//! The custom names of a network map, and the name syntax the admin side shares.
//!
//! The input is read as a JSON list of names, as the map carries it, and as one
//! name text. A list that validates must resolve every exact name it holds, and
//! no input may panic.

use latchet_proto::names::{lookup_name, parse_name, validate_names, NameEntry};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(name) = parse_name(text) {
            assert_eq!(parse_name(&name).as_deref(), Ok(name.as_str()));
        }
    }
    if let Ok(entries) = latchet_proto::json::from_slice::<Vec<NameEntry>>(data) {
        if validate_names(&entries).is_ok() {
            for entry in &entries {
                if !entry.name.starts_with("*.") {
                    assert!(lookup_name(&entries, &entry.name).is_some());
                }
            }
        }
    }
});
