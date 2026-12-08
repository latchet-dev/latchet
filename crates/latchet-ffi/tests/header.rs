//! Keeps the committed C headers in step with the exported functions.
//!
//! The headers are generated, committed and shipped to C and Go users, so a
//! function added to the library without regenerating them would be invisible
//! to those users. These tests regenerate both and compare, and pin which
//! symbols belong to the base library and which to the packet build.

use std::process::Command;

/// The committed base header, read at compile time.
const BASE: &str = include_str!("../include/latchet.h");
/// The committed packet header, read at compile time.
const PACKET: &str = include_str!("../include/latchet_packet.h");
/// The documented symbol lists.
const DOCUMENT: &str = include_str!("../../../docs/c-abi.md");

fn generator(arguments: &[&str]) -> String {
    let program = env!("CARGO_BIN_EXE_latchet-ffi-header");
    let output = Command::new(program)
        .args(arguments)
        .output()
        .expect("the header generator runs");
    assert!(
        output.status.success(),
        "the header generator failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("the generator prints UTF-8")
}

#[test]
fn the_committed_headers_match_the_exported_functions() {
    assert_eq!(
        BASE,
        generator(&["--print", "base"]),
        "include/latchet.h is stale; run scripts/gen-ffi-header.sh and commit the result"
    );
    assert_eq!(
        PACKET,
        generator(&["--print", "packet"]),
        "include/latchet_packet.h is stale; run scripts/gen-ffi-header.sh and commit the result"
    );
}

/// The symbols of one artifact as the generator reads them from the source.
fn exported(label: &str) -> Vec<String> {
    generator(&["--symbols"])
        .lines()
        .filter_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
        .map(str::to_owned)
        .collect()
}

/// The symbols the specification lists under one heading: every backticked
/// `latchet_*` name in the list items that follow it.
fn documented(heading: &str) -> Vec<String> {
    let start = DOCUMENT
        .find(heading)
        .unwrap_or_else(|| panic!("docs/c-abi.md has no heading {heading:?}"));
    let section = &DOCUMENT[start + heading.len()..];
    let section = &section[..section.find("\n## ").unwrap_or(section.len())];
    section
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- `"))
        .filter_map(|rest| rest.split('`').next())
        .map(str::to_owned)
        .collect()
}

/// An application that was released against the base library must keep
/// linking, so the base symbol list is a promise: the source, the header and
/// the specification have to name exactly the same functions.
#[test]
fn the_base_symbols_are_the_documented_ones() {
    let mut source = exported("base");
    let mut document = documented("## Base symbols");
    source.sort();
    document.sort();
    assert_eq!(
        source, document,
        "the base exports and the list in docs/c-abi.md differ"
    );
    for name in &source {
        assert!(
            BASE.contains(&format!(" {name}(")),
            "latchet.h lacks {name}"
        );
    }
}

/// The optional symbols exist only in the packet build, so they must not leak
/// into the base header or the base list.
#[test]
fn the_packet_symbols_are_declared_only_in_the_packet_header() {
    let mut source = exported("packet");
    let mut document = documented("## Packet symbols");
    source.sort();
    document.sort();
    assert_eq!(
        source, document,
        "the packet exports and the list in docs/c-abi.md differ"
    );
    assert!(!source.is_empty());
    for name in &source {
        assert!(
            PACKET.contains(&format!(" {name}(")),
            "latchet_packet.h lacks {name}"
        );
        assert!(
            !BASE.contains(name.as_str()),
            "latchet.h mentions the optional symbol {name}"
        );
    }
    assert!(
        !BASE.contains("latchet_packet"),
        "the base header must not name any packet symbol or type"
    );
}
