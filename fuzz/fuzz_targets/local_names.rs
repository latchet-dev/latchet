#![no_main]
//! The saved table of local addresses TUN mode reads from the state directory.
//!
//! The input follows a valid header, so the entries are what gets exercised. A
//! table that loads must write back to the same bytes it reads as, keep every
//! name on its slot through a sync, and no input may panic.

use latchet_tun::{LocalBlock, PinnedNames};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let block = LocalBlock::candidates()[0];
    let seed = [7u8; 16];
    let mut bytes = PinnedNames::new(block, seed).encode();
    bytes.extend_from_slice(data);
    let _ = PinnedNames::decode(block, seed, data);
    if let Ok(mut table) = PinnedNames::decode(block, seed, &bytes) {
        let encoded = table.encode();
        let again = PinnedNames::decode(block, seed, &encoded).expect("a table it wrote");
        assert_eq!(again.encode(), encoded);
        let live: Vec<(String, std::net::Ipv4Addr)> = table
            .iter()
            .map(|(name, address)| (name.to_owned(), address))
            .collect();
        let names: Vec<&str> = live.iter().map(|(name, _)| name.as_str()).collect();
        table.sync(names.iter().copied().chain(["fuzz-new.latchet.internal"]));
        for (name, address) in &live {
            assert_eq!(table.address_of(name), Some(*address));
        }
    }
});
