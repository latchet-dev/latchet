#![no_main]
//! Decodes the varint flow id framing of a UDP association datagram.

use latchet_proto::session::UdpDatagram;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(datagram) = UdpDatagram::decode(data) {
        let encoded = datagram.encode().expect("decoded datagram re-encodes");
        assert_eq!(
            UdpDatagram::decode(&encoded).expect("re-encoded datagram decodes"),
            datagram
        );
    }
});
