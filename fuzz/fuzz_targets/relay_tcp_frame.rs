#![no_main]
//! Decodes the u16 length framing used on the TCP/TLS relay fallback.

use latchet_proto::relay::{encode_tcp_frame, TcpFrameDecoder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut decoder = TcpFrameDecoder::new();
    if decoder.push(data).is_err() {
        return;
    }
    while let Ok(Some(message)) = decoder.next_message() {
        let framed = encode_tcp_frame(&message).expect("decoded frame re-encodes");
        assert_eq!(framed.len(), message.len() + 2);
    }
});
