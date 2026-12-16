#![no_main]
//! Decodes `peer_relays` and `peer_relay_punch` server push events both standalone
//! (strict) and through `PushEvent::decode` / `ServerFrame::decode` (layered).

use latchet_proto::control::{PeerRelayPunchEvent, PeerRelaysEvent, PushEvent, ServerFrame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ev) = PeerRelaysEvent::decode_strict(data) {
        let encoded = PushEvent::PeerRelays(Box::new(ev.clone()))
            .encode()
            .expect("valid peer_relays encodes");
        let decoded = PushEvent::decode(&encoded).expect("encoded peer_relays decodes");
        assert_eq!(decoded, PushEvent::PeerRelays(Box::new(ev)));
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(ev) = PeerRelaysEvent::decode_layered(s) {
            let _ = ev.validate();
        }
    }
    if let Ok(ev) = PeerRelayPunchEvent::decode_strict(data) {
        let encoded = PushEvent::PeerRelayPunch(Box::new(ev.clone()))
            .encode()
            .expect("valid peer_relay_punch encodes");
        let decoded = PushEvent::decode(&encoded).expect("encoded peer_relay_punch decodes");
        assert_eq!(decoded, PushEvent::PeerRelayPunch(Box::new(ev)));
    }
    let _ = PushEvent::decode(data);
    let _ = ServerFrame::decode(data);
});
