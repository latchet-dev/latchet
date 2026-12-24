#![no_main]
//! Decodes relay ticket payloads, with the claims a relay acts on.

use latchet_proto::limits::MAX_SHARED_NETWORKS;
use latchet_proto::netmap::RelayTicketPayload;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(payload) = RelayTicketPayload::decode(data) else {
        return;
    };
    let encoded = serde_json::to_vec(&payload).expect("a decoded ticket encodes");
    assert_eq!(
        RelayTicketPayload::decode(&encoded).expect("a re-encoded ticket decodes"),
        payload
    );
    if let Some(shared) = &payload.xn {
        assert!((1..=MAX_SHARED_NETWORKS).contains(&shared.len()));
        assert!(!shared.contains(&payload.net));
        let texts: Vec<String> = shared.iter().map(|id| id.to_text()).collect();
        assert!(texts.windows(2).all(|pair| pair[0] < pair[1]));
    }
});
