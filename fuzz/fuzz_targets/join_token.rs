#![no_main]
//! Parses identity text forms: join keys, node ids and network ids.

use latchet_proto::identity::{ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(token) = JoinToken::parse(text) {
            let encoded = token.encode();
            assert_eq!(JoinToken::parse(&encoded).expect("re-decode"), token);
        }
        let _ = NodeId::from_hex(text);
        let _ = NetworkId::parse(text);

        // Build a token from arbitrary pieces too, so the encoder and the
        // parser's count bound are exercised with shapes a textual corpus
        // cannot easily reach. The first line is the primary endpoint, the
        // second the join key and the remaining lines the additional
        // endpoints; lines that are not valid are skipped.
        let mut lines = text.lines();
        let (Some(primary), Some(secret)) = (lines.next(), lines.next()) else {
            return;
        };
        let (Ok(primary), Ok(secret)) =
            (ControlEndpoint::parse(primary), JoinSecret::parse(secret))
        else {
            return;
        };
        let additional: Vec<ControlEndpoint> = lines
            .filter_map(|line| ControlEndpoint::parse(line).ok())
            .collect();
        let node_id = NodeId::from_slice(&[7u8; 32]).expect("node id");
        let token =
            JoinToken::new(primary, node_id, secret).with_additional_endpoints(additional.clone());
        let encoded = token.encode();
        if additional.len() <= latchet_proto::limits::MAX_JOIN_TOKEN_ENDPOINTS {
            assert_eq!(
                JoinToken::parse(&encoded).expect("re-decode a built token"),
                token
            );
        } else {
            // The builder does not check the count, the format does: a token
            // with more addresses than the limit must never read back.
            assert!(JoinToken::parse(&encoded).is_err());
        }
    }
});
