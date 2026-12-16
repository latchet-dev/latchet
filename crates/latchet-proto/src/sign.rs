//! Domain separation for ed25519 signatures.

/// Purpose tag for a relay ticket.
pub const RELAY_TICKET_TAG: &[u8] = b"relay-ticket/1";
/// Purpose tag for a peer-relay ticket.
pub const PEER_RELAY_TICKET_TAG: &[u8] = b"peer-relay-ticket/1";
/// Purpose tag for a signed routing table.
pub const ROUTING_TABLE_TAG: &[u8] = b"routing-table/1";
/// Purpose tag for initiating an authenticated inter-relay neighbor link.
pub const RELAY_LINK_AUTH_TAG: &[u8] = b"relay-link-auth/1";
/// Purpose tag for confirming an authenticated inter-relay neighbor link.
pub const RELAY_LINK_OK_TAG: &[u8] = b"relay-link-ok/1";
/// Purpose tag for a short join key's discovery document.
pub const JOIN_DISCOVERY_TAG: &[u8] = b"join-discovery/1";

/// The bytes signed for a relay ticket: its tag, one zero byte, and the raw payload.
pub fn relay_ticket_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(RELAY_TICKET_TAG, payload)
}

/// The bytes signed for a peer-relay ticket: its tag, one zero byte, and the raw payload.
pub fn peer_relay_ticket_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(PEER_RELAY_TICKET_TAG, payload)
}

/// The bytes signed for a route table: its tag, one zero byte, and the raw payload.
pub fn routing_table_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(ROUTING_TABLE_TAG, payload)
}

/// The bytes signed by the initiating relay for `LINK_AUTH`.
pub fn relay_link_auth_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(RELAY_LINK_AUTH_TAG, payload)
}

/// The bytes signed by the responding relay for `LINK_AUTH_OK`.
pub fn relay_link_ok_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(RELAY_LINK_OK_TAG, payload)
}

/// The bytes signed for a discovery document: its tag, one zero byte, and the
/// exact payload bytes.
pub fn join_discovery_signing_input(payload: &[u8]) -> Vec<u8> {
    tagged_input(JOIN_DISCOVERY_TAG, payload)
}

fn tagged_input(tag: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(tag.len() + 1 + payload.len());
    input.extend_from_slice(tag);
    input.push(0);
    input.extend_from_slice(payload);
    input
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lock, naming, path};

    // These prefixes and the path type bytes are signed as-is, without a separator.
    const SIGNING_PREFIXES: &[&[u8]] = &[
        RELAY_TICKET_TAG,
        PEER_RELAY_TICKET_TAG,
        ROUTING_TABLE_TAG,
        RELAY_LINK_AUTH_TAG,
        RELAY_LINK_OK_TAG,
        JOIN_DISCOVERY_TAG,
        naming::RELAY_AUTH_CONTEXT,
        naming::RELAY_AUTH_OK_CONTEXT,
        naming::SERVER_KEY_NEXT_PREFIX,
        lock::GRANT_TYPE_PREFIX,
        lock::MEMBER_TYPE_PREFIX,
        lock::POLICY_TYPE_PREFIX,
        lock::NETWORK_KEY_TYPE_PREFIX,
        naming::CROSS_ORG_AUTHORIZATION_TYPE_PREFIX,
        naming::CROSS_ORG_REVOCATION_TYPE_PREFIX,
        &[path::PATH_PING],
        &[path::PATH_PONG],
        &[path::PATH_CALLME],
    ];

    #[test]
    fn signing_prefixes_are_pairwise_prefix_free() {
        for (i, a) in SIGNING_PREFIXES.iter().enumerate() {
            for b in &SIGNING_PREFIXES[i + 1..] {
                assert!(!a.starts_with(b) && !b.starts_with(a), "{a:?}, {b:?}");
            }
        }
    }

    #[test]
    fn relay_ticket_signing_input_known_answer() {
        let payload = br#"{"node":"test","exp":1}"#;
        assert_eq!(
            relay_ticket_signing_input(payload),
            b"relay-ticket/1\x00{\"node\":\"test\",\"exp\":1}"
        );
    }
}
