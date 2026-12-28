use super::*;
use latchet::{FallbackReason, NodeId, PathKind};

struct PathChangedCase {
    peer: NodeId,
    path: Option<PathKind>,
    rtt_ms: Option<u32>,
    fallback_reason: Option<FallbackReason>,
}

impl Serialize for PathChangedCase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_path_changed(
            serializer,
            &self.peer,
            self.path.as_ref(),
            self.rtt_ms,
            self.fallback_reason,
        )
    }
}

#[test]
fn peer_status_json_omits_fallback_reason_when_none_and_includes_when_some() {
    let tags = vec![String::from("prod")];
    let direct = PeerStatusJson {
        key: String::from("07").repeat(32),
        name: "db",
        tags: &tags,
        ip6: String::from("::1"),
        shared: false,
        online: true,
        paused: false,
        path: Some(String::from("direct")),
        rtt_ms: Some(4),
        fallback_reason: None,
        kx: None,
    };
    let direct_json = serde_json::to_value(&direct).expect("direct json");
    assert_eq!(direct_json["path"], "direct");
    assert!(direct_json.get("fallback_reason").is_none());

    let relayed = PeerStatusJson {
        path: Some(String::from("relay-tcp:r1")),
        rtt_ms: Some(25),
        fallback_reason: Some(FallbackReason::UdpBlocked.as_str()),
        ..direct
    };
    let relayed_json = serde_json::to_value(&relayed).expect("relayed json");
    assert_eq!(relayed_json["path"], "relay-tcp:r1");
    assert_eq!(relayed_json["fallback_reason"], "udp_blocked");
}

#[test]
fn path_changed_serializer_omits_fallback_reason_when_none_and_includes_when_some() {
    let peer = NodeId::from_bytes([0xab; 32]);
    let peer_hex = peer.to_hex();

    let direct = PathChangedCase {
        peer,
        path: Some(PathKind::Direct),
        rtt_ms: Some(7),
        fallback_reason: None,
    };
    let direct_json = serde_json::to_value(&direct).expect("direct event json");
    assert_eq!(direct_json["kind"], "path");
    assert_eq!(direct_json["peer"], peer_hex);
    assert_eq!(direct_json["path"], "direct");
    assert_eq!(direct_json["rtt_ms"], 7);
    assert!(direct_json.get("fallback_reason").is_none());

    let relayed = PathChangedCase {
        peer,
        path: Some(PathKind::RelayTcp(String::from("r1"))),
        rtt_ms: Some(32),
        fallback_reason: Some(FallbackReason::UdpBlocked),
    };
    let relayed_json = serde_json::to_value(&relayed).expect("relayed event json");
    assert_eq!(relayed_json["kind"], "path");
    assert_eq!(relayed_json["peer"], peer_hex);
    assert_eq!(relayed_json["path"], "relay-tcp:r1");
    assert_eq!(relayed_json["rtt_ms"], 32);
    assert_eq!(relayed_json["fallback_reason"], "udp_blocked");

    let cleared = PathChangedCase {
        peer,
        path: None,
        rtt_ms: None,
        fallback_reason: None,
    };
    let cleared_json = serde_json::to_value(&cleared).expect("cleared event json");
    assert_eq!(cleared_json["kind"], "path");
    assert!(cleared_json["path"].is_null());
    assert!(cleared_json["rtt_ms"].is_null());
    assert!(cleared_json.get("fallback_reason").is_none());
}
