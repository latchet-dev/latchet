//! JSON shapes the ABI returns.
//!
//! The control plane and the SDK already speak JSON, so the ABI hands the same
//! shapes back instead of inventing structs each language would have to decode
//! differently. The field names are documented in the header.

use latchet::{ConnectionState, Node, NodeStats, PeerInfo, PeerStatus, Status};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

#[derive(Serialize)]
struct PeerJson<'a> {
    key: String,
    name: &'a str,
    tags: &'a [String],
    ip6: String,
    shared: bool,
}

impl<'a> PeerJson<'a> {
    fn of(peer: &'a PeerInfo) -> Self {
        Self {
            key: peer.key.to_hex(),
            name: peer.name.as_str(),
            tags: &peer.tags,
            ip6: peer.ip6.to_string(),
            shared: peer.shared,
        }
    }
}

#[derive(Serialize)]
struct PeerStatusJson<'a> {
    key: String,
    name: &'a str,
    tags: &'a [String],
    ip6: String,
    shared: bool,
    online: bool,
    paused: bool,
    path: Option<String>,
    rtt_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kx: Option<&'a str>,
}

impl<'a> PeerStatusJson<'a> {
    fn of(peer: &'a PeerStatus) -> Self {
        Self {
            key: peer.peer.key.to_hex(),
            name: peer.peer.name.as_str(),
            tags: &peer.peer.tags,
            ip6: peer.peer.ip6.to_string(),
            shared: peer.peer.shared,
            online: peer.online,
            paused: peer.paused,
            path: peer.path.as_ref().map(|path| path.kind.to_string()),
            rtt_ms: peer.path.as_ref().and_then(|path| path.rtt_ms),
            fallback_reason: peer
                .path
                .as_ref()
                .and_then(|path| path.fallback_reason.map(|reason| reason.as_str())),
            kx: peer.kx.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct NetworkJson<'a> {
    id: &'a str,
    suffix: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Serialize)]
struct StatsJson {
    udp_reassembly_timeout: u64,
    udp_reassembly_limit: u64,
    udp_invalid_fragment: u64,
    udp_send_dropped: u64,
    udp_receive_dropped: u64,
}

impl StatsJson {
    fn of(stats: NodeStats) -> Self {
        Self {
            udp_reassembly_timeout: stats.udp_reassembly_timeout,
            udp_reassembly_limit: stats.udp_reassembly_limit,
            udp_invalid_fragment: stats.udp_invalid_fragment,
            udp_send_dropped: stats.udp_send_dropped,
            udp_receive_dropped: stats.udp_receive_dropped,
        }
    }
}

struct StatusJson<'a> {
    status: &'a Status,
    node_id_hex: String,
    ip6_str: Option<String>,
    peers: Vec<PeerStatusJson<'a>>,
    stats: StatsJson,
}

impl<'a> Serialize for StatusJson<'a> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Hand-serialize the state union fields directly instead of using
        // `#[serde(flatten)]`, avoiding serde's buffered `Content` machinery.
        let mut s = serializer.serialize_struct("StatusJson", 9)?;
        match &self.status.state {
            ConnectionState::Connecting => s.serialize_field("state", "connecting")?,
            ConnectionState::Registered => s.serialize_field("state", "registered")?,
            ConnectionState::Reconnecting {
                attempt,
                delay_ms,
                code,
                ..
            } => {
                s.serialize_field("state", "reconnecting")?;
                s.serialize_field("attempt", attempt)?;
                s.serialize_field("delay_ms", delay_ms)?;
                s.serialize_field("code", &code.map(|code| code.as_str()))?;
            }
            ConnectionState::Paused => s.serialize_field("state", "paused")?,
            ConnectionState::Failed(error) => {
                s.serialize_field("state", "failed")?;
                s.serialize_field("error", &crate::error::error_json(error))?;
            }
            ConnectionState::Stopped => s.serialize_field("state", "stopped")?,
            _ => s.serialize_field("state", "unknown")?,
        }
        s.serialize_field("node_id", &self.node_id_hex)?;
        s.serialize_field("name", &self.status.name.as_deref())?;
        if let Some(requested) = &self.status.renamed_from {
            s.serialize_field("renamed_from", requested)?;
        }
        s.serialize_field("ip6", &self.ip6_str)?;
        let network = self.status.network.as_ref().map(|network| NetworkJson {
            id: &network.id,
            suffix: &network.suffix,
            name: network.name.as_deref(),
        });
        s.serialize_field("network", &network)?;
        s.serialize_field("map_version", &self.status.map_version)?;
        if let Some(group) = &self.status.control_kx {
            s.serialize_field("control_kx", group)?;
        }
        s.serialize_field("peers", &self.peers)?;
        s.serialize_field("stats", &self.stats)?;
        s.end()
    }
}

/// One peer on its own, for an accepted connection.
pub(crate) fn peer_text(peer: &PeerInfo) -> String {
    serde_json::to_string(&PeerJson::of(peer)).unwrap_or_else(|_| "{}".to_owned())
}

/// The node snapshot: state, identity and every visible peer.
pub(crate) fn status_text(node: &Node) -> String {
    let status = node.status();
    let payload = StatusJson {
        node_id_hex: status.node_id.to_hex(),
        ip6_str: status.ip6.map(|ip| ip.to_string()),
        peers: status.peers.iter().map(PeerStatusJson::of).collect(),
        stats: StatsJson::of(node.stats()),
        status: &status,
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet::FallbackReason;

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
}
