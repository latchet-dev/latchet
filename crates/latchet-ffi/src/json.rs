//! JSON shapes the ABI returns.
//!
//! The control plane and the SDK already speak JSON, so the ABI hands the same
//! shapes back instead of inventing structs each language would have to decode
//! differently. The field names are documented in the header.

use latchet::{
    ConnectionState, Node, NodeEvent, NodeStats, PeerInfo, PeerService, PeerStatus, RouteInfo,
    Status,
};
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
struct PeerServiceJson {
    proto: &'static str,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    available: Option<bool>,
}

impl PeerServiceJson {
    fn of(service: &PeerService) -> Self {
        Self {
            proto: service.proto.as_str(),
            port: service.port,
            available: service.available,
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
    services: Vec<PeerServiceJson>,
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
            services: peer.services.iter().map(PeerServiceJson::of).collect(),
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

#[derive(Serialize)]
struct RouteJson<'a> {
    name: &'a str,
    via: String,
    targets: &'a [String],
    ports: &'a [String],
    standby: Vec<String>,
}

impl<'a> RouteJson<'a> {
    fn of(route: &'a RouteInfo) -> Self {
        Self {
            name: route.name.as_str(),
            via: route.via.to_hex(),
            targets: &route.targets,
            ports: &route.ports,
            standby: route.standby.iter().map(|id| id.to_hex()).collect(),
        }
    }
}

/// Serializes a slice of routes as a JSON array.
pub(crate) fn routes_list_text(routes: &[RouteInfo]) -> String {
    let payload: Vec<RouteJson<'_>> = routes.iter().map(RouteJson::of).collect();
    serde_json::to_string(&payload).unwrap_or_else(|_| "[]".to_owned())
}

/// The routes this node may use, as a JSON array.
pub(crate) fn routes_text(node: &Node) -> String {
    let routes = node.routes();
    routes_list_text(&routes)
}

fn state_name(state: &ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connecting => "connecting",
        ConnectionState::Registered => "registered",
        ConnectionState::Reconnecting { .. } => "reconnecting",
        ConnectionState::Paused => "paused",
        ConnectionState::Failed(_) => "failed",
        ConnectionState::Stopped => "stopped",
        _ => "unknown",
    }
}

fn serialize_path_changed<S: Serializer>(
    serializer: S,
    peer: &latchet::NodeId,
    path: Option<&latchet::PathKind>,
    rtt_ms: Option<u32>,
    fallback_reason: Option<latchet::FallbackReason>,
) -> Result<S::Ok, S::Error> {
    let field_count = 4 + usize::from(fallback_reason.is_some());
    let mut s = serializer.serialize_struct("EventJson", field_count)?;
    s.serialize_field("kind", "path")?;
    s.serialize_field("peer", &peer.to_hex())?;
    let path_str = path.map(ToString::to_string);
    s.serialize_field("path", &path_str)?;
    s.serialize_field("rtt_ms", &rtt_ms)?;
    if let Some(reason) = fallback_reason {
        s.serialize_field("fallback_reason", reason.as_str())?;
    }
    s.end()
}

struct EventJson<'a>(&'a NodeEvent);

impl<'a> Serialize for EventJson<'a> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            NodeEvent::NetmapApplied { version, .. } => {
                let mut s = serializer.serialize_struct("EventJson", 2)?;
                s.serialize_field("kind", "netmap")?;
                s.serialize_field("version", version)?;
                s.end()
            }
            NodeEvent::NetmapRejected(error) => {
                let mut s = serializer.serialize_struct("EventJson", 4)?;
                s.serialize_field("kind", "netmap_rejected")?;
                s.serialize_field("code", error.code.as_str())?;
                s.serialize_field("message", &error.message)?;
                s.serialize_field("hint", &error.hint)?;
                s.end()
            }
            NodeEvent::Control(state) => {
                let mut s = serializer.serialize_struct("EventJson", 5)?;
                s.serialize_field("kind", "control")?;
                s.serialize_field("state", state_name(state))?;
                if let ConnectionState::Reconnecting {
                    attempt,
                    delay_ms,
                    code,
                    ..
                } = state
                {
                    s.serialize_field("attempt", attempt)?;
                    s.serialize_field("delay_ms", delay_ms)?;
                    s.serialize_field("code", &code.map(|c| c.as_str()))?;
                }
                if let ConnectionState::Failed(error) = state {
                    s.serialize_field("code", error.code.as_str())?;
                    s.serialize_field("message", &error.message)?;
                }
                s.end()
            }
            NodeEvent::PathChanged {
                peer,
                path,
                rtt_ms,
                fallback_reason,
                ..
            } => serialize_path_changed(serializer, peer, path.as_ref(), *rtt_ms, *fallback_reason),
            NodeEvent::Connection(event) => {
                let mut s = serializer.serialize_struct("EventJson", 6)?;
                s.serialize_field("kind", "connection")?;
                s.serialize_field("peer", &event.peer.to_hex())?;
                s.serialize_field("proto", event.proto.as_str())?;
                s.serialize_field("port", &event.port)?;
                s.serialize_field("result", event.result.as_str())?;
                s.serialize_field("ts", &event.ts)?;
                s.end()
            }
            NodeEvent::UdpDrop {
                reason,
                peer,
                port,
                ts,
                ..
            } => {
                let mut s = serializer.serialize_struct("EventJson", 5)?;
                s.serialize_field("kind", "udp_drop")?;
                s.serialize_field("reason", reason.as_str())?;
                let peer_hex = peer.map(|id| id.to_hex());
                s.serialize_field("peer", &peer_hex)?;
                s.serialize_field("port", port)?;
                s.serialize_field("ts", ts)?;
                s.end()
            }
            NodeEvent::Ingress(ingress) => {
                let mut s = serializer.serialize_struct("EventJson", 7)?;
                s.serialize_field("kind", "ingress")?;
                s.serialize_field("ingress", &ingress.ingress)?;
                let source = ingress.source.to_string();
                s.serialize_field("source", &source)?;
                s.serialize_field("target", &ingress.target.to_hex())?;
                s.serialize_field("port", &ingress.port)?;
                s.serialize_field("result", ingress.result.as_str())?;
                s.serialize_field("ts", &ingress.ts)?;
                s.end()
            }
            NodeEvent::ShutdownIncomplete {
                undelivered_bytes,
                streams,
                ..
            } => {
                let mut s = serializer.serialize_struct("EventJson", 3)?;
                s.serialize_field("kind", "shutdown_incomplete")?;
                s.serialize_field("undelivered_bytes", undelivered_bytes)?;
                s.serialize_field("streams", streams)?;
                s.end()
            }
            NodeEvent::Lagged { missed, .. } => {
                let mut s = serializer.serialize_struct("EventJson", 2)?;
                s.serialize_field("kind", "lagged")?;
                s.serialize_field("missed", missed)?;
                s.end()
            }
            _ => {
                let mut s = serializer.serialize_struct("EventJson", 1)?;
                s.serialize_field("kind", "unknown")?;
                s.end()
            }
        }
    }
}

/// One node event encoded as a `kind`-tagged JSON object.
pub(crate) fn event_text(event: &NodeEvent) -> String {
    serde_json::to_string(&EventJson(event)).unwrap_or_else(|_| "{\"kind\":\"unknown\"}".to_owned())
}

#[cfg(test)]
mod tests {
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
            services: Vec::new(),
        };
        let direct_json = serde_json::to_value(&direct).expect("direct json");
        assert_eq!(direct_json["path"], "direct");
        assert!(direct_json.get("fallback_reason").is_none());
        assert_eq!(direct_json["services"], serde_json::json!([]));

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
    fn peer_status_json_serializes_services_and_omits_absent_available() {
        let tags = Vec::new();
        let peer = PeerStatusJson {
            key: String::from("07").repeat(32),
            name: "build-box",
            tags: &tags,
            ip6: String::from("fd7a:115c:a1e0::2"),
            shared: false,
            online: true,
            paused: false,
            path: Some(String::from("direct")),
            rtt_ms: Some(18),
            fallback_reason: None,
            kx: None,
            services: vec![
                PeerServiceJson {
                    proto: "tcp",
                    port: 22,
                    available: Some(true),
                },
                PeerServiceJson {
                    proto: "tcp",
                    port: 443,
                    available: Some(false),
                },
                PeerServiceJson {
                    proto: "tcp",
                    port: 8080,
                    available: None,
                },
                PeerServiceJson {
                    proto: "udp",
                    port: 5353,
                    available: None,
                },
            ],
        };
        let json = serde_json::to_value(&peer).expect("peer services json");
        let services = json["services"].as_array().expect("services array");
        assert_eq!(services.len(), 4);
        assert_eq!(
            services[0],
            serde_json::json!({"proto": "tcp", "port": 22, "available": true})
        );
        assert_eq!(
            services[1],
            serde_json::json!({"proto": "tcp", "port": 443, "available": false})
        );
        assert_eq!(
            services[2],
            serde_json::json!({"proto": "tcp", "port": 8080})
        );
        assert!(services[2].get("available").is_none());
        assert_eq!(
            services[3],
            serde_json::json!({"proto": "udp", "port": 5353})
        );
        assert!(services[3].get("available").is_none());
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
}
