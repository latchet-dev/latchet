//! One line of text for whatever a parser made of its input.
//!
//! The Go implementation prints the same lines, so a shared input that both
//! sides describe alike was understood alike.

use latchet_proto::control::{PushEvent, RegisterResult, Response, ServerMessage};
use latchet_proto::discovery::{DiscoveryDocument, ShortJoinKey};
use latchet_proto::identity::{ControlEndpoint, JoinToken};
use latchet_proto::netmap::{EndpointKind, Netmap, NetmapDelta};
use latchet_proto::path::{Callme, Ping, Pong};
use latchet_proto::relay::{RelayMessage, TcpFrameDecoder};
use latchet_proto::routes::ViaTarget;
use latchet_proto::session::{StreamHeader, UdpAssocReply, UdpDatagram};
use latchet_proto::{json, varint};
use serde_json::{json, Value};

/// The short key every discovery document input is checked against. Its
/// fingerprint belongs to the Ed25519 key made from the seed `[7; 32]`.
pub const SHORT_KEY: &str =
    "latchet1_aebagbafaydqqcikbmga2dqpca.72asyextvngonlc5w2nmguxzay.join.example.com";

/// What `parser` made of `data`, or `None` when it refused the input.
pub fn describe(parser: &str, data: &[u8]) -> Option<String> {
    let text = || std::str::from_utf8(data).ok();
    let line = match parser {
        "json" => compact(json::from_slice::<Value>(data).ok()?),
        "join_token" => token(&JoinToken::parse(text()?).ok()?),
        "short_key" => {
            let key = ShortJoinKey::parse(text()?).ok()?;
            format!(
                "{} {} {}",
                key.join_secret().as_str(),
                hex::encode(key.fingerprint()),
                key.domain().as_str()
            )
        }
        "discovery" => {
            let key = ShortJoinKey::parse(SHORT_KEY).expect("the fixed key parses");
            token(&DiscoveryDocument::verify(data, &key).ok()?.join_token(&key))
        }
        "endpoint" => ControlEndpoint::parse(text()?).ok()?.to_string(),
        "via_target" => ViaTarget::parse_text(text()?).ok()?.as_text(),
        "netmap" => netmap(Netmap::decode(data).ok()?),
        "delta" => compact(serde_json::to_value(NetmapDelta::decode(data).ok()?).ok()?),
        "message" => message(ServerMessage::decode(data).ok()?),
        "registration" => {
            json::validate(data).ok()?;
            let result: RegisterResult = serde_json::from_slice(data).ok()?;
            let endpoints: Vec<String> = result
                .control_endpoint_list()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect();
            compact(json!({
                "name": result.name, "tags": result.tags, "network": result.network,
                "expires_at": result.expires_at, "endpoints": endpoints,
                "notice": result.display_notice().map(hex::encode),
            }))
        }
        "relay" => relay(RelayMessage::decode(data).ok()?)?,
        "relay_tcp" => {
            let mut decoder = TcpFrameDecoder::new();
            let mut out = Vec::new();
            decoder.push(data).ok()?;
            while let Some(message) = decoder.next_message().ok()? {
                out.push(hex::encode(message));
            }
            out.join(" ")
        }
        "ping" => {
            let m = Ping::decode(data).ok()?;
            format!(
                "{} {} {} {} {} {}",
                hex::encode(m.tx_id),
                m.from,
                m.to,
                m.ts,
                m.target_addr,
                hex::encode(m.sig)
            )
        }
        "pong" => {
            let m = Pong::decode(data).ok()?;
            format!(
                "{} {} {} {} {}",
                hex::encode(m.tx_id),
                m.from,
                m.to,
                m.observed_addr,
                hex::encode(m.sig)
            )
        }
        "callme" => {
            let m = Callme::decode(data).ok()?;
            let mut out = format!("{} {} {}", m.from, m.to, m.ts);
            for candidate in &m.candidates {
                let kind = match candidate.kind {
                    EndpointKind::Host => "host",
                    EndpointKind::Reflexive => "reflexive",
                    EndpointKind::Manual => "manual",
                };
                out.push_str(&format!(" {kind}={}", candidate.addr));
            }
            format!("{out} {}", hex::encode(m.sig))
        }
        "stream_header" => {
            let (header, used) = StreamHeader::decode(data).ok()?;
            format!("{used} {}", hex::encode(header.encode()))
        }
        "flow_reply" => match UdpAssocReply::decode(data).ok()? {
            UdpAssocReply::Accepted { flow_id } => format!("flow {flow_id}"),
            UdpAssocReply::Refused { status } => format!("status {}", status.as_byte()),
        },
        "udp_datagram" => {
            let d = UdpDatagram::decode(data).ok()?;
            let fragment = d
                .fragment()
                .map(|f| format!(" {}/{}/{}", f.packet, f.offset, f.total))
                .unwrap_or_default();
            format!(
                "{} {}{fragment} {}",
                d.flow_id(),
                d.to_initiator(),
                hex::encode(d.payload())
            )
        }
        "varint" => {
            let (value, used) = varint::decode(data).ok()?;
            format!("{value} {used}")
        }
        other => panic!("unknown parser {other}"),
    };
    Some(line)
}

fn token(token: &JoinToken) -> String {
    let endpoints: Vec<String> = token.endpoints().iter().map(ToString::to_string).collect();
    format!(
        "{} {} {} {}",
        endpoints.join(","),
        token.server_key(),
        token.secret().as_str(),
        token.lock().is_some()
    )
}

fn message(message: ServerMessage) -> String {
    match message {
        ServerMessage::Response(Response::Ok { id, result }) => {
            format!("{id} ok {}", compact(result))
        }
        ServerMessage::Response(Response::Err { id, error }) => {
            format!(
                "{id} error {} {}",
                error.code.as_str(),
                hex::encode(error.message)
            )
        }
        ServerMessage::Event(PushEvent::Netmap(map)) => format!("netmap {}", netmap(*map)),
        ServerMessage::Event(PushEvent::Delta(delta)) => format!(
            "netmap_delta {}",
            compact(serde_json::to_value(delta).expect("a delta serializes"))
        ),
        ServerMessage::Event(PushEvent::Part(part)) => format!(
            "netmap_part {} {}/{} {}",
            part.version, part.index, part.count, part.data
        ),
        ServerMessage::Event(PushEvent::MapError { error }) => format!(
            "map_error {} {}",
            error.code.as_str(),
            hex::encode(error.message)
        ),
        ServerMessage::Event(_) => "other".to_owned(),
    }
}

fn netmap(mut map: Netmap) -> String {
    if let Some(next) = &mut map.server_key_next {
        next.sig.make_ascii_lowercase();
    }
    compact(serde_json::to_value(map).expect("a map serializes"))
}

/// Only what a relay sends to a node. Requests are refused on the Go side,
/// which never plays the relay.
fn relay(message: RelayMessage) -> Option<String> {
    Some(match message {
        RelayMessage::Challenge(m) => format!(
            "challenge {} {} {}",
            hex::encode(m.nonce),
            hex::encode(m.cookie),
            m.observed_addr
        ),
        RelayMessage::AuthOk(m) => format!(
            "auth_ok {} {} {} {}",
            hex::encode(m.nonce),
            m.keepalive_secs,
            m.observed_addr,
            hex::encode(m.signature)
        ),
        RelayMessage::AuthErr(m) => {
            format!("auth_err {} {}", hex::encode(m.nonce), m.code.as_byte())
        }
        RelayMessage::Recv(m) => format!("recv {} {}", m.src, hex::encode(m.payload)),
        RelayMessage::PeerGone(m) => format!("peer_gone {} {}", hex::encode(m.nonce), m.dst),
        RelayMessage::KeepaliveAck(m) => {
            format!("keepalive_ack {} {}", hex::encode(m.nonce), m.observed_addr)
        }
        _ => return None,
    })
}

/// Sorted JSON without the members that say nothing: null, false and empty
/// lists mean the same as an absent member everywhere in the protocol.
fn compact(value: Value) -> String {
    // Escaping rules differ between encoders, the bytes do not.
    fn plain(text: String) -> String {
        if text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            text
        } else {
            format!("hex:{}", hex::encode(text))
        }
    }
    fn strip(value: Value) -> Value {
        match value {
            Value::Object(members) => {
                let mut sorted: Vec<_> = members
                    .into_iter()
                    .map(|(name, value)| (plain(name), strip(value)))
                    .filter(|(_, value)| {
                        !(value.is_null()
                            || value == &Value::Bool(false)
                            || value.as_array().is_some_and(Vec::is_empty))
                    })
                    .collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(items) => Value::Array(items.into_iter().map(strip).collect()),
            Value::String(text) => Value::String(plain(text)),
            other => other,
        }
    }
    strip(value).to_string()
}
