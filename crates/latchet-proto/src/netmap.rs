//! The network map: the only thing a node knows about the rest of the network.
//!
//! The map is produced by the server and delivered as a control event. Decoding
//! is strict in both directions: the specification fixes the member set, the
//! ordering of every list and the size of every collection, and a map that fails
//! any check must not be applied.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;
use std::sync::Arc;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::b64;
use crate::identity::{NetworkId, NodeId, NodeName, Tag};
use crate::ip::{EndpointAddr, Ipv4Cidr};
use crate::json::{self, JsonError};
use crate::limits::{
    MAX_ENDPOINTS_PER_PEER, MAX_INGRESS_CIDRS, MAX_INGRESS_ENDPOINTS, MAX_MULTIHOP_OFFERS,
    MAX_MULTIHOP_SHARE, MAX_NETMAP_DELTA_ENTRIES, MAX_NETMAP_PARTS, MAX_NETMAP_PART_PAYLOAD,
    MAX_NETMAP_PEERS, MAX_NETMAP_REASSEMBLY, MAX_NETMAP_RELAYS, MAX_SERVICES_PER_NODE,
    MAX_SHARED_NETWORKS, MAX_TAGS_PER_NODE, MAX_TICKET_PAYLOAD,
};
use crate::names::{node_ip6, parse_suffix, validate_names, NameEntry, NameError};
use crate::policy::{AllowList, PortSpec, Proto};
use crate::relay::{relay_wire_id, RelayWireId};
use crate::routes::{validate_route_list, RouteError, RouteIn, RouteOut};

/// Largest length of a relay id, in bytes.
pub const MAX_RELAY_ID_LEN: usize = 63;
/// Largest length of a relay region label, in bytes.
pub const MAX_RELAY_REGION_LEN: usize = 32;
/// Largest length of a public ingress name, in bytes.
pub const MAX_INGRESS_NAME_LEN: usize = 63;
/// Largest number of relay addresses of one transport.
pub const MAX_RELAY_ADDRS_PER_TRANSPORT: usize = 2;
/// Largest version number that JSON can carry exactly.
pub const MAX_NETMAP_VERSION: u64 = (1 << 53) - 1;
/// Largest length of the network suffix, in bytes.
pub const MAX_NETWORK_SUFFIX_LEN: usize = 253;
/// Largest number of offers one node may announce.
pub const MAX_OFFERS: usize = 8;

/// A role a node says it is willing to play.
///
/// An offer is the node's own consent, announced to the server and carried to
/// its peers. It never grants anything: a policy route still has to name the
/// node and be approved, so neither side opens a path alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Offer {
    /// Forward routed requests to external targets.
    Router,
}

impl Offer {
    /// Parses an offer name; a name outside the defined set is rejected.
    pub fn parse(text: &str) -> Result<Self, NetmapError> {
        match text {
            "router" => Ok(Offer::Router),
            _ => Err(NetmapError::InvalidOffer),
        }
    }

    /// The wire name.
    pub fn name(&self) -> &str {
        match self {
            Offer::Router => "router",
        }
    }
}

impl Serialize for Offer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Offer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Offer::parse(&text).map_err(de::Error::custom)
    }
}

/// A canonical offer list: sorted by name, unique and bounded.
///
/// An absent list means the empty list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Offers(Vec<Offer>);

impl Offers {
    /// Builds a canonical list: sorted and without duplicates.
    pub fn from_names(names: impl IntoIterator<Item = Offer>) -> Self {
        let mut names: Vec<Offer> = names.into_iter().collect();
        names.sort_unstable_by(|left, right| left.name().cmp(right.name()));
        names.dedup();
        Self(names)
    }

    /// The list a node announces when it does, or does not, offer to route.
    pub fn with_router(router: bool) -> Self {
        Self::from_names(router.then_some(Offer::Router))
    }

    /// True when the node offers nothing.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True when the node offers to forward routed requests.
    pub fn router(&self) -> bool {
        self.0.contains(&Offer::Router)
    }

    /// The offers, in canonical order.
    pub fn as_slice(&self) -> &[Offer] {
        &self.0
    }

    /// True when the list is within the size bound and sorted without duplicates.
    pub fn is_canonical(&self) -> bool {
        self.0.len() <= MAX_OFFERS
            && self
                .0
                .windows(2)
                .all(|pair| pair[0].name() < pair[1].name())
    }
}

impl Serialize for Offers {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.0)
    }
}

impl<'de> Deserialize<'de> for Offers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let list = Self(Vec::<Offer>::deserialize(deserializer)?);
        if !list.is_canonical() {
            return Err(de::Error::custom(
                "offer lists must be sorted, unique and within the size limit",
            ));
        }
        Ok(list)
    }
}

/// A relay identifier: lowercase letters, digits and hyphens.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayId(String);

impl RelayId {
    /// Validates the documented grammar.
    pub fn parse(text: &str) -> Result<Self, NetmapError> {
        if text.is_empty() || text.len() > MAX_RELAY_ID_LEN {
            return Err(NetmapError::InvalidRelayId);
        }
        let mut bytes = text.bytes();
        let first = bytes.next().ok_or(NetmapError::InvalidRelayId)?;
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(NetmapError::InvalidRelayId);
        }
        if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(NetmapError::InvalidRelayId);
        }
        Ok(Self(text.to_owned()))
    }

    /// The text form.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RelayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RelayId {
    type Err = NetmapError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        RelayId::parse(s)
    }
}

impl Serialize for RelayId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RelayId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RelayIdVisitor;

        impl Visitor<'_> for RelayIdVisitor {
            type Value = RelayId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a relay id")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RelayId, E> {
                RelayId::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(RelayIdVisitor)
    }
}

/// The network itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Random 16-byte network identifier in its 22 character text form.
    pub id: NetworkId,
    /// Domain suffix for managed host names.
    pub suffix: String,
}

impl Network {
    /// Reads a network object and ignores members this release does not know.
    ///
    /// The netmap keeps the strict form. A register result and a saved state
    /// file use this one, so a server can add a member to the register result
    /// and a state file written by release 0.1.1 (which also kept the address
    /// range) still loads.
    pub fn read_lenient<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Known {
            id: NetworkId,
            suffix: String,
        }
        let known = Known::deserialize(deserializer)?;
        Ok(Self {
            id: known.id,
            suffix: known.suffix,
        })
    }
}

/// This node's own entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfNode {
    /// This node's NodeId.
    pub key: NodeId,
    /// Assigned name.
    pub name: NodeName,
    /// The IPv6 overlay address derived from the network id and this node's
    /// key.
    pub ip6: Ipv6Addr,
    /// Tags granted at registration, sorted and unique.
    pub tags: Vec<Tag>,
    /// UNIX seconds when this node expires, or null.
    pub expires_at: Option<u64>,
    /// Routes this node may use to reach off-network targets; absent when no
    /// route applies to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_out: Option<Vec<RouteOut>>,
    /// Routes this node serves as a router, with the sources they accept.
    ///
    /// Present under the same rule as [`SelfNode::routes_out`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_in: Option<Vec<RouteIn>>,
}

/// Why one node can reach another: the two compiled directions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// Peer NodeId.
    pub key: NodeId,
    /// Peer name.
    pub name: NodeName,
    /// The peer's IPv6 overlay address, derived from the network id and its
    /// key.
    pub ip6: Ipv6Addr,
    /// Peer tags, for display only.
    pub tags: Vec<Tag>,
    /// Whether the peer currently holds a control connection.
    pub online: bool,
    /// Reachability candidates, sorted by (kind, address).
    pub endpoints: Vec<Endpoint>,
    /// Relay the peer chose, or null.
    pub home_relay: Option<RelayId>,
    /// Ports the peer published, sorted by (protocol, port).
    pub services: Vec<Service>,
    /// Ports this peer may reach on this node.
    pub allow_in: AllowList,
    /// Ports this node may reach on this peer.
    pub allow_out: AllowList,
    /// The network lock proof of this peer: its grant with the network-key
    /// signature and its member declaration with the grant-key signature.
    ///
    /// Present only for peers that joined a locked network. A node verifies the
    /// chain itself and ignores the peer when verification fails; the map
    /// member is the transport for the proof, never a statement of validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<PeerLock>,
    /// Roles the peer has said it is willing to play.
    ///
    /// Only present when non-empty. It is the peer's own statement, not a
    /// grant.
    #[serde(default, skip_serializing_if = "Offers::is_empty")]
    pub offers: Offers,
    /// True when the peer intentionally paused in silent power mode.
    ///
    /// Present only when true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// True when the peer is registered in another network and reaches this
    /// node only because this node is shared into that network.
    ///
    /// Present only when true, and only on a connection that called
    /// `accept_shared_peers`: a release without this member rejects the map.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
}

impl Peer {
    /// Checks the IPv6 overlay address against the one the rules derive.
    ///
    /// A delta carries peer entries without the network around them, so the
    /// caller that knows the network id makes this check as well.
    pub fn validate_ip6(&self, network: &NetworkId) -> Result<(), NetmapError> {
        if self.ip6 != node_ip6(network, &self.key) {
            return Err(NetmapError::Ip6);
        }
        Ok(())
    }

    /// Validates one peer entry without the map around it.
    ///
    /// The checks that need the whole map — the name order, the absence of the
    /// receiving node and duplicate keys — stay in [Netmap::validate], the only
    /// caller that can make them. A delta carries peer entries out of map order,
    /// so it validates every entry through this method.
    pub fn validate(&self) -> Result<(), NetmapError> {
        validate_tags(&self.tags)?;
        if self.shared && !(self.tags.is_empty() && self.offers.is_empty()) {
            return Err(NetmapError::SharedPeer);
        }
        if !self.offers.is_canonical() {
            return Err(NetmapError::OffersNotCanonical);
        }
        if self.endpoints.len() > MAX_ENDPOINTS_PER_PEER {
            return Err(NetmapError::TooManyEndpoints);
        }
        let mut previous_endpoint: Option<(u8, EndpointAddr)> = None;
        for endpoint in &self.endpoints {
            let current = (endpoint.kind.rank(), endpoint.addr);
            if previous_endpoint.is_some_and(|previous| previous >= current) {
                return Err(NetmapError::EndpointsNotSorted);
            }
            previous_endpoint = Some(current);
        }
        if self.services.len() > MAX_SERVICES_PER_NODE {
            return Err(NetmapError::TooManyServices);
        }
        let mut previous_service: Option<(Proto, u16)> = None;
        for service in &self.services {
            if service.port == 0 {
                return Err(NetmapError::ServicePort);
            }
            if service.proto == Proto::Udp && service.available.is_some() {
                return Err(NetmapError::ServiceHealthOnUdp);
            }
            let current = (service.proto, service.port);
            if previous_service.is_some_and(|previous| previous >= current) {
                return Err(NetmapError::ServicesNotSorted);
            }
            previous_service = Some(current);
        }
        if let Some(lock) = &self.lock {
            // A proof that cannot decode is rejected with the entry, because a
            // server that emits one is either broken or hostile.
            lock.grant_bytes()?;
            lock.member_bytes()?;
            lock.decode()?;
        }
        Ok(())
    }
}

/// The lock proof of one peer: its grant and member declaration, each with
/// its signature, base64url encoded.
///
/// The strings carry the deterministic encodings from the lock module. Keeping
/// them as opaque text here means the map validation stays independent of the
/// crypto: the lock module decodes and verifies them, and a map that carries a
/// malformed proof is rejected only by the node that verifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerLock {
    /// base64url of the signed grant object.
    pub grant: String,
    /// base64url of the signed member declaration.
    pub member: String,
}

impl PeerLock {
    /// Builds the proof from its parts.
    pub fn new(grant: &[u8], member: &[u8]) -> Self {
        Self {
            grant: b64::encode(grant),
            member: b64::encode(member),
        }
    }

    /// Decodes the signed grant bytes.
    pub fn grant_bytes(&self) -> Result<Vec<u8>, NetmapError> {
        b64::decode(&self.grant, crate::limits::MAX_LOCK_GRANT_BYTES)
            .map_err(|_| NetmapError::LockProof)
    }

    /// Decodes the signed member declaration bytes.
    pub fn member_bytes(&self) -> Result<Vec<u8>, NetmapError> {
        b64::decode(&self.member, crate::limits::MAX_LOCK_MEMBER_BYTES)
            .map_err(|_| NetmapError::LockProof)
    }

    /// Decodes and verifies nothing: this returns the parsed objects with
    /// their signatures, leaving the verification to the caller that owns the
    /// pinned network key.
    pub fn decode(
        &self,
    ) -> Result<
        (
            crate::lock::Grant,
            [u8; crate::lock::SIGNATURE_LEN],
            crate::lock::MemberDeclaration,
            [u8; crate::lock::SIGNATURE_LEN],
        ),
        NetmapError,
    > {
        let grant = crate::lock::Grant::decode_signed(&self.grant_bytes()?)
            .map_err(|_| NetmapError::LockProof)?;
        let member = crate::lock::MemberDeclaration::decode_signed(&self.member_bytes()?)
            .map_err(|_| NetmapError::LockProof)?;
        Ok((grant.0, grant.1, member.0, member.1))
    }
}

/// One candidate address of a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// Address.
    pub addr: EndpointAddr,
    /// How the address was discovered.
    pub kind: EndpointKind,
}

/// How an endpoint address was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointKind {
    /// A local interface address.
    Host,
    /// An address a relay or peer reported for this node.
    Reflexive,
    /// An address the operator configured.
    Manual,
}

impl EndpointKind {
    /// Sort rank: host, then reflexive, then manual.
    pub const fn rank(self) -> u8 {
        match self {
            EndpointKind::Host => 0,
            EndpointKind::Reflexive => 1,
            EndpointKind::Manual => 2,
        }
    }
}

/// A port the peer published to the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Transport protocol.
    pub proto: Proto,
    /// Port number, 1..65535.
    pub port: u16,
    /// Whether the publishing node's probe currently reaches the local service.
    ///
    /// It is absent when no health information exists, for example for a UDP
    /// service, which has no probe. A dial to a service marked unavailable fails
    /// immediately instead of opening a stream that is then reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
}

impl Service {
    /// A service without health information.
    pub fn new(proto: Proto, port: u16) -> Self {
        Self {
            proto,
            port,
            available: None,
        }
    }

    /// A service with the reachability the publishing node reported.
    pub fn with_health(proto: Proto, port: u16, available: bool) -> Self {
        Self {
            proto,
            port,
            available: Some(available),
        }
    }
}

/// A relay in the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    /// Relay identifier.
    pub id: RelayId,
    /// Relay ed25519 public key.
    pub key: NodeId,
    /// UDP addresses, at most two.
    pub udp: Vec<EndpointAddr>,
    /// TCP/TLS addresses, at most two.
    pub tcp: Vec<EndpointAddr>,
    /// Operator label.
    pub region: String,
    /// True when this relay serves the other network of a share, not this one.
    ///
    /// Present only when true. The node connects to it only so that shared
    /// peers can reach it there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
}

/// This node's relay ticket.
///
/// The server signs a tagged input built from the payload; this type carries it and
/// checks their encoding. Verification needs the server key and belongs to the
/// caller that owns crypto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayTicket {
    /// base64url of the payload bytes.
    pub payload: String,
    /// base64url of the 64 byte ed25519 signature.
    pub sig: String,
}

/// The strict JSON object inside a relay ticket payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelayTicketPayload {
    /// The node the ticket was issued to.
    pub node: NodeId,
    /// The network id.
    pub net: NetworkId,
    /// Expiry in UNIX seconds.
    pub exp: u64,
    /// The relay pools that may accept this ticket, or absent for unpooled relays.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Vec<String>>,
    /// Whether the node is allowed to use multihop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mh: Option<bool>,
    /// Constraint profile for multihop, allowed only when mh is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cp: Option<u8>,
    /// The other networks the node is shared into, sorted by their text form.
    ///
    /// A release without this claim rejects the whole ticket, so the control
    /// plane adds it only when every relay in the node's map knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xn: Option<Vec<NetworkId>>,
}

impl RelayTicketPayload {
    /// Builds a ticket for an unpooled relay without multihop claims.
    pub fn new(node: NodeId, net: NetworkId, exp: u64) -> Self {
        Self {
            node,
            net,
            exp,
            aud: None,
            mh: None,
            cp: None,
            xn: None,
        }
    }

    /// Names the other networks the node is shared into, in the only form a
    /// relay accepts.
    pub fn shared_into(mut self, mut networks: Vec<NetworkId>) -> Self {
        networks.retain(|network| *network != self.net);
        networks.sort_by_key(NetworkId::to_text);
        networks.dedup();
        self.xn = (!networks.is_empty()).then_some(networks);
        self
    }

    /// Encodes the ticket payload to strict wire JSON.
    pub fn encode(&self) -> Result<Vec<u8>, NetmapError> {
        let bytes = serde_json::to_vec(self).map_err(|_| NetmapError::TicketPayload)?;
        if bytes.len() > MAX_TICKET_PAYLOAD {
            return Err(NetmapError::TicketPayload);
        }
        Ok(bytes)
    }

    /// Parses a bounded ticket using the strict wire JSON profile.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetmapError> {
        if bytes.len() > MAX_TICKET_PAYLOAD {
            return Err(NetmapError::TicketPayload);
        }
        json::from_slice(bytes).map_err(|_| NetmapError::TicketPayload)
    }
}

/// The strict JSON object inside a peer-relay ticket payload (`peer-relay-ticket/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerRelayTicketPayload {
    /// The client node the ticket was issued to.
    pub node: NodeId,
    /// The network id.
    pub net: NetworkId,
    /// The specific peer-relay node authorized to accept this ticket.
    pub relay: NodeId,
    /// Expiry in UNIX seconds.
    pub exp: u64,
}

impl PeerRelayTicketPayload {
    /// Builds a peer-relay ticket payload scoped to one client, network, and peer-relay host.
    pub fn new(node: NodeId, net: NetworkId, relay: NodeId, exp: u64) -> Self {
        Self {
            node,
            net,
            relay,
            exp,
        }
    }

    /// Encodes the peer-relay ticket payload to strict wire JSON.
    pub fn encode(&self) -> Result<Vec<u8>, NetmapError> {
        if self.node == self.relay {
            return Err(NetmapError::TicketPayload);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| NetmapError::TicketPayload)?;
        if bytes.len() > MAX_TICKET_PAYLOAD {
            return Err(NetmapError::TicketPayload);
        }
        Ok(bytes)
    }

    /// Parses a bounded peer-relay ticket using the strict wire JSON profile.
    #[inline(never)]
    pub fn decode(bytes: &[u8]) -> Result<Self, NetmapError> {
        if bytes.len() > MAX_TICKET_PAYLOAD {
            return Err(NetmapError::TicketPayload);
        }
        json::validate(bytes).map_err(|_| NetmapError::TicketPayload)?;
        let text = std::str::from_utf8(bytes).map_err(|_| NetmapError::TicketPayload)?;
        let val = json::parse_value_str(text).ok_or(NetmapError::TicketPayload)?;
        let obj = val.as_object().ok_or(NetmapError::TicketPayload)?;
        if obj.len() != 4 {
            return Err(NetmapError::TicketPayload);
        }
        let node = json::map_node_id(obj, "node").ok_or(NetmapError::TicketPayload)?;
        let net = json::map_str(obj, "net")
            .and_then(|s| NetworkId::parse(s).ok())
            .ok_or(NetmapError::TicketPayload)?;
        let relay = json::map_node_id(obj, "relay").ok_or(NetmapError::TicketPayload)?;
        let exp = obj
            .get("exp")
            .and_then(serde_json::Value::as_u64)
            .ok_or(NetmapError::TicketPayload)?;
        if node == relay {
            return Err(NetmapError::TicketPayload);
        }
        Ok(Self {
            node,
            net,
            relay,
            exp,
        })
    }
}

impl<'de> Deserialize<'de> for PeerRelayTicketPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            node: NodeId,
            net: NetworkId,
            relay: NodeId,
            exp: u64,
        }

        let Wire {
            node,
            net,
            relay,
            exp,
        } = Wire::deserialize(deserializer)?;
        if node == relay {
            return Err(serde::de::Error::custom(
                "peer-relay ticket node must not equal relay",
            ));
        }
        Ok(Self {
            node,
            net,
            relay,
            exp,
        })
    }
}

/// True for a relay pool name in a ticket or relay configuration.
pub fn valid_relay_pool_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// True when the `xn` claim of a ticket for `net` is in its only valid form.
fn valid_shared_networks(net: NetworkId, shared: &[NetworkId]) -> bool {
    (1..=MAX_SHARED_NETWORKS).contains(&shared.len())
        && !shared.contains(&net)
        && shared
            .windows(2)
            .all(|pair| pair[0].to_text() < pair[1].to_text())
}

impl<'de> Deserialize<'de> for RelayTicketPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // A missing member is optional, but JSON null is not a claim value.
        fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
            deserializer: D,
        ) -> Result<Option<T>, D::Error> {
            T::deserialize(deserializer).map(Some)
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            node: NodeId,
            net: NetworkId,
            exp: u64,
            #[serde(default, deserialize_with = "present")]
            aud: Option<Vec<String>>,
            #[serde(default, deserialize_with = "present")]
            mh: Option<bool>,
            #[serde(default, deserialize_with = "present")]
            cp: Option<u8>,
            #[serde(default, deserialize_with = "present")]
            xn: Option<Vec<NetworkId>>,
        }

        let Wire {
            node,
            net,
            exp,
            aud,
            mh,
            cp,
            xn,
        } = Wire::deserialize(deserializer)?;
        if aud.as_ref().is_some_and(|pools| {
            !(1..=4).contains(&pools.len()) || !pools.iter().all(|pool| valid_relay_pool_name(pool))
        }) {
            return Err(serde::de::Error::custom("invalid relay ticket audience"));
        }
        if cp.is_some() && mh != Some(true) {
            return Err(serde::de::Error::custom(
                "constraint profile requires multihop",
            ));
        }
        if xn
            .as_ref()
            .is_some_and(|shared| !valid_shared_networks(net, shared))
        {
            return Err(serde::de::Error::custom("invalid relay ticket xn claim"));
        }
        Ok(Self {
            node,
            net,
            exp,
            aud,
            mh,
            cp,
            xn,
        })
    }
}

impl RelayTicket {
    /// Builds a ticket from raw payload bytes and a raw signature.
    pub fn from_raw(payload: &[u8], signature: &[u8; 64]) -> Self {
        Self {
            payload: b64::encode(payload),
            sig: b64::encode(signature),
        }
    }

    /// The decoded JSON bytes, without the signing tag or separator.
    pub fn payload_bytes(&self) -> Result<Vec<u8>, NetmapError> {
        b64::decode(&self.payload, MAX_TICKET_PAYLOAD).map_err(|_| NetmapError::TicketPayload)
    }

    /// The decoded signature.
    pub fn signature(&self) -> Result<[u8; 64], NetmapError> {
        let bytes = b64::decode(&self.sig, 64).map_err(|_| NetmapError::TicketSignature)?;
        if bytes.len() != 64 {
            return Err(NetmapError::TicketSignature);
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    /// Parses the payload bytes as the strict ticket JSON object.
    pub fn decoded_payload(&self) -> Result<RelayTicketPayload, NetmapError> {
        let bytes = self.payload_bytes()?;
        RelayTicketPayload::decode(&bytes)
    }

    /// Parses the payload bytes as a strict peer-relay ticket JSON object.
    pub fn decoded_peer_relay_payload(&self) -> Result<PeerRelayTicketPayload, NetmapError> {
        let bytes = self.payload_bytes()?;
        PeerRelayTicketPayload::decode(&bytes)
    }
}

/// A public ingress endpoint as assigned to a gateway node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressEndpoint {
    /// Ingress name, unique in the network.
    pub name: String,
    /// Address and port the gateway listens on.
    pub listen: PortSpec,
    /// Node the traffic is forwarded to.
    pub target: NodeId,
    /// Port on the target node.
    pub port: PortSpec,
    /// Source networks allowed to connect.
    pub allow_cidrs: Vec<Ipv4Cidr>,
    /// UNIX seconds when the ingress expires, or null.
    pub expires_at: Option<u64>,
}

/// The server key that replaces the current one at a known time.
///
/// The server announces it before the switch, signed by the key nodes already
/// pin, so a node that learns it can follow the switch without a new join key.
/// The signature also covers the switch time, so an announcement cannot be
/// replayed with another time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerKeyNext {
    /// The public key that becomes the server's identity at `at`.
    pub key: NodeId,
    /// UNIX seconds when the server switches to `key`.
    pub at: u64,
    /// Current server key's ed25519 signature, 128 lowercase hex characters.
    pub sig: String,
}

impl ServerKeyNext {
    /// The bytes the current server key signs: prefix, key and switch time.
    ///
    /// The prefix distinguishes this announcement from other signed values.
    pub fn signing_input(
        key: NodeId,
        at: u64,
    ) -> [u8; crate::naming::SERVER_KEY_NEXT_PREFIX.len() + 32 + 8] {
        let prefix = crate::naming::SERVER_KEY_NEXT_PREFIX;
        let mut input = [0u8; crate::naming::SERVER_KEY_NEXT_PREFIX.len() + 32 + 8];
        input[..prefix.len()].copy_from_slice(prefix);
        input[prefix.len()..prefix.len() + 32].copy_from_slice(key.as_bytes());
        input[prefix.len() + 32..].copy_from_slice(&at.to_be_bytes());
        input
    }

    /// The signature as raw bytes, when it is in the documented form.
    pub fn signature_bytes(&self) -> Result<[u8; 64], NetmapError> {
        let bytes = hex::decode(&self.sig).map_err(|_| NetmapError::ServerKeyNext)?;
        let bytes: [u8; 64] = bytes.try_into().map_err(|_| NetmapError::ServerKeyNext)?;
        Ok(bytes)
    }
}

fn deserialize_present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    // Missing keys omit the member; explicit JSON null is rejected so readers do
    // not accept ambiguous nulled arrays.
    T::deserialize(deserializer).map(Some)
}

mod wire_id_hex {
    use std::fmt;

    use serde::{de, Deserializer, Serializer};

    use crate::relay::RelayWireId;

    pub fn serialize<S: Serializer>(value: &RelayWireId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<RelayWireId, D::Error> {
        struct WireIdVisitor;

        impl<'de> de::Visitor<'de> for WireIdVisitor {
            type Value = RelayWireId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("16 lowercase hex characters")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                if text.len() != 16 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(de::Error::custom(
                        "relay wire id must be 16 lowercase hex characters",
                    ));
                }
                let mut out = [0u8; 8];
                hex::decode_to_slice(text, &mut out).map_err(de::Error::custom)?;
                Ok(out)
            }
        }

        deserializer.deserialize_str(WireIdVisitor)
    }
}

/// One directed relay offer advertised to multihop-eligible networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultihopOffer {
    /// Entry relay 8-byte key prefix (16 lowercase hex chars on the wire).
    #[serde(with = "wire_id_hex")]
    pub entry: RelayWireId,
    /// Exit relay 8-byte key prefix (16 lowercase hex chars on the wire).
    #[serde(with = "wire_id_hex")]
    pub exit: RelayWireId,
    /// Predicted entry-to-exit latency in milliseconds.
    pub predicted_ms: u16,
    /// Eligible network fraction in thousandths (`0..=1000`).
    pub share: u16,
}

/// The whole map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Netmap {
    /// Monotonic map version, 1..2^53-1.
    pub version: u64,
    /// The network.
    pub network: Arc<Network>,
    /// This node.
    #[serde(rename = "self")]
    pub self_node: Arc<SelfNode>,
    /// Visible peers, sorted by name.
    pub peers: Vec<Arc<Peer>>,
    /// Relays, sorted by id.
    pub relays: Arc<Vec<Relay>>,
    /// This node's relay ticket.
    pub relay_ticket: Arc<RelayTicket>,
    /// Public ingress assigned to this node, empty unless it is a gateway.
    pub endpoints: Arc<Vec<IngressEndpoint>>,
    /// UNIX seconds when the server produced the map.
    pub server_time: u64,
    /// The next server key, announced before the switch.
    ///
    /// Present only while a rotation is declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key_next: Option<ServerKeyNext>,
    /// The signed policy of a locked network, present only in a locked
    /// network.
    ///
    /// The node verifies the signature with its pinned network key before it
    /// uses anything inside, and rejects a version below the highest one it
    /// has already accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_policy: Option<Arc<str>>,
    /// The custom names this receiver can see, sorted by name; present only
    /// when it has any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Arc<Vec<NameEntry>>>,
    /// Eligible directed multihop offers sorted by `(entry, exit)`; present
    /// only when the network is entitled.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub multihop_offers: Option<Arc<Vec<MultihopOffer>>>,
}

/// Stable peer-relay display identifier: `"pr-"` + first 16 lowercase hex chars of `key`.
pub fn peer_relay_id(key: NodeId) -> RelayId {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 19];
    buf[..3].copy_from_slice(b"pr-");
    for (i, &b) in key.as_bytes()[..8].iter().enumerate() {
        buf[3 + i * 2] = HEX[(b >> 4) as usize];
        buf[4 + i * 2] = HEX[(b & 0x0f) as usize];
    }
    RelayId(std::str::from_utf8(&buf).unwrap_or_default().to_owned())
}

/// How the node chooses to reach a peer.
///
/// `PeerRelay` and `PeerRelayChained` are local display/status types only and
/// never appear in control-plane `netmap` wire payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathKind {
    /// A verified direct UDP path.
    Direct,
    /// Relayed UDP through the named platform relay.
    Relay(RelayId),
    /// Relayed over TCP/TLS through the named platform relay.
    RelayTcp(RelayId),
    /// Relayed directly over UDP through the named peer relay (`pr-<16 hex>`).
    PeerRelay(RelayId),
    /// Relayed through the named peer relay chained over a platform relay.
    PeerRelayChained(RelayId),
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathKind::Direct => f.write_str("direct"),
            PathKind::Relay(id) => write!(f, "relay:{id}"),
            PathKind::RelayTcp(id) => write!(f, "relay-tcp:{id}"),
            PathKind::PeerRelay(id) => write!(f, "peer-relay:{id}"),
            PathKind::PeerRelayChained(id) => write!(f, "peer-relay-chained:{id}"),
        }
    }
}

impl FromStr for PathKind {
    type Err = NetmapError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "direct" {
            return Ok(PathKind::Direct);
        }
        if let Some(id) = s.strip_prefix("relay-tcp:") {
            return RelayId::parse(id).map(PathKind::RelayTcp);
        }
        if let Some(id) = s.strip_prefix("relay:") {
            return RelayId::parse(id).map(PathKind::Relay);
        }
        if let Some(id) = s.strip_prefix("peer-relay-chained:") {
            return RelayId::parse(id).map(PathKind::PeerRelayChained);
        }
        if let Some(id) = s.strip_prefix("peer-relay:") {
            return RelayId::parse(id).map(PathKind::PeerRelay);
        }
        Err(NetmapError::InvalidPathKind)
    }
}

/// Why traffic to a peer is using a relay instead of a direct UDP path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FallbackReason {
    /// Outbound UDP is blocked or forced onto TCP (relay is on TCP fallback
    /// or an outbound proxy forces TCP).
    UdpBlocked,
    /// The direct path stalled on QUIC traffic and is in blackhole cooldown.
    DirectBlackhole,
    /// The local host refused outbound direct UDP packets.
    DirectSendError,
    /// Direct UDP hole-punching timed out without verifying a candidate.
    HolePunchTimeout,
    /// The peer has no direct candidate addresses to probe.
    NoDirectCandidates,
    /// Direct path probing is still in its initial phase.
    InitialProbing,
}

impl FallbackReason {
    /// Stable snake_case identifier for JSON, CLI, and FFI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UdpBlocked => "udp_blocked",
            Self::DirectBlackhole => "direct_blackhole",
            Self::DirectSendError => "direct_send_error",
            Self::HolePunchTimeout => "hole_punch_timeout",
            Self::NoDirectCandidates => "no_direct_candidates",
            Self::InitialProbing => "initial_probing",
        }
    }
}

impl fmt::Display for FallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The path to one peer and its measured round trip time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// Chosen path.
    pub kind: PathKind,
    /// Smoothed round trip time in milliseconds, when measured.
    pub rtt_ms: Option<u32>,
    /// Why traffic is using a relay instead of a direct UDP path; `None` when
    /// `kind` is [`PathKind::Direct`].
    pub fallback_reason: Option<FallbackReason>,
}

impl Netmap {
    /// Parses and validates a map received from the control channel.
    ///
    /// The caller must already have bounded the input by the control frame size.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetmapError> {
        if bytes.len() > crate::limits::MAX_CONTROL_FRAME {
            return Err(NetmapError::TooLarge {
                limit: crate::limits::MAX_CONTROL_FRAME,
                actual: bytes.len(),
            });
        }
        let map: Netmap = json::from_slice(bytes).map_err(NetmapError::Json)?;
        map.validate()?;
        Ok(map)
    }

    /// The peers whose names this machine may give to its other programs, in
    /// the hosts file, a resolver or a proxy rule.
    ///
    /// Another network chooses the name of a shared peer, and this node can
    /// open nothing there unless `allow_out` says so. Its name would only take
    /// the place of a real host.
    pub fn named_peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers
            .iter()
            .map(Arc::as_ref)
            .filter(|peer| !peer.shared || !peer.allow_out.is_empty())
    }

    /// Encodes a map. Callers are the server and tests; the result is not
    /// validated here because the server validates before sending.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("netmap values always serialise")
    }

    /// Validates the whole structure against the network map specification.
    pub fn validate(&self) -> Result<(), NetmapError> {
        if self.version == 0 || self.version > MAX_NETMAP_VERSION {
            return Err(NetmapError::VersionOutOfRange);
        }
        if self.network.suffix.is_empty()
            || self.network.suffix.len() > MAX_NETWORK_SUFFIX_LEN
            || parse_suffix(&self.network.suffix).is_err()
        {
            return Err(NetmapError::NetworkSuffix);
        }
        validate_tags(&self.self_node.tags)?;
        if let Some(next) = &self.server_key_next {
            if next.at == 0 || next.signature_bytes().is_err() {
                return Err(NetmapError::ServerKeyNext);
            }
        }
        if let Some(policy) = &self.lock_policy {
            let bytes = b64::decode(policy, crate::limits::MAX_LOCK_POLICY_OBJECT)
                .map_err(|_| NetmapError::LockProof)?;
            if bytes.len() > crate::limits::MAX_LOCK_POLICY_OBJECT {
                return Err(NetmapError::LockPolicyTooLarge);
            }
        }
        // The derived address is what makes the member trustworthy: the server
        // cannot attach an address to a key it does not belong to.
        if self.self_node.ip6 != node_ip6(&self.network.id, &self.self_node.key) {
            return Err(NetmapError::Ip6);
        }
        for peer in &self.peers {
            peer.validate_ip6(&self.network.id)?;
        }
        if let Some(names) = &self.names {
            validate_names(names)?;
        }
        if let Some(offers) = &self.multihop_offers {
            validate_multihop_offers(offers, &self.relays)?;
        }
        // Every route must reference nodes that are visible in this map.
        let peer_keys: Vec<NodeId> = self.peers.iter().map(|peer| peer.key).collect();
        validate_route_list(
            self.self_node.routes_out.as_deref().unwrap_or_default(),
            crate::limits::MAX_ROUTES_PER_NODE,
        )
        .map_err(NetmapError::from)?;
        for route in self.self_node.routes_out.iter().flatten() {
            route.validate_against(&peer_keys)?;
        }
        validate_route_list(
            self.self_node.routes_in.as_deref().unwrap_or_default(),
            crate::limits::MAX_ROUTES_PER_NODE,
        )
        .map_err(NetmapError::from)?;
        for route in self.self_node.routes_in.iter().flatten() {
            route.validate()?;
        }
        if self.peers.len() > MAX_NETMAP_PEERS {
            return Err(NetmapError::TooManyPeers);
        }
        if self.relays.len() > MAX_NETMAP_RELAYS {
            return Err(NetmapError::TooManyRelays);
        }
        if self.endpoints.len() > MAX_INGRESS_ENDPOINTS {
            return Err(NetmapError::TooManyIngress);
        }
        let mut previous_name: Option<&str> = None;
        // A set keeps the duplicate check linear in the peer count: a map of a
        // thousand nodes has a thousand peers, and scanning the growing list
        // once per peer is a million identifier comparisons per map.
        let mut seen_keys: HashSet<NodeId> = HashSet::with_capacity(self.peers.len());
        for peer in &self.peers {
            if let Some(previous) = previous_name {
                if previous.as_bytes() >= peer.name.as_str().as_bytes() {
                    return Err(NetmapError::PeersNotSorted);
                }
            }
            previous_name = Some(peer.name.as_str());
            if peer.key == self.self_node.key {
                return Err(NetmapError::SelfInPeers);
            }
            if !seen_keys.insert(peer.key) {
                return Err(NetmapError::DuplicatePeerKey);
            }
            peer.validate()?;
        }
        for entry in self.names.as_deref().into_iter().flatten() {
            for target in &entry.targets {
                let key = target.node();
                if key != self.self_node.key && !seen_keys.contains(&key) {
                    return Err(NetmapError::NameTargetUnknown);
                }
            }
        }
        self.validate_shared_peers()?;
        let mut previous_id: Option<&RelayId> = None;
        for relay in self.relays.iter() {
            if let Some(previous) = previous_id {
                if previous >= &relay.id {
                    return Err(NetmapError::RelaysNotSorted);
                }
            }
            previous_id = Some(&relay.id);
            if relay.udp.len() > MAX_RELAY_ADDRS_PER_TRANSPORT
                || relay.tcp.len() > MAX_RELAY_ADDRS_PER_TRANSPORT
            {
                return Err(NetmapError::TooManyRelayAddresses);
            }
            if relay.udp.is_empty() && relay.tcp.is_empty() {
                return Err(NetmapError::RelayWithoutAddress);
            }
            if relay.region.is_empty() || relay.region.len() > MAX_RELAY_REGION_LEN {
                return Err(NetmapError::RelayRegion);
            }
            if !relay
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(NetmapError::RelayRegion);
            }
        }
        for peer in &self.peers {
            if let Some(home) = &peer.home_relay {
                if !self.relays.iter().any(|relay| &relay.id == home) {
                    return Err(NetmapError::UnknownHomeRelay);
                }
            }
        }
        let mut ingress_names: Vec<&str> = Vec::with_capacity(self.endpoints.len());
        for endpoint in self.endpoints.iter() {
            if endpoint.name.is_empty() || endpoint.name.len() > MAX_INGRESS_NAME_LEN {
                return Err(NetmapError::IngressName);
            }
            if ingress_names.contains(&endpoint.name.as_str()) {
                return Err(NetmapError::DuplicateIngressName);
            }
            ingress_names.push(&endpoint.name);
            if !matches!(endpoint.listen, PortSpec::Tcp { lo, hi } if lo == hi && lo >= 1) {
                return Err(NetmapError::IngressListen);
            }
            if !matches!(endpoint.port, PortSpec::Tcp { lo, hi } if lo == hi && lo >= 1) {
                return Err(NetmapError::IngressPort);
            }
            if endpoint.allow_cidrs.is_empty() || endpoint.allow_cidrs.len() > MAX_INGRESS_CIDRS {
                return Err(NetmapError::IngressCidrs);
            }
        }
        // The ticket must be well formed even before the signature is checked.
        let payload = self.relay_ticket.decoded_payload()?;
        if payload.net != self.network.id {
            return Err(NetmapError::TicketNetMismatch);
        }
        self.relay_ticket.signature()?;
        Ok(())
    }

    /// Checks that a shared peer has no role beyond opening connections here.
    ///
    /// Routes, custom names and public ingress belong to this node's own
    /// network, and the signed policy of a locked network knows no shares.
    fn validate_shared_peers(&self) -> Result<(), NetmapError> {
        let shared: HashSet<NodeId> = self
            .peers
            .iter()
            .filter(|peer| peer.shared)
            .map(|peer| peer.key)
            .collect();
        if shared.is_empty() {
            return Ok(());
        }
        let routes_out = self.self_node.routes_out.iter().flatten();
        let routes_in = self.self_node.routes_in.iter().flatten();
        let named = routes_out
            .flat_map(|route| std::iter::once(&route.via).chain(&route.standby))
            .chain(routes_in.flat_map(|route| &route.src))
            .chain(self.endpoints.iter().map(|endpoint| &endpoint.target))
            .any(|key| shared.contains(key))
            || self
                .names
                .as_deref()
                .into_iter()
                .flatten()
                .flat_map(|entry| &entry.targets)
                .any(|target| shared.contains(&target.node()));
        if named || self.lock_policy.is_some() {
            return Err(NetmapError::SharedPeer);
        }
        Ok(())
    }

    /// Validates the map against the node that received it.
    ///
    /// Signature verification of the relay ticket needs the pinned server key and
    /// therefore belongs to the caller; this function checks everything that can
    /// be checked without crypto.
    pub fn validate_for(&self, self_id: NodeId) -> Result<(), NetmapError> {
        self.validate()?;
        if self.self_node.key != self_id {
            return Err(NetmapError::SelfKeyMismatch);
        }
        let payload = self.relay_ticket.decoded_payload()?;
        if payload.node != self_id {
            return Err(NetmapError::TicketNodeMismatch);
        }
        Ok(())
    }

    /// True when the version is newer than the version in use.
    pub fn is_newer_than(&self, applied: u64) -> bool {
        self.version > applied
    }

    /// The visible peer with this name, if any.
    pub fn peer_by_name(&self, name: &str) -> Option<&Peer> {
        self.peers
            .iter()
            .find(|peer| peer.name.as_str() == name)
            .map(Arc::as_ref)
    }
}

/// An incremental network map: the change from one version to the next.
///
/// A delta is only meaningful on top of exactly the version it names, and it
/// carries peer entries exactly as a whole map carries them, so a node that
/// applies it ends up with the map the server would have sent whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetmapDelta {
    /// The version the receiver must have applied.
    pub base: u64,
    /// The version this delta produces.
    pub version: u64,
    /// Peer entries to insert or replace, sorted by name.
    pub upsert: Vec<Peer>,
    /// Keys of peers to drop, sorted and unique.
    pub remove: Vec<NodeId>,
}

impl NetmapDelta {
    /// Parses and validates a delta payload.
    ///
    /// The collection bounds and the canonical order are enforced here; the
    /// caller bounds the payload by the reassembly limit before calling.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetmapError> {
        if bytes.len() > MAX_NETMAP_REASSEMBLY {
            return Err(NetmapError::TooLarge {
                limit: MAX_NETMAP_REASSEMBLY,
                actual: bytes.len(),
            });
        }
        let delta: Self = json::from_slice(bytes).map_err(NetmapError::Json)?;
        delta.validate()?;
        Ok(delta)
    }

    /// Encodes a delta. The result is not validated here because the server
    /// validates before it sends.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("netmap values always serialise")
    }

    /// Validates the version pair, the collection bounds and the canonical order
    /// and disjointness of the two lists.
    pub fn validate(&self) -> Result<(), NetmapError> {
        if self.base == 0 || self.base >= self.version || self.version > MAX_NETMAP_VERSION {
            return Err(NetmapError::DeltaVersion);
        }
        if self.upsert.len() > MAX_NETMAP_DELTA_ENTRIES
            || self.remove.len() > MAX_NETMAP_DELTA_ENTRIES
        {
            return Err(NetmapError::DeltaEntries);
        }
        let mut previous_name: Option<&str> = None;
        let mut keys: HashSet<NodeId> = HashSet::with_capacity(self.upsert.len());
        for entry in &self.upsert {
            if let Some(previous) = previous_name {
                if previous.as_bytes() >= entry.name.as_str().as_bytes() {
                    return Err(NetmapError::DeltaOrder);
                }
            }
            previous_name = Some(entry.name.as_str());
            if !keys.insert(entry.key) {
                return Err(NetmapError::DeltaOrder);
            }
            entry.validate()?;
        }
        let mut previous_key: Option<NodeId> = None;
        for key in &self.remove {
            if previous_key.is_some_and(|previous| previous >= *key) || keys.contains(key) {
                return Err(NetmapError::DeltaOrder);
            }
            previous_key = Some(*key);
        }
        Ok(())
    }

    /// True when the delta changes no peer, which is still a version step.
    pub fn is_empty(&self) -> bool {
        self.upsert.is_empty() && self.remove.is_empty()
    }
}

/// One slice of a map event that did not fit one control frame.
///
/// Concatenating the decoded payloads in index order yields the payload of one
/// event, so the reassembled bytes are byte for byte the event a node would have
/// received whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetmapPart {
    /// The version of the event being reassembled.
    pub version: u64,
    /// Zero-based position of this part.
    pub index: u8,
    /// Number of parts of the event.
    pub count: u8,
    /// base64url without padding of one slice of the event payload.
    pub data: String,
}

impl NetmapPart {
    /// Builds a part from one slice of a payload.
    pub fn new(version: u64, index: u8, count: u8, bytes: &[u8]) -> Self {
        Self {
            version,
            index,
            count,
            data: b64::encode(bytes),
        }
    }

    /// The decoded payload slice.
    pub fn bytes(&self) -> Result<Vec<u8>, NetmapError> {
        b64::decode(&self.data, MAX_NETMAP_PART_PAYLOAD).map_err(|_| NetmapError::PartPayload)
    }

    /// Validates the version, the part numbering and the payload bound.
    pub fn validate(&self) -> Result<(), NetmapError> {
        if self.version == 0 || self.version > MAX_NETMAP_VERSION {
            return Err(NetmapError::PartIndex);
        }
        if self.count == 0 || usize::from(self.count) > MAX_NETMAP_PARTS {
            return Err(NetmapError::PartCount);
        }
        if self.index >= self.count {
            return Err(NetmapError::PartIndex);
        }
        self.bytes()?;
        Ok(())
    }
}

fn validate_multihop_offers(offers: &[MultihopOffer], relays: &[Relay]) -> Result<(), NetmapError> {
    if offers.len() > MAX_MULTIHOP_OFFERS {
        return Err(NetmapError::TooManyMultihopOffers);
    }
    let known: HashSet<RelayWireId> = relays
        .iter()
        .map(|relay| relay_wire_id(relay.key))
        .collect();
    let mut previous: Option<(RelayWireId, RelayWireId)> = None;
    for offer in offers {
        if offer.entry == offer.exit
            || offer.share > MAX_MULTIHOP_SHARE
            || !known.contains(&offer.entry)
            || !known.contains(&offer.exit)
        {
            return Err(NetmapError::InvalidMultihopOffer);
        }
        let key = (offer.entry, offer.exit);
        if previous.is_some_and(|prev| prev >= key) {
            return Err(NetmapError::MultihopOffersNotSorted);
        }
        previous = Some(key);
    }
    Ok(())
}

fn validate_tags(tags: &[Tag]) -> Result<(), NetmapError> {
    if tags.len() > MAX_TAGS_PER_NODE {
        return Err(NetmapError::TooManyTags);
    }
    let mut previous: Option<&str> = None;
    for tag in tags {
        let text = tag.as_str();
        if let Some(previous) = previous {
            if previous.as_bytes() >= text.as_bytes() {
                return Err(NetmapError::TagsNotSorted);
            }
        }
        previous = Some(text);
    }
    Ok(())
}

/// Why a network map was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetmapError {
    /// The JSON document was rejected by the wire JSON profile.
    #[error("netmap is not valid wire json: {0}")]
    Json(JsonError),
    /// The encoded map is larger than one control frame.
    #[error("netmap is {actual} bytes, the limit is {limit}")]
    TooLarge {
        /// The limit.
        limit: usize,
        /// The observed size.
        actual: usize,
    },
    /// The version is zero or outside the JSON safe range.
    #[error("netmap version must be between 1 and 2^53-1")]
    VersionOutOfRange,
    /// The network suffix is empty or too long.
    #[error("network suffix must be a valid domain suffix of 1..253 characters")]
    NetworkSuffix,
    /// Too many peers.
    #[error("netmap has 1000 peers or more")]
    TooManyPeers,
    /// Too many relays.
    #[error("netmap has 64 relays or more")]
    TooManyRelays,
    /// Two peers share a key.
    #[error("netmap lists a peer twice")]
    DuplicatePeerKey,
    /// The node appears in its own peer list.
    #[error("netmap lists this node as a peer")]
    SelfInPeers,
    /// Peers are not sorted by name.
    #[error("netmap peers are not sorted by name")]
    PeersNotSorted,
    /// A tag list is too long or not sorted and unique.
    #[error("netmap tags are too many or not sorted and unique")]
    TooManyTags,
    /// A tag list is not sorted and unique.
    #[error("netmap tags are not sorted and unique")]
    TagsNotSorted,
    /// Too many candidate addresses for one peer.
    #[error("netmap lists more than 16 endpoints for one peer")]
    TooManyEndpoints,
    /// Candidate addresses are not sorted by kind and address.
    #[error("netmap endpoints are not sorted by kind and address")]
    EndpointsNotSorted,
    /// Too many published services for one peer.
    #[error("netmap lists more than 256 services for one peer")]
    TooManyServices,
    /// Services are not sorted by protocol and port.
    #[error("netmap services are not sorted by protocol and port")]
    ServicesNotSorted,
    /// A service uses port zero.
    #[error("a published service uses port zero")]
    ServicePort,
    /// A UDP service carries health, which only a TCP probe can produce.
    #[error("a UDP service carries reachability, which only a TCP probe can report")]
    ServiceHealthOnUdp,
    /// Relays are not sorted by id.
    #[error("netmap relays are not sorted by id")]
    RelaysNotSorted,
    /// A relay has too many addresses.
    #[error("netmap lists more than two addresses of one transport for a relay")]
    TooManyRelayAddresses,
    /// A relay has no address at all.
    #[error("a relay has no UDP and no TCP address")]
    RelayWithoutAddress,
    /// A relay region label is empty, too long or has invalid characters.
    #[error("relay region must be 1..32 lowercase letters, digits or hyphens")]
    RelayRegion,
    /// A peer names a relay that is not in the map.
    #[error("a peer home_relay does not name a relay in the map")]
    UnknownHomeRelay,
    /// The relay id is invalid.
    #[error("relay id must be 1..63 characters starting with a letter or digit")]
    InvalidRelayId,
    /// The public ingress name is empty or too long.
    #[error("public ingress name must be 1..63 characters")]
    IngressName,
    /// Two public ingress endpoints share a name.
    #[error("two public ingress endpoints share a name")]
    DuplicateIngressName,
    /// Too many public ingress endpoints.
    #[error("netmap lists more than 256 public ingress endpoints")]
    TooManyIngress,
    /// A public ingress listen field is not one TCP port.
    #[error("public ingress listen must be a single tcp port")]
    IngressListen,
    /// A public ingress port field is not one TCP port.
    #[error("public ingress port must be a single tcp port")]
    IngressPort,
    /// A public ingress has no or too many source networks.
    #[error("public ingress needs 1..64 allow_cidrs entries")]
    IngressCidrs,
    /// The relay ticket payload is not canonical base64url or not the ticket JSON.
    #[error("relay ticket payload is not valid")]
    TicketPayload,
    /// The relay ticket signature is not 64 base64url encoded bytes.
    #[error("relay ticket signature is not 64 bytes")]
    TicketSignature,
    /// The ticket belongs to another network.
    #[error("relay ticket network does not match the map network")]
    TicketNetMismatch,
    /// The ticket belongs to another node.
    #[error("relay ticket node does not match this node")]
    TicketNodeMismatch,
    /// Self key does not match the receiving node.
    #[error("netmap self key does not match this node")]
    SelfKeyMismatch,
    /// A path kind string is not one of the documented forms.
    #[error("path kind must be direct, relay:<id> or relay-tcp:<id>")]
    InvalidPathKind,
    /// An offer name is not one of the defined offers.
    #[error("offer names must be one of the defined offers")]
    InvalidOffer,
    /// An offer list is unsorted, has duplicates or is too long.
    #[error("offer lists must be sorted, unique and at most 8 entries")]
    OffersNotCanonical,
    /// A route list in the map is malformed.
    #[error("network map route list is invalid: {0}")]
    Route(#[from] RouteError),
    /// A lock proof or the signed policy in the map is not decodable.
    #[error("the network map carries an invalid lock proof or signed policy")]
    LockProof,
    /// The signed policy member is larger than the object limit.
    #[error("the signed policy in the map is too large")]
    LockPolicyTooLarge,
    /// The announced next server key is malformed.
    #[error("the announced next server key is invalid")]
    ServerKeyNext,
    /// An IPv6 overlay address is not the one derived from the network id and
    /// the node key.
    #[error("an IPv6 overlay address does not match the one derived from the node key")]
    Ip6,
    /// The custom names member is malformed.
    #[error("the custom names in the map are invalid: {0}")]
    Names(#[from] NameError),
    /// Too many multihop offers in one network map.
    #[error("netmap has more than 1024 multihop offers")]
    TooManyMultihopOffers,
    /// Multihop offers are not strictly sorted by `(entry, exit)` or contain duplicates.
    #[error("netmap multihop offers must be sorted by (entry, exit) without duplicates")]
    MultihopOffersNotSorted,
    /// One multihop offer has equal relays, out-of-range share, or names a relay outside the map.
    #[error("netmap multihop offer has invalid relay identifiers or share")]
    InvalidMultihopOffer,
    /// A custom name points at a node that is not in the map.
    #[error("a custom name points at a node that is not visible in the map")]
    NameTargetUnknown,
    /// A shared peer has a role only a node of this network may have.
    #[error("a shared peer has a role that only a node of this network may have")]
    SharedPeer,
    /// A delta's version pair is not a step forward.
    #[error("a delta needs 1 <= base < version <= 2^53-1")]
    DeltaVersion,
    /// A delta carries more entries than its lists allow.
    #[error("a delta carries more than 10000 upserts or removals")]
    DeltaEntries,
    /// A delta's lists are not canonical, or name the same key twice.
    #[error("a delta's upsert and remove lists must be sorted, disjoint and free of duplicates")]
    DeltaOrder,
    /// A part's version or index is invalid.
    #[error("a map part needs version 1..2^53-1 and an index below its count")]
    PartIndex,
    /// A map is split into more parts than allowed.
    #[error("a map is split into more than 64 parts")]
    PartCount,
    /// A part payload is not base64url or is too large.
    #[error("a map part payload must be base64url of at most 700000 bytes")]
    PartPayload,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeId;

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn ip6_of(node: &NodeId) -> Ipv6Addr {
        node_ip6(&NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(), node)
    }

    #[test]
    fn a_suffix_that_is_not_a_plain_domain_is_rejected() {
        for bad in [
            "a\nb.example",
            "evil\".example.com",
            "a b.example.com",
            "x.example.com,DIRECT",
            "*.example.com",
            "com",
            "..",
        ] {
            let mut map = sample_map();
            Arc::make_mut(&mut map.network).suffix = bad.to_owned();
            assert!(
                matches!(map.validate(), Err(NetmapError::NetworkSuffix)),
                "{bad:?}"
            );
        }
        let mut map = sample_map();
        Arc::make_mut(&mut map.network).suffix = "acme-1".to_owned();
        assert!(map.validate().is_ok());
    }

    fn sample_map() -> Netmap {
        Netmap {
            version: 42,
            network: Arc::new(Network {
                id: NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                suffix: "latchet.internal".to_owned(),
            }),
            self_node: Arc::new(SelfNode {
                key: key(0x11),
                name: NodeName::parse("api").unwrap(),
                tags: vec![Tag::parse("svc").unwrap()],
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: ip6_of(&key(0x11)),
            }),
            peers: vec![Arc::new(Peer {
                ip6: ip6_of(&key(0x22)),
                key: key(0x22),
                name: NodeName::parse("db").unwrap(),
                tags: vec![Tag::parse("db").unwrap()],
                online: true,
                endpoints: vec![Endpoint {
                    addr: EndpointAddr::parse("203.0.113.9:41000").unwrap(),
                    kind: EndpointKind::Reflexive,
                }],
                home_relay: Some(RelayId::parse("r1").unwrap()),
                services: vec![Service {
                    proto: Proto::Tcp,
                    port: 5432,
                    available: None,
                }],
                allow_in: AllowList::canonicalise(vec![PortSpec::tcp(5432)]),
                allow_out: AllowList::empty(),
                lock: None, offers: Default::default(), paused: false,
                shared: false,
            })],
            relays: Arc::new(vec![Relay {
                id: RelayId::parse("r1").unwrap(),
                key: key(0x33),
                udp: vec![EndpointAddr::parse("198.51.100.1:7301").unwrap()],
                tcp: vec![EndpointAddr::parse("198.51.100.1:7301").unwrap()],
                region: "default".to_owned(),
                shared: false,
            }]),
            relay_ticket: Arc::new(RelayTicket::from_raw(
                br#"{"node":"1111111111111111111111111111111111111111111111111111111111111111","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}"#,
                &[0x44; 64],
            )),
            endpoints: Arc::new(vec![]),
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        }
    }

    #[test]
    fn map_round_trips_through_json_and_validates() {
        let map = sample_map();
        map.validate_for(key(0x11)).unwrap();
        let bytes = map.encode();
        let decoded = Netmap::decode(&bytes).unwrap();
        assert_eq!(decoded, map);
        assert_eq!(
            decoded.relay_ticket.decoded_payload().unwrap().exp,
            1_760_003_600
        );
    }

    #[test]
    fn map_rejects_unsorted_peers_services_and_tags() {
        let mut map = sample_map();
        map.peers.push(Arc::new(Peer {
            ip6: ip6_of(&key(0x23)),
            key: key(0x23),
            name: NodeName::parse("aa").unwrap(),
            tags: vec![],
            online: true,
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            allow_in: AllowList::canonicalise(vec![PortSpec::tcp(22)]),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            paused: false,
            shared: false,
        }));
        assert_eq!(map.validate(), Err(NetmapError::PeersNotSorted));

        let mut map = sample_map();
        Arc::make_mut(&mut map.peers[0]).services.push(Service {
            proto: Proto::Tcp,
            port: 22,
            available: None,
        });
        assert_eq!(map.validate(), Err(NetmapError::ServicesNotSorted));

        let mut map = sample_map();
        Arc::make_mut(&mut map.self_node).tags =
            vec![Tag::parse("z").unwrap(), Tag::parse("a").unwrap()];
        assert_eq!(map.validate(), Err(NetmapError::TagsNotSorted));
    }

    #[test]
    fn a_netmap_that_still_carries_ip_is_rejected() {
        let map = sample_map();
        let value: serde_json::Value = serde_json::from_slice(&map.encode()).unwrap();
        assert!(Netmap::decode(&serde_json::to_vec(&value).unwrap()).is_ok());
        let mut with_self_ip = value.clone();
        with_self_ip["self"]["ip"] = serde_json::json!("100.64.0.5");
        assert!(Netmap::decode(&serde_json::to_vec(&with_self_ip).unwrap()).is_err());
        let mut with_peer_ip = value;
        with_peer_ip["peers"][0]["ip"] = serde_json::json!("100.64.0.7");
        assert!(Netmap::decode(&serde_json::to_vec(&with_peer_ip).unwrap()).is_err());
    }

    #[test]
    fn a_netmap_without_ip6_is_rejected() {
        let map = sample_map();
        let value: serde_json::Value = serde_json::from_slice(&map.encode()).unwrap();
        let mut without_self = value.clone();
        without_self["self"].as_object_mut().unwrap().remove("ip6");
        assert!(Netmap::decode(&serde_json::to_vec(&without_self).unwrap()).is_err());
        let mut without_peer = value;
        without_peer["peers"][0]
            .as_object_mut()
            .unwrap()
            .remove("ip6");
        assert!(Netmap::decode(&serde_json::to_vec(&without_peer).unwrap()).is_err());
    }

    #[test]
    fn endpoint_order_is_kind_then_address_bytes_then_port() {
        let mut map = sample_map();
        // host 9.0.0.1 < reflexive 10.0.0.1 by numeric address bytes even though
        // the text form of the second sorts first, and kind rank comes first.
        Arc::make_mut(&mut map.peers[0]).endpoints = vec![
            Endpoint {
                addr: EndpointAddr::parse("9.0.0.1:7301").unwrap(),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.1:7301").unwrap(),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.1:7302").unwrap(),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.1:7301").unwrap(),
                kind: EndpointKind::Reflexive,
            },
        ];
        map.validate().unwrap();
        // Addressing order is by IP octets, not by the text form.
        Arc::make_mut(&mut map.peers[0]).endpoints.swap(0, 1);
        assert_eq!(map.validate(), Err(NetmapError::EndpointsNotSorted));
        // A duplicate is not strictly ordered.
        let mut map = sample_map();
        Arc::make_mut(&mut map.peers[0]).endpoints = vec![
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.1:7301").unwrap(),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.1:7301").unwrap(),
                kind: EndpointKind::Host,
            },
        ];
        assert_eq!(map.validate(), Err(NetmapError::EndpointsNotSorted));
    }

    #[test]
    fn map_rejects_unknown_home_relay_and_self_peer() {
        let mut map = sample_map();
        Arc::make_mut(&mut map.peers[0]).home_relay = Some(RelayId::parse("r9").unwrap());
        assert_eq!(map.validate(), Err(NetmapError::UnknownHomeRelay));

        let mut map = sample_map();
        let self_key = map.self_node.key;
        let self_ip6 = map.self_node.ip6;
        let peer = Arc::make_mut(&mut map.peers[0]);
        peer.key = self_key;
        peer.ip6 = self_ip6;
        assert_eq!(map.validate(), Err(NetmapError::SelfInPeers));
    }

    #[test]
    fn map_rejects_wrong_node_and_version() {
        let map = sample_map();
        assert_eq!(
            map.validate_for(key(0x99)),
            Err(NetmapError::SelfKeyMismatch)
        );
        let mut map = sample_map();
        map.version = 0;
        assert_eq!(map.validate(), Err(NetmapError::VersionOutOfRange));
    }

    #[test]
    fn ticket_payload_must_be_strict() {
        let mut map = sample_map();
        map.relay_ticket = Arc::new(RelayTicket::from_raw(
            br#"{"node":"1111111111111111111111111111111111111111111111111111111111111111","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1,"x":2}"#,
            &[0x44; 64],
        ));
        assert_eq!(map.validate(), Err(NetmapError::TicketPayload));

        let mut map = sample_map();
        Arc::make_mut(&mut map.relay_ticket).sig = "AAAA".to_owned();
        assert_eq!(map.validate(), Err(NetmapError::TicketSignature));
    }

    #[test]
    fn ingress_compiled_form_validates() {
        let mut map = sample_map();
        Arc::make_mut(&mut map.endpoints).push(IngressEndpoint {
            name: "demo".to_owned(),
            listen: PortSpec::tcp(8443),
            target: key(0x22),
            port: PortSpec::tcp(8000),
            allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: Some(1_796_083_200),
        });
        map.validate().unwrap();
        Arc::make_mut(&mut map.endpoints)[0].listen = PortSpec::Udp { lo: 8443, hi: 8443 };
        assert_eq!(map.validate(), Err(NetmapError::IngressListen));
        Arc::make_mut(&mut map.endpoints)[0].listen = PortSpec::Tcp { lo: 0, hi: 0 };
        assert_eq!(map.validate(), Err(NetmapError::IngressListen));
        Arc::make_mut(&mut map.endpoints)[0].listen = PortSpec::tcp(8443);
        Arc::make_mut(&mut map.endpoints)[0].port = PortSpec::Tcp { lo: 0, hi: 0 };
        assert_eq!(map.validate(), Err(NetmapError::IngressPort));
    }

    #[test]
    fn path_kind_text_round_trips() {
        for text in ["direct", "relay:r1", "relay-tcp:r2"] {
            assert_eq!(PathKind::from_str(text).unwrap().to_string(), text);
        }
        assert!(PathKind::from_str("relay:").is_err());
        assert!(PathKind::from_str("Direct").is_err());
    }

    #[test]
    fn the_announced_next_server_key_must_be_well_formed() {
        let mut map = sample_map();
        let next = ServerKeyNext {
            key: key(0x44),
            at: 1_760_003_600,
            sig: "11".repeat(64),
        };
        map.server_key_next = Some(next.clone());
        map.validate()
            .expect("a well formed announcement is accepted");
        // The member survives the round trip byte for byte.
        let decoded = Netmap::decode(&map.encode()).unwrap();
        assert_eq!(decoded.server_key_next, Some(next.clone()));
        // A signature that is not sixty-four bytes is not an announcement.
        map.server_key_next = Some(ServerKeyNext {
            sig: "11".repeat(63),
            ..next.clone()
        });
        assert_eq!(map.validate(), Err(NetmapError::ServerKeyNext));
        map.server_key_next = Some(ServerKeyNext {
            sig: "zz".repeat(64),
            ..next.clone()
        });
        assert_eq!(map.validate(), Err(NetmapError::ServerKeyNext));
        // Neither is a switch time of zero.
        map.server_key_next = Some(ServerKeyNext { at: 0, ..next });
        assert_eq!(map.validate(), Err(NetmapError::ServerKeyNext));
    }

    #[test]
    fn a_next_server_key_signs_the_prefix_key_and_timestamp() {
        let input = ServerKeyNext::signing_input(key(0x44), 1_760_003_600);
        assert_eq!(&input[..25], b"latchet-server-key-next/1");
        assert_eq!(&input[25..57], key(0x44).as_bytes());
        assert_eq!(&input[57..], &1_760_003_600u64.to_be_bytes());
        // A different key or time signs a different message.
        assert_ne!(
            input,
            ServerKeyNext::signing_input(key(0x45), 1_760_003_600)
        );
        assert_ne!(
            input,
            ServerKeyNext::signing_input(key(0x44), 1_760_003_601)
        );
    }

    #[test]
    fn a_map_without_optional_content_has_exactly_the_required_members() {
        let map = sample_map();
        let value: serde_json::Value = serde_json::from_slice(&map.encode()).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "endpoints",
                "network",
                "peers",
                "relay_ticket",
                "relays",
                "self",
                "server_time",
                "version"
            ]
        );
    }

    fn plain_peer(seed: u8, name: &str) -> Peer {
        Peer {
            ip6: ip6_of(&key(seed)),
            key: key(seed),
            name: NodeName::parse(name).unwrap(),
            tags: Vec::new(),
            online: true,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            paused: false,
            shared: false,
        }
    }

    #[test]
    fn offers_are_a_sorted_unique_list_and_absent_when_empty() {
        let offers = Offers::with_router(true);
        assert!(offers.router());
        assert_eq!(serde_json::to_string(&offers).unwrap(), r#"["router"]"#);
        assert!(!Offers::with_router(false).router());
        // Undefined, duplicated and malformed names are refused.
        assert!(serde_json::from_str::<Offers>(r#"["router","zeta"]"#).is_err());
        assert!(serde_json::from_str::<Offers>(r#"["router","router"]"#).is_err());
        assert!(serde_json::from_str::<Offers>(r#"["Router"]"#).is_err());

        // A peer that offers nothing omits the member, and one that offers the
        // router carries it.
        let mut peer = plain_peer(0x22, "db");
        let plain = serde_json::to_string(&peer).unwrap();
        assert!(!plain.contains("offers"));
        peer.offers = Offers::with_router(true);
        let with = serde_json::to_string(&peer).unwrap();
        assert!(with.contains(r#""offers":["router"]"#));
        let back: Peer = serde_json::from_str(&with).unwrap();
        assert!(back.offers.router());
        back.validate().expect("a peer with an offer is valid");
    }

    #[test]
    fn a_peer_entry_validates_on_its_own() {
        plain_peer(0x22, "db")
            .validate()
            .expect("a plain peer entry is valid");

        // Endpoint order is by kind rank and then by address, so a host address
        // after a reflexive one is a malformed entry.
        let mut unsorted_endpoints = plain_peer(0x22, "db");
        unsorted_endpoints.endpoints = vec![
            Endpoint {
                addr: EndpointAddr::parse("203.0.113.9:41000").unwrap(),
                kind: EndpointKind::Reflexive,
            },
            Endpoint {
                addr: EndpointAddr::parse("198.51.100.1:7301").unwrap(),
                kind: EndpointKind::Host,
            },
        ];
        assert_eq!(
            unsorted_endpoints.validate().unwrap_err(),
            NetmapError::EndpointsNotSorted
        );

        let mut too_many_endpoints = plain_peer(0x22, "db");
        too_many_endpoints.endpoints = (0..=MAX_ENDPOINTS_PER_PEER as u16)
            .map(|index| Endpoint {
                addr: EndpointAddr::parse(&format!("203.0.113.9:{}", 40_000 + index)).unwrap(),
                kind: EndpointKind::Reflexive,
            })
            .collect();
        assert_eq!(
            too_many_endpoints.validate().unwrap_err(),
            NetmapError::TooManyEndpoints
        );

        let mut duplicate_service = plain_peer(0x22, "db");
        duplicate_service.services = vec![
            Service {
                proto: Proto::Tcp,
                port: 5432,
                available: None,
            },
            Service {
                proto: Proto::Tcp,
                port: 5432,
                available: None,
            },
        ];
        assert_eq!(
            duplicate_service.validate().unwrap_err(),
            NetmapError::ServicesNotSorted
        );

        let mut zero_port = plain_peer(0x22, "db");
        zero_port.services = vec![Service {
            proto: Proto::Tcp,
            port: 0,
            available: None,
        }];
        assert_eq!(zero_port.validate().unwrap_err(), NetmapError::ServicePort);

        let mut unsorted_tags = plain_peer(0x22, "db");
        unsorted_tags.tags = vec![Tag::parse("web").unwrap(), Tag::parse("db").unwrap()];
        assert_eq!(
            unsorted_tags.validate().unwrap_err(),
            NetmapError::TagsNotSorted
        );
    }

    #[test]
    fn a_delta_has_a_known_answer_and_a_strict_shape() {
        let delta = NetmapDelta {
            base: 7,
            version: 8,
            upsert: vec![plain_peer(0x22, "db")],
            remove: vec![key(0x33)],
        };
        // Field order, empty lists, the null relay and the hex keys are all part
        // of the wire form; two implementations must produce these bytes.
        let expected = format!(
            r#"{{"base":7,"version":8,"upsert":[{{"key":"{}","name":"db","ip6":"{}","tags":[],"online":true,"endpoints":[],"home_relay":null,"services":[],"allow_in":[],"allow_out":[]}}],"remove":["{}"]}}"#,
            hex::encode([0x22u8; 32]),
            ip6_of(&key(0x22)),
            hex::encode([0x33u8; 32]),
        );
        assert_eq!(String::from_utf8(delta.encode()).unwrap(), expected);
        assert_eq!(NetmapDelta::decode(&delta.encode()).unwrap(), delta);
        assert_eq!(NetmapDelta::decode(expected.as_bytes()).unwrap(), delta);

        // A version pair that is not a step forward is rejected.
        for (base, version) in [(0, 8), (7, 7), (8, 7), (7, MAX_NETMAP_VERSION + 1)] {
            let mut bad = delta.clone();
            bad.base = base;
            bad.version = version;
            assert_eq!(
                bad.validate().unwrap_err(),
                NetmapError::DeltaVersion,
                "base {base} version {version}"
            );
        }

        // Both lists are canonical: sorted, unique and disjoint.
        let mut out_of_order = delta.clone();
        out_of_order.upsert = vec![plain_peer(0x22, "web"), plain_peer(0x23, "db")];
        assert_eq!(
            out_of_order.validate().unwrap_err(),
            NetmapError::DeltaOrder
        );

        let mut duplicate_key = delta.clone();
        duplicate_key.upsert = vec![plain_peer(0x22, "db"), plain_peer(0x22, "web")];
        assert_eq!(
            duplicate_key.validate().unwrap_err(),
            NetmapError::DeltaOrder
        );

        let mut unsorted_remove = delta.clone();
        unsorted_remove.remove = vec![key(0x33), key(0x22)];
        assert_eq!(
            unsorted_remove.validate().unwrap_err(),
            NetmapError::DeltaOrder
        );

        let mut duplicate_remove = delta.clone();
        duplicate_remove.remove = vec![key(0x33), key(0x33)];
        assert_eq!(
            duplicate_remove.validate().unwrap_err(),
            NetmapError::DeltaOrder
        );

        let mut in_both_lists = delta.clone();
        in_both_lists.remove = vec![key(0x22)];
        assert_eq!(
            in_both_lists.validate().unwrap_err(),
            NetmapError::DeltaOrder
        );

        // A malformed peer entry fails the delta with the entry's own error.
        let mut bad_peer = delta.clone();
        let mut entry = plain_peer(0x22, "db");
        entry.tags = vec![Tag::parse("web").unwrap(), Tag::parse("db").unwrap()];
        bad_peer.upsert = vec![entry];
        assert_eq!(bad_peer.validate().unwrap_err(), NetmapError::TagsNotSorted);

        // The collection bound is enforced before anything else.
        let mut too_many = delta.clone();
        too_many.upsert = vec![plain_peer(0x22, "db"); MAX_NETMAP_DELTA_ENTRIES + 1];
        assert_eq!(too_many.validate().unwrap_err(), NetmapError::DeltaEntries);

        // A delta with no entries is valid: it still advances the version.
        let empty = NetmapDelta {
            base: 7,
            version: 8,
            upsert: Vec::new(),
            remove: Vec::new(),
        };
        empty.validate().unwrap();
        assert!(empty.is_empty());
        assert!(!delta.is_empty());
    }

    #[test]
    fn a_map_part_has_a_known_answer_and_bounded_payloads() {
        let part = NetmapPart::new(42, 0, 3, b"abc");
        assert_eq!(
            String::from_utf8(serde_json::to_vec(&part).unwrap()).unwrap(),
            r#"{"version":42,"index":0,"count":3,"data":"YWJj"}"#
        );
        part.validate().unwrap();
        assert_eq!(part.bytes().unwrap(), b"abc");

        let mut bad_version = part.clone();
        bad_version.version = 0;
        assert_eq!(bad_version.validate().unwrap_err(), NetmapError::PartIndex);

        let mut no_parts = part.clone();
        no_parts.count = 0;
        no_parts.index = 0;
        assert_eq!(no_parts.validate().unwrap_err(), NetmapError::PartCount);

        let mut too_many_parts = part.clone();
        too_many_parts.count = (MAX_NETMAP_PARTS + 1) as u8;
        assert_eq!(
            too_many_parts.validate().unwrap_err(),
            NetmapError::PartCount
        );

        let mut index_out_of_range = part.clone();
        index_out_of_range.index = 3;
        assert_eq!(
            index_out_of_range.validate().unwrap_err(),
            NetmapError::PartIndex
        );

        let mut oversized = part.clone();
        oversized.data = b64::encode(&vec![0u8; MAX_NETMAP_PART_PAYLOAD + 1]);
        assert_eq!(oversized.validate().unwrap_err(), NetmapError::PartPayload);

        let mut not_base64 = part.clone();
        not_base64.data = "!!!!".to_owned();
        assert_eq!(not_base64.validate().unwrap_err(), NetmapError::PartPayload);

        // The largest accepted slice keeps the framed event inside one control
        // frame, which is what makes a part sendable at all.
        let largest = NetmapPart::new(42, 0, 1, &vec![0u8; MAX_NETMAP_PART_PAYLOAD]);
        largest.validate().unwrap();
        assert!(
            largest.data.len() < crate::limits::MAX_CONTROL_FRAME,
            "a part payload must fit one control frame"
        );
    }

    #[test]
    fn a_map_still_validates_through_the_shared_peer_check() {
        // The whole-map validator must keep rejecting a malformed entry now that
        // the per-entry checks live in Peer::validate.
        let mut map = sample_map();
        Arc::make_mut(&mut map.peers[0]).services = vec![
            Service {
                proto: Proto::Udp,
                port: 53,
                available: None,
            },
            Service {
                proto: Proto::Tcp,
                port: 443,
                available: None,
            },
        ];
        assert_eq!(map.validate().unwrap_err(), NetmapError::ServicesNotSorted);
    }

    #[test]
    fn a_service_carries_reachability_only_when_it_is_known() {
        let plain = Service::new(Proto::Tcp, 5432);
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            serde_json::json!({"proto": "tcp", "port": 5432})
        );
        let dead = Service::with_health(Proto::Tcp, 5432, false);
        assert_eq!(
            serde_json::to_value(&dead).unwrap(),
            serde_json::json!({"proto": "tcp", "port": 5432, "available": false})
        );
        let back: Service = serde_json::from_value(
            serde_json::json!({"proto": "tcp", "port": 5432, "available": true}),
        )
        .unwrap();
        assert_eq!(back.available, Some(true));
        let absent: Service =
            serde_json::from_value(serde_json::json!({"proto": "tcp", "port": 5432})).unwrap();
        assert_eq!(absent.available, None);
    }

    #[test]
    fn a_udp_service_never_carries_reachability() {
        let mut map = sample_map();
        Arc::make_mut(&mut map.peers[0]).services =
            vec![Service::with_health(Proto::Udp, 53, false)];
        assert_eq!(map.validate(), Err(NetmapError::ServiceHealthOnUdp));
    }

    fn name_entry(name: &str, key: NodeId) -> NameEntry {
        NameEntry {
            name: name.to_owned(),
            targets: vec![crate::names::NameTarget::Node { key }],
        }
    }

    #[test]
    fn custom_names_need_a_target_in_the_map() {
        let sample = sample_map();
        let peer_key = sample.peers[0].key;
        let mut map = sample.clone();
        map.names = Some(Arc::new(vec![name_entry("api.example.com", peer_key)]));
        assert_eq!(map.validate(), Ok(()));
        // The receiver itself is a valid target.
        let mut own = map.clone();
        own.names = Some(Arc::new(vec![name_entry(
            "api.example.com",
            own.self_node.key,
        )]));
        assert_eq!(own.validate(), Ok(()));
        // A target the receiver cannot see is refused.
        let mut unknown = map.clone();
        unknown.names = Some(Arc::new(vec![name_entry(
            "api.example.com",
            NodeId::from_bytes([0x77; 32]),
        )]));
        assert_eq!(unknown.validate(), Err(NetmapError::NameTargetUnknown));
        // The list rules of the name module apply to the map.
        let mut unsorted = map.clone();
        unsorted.names = Some(Arc::new(vec![
            name_entry("b.example.com", peer_key),
            name_entry("a.example.com", peer_key),
        ]));
        assert!(matches!(unsorted.validate(), Err(NetmapError::Names(_))));
        // The wire shape survives a round trip.
        let again = Netmap::decode(&map.encode()).expect("round trip");
        assert_eq!(again, map);
    }

    #[test]
    fn the_ipv6_address_must_be_the_derived_one() {
        let sample = sample_map();
        let network = sample.network.id;
        let mut map = sample;
        let self_key = map.self_node.key;
        Arc::make_mut(&mut map.self_node).ip6 = crate::names::node_ip6(&network, &self_key);
        let peer_key = map.peers[0].key;
        Arc::make_mut(&mut map.peers[0]).ip6 = crate::names::node_ip6(&network, &peer_key);
        assert_eq!(map.validate(), Ok(()));
        let mut forged = map.clone();
        let forged_self_key = forged.self_node.key;
        Arc::make_mut(&mut forged.peers[0]).ip6 =
            crate::names::node_ip6(&network, &forged_self_key);
        assert_eq!(forged.validate(), Err(NetmapError::Ip6));
        let mut own = map.clone();
        let peer_ip6 = own.peers[0].ip6;
        Arc::make_mut(&mut own.self_node).ip6 = peer_ip6;
        assert_eq!(own.validate(), Err(NetmapError::Ip6));
    }

    #[test]
    fn multihop_offers_validate_canonical_order_hex_relays_and_bounds() {
        let mut map = sample_map();
        let r2 = Relay {
            id: RelayId::parse("r2").unwrap(),
            key: key(0x44),
            udp: vec![EndpointAddr::parse("198.51.100.2:7301").unwrap()],
            tcp: Vec::new(),
            region: "east".to_owned(),
            shared: false,
        };
        Arc::make_mut(&mut map.relays).push(r2);
        let r1_wire = relay_wire_id(map.relays[0].key);
        let r2_wire = relay_wire_id(map.relays[1].key);
        let offer_ab = MultihopOffer {
            entry: r1_wire,
            exit: r2_wire,
            predicted_ms: 20,
            share: 500,
        };
        let offer_ba = MultihopOffer {
            entry: r2_wire,
            exit: r1_wire,
            predicted_ms: 25,
            share: 1000,
        };
        map.multihop_offers = Some(Arc::new(vec![offer_ab, offer_ba]));
        assert_eq!(map.validate(), Ok(()));

        let encoded = map.encode();
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            value["multihop_offers"],
            serde_json::json!([
                {
                    "entry": hex::encode(r1_wire),
                    "exit": hex::encode(r2_wire),
                    "predicted_ms": 20,
                    "share": 500
                },
                {
                    "entry": hex::encode(r2_wire),
                    "exit": hex::encode(r1_wire),
                    "predicted_ms": 25,
                    "share": 1000
                }
            ])
        );
        assert_eq!(Netmap::decode(&encoded).unwrap(), map);

        // Unsorted / duplicate offers are rejected.
        let mut unsorted = map.clone();
        unsorted.multihop_offers = Some(Arc::new(vec![offer_ba, offer_ab]));
        assert_eq!(
            unsorted.validate(),
            Err(NetmapError::MultihopOffersNotSorted)
        );

        let mut dup = map.clone();
        dup.multihop_offers = Some(Arc::new(vec![offer_ab, offer_ab]));
        assert_eq!(dup.validate(), Err(NetmapError::MultihopOffersNotSorted));

        // Same relay entry==exit, share > 1000, and unknown relay wire id are rejected.
        let mut same = map.clone();
        same.multihop_offers = Some(Arc::new(vec![MultihopOffer {
            entry: r1_wire,
            exit: r1_wire,
            predicted_ms: 10,
            share: 100,
        }]));
        assert_eq!(same.validate(), Err(NetmapError::InvalidMultihopOffer));

        let mut bad_share = map.clone();
        bad_share.multihop_offers = Some(Arc::new(vec![MultihopOffer {
            share: MAX_MULTIHOP_SHARE + 1,
            ..offer_ab
        }]));
        assert_eq!(bad_share.validate(), Err(NetmapError::InvalidMultihopOffer));

        let mut unknown = map.clone();
        unknown.multihop_offers = Some(Arc::new(vec![MultihopOffer {
            exit: [0x99; 8],
            ..offer_ab
        }]));
        assert_eq!(unknown.validate(), Err(NetmapError::InvalidMultihopOffer));

        // Oversized offer list above MAX_MULTIHOP_OFFERS is rejected.
        let mut oversized = map.clone();
        oversized.multihop_offers = Some(Arc::new(vec![offer_ab; MAX_MULTIHOP_OFFERS + 1]));
        assert_eq!(
            oversized.validate(),
            Err(NetmapError::TooManyMultihopOffers)
        );

        // Null, uppercase hex, short hex, or unknown offer fields are rejected on decode.
        let mut null_val = value.clone();
        null_val["multihop_offers"] = serde_json::Value::Null;
        assert!(Netmap::decode(&serde_json::to_vec(&null_val).unwrap()).is_err());

        let mut upper_val = value.clone();
        upper_val["multihop_offers"][0]["entry"] = serde_json::json!("AABBCCDDEEFF0011");
        assert!(Netmap::decode(&serde_json::to_vec(&upper_val).unwrap()).is_err());

        let mut short_val = value.clone();
        short_val["multihop_offers"][0]["exit"] = serde_json::json!("1122");
        assert!(Netmap::decode(&serde_json::to_vec(&short_val).unwrap()).is_err());

        let mut extra_field = value.clone();
        extra_field["multihop_offers"][0]["extra"] = serde_json::json!(true);
        assert!(Netmap::decode(&serde_json::to_vec(&extra_field).unwrap()).is_err());

        // Owned serde_json::Value deserialization (non-borrowing deserializer) must work.
        let from_value: MultihopOffer =
            serde_json::from_value(value["multihop_offers"][0].clone()).expect("from_value");
        assert_eq!(from_value, offer_ab);
    }

    #[test]
    fn peer_paused_is_omitted_when_false() {
        let mut peer = plain_peer(0x22, "db");
        let plain = serde_json::to_string(&peer).unwrap();
        assert!(!plain.contains("paused"), "{plain}");
        peer.paused = true;
        peer.online = false;
        let with_paused = serde_json::to_string(&peer).unwrap();
        assert!(with_paused.contains(r#""paused":true"#), "{with_paused}");
        let back: Peer = serde_json::from_str(&with_paused).unwrap();
        assert!(back.paused);

        let mut map = sample_map();
        let peer = Arc::make_mut(&mut map.peers[0]);
        peer.paused = true;
        peer.online = false;
        assert_eq!(map.validate(), Ok(()));
        let round_tripped = Netmap::decode(&map.encode()).unwrap();
        assert!(round_tripped.peers[0].paused);
    }

    /// What a release without node sharing sends and reads. A map without
    /// shares must stay these bytes, or older nodes reject it.
    #[test]
    fn a_map_without_shares_is_written_as_before() {
        let map = sample_map();
        let node = "11".repeat(32);
        let peer = "22".repeat(32);
        let relay = "33".repeat(32);
        let ticket = b64::encode(&map.relay_ticket.payload_bytes().unwrap());
        let sig = b64::encode(&[0x44; 64]);
        let expected = format!(
            r#"{{"version":42,"network":{{"id":"u7Ql2mYb9Xe4Tz1pRc3aBw","suffix":"latchet.internal"}},"self":{{"key":"{node}","name":"api","ip6":"{}","tags":["svc"],"expires_at":null}},"peers":[{{"key":"{peer}","name":"db","ip6":"{}","tags":["db"],"online":true,"endpoints":[{{"addr":"203.0.113.9:41000","kind":"reflexive"}}],"home_relay":"r1","services":[{{"proto":"tcp","port":5432}}],"allow_in":["tcp:5432"],"allow_out":[]}}],"relays":[{{"id":"r1","key":"{relay}","udp":["198.51.100.1:7301"],"tcp":["198.51.100.1:7301"],"region":"default"}}],"relay_ticket":{{"payload":"{ticket}","sig":"{sig}"}},"endpoints":[],"server_time":1760000000}}"#,
            map.self_node.ip6, map.peers[0].ip6,
        );
        assert_eq!(String::from_utf8(map.encode()).unwrap(), expected);
        assert_eq!(
            String::from_utf8(
                RelayTicketPayload::new(key(0x11), map.network.id, 1_760_003_600)
                    .encode()
                    .unwrap()
            )
            .unwrap(),
            format!(r#"{{"node":"{node}","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}}"#)
        );
    }

    fn shared_map() -> Netmap {
        let mut map = sample_map();
        let peer = Arc::make_mut(&mut map.peers[0]);
        peer.tags.clear();
        peer.services.clear();
        peer.shared = true;
        map
    }

    #[test]
    fn a_shared_peer_has_no_role_in_this_network() {
        let map = shared_map();
        assert_eq!(map.validate(), Ok(()));
        assert_eq!(Netmap::decode(&map.encode()).unwrap(), map);
        let refused = |map: &Netmap| assert_eq!(map.validate(), Err(NetmapError::SharedPeer));

        let mut bad = map.clone();
        Arc::make_mut(&mut bad.peers[0]).tags = vec![Tag::parse("db").unwrap()];
        refused(&bad);
        let mut bad = map.clone();
        Arc::make_mut(&mut bad.peers[0]).offers = Offers::with_router(true);
        refused(&bad);

        let ports = AllowList::canonicalise(vec![PortSpec::tcp(443)]);
        let targets = vec![crate::routes::RouteTarget::parse("10.0.0.0/8").unwrap()];
        let route_out = |via: u8, standby: Vec<NodeId>| RouteOut {
            name: "lan".to_owned(),
            via: key(via),
            targets: targets.clone(),
            ports: ports.clone(),
            standby,
        };
        let mut own = plain_peer(0x55, "gw");
        own.ip6 = ip6_of(&own.key);
        let mut with_own = map.clone();
        with_own.peers.push(Arc::new(own));
        Arc::make_mut(&mut with_own.self_node).routes_out = Some(vec![route_out(0x55, vec![])]);
        assert_eq!(with_own.validate(), Ok(()));
        let mut bad = with_own.clone();
        Arc::make_mut(&mut bad.self_node).routes_out = Some(vec![route_out(0x22, vec![])]);
        refused(&bad);
        let mut bad = with_own.clone();
        Arc::make_mut(&mut bad.self_node).routes_out = Some(vec![route_out(0x55, vec![key(0x22)])]);
        refused(&bad);

        let mut bad = map.clone();
        Arc::make_mut(&mut bad.self_node).routes_in = Some(vec![RouteIn {
            name: "lan".to_owned(),
            src: vec![key(0x22)],
            targets: targets.clone(),
            ports: ports.clone(),
        }]);
        refused(&bad);
        let mut bad = map.clone();
        bad.names = Some(Arc::new(vec![NameEntry {
            name: "wiki.example.com".to_owned(),
            targets: vec![crate::names::NameTarget::Node { key: key(0x22) }],
        }]));
        refused(&bad);
        let mut bad = map.clone();
        bad.endpoints = Arc::new(vec![IngressEndpoint {
            name: "web".to_owned(),
            listen: PortSpec::tcp(443),
            target: key(0x22),
            port: PortSpec::tcp(80),
            allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: None,
        }]);
        refused(&bad);
        let mut bad = map.clone();
        bad.lock_policy = Some(Arc::from(b64::encode(b"policy")));
        refused(&bad);
    }

    #[test]
    fn a_delta_refuses_a_shared_peer_with_a_role() {
        let mut peer = plain_peer(0x22, "db");
        peer.tags.clear();
        peer.shared = true;
        let mut delta = NetmapDelta {
            base: 1,
            version: 2,
            upsert: vec![peer],
            remove: vec![],
        };
        assert_eq!(delta.validate(), Ok(()));
        delta.upsert[0].offers = Offers::with_router(true);
        assert_eq!(delta.validate(), Err(NetmapError::SharedPeer));
    }

    #[test]
    fn a_shared_relay_is_marked() {
        let mut map = shared_map();
        Arc::make_mut(&mut map.relays)[0].shared = true;
        let text = String::from_utf8(map.encode()).unwrap();
        assert!(
            text.contains(r#""region":"default","shared":true"#),
            "{text}"
        );
        assert_eq!(Netmap::decode(text.as_bytes()).unwrap(), map);
    }

    #[test]
    fn the_shared_network_claim_has_one_valid_form() {
        let own = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap();
        let ticket = RelayTicketPayload::new(key(0x11), own, 1_760_003_600);
        let others: Vec<NetworkId> = (0..=MAX_SHARED_NETWORKS as u8)
            .map(|seed| NetworkId::from_bytes([seed.wrapping_mul(31); 16]))
            .collect();
        let mut listed = others[..MAX_SHARED_NETWORKS].to_vec();
        listed.push(own);
        listed.push(others[0]);
        let mut full = ticket.clone().shared_into(listed);
        let claim = full.xn.clone().unwrap();
        assert_eq!(claim.len(), MAX_SHARED_NETWORKS);
        // The widest ticket there is must still fit.
        full.aud = Some(vec!["p".repeat(32); 4]);
        full.mh = Some(true);
        full.cp = Some(u8::MAX);
        full.exp = MAX_NETMAP_VERSION;
        let bytes = full.encode().unwrap();
        assert!(bytes.len() <= MAX_TICKET_PAYLOAD, "{}", bytes.len());
        assert_eq!(RelayTicketPayload::decode(&bytes).unwrap(), full);
        assert_eq!(ticket.clone().shared_into(vec![own]).xn, None);

        let base = String::from_utf8(ticket.encode().unwrap()).unwrap();
        let with = |claim: &str| {
            let text = format!(r#"{},"xn":{claim}}}"#, base.strip_suffix('}').unwrap());
            RelayTicketPayload::decode(text.as_bytes())
        };
        let (low, high) = (claim[0], claim[1]);
        assert!(with(&format!(r#"["{low}","{high}"]"#)).is_ok());
        for bad in [
            "null".to_owned(),
            "[]".to_owned(),
            format!(r#""{low}""#),
            format!(r#"["{high}","{low}"]"#),
            format!(r#"["{low}","{low}"]"#),
            format!(r#"["{own}"]"#),
            r#"["short"]"#.to_owned(),
        ] {
            assert!(with(&bad).is_err(), "{bad}");
        }
        let mut long = others;
        long.sort_by_key(NetworkId::to_text);
        assert!(with(&serde_json::to_string(&long).unwrap()).is_err());
    }
}
