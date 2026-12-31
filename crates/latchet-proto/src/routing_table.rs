//! Bounded reader and path selection helpers for signed relay routing tables.

use std::collections::{HashMap, HashSet};
use std::ops::Deref;

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::identity::NodeId;
use crate::ip::EndpointAddr;
use crate::limits::{
    MAX_FORWARD_PATH_WEIGHT, MAX_FORWARD_RULES, MAX_MULTIHOP_SHARE, MAX_NEIGHBOR_LINK_ADDRS,
    MAX_PATHS_PER_FORWARD_RULE, MAX_ROUTING_NEIGHBORS, MAX_TRANSIT_RULES, TRANSIT_LABEL_GRACE_SECS,
};
use crate::relay::{
    multihop_eligible, relay_wire_id, RelayNetworkId, RelayWireId, MAX_REMAINING_RELAY_HOPS,
    SIGNATURE_LEN,
};
use crate::relay_stats::RelayServiceClass;
use crate::sign::routing_table_signing_input;

/// Maximum bytes in the complete signed routing table file.
pub const MAX_ROUTING_TABLE_FILE: usize = 64 * 1024;

const RELAY_HRW_TAG: &[u8] = b"latchet-relay-hrw/1";

fn deserialize_present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    // Missing optional keys omit the value; explicit JSON null is rejected so
    // callers do not confuse omitted rules with nulled ones.
    T::deserialize(deserializer).map(Some)
}

/// Pinned neighbor link addresses in priority order (first address preferred).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeighborLink {
    /// Neighbor relay Ed25519 public key (must appear in `neighbors`).
    pub peer: NodeId,
    /// Ordered UDP link addresses (1..=4, unique, non-unspecified).
    pub addrs: Vec<EndpointAddr>,
}

/// One weighted candidate next-hop route in an entry relay's `forward` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardPath {
    /// Path label stamped into outgoing `TRANSIT` envelopes (`0` for direct, `>= 1` for multihop).
    pub tag: u32,
    /// Next neighbor relay along this path (equal to `exit` iff `hops == 1`).
    pub next_hop: NodeId,
    /// Optional explicit UDP link address from `neighbor_links` for multi-link peers.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_hop_addr: Option<EndpointAddr>,
    /// Remaining relay hops from entry (`1` for direct, `2` via one intermediate relay).
    pub hops: u8,
    /// Deterministic Rendezvous Hashing selection weight (`1..=10000`).
    pub weight: u16,
}

/// Alternate backup target used when all weighted primary paths are unhealthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardTarget {
    /// Path label stamped when failing over (`0` for direct, `>= 1` for multihop).
    pub tag: u32,
    /// Next neighbor relay along the backup route.
    pub next_hop: NodeId,
    /// Optional explicit UDP link address from `neighbor_links`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_hop_addr: Option<EndpointAddr>,
    /// Remaining relay hops from entry (`1` or `2`).
    pub hops: u8,
}

/// Entry relay forwarding policy for one `(exit, cp, service_class)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardRule {
    /// Exit relay full Ed25519 public key (`!= relay`).
    pub exit: NodeId,
    /// Ticket constraint profile identifier matched against authenticated sessions.
    pub cp: u8,
    /// Traffic class (`"interactive"` or `"bulk"`).
    pub service_class: RelayServiceClass,
    /// Eligible network fraction in thousandths (`0..=1000`).
    pub share: u16,
    /// Weighted candidate paths (`1..=8`) with unique tags.
    pub paths: Vec<ForwardPath>,
    /// Optional local fast-failover route used when no primary path is healthy.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub backup: Option<ForwardTarget>,
}

/// Intermediate transit forwarding rule keyed by `path_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitRule {
    /// Path label selected by an entry relay (`>= 1`).
    pub tag: u32,
    /// Intended exit relay full Ed25519 public key (`!= relay`).
    pub exit: NodeId,
    /// Next-hop neighbor relay (`== exit` under the 3-relay ceiling).
    pub next_hop: NodeId,
    /// Optional explicit UDP link address from `neighbor_links`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_hop_addr: Option<EndpointAddr>,
    /// Optional fast-failover neighbor relay (`== exit` on a distinct link address).
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub backup_next_hop: Option<NodeId>,
    /// Optional explicit UDP link address for `backup_next_hop`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub backup_next_hop_addr: Option<EndpointAddr>,
}

/// Relay neighbors and optional multihop forwarding rules supplied by the
/// region's signed routing table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingTable {
    /// The full public key of the relay for which the table was issued.
    pub relay: NodeId,
    /// Monotonically increasing table revision (`>= 1`).
    pub version: u64,
    /// Expiry in Unix seconds.
    pub exp: u64,
    /// Full Ed25519 public keys of the allowed neighbors.
    pub neighbors: Vec<NodeId>,
    /// Optional pinned UDP link endpoints for neighbors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub neighbor_links: Vec<NeighborLink>,
    /// Optional entry forwarding rules keyed by `(exit, cp, service_class)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward: Vec<ForwardRule>,
    /// Optional intermediate transit forwarding entries keyed by `tag`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transit: Vec<TransitRule>,
}

/// Pre-indexed immutable view of a [`RoutingTable`] for O(1) forwarding lookups.
///
/// The index maps are constructed once when a verified table is installed and
/// never mutated afterwards because `&mut RoutingTable` is intentionally not
/// exposed.
#[derive(Debug, Clone)]
pub struct IndexedRoutingTable {
    table: RoutingTable,
    forward_index: HashMap<(RelayWireId, u8, RelayServiceClass), usize>,
    transit_index: HashMap<u32, usize>,
    neighbor_set: HashSet<NodeId>,
}

impl IndexedRoutingTable {
    /// Builds O(1) forward, transit, and neighbor indexes from `table`.
    pub fn new(table: RoutingTable) -> Self {
        let mut forward_index = HashMap::with_capacity(table.forward.len());
        for (idx, rule) in table.forward.iter().enumerate() {
            forward_index
                .entry((relay_wire_id(rule.exit), rule.cp, rule.service_class))
                .or_insert(idx);
        }
        let mut transit_index = HashMap::with_capacity(table.transit.len());
        for (idx, rule) in table.transit.iter().enumerate() {
            transit_index.entry(rule.tag).or_insert(idx);
        }
        let mut neighbor_set = HashSet::with_capacity(table.neighbors.len());
        for &peer in &table.neighbors {
            neighbor_set.insert(peer);
        }
        Self {
            table,
            forward_index,
            transit_index,
            neighbor_set,
        }
    }

    /// Returns a shared reference to the underlying [`RoutingTable`].
    pub fn table(&self) -> &RoutingTable {
        &self.table
    }

    /// Consumes the indexed view and returns the underlying [`RoutingTable`].
    pub fn into_inner(self) -> RoutingTable {
        self.table
    }

    /// Returns `true` if `peer` is listed in the table's allowed `neighbors`.
    pub fn contains_neighbor(&self, peer: &NodeId) -> bool {
        self.neighbor_set.contains(peer)
    }

    /// Looks up a `forward` rule by `(exit, cp, service_class)` in O(1) time.
    pub fn find_forward_rule(
        &self,
        exit: RelayWireId,
        cp: u8,
        service_class: RelayServiceClass,
    ) -> Option<&ForwardRule> {
        self.forward_index
            .get(&(exit, cp, service_class))
            .map(|&idx| &self.table.forward[idx])
    }

    /// Looks up a `transit` rule by `path_tag` in O(1) time.
    pub fn find_transit_rule(&self, path_tag: u32) -> Option<&TransitRule> {
        self.transit_index
            .get(&path_tag)
            .map(|&idx| &self.table.transit[idx])
    }

    /// Evaluates eligibility and deterministically selects a path from an already-resolved rule.
    pub fn select_forward_path_for_rule(
        &self,
        rule: &ForwardRule,
        query: &ForwardFlowQuery,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<SelectedForwardPath, ForwardReject> {
        select_forward_path_with_rule(
            relay_wire_id(self.table.relay),
            rule,
            query,
            |exit| self.neighbor_set.contains(&exit),
            link_healthy,
        )
    }

    /// Deterministically selects a forwarding path for an entry `MULTIHOP_SEND` flow in O(1) time.
    pub fn select_forward_path(
        &self,
        query: &ForwardFlowQuery,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<SelectedForwardPath, ForwardReject> {
        let entry_wire = relay_wire_id(self.table.relay);
        if query.exit == entry_wire {
            return Err(ForwardReject::NoRoute);
        }
        let rule = self
            .find_forward_rule(query.exit, query.cp, query.service_class)
            .ok_or(ForwardReject::NotOffered)?;
        select_forward_path_with_rule(
            entry_wire,
            rule,
            query,
            |exit| self.neighbor_set.contains(&exit),
            link_healthy,
        )
    }

    /// Resolves both the exit relay identity and forwarding step for an intermediate relay in one O(1) lookup.
    pub fn lookup_transit_with_exit(
        &self,
        path_tag: u32,
        remaining_hops: u8,
        destination: RelayWireId,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<(NodeId, TransitForwardStep), ForwardReject> {
        let new_hops = validate_transit_hops(remaining_hops)?;
        if path_tag == 0 || destination == relay_wire_id(self.table.relay) {
            return Err(ForwardReject::NoRoute);
        }
        let rule = self
            .find_transit_rule(path_tag)
            .filter(|r| relay_wire_id(r.exit) == destination)
            .ok_or(ForwardReject::NoRoute)?;
        let step = evaluate_transit_rule(rule, new_hops, destination, link_healthy)?;
        Ok((rule.exit, step))
    }

    /// Resolves the next hop and decremented hop budget for an intermediate relay in O(1) time.
    pub fn lookup_transit(
        &self,
        path_tag: u32,
        remaining_hops: u8,
        destination: RelayWireId,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<TransitForwardStep, ForwardReject> {
        self.lookup_transit_with_exit(path_tag, remaining_hops, destination, link_healthy)
            .map(|(_, step)| step)
    }
}

impl From<RoutingTable> for IndexedRoutingTable {
    fn from(table: RoutingTable) -> Self {
        Self::new(table)
    }
}

impl Deref for IndexedRoutingTable {
    type Target = RoutingTable;

    fn deref(&self) -> &Self::Target {
        &self.table
    }
}

/// Entry flow query passed to [`RoutingTable::select_forward_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardFlowQuery {
    /// Target exit relay 8-byte wire identifier.
    pub exit: RelayWireId,
    /// Ticket constraint profile (`0` when omitted on an `mh: true` ticket).
    pub cp: u8,
    /// Traffic class (`"interactive"` or `"bulk"`).
    pub service_class: RelayServiceClass,
    /// Authenticated sender session 8-byte transit network identifier.
    pub sender_network: RelayNetworkId,
    /// Authenticated sending node public key.
    pub src: NodeId,
    /// Intended destination node public key.
    pub dst: NodeId,
}

/// Entry path choice produced by [`RoutingTable::select_forward_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedForwardPath {
    /// Label to stamp in the outgoing `TRANSIT` frame.
    pub path_tag: u32,
    /// Neighbor relay that receives the `TRANSIT` frame.
    pub next_hop: NodeId,
    /// Explicit link endpoint override, when configured by the selected path.
    pub next_hop_addr: Option<EndpointAddr>,
    /// Initial `remaining_hops` value (`1` or `2`).
    pub remaining_hops: u8,
    /// True when the rule's `backup` target was chosen over unhealthy primaries.
    pub is_backup: bool,
    /// True when no rule target was healthy and direct `exit` fallback was chosen.
    pub is_direct_fallback: bool,
}

/// Intermediate relay forwarding step produced by [`RoutingTable::lookup_transit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitForwardStep {
    /// Neighbor relay that receives the rewritten `TRANSIT` frame.
    pub next_hop: NodeId,
    /// Explicit link endpoint override, when configured on the rule.
    pub next_hop_addr: Option<EndpointAddr>,
    /// Decremented `remaining_hops` value (`>= 1`).
    pub remaining_hops: u8,
    /// True when `backup_next_hop` was used instead of the primary next hop.
    pub is_backup: bool,
}

/// Why an entry or intermediate relay could not forward a multihop envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardReject {
    /// Sender is outside `share`, no matching rule exists, or ticket lacks `mh`.
    NotOffered,
    /// A matching rule/label existed (or transit lookup failed) with no healthy route.
    NoRoute,
    /// Hop budget reached zero before arrival at destination.
    HopsExhausted,
    /// Hop budget exceeded the protocol ceiling (`> 2`).
    HopLimitExceeded,
}

/// Why a route table was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoutingTableError {
    /// The signed file length is outside the allowed range.
    #[error("routing table file length out of range")]
    Length,
    /// The contents do not match the route table schema or invariants.
    #[error("invalid routing table payload")]
    Payload,
    /// No configured regional key verified the signature.
    #[error("invalid routing table signature")]
    Signature,
    /// The signed recipient is not the local relay.
    #[error("routing table is for another relay")]
    Recipient,
    /// The signed table has reached its expiry time.
    #[error("routing table expired")]
    Expired,
}

impl RoutingTable {
    /// Builds a neighbor-only routing table with no multihop forwarding rules.
    pub fn new(relay: NodeId, version: u64, exp: u64, neighbors: Vec<NodeId>) -> Self {
        Self {
            relay,
            version,
            exp,
            neighbors,
            neighbor_links: Vec::new(),
            forward: Vec::new(),
            transit: Vec::new(),
        }
    }

    /// Parses and validates a bounded unsigned payload. A relay must use [Self::verify_file].
    pub fn decode_payload(bytes: &[u8]) -> Result<Self, RoutingTableError> {
        if bytes.is_empty() || bytes.len() + SIGNATURE_LEN > MAX_ROUTING_TABLE_FILE {
            return Err(RoutingTableError::Length);
        }
        let table: Self = crate::json::from_slice(bytes).map_err(|_| RoutingTableError::Payload)?;
        table.validate()?;
        Ok(table)
    }

    /// Verifies the exact JSON bytes and trailing 64-byte signature before parsing.
    pub fn verify_file(
        bytes: &[u8],
        regional_keys: &[NodeId],
        relay: NodeId,
        now: u64,
    ) -> Result<Self, RoutingTableError> {
        if !(SIGNATURE_LEN + 1..=MAX_ROUTING_TABLE_FILE).contains(&bytes.len()) {
            return Err(RoutingTableError::Length);
        }
        let (payload, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
        let input = routing_table_signing_input(payload);
        if !regional_keys.iter().any(|key| {
            UnparsedPublicKey::new(&ED25519, key.as_bytes())
                .verify(&input, signature)
                .is_ok()
        }) {
            return Err(RoutingTableError::Signature);
        }
        let table = Self::decode_payload(payload)?;
        if table.relay != relay {
            return Err(RoutingTableError::Recipient);
        }
        if table.exp <= now {
            return Err(RoutingTableError::Expired);
        }
        Ok(table)
    }

    /// Validates all structural, uniqueness, capacity, and hop invariants.
    pub fn validate(&self) -> Result<(), RoutingTableError> {
        if self.version == 0 || self.version > crate::json::MAX_JSON_SAFE_INT as u64 {
            return Err(RoutingTableError::Payload);
        }
        let (mut wire_ids, neighbor_set) = self.validate_neighbors()?;
        let link_addrs = self.validate_neighbor_links(&neighbor_set)?;
        self.validate_forward_rules(&mut wire_ids, &neighbor_set, &link_addrs)?;
        self.validate_transit_rules(&mut wire_ids, &neighbor_set, &link_addrs)?;
        Ok(())
    }

    /// Validates invariants and encodes canonical compact JSON bytes fitting the file ceiling.
    pub fn encode_payload(&self) -> Result<Vec<u8>, RoutingTableError> {
        self.validate()?;
        let payload = serde_json::to_vec(self).map_err(|_| RoutingTableError::Payload)?;
        if payload.is_empty() || payload.len() + SIGNATURE_LEN > MAX_ROUTING_TABLE_FILE {
            return Err(RoutingTableError::Length);
        }
        Ok(payload)
    }

    /// Sorts table entries deterministically while keeping `neighbor_links[].addrs`
    /// priority order intact.
    pub fn canonicalize(&mut self) {
        self.neighbors.sort_by_key(|k| *k.as_bytes());
        self.neighbor_links
            .sort_by_key(|link| *link.peer.as_bytes());
        self.forward
            .sort_by_key(|rule| (*rule.exit.as_bytes(), rule.cp, rule.service_class));
        for rule in &mut self.forward {
            rule.paths
                .sort_by_key(|p| (p.tag, *p.next_hop.as_bytes(), p.next_hop_addr));
        }
        self.transit.sort_by_key(|rule| rule.tag);
    }

    /// Returns true once the table has reached or passed its expiry timestamp.
    pub fn is_expired(&self, now: u64) -> bool {
        self.exp <= now
    }

    /// Computes the expiry deadline (`min(replaced_at + 120s, old_exp)`) for a
    /// superseded transit rule during the grace handover window.
    pub fn transit_grace_deadline(&self, replaced_at_unix: u64) -> u64 {
        replaced_at_unix
            .saturating_add(TRANSIT_LABEL_GRACE_SECS)
            .min(self.exp)
    }

    /// Returns configured UDP link addresses for a neighbor, if pinned explicitly.
    pub fn neighbor_addrs(&self, peer: NodeId) -> Option<&[EndpointAddr]> {
        self.neighbor_links
            .iter()
            .find(|link| link.peer == peer)
            .map(|link| link.addrs.as_slice())
    }

    /// Deterministically selects a forwarding path for an entry `MULTIHOP_SEND` flow.
    pub fn select_forward_path(
        &self,
        query: &ForwardFlowQuery,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<SelectedForwardPath, ForwardReject> {
        let entry_wire = relay_wire_id(self.relay);
        if query.exit == entry_wire {
            return Err(ForwardReject::NoRoute);
        }
        let rule = self
            .forward
            .iter()
            .find(|r| {
                relay_wire_id(r.exit) == query.exit
                    && r.cp == query.cp
                    && r.service_class == query.service_class
            })
            .ok_or(ForwardReject::NotOffered)?;
        select_forward_path_with_rule(
            entry_wire,
            rule,
            query,
            |exit| self.neighbors.contains(&exit),
            link_healthy,
        )
    }

    /// Resolves the next hop and decremented hop budget for an intermediate relay.
    pub fn lookup_transit(
        &self,
        path_tag: u32,
        remaining_hops: u8,
        destination: RelayWireId,
        link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
    ) -> Result<TransitForwardStep, ForwardReject> {
        let new_hops = validate_transit_hops(remaining_hops)?;
        if path_tag == 0 || destination == relay_wire_id(self.relay) {
            return Err(ForwardReject::NoRoute);
        }
        let rule = self
            .transit
            .iter()
            .find(|r| r.tag == path_tag && relay_wire_id(r.exit) == destination)
            .ok_or(ForwardReject::NoRoute)?;
        evaluate_transit_rule(rule, new_hops, destination, link_healthy)
    }

    fn validate_neighbors(
        &self,
    ) -> Result<(HashMap<RelayWireId, NodeId>, HashSet<NodeId>), RoutingTableError> {
        if self.neighbors.len() > MAX_ROUTING_NEIGHBORS {
            return Err(RoutingTableError::Payload);
        }
        let mut wire_ids = HashMap::with_capacity(self.neighbors.len() + 1);
        wire_ids.insert(relay_wire_id(self.relay), self.relay);
        let mut neighbor_set = HashSet::with_capacity(self.neighbors.len());
        for &peer in &self.neighbors {
            if wire_ids.insert(relay_wire_id(peer), peer).is_some() {
                return Err(RoutingTableError::Payload);
            }
            neighbor_set.insert(peer);
        }
        Ok((wire_ids, neighbor_set))
    }

    fn validate_neighbor_links(
        &self,
        neighbors: &HashSet<NodeId>,
    ) -> Result<HashMap<NodeId, Vec<EndpointAddr>>, RoutingTableError> {
        if self.neighbor_links.len() > MAX_ROUTING_NEIGHBORS {
            return Err(RoutingTableError::Payload);
        }
        let mut link_addrs = HashMap::with_capacity(self.neighbor_links.len());
        for link in &self.neighbor_links {
            if !neighbors.contains(&link.peer)
                || !(1..=MAX_NEIGHBOR_LINK_ADDRS).contains(&link.addrs.len())
                || link_addrs.contains_key(&link.peer)
            {
                return Err(RoutingTableError::Payload);
            }
            let mut seen = HashSet::with_capacity(link.addrs.len());
            for &addr in &link.addrs {
                if addr.is_unspecified() || !seen.insert(addr) {
                    return Err(RoutingTableError::Payload);
                }
            }
            link_addrs.insert(link.peer, link.addrs.clone());
        }
        Ok(link_addrs)
    }

    fn validate_forward_rules(
        &self,
        wire_ids: &mut HashMap<RelayWireId, NodeId>,
        neighbors: &HashSet<NodeId>,
        link_addrs: &HashMap<NodeId, Vec<EndpointAddr>>,
    ) -> Result<(), RoutingTableError> {
        if self.forward.len() > MAX_FORWARD_RULES {
            return Err(RoutingTableError::Payload);
        }
        let mut seen_keys = HashSet::with_capacity(self.forward.len());
        for rule in &self.forward {
            register_exit(wire_ids, self.relay, rule.exit)?;
            if !seen_keys.insert((rule.exit, rule.cp, rule.service_class))
                || rule.share > MAX_MULTIHOP_SHARE
                || !(1..=MAX_PATHS_PER_FORWARD_RULE).contains(&rule.paths.len())
            {
                return Err(RoutingTableError::Payload);
            }
            let mut seen_tags = HashSet::with_capacity(rule.paths.len());
            for path in &rule.paths {
                if !seen_tags.insert(path.tag)
                    || !(1..=MAX_FORWARD_PATH_WEIGHT).contains(&path.weight)
                {
                    return Err(RoutingTableError::Payload);
                }
                validate_hop(path.next_hop, path.next_hop_addr, neighbors, link_addrs)?;
                validate_target_tag_and_hops(path.tag, path.hops, path.next_hop, rule.exit)?;
            }
            if let Some(backup) = rule.backup {
                if seen_tags.contains(&backup.tag) {
                    return Err(RoutingTableError::Payload);
                }
                validate_hop(backup.next_hop, backup.next_hop_addr, neighbors, link_addrs)?;
                validate_target_tag_and_hops(backup.tag, backup.hops, backup.next_hop, rule.exit)?;
            }
        }
        Ok(())
    }

    fn validate_transit_rules(
        &self,
        wire_ids: &mut HashMap<RelayWireId, NodeId>,
        neighbors: &HashSet<NodeId>,
        link_addrs: &HashMap<NodeId, Vec<EndpointAddr>>,
    ) -> Result<(), RoutingTableError> {
        if self.transit.len() > MAX_TRANSIT_RULES {
            return Err(RoutingTableError::Payload);
        }
        let mut seen_tags = HashSet::with_capacity(self.transit.len());
        for rule in &self.transit {
            if rule.tag == 0 || !seen_tags.insert(rule.tag) {
                return Err(RoutingTableError::Payload);
            }
            register_exit(wire_ids, self.relay, rule.exit)?;
            validate_hop(rule.next_hop, rule.next_hop_addr, neighbors, link_addrs)?;
            // Under the 3-relay ceiling, an intermediate transit hop has 1 hop left.
            if rule.next_hop != rule.exit {
                return Err(RoutingTableError::Payload);
            }
            match (rule.backup_next_hop, rule.backup_next_hop_addr) {
                (None, Some(_)) => return Err(RoutingTableError::Payload),
                (None, None) => {}
                (Some(backup), backup_addr) => {
                    validate_hop(backup, backup_addr, neighbors, link_addrs)?;
                    if backup != rule.exit
                        || (backup, backup_addr) == (rule.next_hop, rule.next_hop_addr)
                    {
                        return Err(RoutingTableError::Payload);
                    }
                }
            }
        }
        Ok(())
    }
}

fn register_exit(
    wire_ids: &mut HashMap<RelayWireId, NodeId>,
    local: NodeId,
    exit: NodeId,
) -> Result<(), RoutingTableError> {
    if exit == local {
        return Err(RoutingTableError::Payload);
    }
    let wire = relay_wire_id(exit);
    if let Some(&existing) = wire_ids.get(&wire) {
        if existing != exit {
            return Err(RoutingTableError::Payload);
        }
    } else {
        wire_ids.insert(wire, exit);
    }
    Ok(())
}

fn validate_hop(
    next_hop: NodeId,
    next_hop_addr: Option<EndpointAddr>,
    neighbors: &HashSet<NodeId>,
    link_addrs: &HashMap<NodeId, Vec<EndpointAddr>>,
) -> Result<(), RoutingTableError> {
    if !neighbors.contains(&next_hop) {
        return Err(RoutingTableError::Payload);
    }
    if let Some(addr) = next_hop_addr {
        if addr.is_unspecified()
            || !link_addrs
                .get(&next_hop)
                .is_some_and(|addrs| addrs.contains(&addr))
        {
            return Err(RoutingTableError::Payload);
        }
    }
    Ok(())
}

fn validate_target_tag_and_hops(
    tag: u32,
    hops: u8,
    next_hop: NodeId,
    exit: NodeId,
) -> Result<(), RoutingTableError> {
    match hops {
        1 if tag == 0 && next_hop == exit => Ok(()),
        2 if tag >= 1 && next_hop != exit => Ok(()),
        _ => Err(RoutingTableError::Payload),
    }
}

fn select_forward_path_with_rule(
    entry_wire: RelayWireId,
    rule: &ForwardRule,
    query: &ForwardFlowQuery,
    has_neighbor: impl Fn(NodeId) -> bool,
    link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
) -> Result<SelectedForwardPath, ForwardReject> {
    if query.exit == entry_wire {
        return Err(ForwardReject::NoRoute);
    }
    if !multihop_eligible(query.sender_network, entry_wire, query.exit, rule.share) {
        return Err(ForwardReject::NotOffered);
    }
    if let Some(best) = select_best_hrw(rule, query, entry_wire, &link_healthy) {
        return Ok(best);
    }
    if let Some(backup) = rule.backup {
        if (1..=MAX_REMAINING_RELAY_HOPS).contains(&backup.hops)
            && link_healthy(backup.next_hop, backup.next_hop_addr)
        {
            return Ok(SelectedForwardPath {
                path_tag: backup.tag,
                next_hop: backup.next_hop,
                next_hop_addr: backup.next_hop_addr,
                remaining_hops: backup.hops,
                is_backup: true,
                is_direct_fallback: false,
            });
        }
    }
    if has_neighbor(rule.exit) && link_healthy(rule.exit, None) {
        return Ok(SelectedForwardPath {
            path_tag: 0,
            next_hop: rule.exit,
            next_hop_addr: None,
            remaining_hops: 1,
            is_backup: false,
            is_direct_fallback: true,
        });
    }
    Err(ForwardReject::NoRoute)
}

fn validate_transit_hops(remaining_hops: u8) -> Result<u8, ForwardReject> {
    if remaining_hops == 0 {
        return Err(ForwardReject::HopsExhausted);
    }
    if remaining_hops > MAX_REMAINING_RELAY_HOPS {
        return Err(ForwardReject::HopLimitExceeded);
    }
    let new_hops = remaining_hops - 1;
    if new_hops == 0 {
        return Err(ForwardReject::HopsExhausted);
    }
    Ok(new_hops)
}

fn evaluate_transit_rule(
    rule: &TransitRule,
    new_hops: u8,
    destination: RelayWireId,
    link_healthy: impl Fn(NodeId, Option<EndpointAddr>) -> bool,
) -> Result<TransitForwardStep, ForwardReject> {
    if link_healthy(rule.next_hop, rule.next_hop_addr)
        && (new_hops > 1 || relay_wire_id(rule.next_hop) == destination)
    {
        return Ok(TransitForwardStep {
            next_hop: rule.next_hop,
            next_hop_addr: rule.next_hop_addr,
            remaining_hops: new_hops,
            is_backup: false,
        });
    }
    if let Some(backup) = rule.backup_next_hop {
        if link_healthy(backup, rule.backup_next_hop_addr)
            && (new_hops > 1 || relay_wire_id(backup) == destination)
        {
            return Ok(TransitForwardStep {
                next_hop: backup,
                next_hop_addr: rule.backup_next_hop_addr,
                remaining_hops: new_hops,
                is_backup: true,
            });
        }
    }
    Err(ForwardReject::NoRoute)
}

fn select_best_hrw(
    rule: &ForwardRule,
    query: &ForwardFlowQuery,
    entry_wire: RelayWireId,
    link_healthy: &impl Fn(NodeId, Option<EndpointAddr>) -> bool,
) -> Option<SelectedForwardPath> {
    let mut best: Option<(f64, ForwardPath)> = None;
    for &path in &rule.paths {
        if path.weight == 0
            || !(1..=MAX_REMAINING_RELAY_HOPS).contains(&path.hops)
            || !link_healthy(path.next_hop, path.next_hop_addr)
        {
            continue;
        }
        let score = hrw_score(query, entry_wire, path.tag, path.weight);
        let better = match best {
            None => true,
            Some((best_score, best_path)) => match score.total_cmp(&best_score) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => {
                    (path.tag, *path.next_hop.as_bytes())
                        < (best_path.tag, *best_path.next_hop.as_bytes())
                }
            },
        };
        if better {
            best = Some((score, path));
        }
    }
    best.map(|(_, path)| SelectedForwardPath {
        path_tag: path.tag,
        next_hop: path.next_hop,
        next_hop_addr: path.next_hop_addr,
        remaining_hops: path.hops,
        is_backup: false,
        is_direct_fallback: false,
    })
}

fn hrw_score(query: &ForwardFlowQuery, entry: RelayWireId, tag: u32, weight: u16) -> f64 {
    let mut input = [0u8; 19 + 1 + 8 + 32 + 32 + 8 + 8 + 4];
    let mut offset = 0;
    for chunk in [
        RELAY_HRW_TAG,
        &[0][..],
        &query.sender_network[..],
        query.src.as_bytes(),
        query.dst.as_bytes(),
        &entry[..],
        &query.exit[..],
        &tag.to_be_bytes()[..],
    ] {
        input[offset..offset + chunk.len()].copy_from_slice(chunk);
        offset += chunk.len();
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &input);
    let raw = u64::from_be_bytes(
        digest.as_ref()[..8]
            .try_into()
            .expect("SHA-256 digest is 32 bytes"),
    );
    // Offset by 0.5 ULPs of 53-bit precision so u stays strictly in (0.0, 1.0)
    // and -ln(u) is always finite and positive.
    let u = (((raw >> 11) as f64) + 0.5) / ((1u64 << 53) as f64);
    -u.ln() / f64::from(weight)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NetworkId;
    use crate::relay::relay_network_id;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::net::Ipv4Addr;

    fn sign_table(signer: &Ed25519KeyPair, table: &RoutingTable) -> Vec<u8> {
        let mut file = table.encode_payload().expect("valid table");
        let signature = signer.sign(&routing_table_signing_input(&file));
        file.extend_from_slice(signature.as_ref());
        file
    }

    fn full_sample_table() -> RoutingTable {
        let entry = NodeId::from_bytes([0x04; 32]);
        let mid_bravo = NodeId::from_bytes([0x05; 32]);
        let mid_delta = NodeId::from_bytes([0x07; 32]);
        let exit = NodeId::from_bytes([0x06; 32]);
        let leased = EndpointAddr::new(Ipv4Addr::new(10, 8, 0, 5), 7301);
        let public = EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 5), 7301);
        let exit_addr = EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 6), 7301);
        let exit_leased = EndpointAddr::new(Ipv4Addr::new(10, 8, 0, 6), 7301);
        RoutingTable {
            relay: entry,
            version: 7,
            exp: 1_760_003_600,
            neighbors: vec![mid_bravo, exit, mid_delta],
            neighbor_links: vec![
                NeighborLink {
                    peer: mid_bravo,
                    addrs: vec![leased, public],
                },
                NeighborLink {
                    peer: exit,
                    addrs: vec![exit_leased, exit_addr],
                },
                NeighborLink {
                    peer: mid_delta,
                    addrs: vec![EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 7), 7301)],
                },
            ],
            forward: vec![ForwardRule {
                exit,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                share: 1000,
                paths: vec![
                    ForwardPath {
                        tag: 10,
                        next_hop: mid_bravo,
                        next_hop_addr: Some(leased),
                        hops: 2,
                        weight: 7000,
                    },
                    ForwardPath {
                        tag: 11,
                        next_hop: mid_delta,
                        next_hop_addr: None,
                        hops: 2,
                        weight: 3000,
                    },
                ],
                backup: Some(ForwardTarget {
                    tag: 0,
                    next_hop: exit,
                    next_hop_addr: Some(exit_addr),
                    hops: 1,
                }),
            }],
            transit: vec![TransitRule {
                tag: 42,
                exit,
                next_hop: exit,
                next_hop_addr: Some(exit_leased),
                backup_next_hop: Some(exit),
                backup_next_hop_addr: Some(exit_addr),
            }],
        }
    }

    #[test]
    fn a_table_must_be_signed_for_this_relay_and_unexpired() {
        let signer = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
        let key = NodeId::from_slice(signer.public_key().as_ref()).unwrap();
        let relay = NodeId::from_bytes([4; 32]);
        let table = RoutingTable::new(relay, 1, 100, vec![NodeId::from_bytes([5; 32])]);
        let mut file = sign_table(&signer, &table);
        assert_eq!(
            RoutingTable::verify_file(&file, &[key], relay, 99).unwrap(),
            table
        );
        // Empty optional fields stay omitted, so the signed bytes have one form.
        let minimal_json = br#"{"relay":"0404040404040404040404040404040404040404040404040404040404040404","version":1,"exp":100,"neighbors":["0505050505050505050505050505050505050505050505050505050505050505"]}"#;
        assert_eq!(table.encode_payload().unwrap(), minimal_json);

        assert_eq!(
            RoutingTable::verify_file(&file, &[key], table.neighbors[0], 99),
            Err(RoutingTableError::Recipient)
        );
        assert_eq!(
            RoutingTable::verify_file(&file, &[key], relay, 100),
            Err(RoutingTableError::Expired)
        );
        file[0] ^= 1;
        assert_eq!(
            RoutingTable::verify_file(&file, &[key], relay, 99),
            Err(RoutingTableError::Signature)
        );
        assert_eq!(
            RoutingTable::verify_file(&vec![0; MAX_ROUTING_TABLE_FILE + 1], &[key], relay, 99),
            Err(RoutingTableError::Length)
        );
    }

    #[test]
    fn extended_table_round_trips_and_enforces_schema_bounds() {
        let signer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let key = NodeId::from_slice(signer.public_key().as_ref()).unwrap();
        let mut table = full_sample_table();
        table.canonicalize();
        let file = sign_table(&signer, &table);
        let decoded = RoutingTable::verify_file(&file, &[key], table.relay, 1_760_000_000)
            .expect("verify extended table");
        assert_eq!(decoded, table);
        assert_eq!(table.transit_grace_deadline(1_760_003_550), 1_760_003_600);
        assert_eq!(table.transit_grace_deadline(1_760_000_000), 1_760_000_120);

        // Version 0 is rejected.
        let mut bad_ver = table.clone();
        bad_ver.version = 0;
        assert_eq!(bad_ver.validate(), Err(RoutingTableError::Payload));

        // 8-byte wire ID collision between exit and another key is rejected.
        let mut wire_collision = table.clone();
        let mut colliding = [0x06; 32];
        colliding[31] = 0x99;
        wire_collision.forward.push(ForwardRule {
            exit: NodeId::from_bytes(colliding),
            cp: 1,
            service_class: RelayServiceClass::Bulk,
            share: 500,
            paths: vec![ForwardPath {
                tag: 99,
                next_hop: NodeId::from_bytes([0x05; 32]),
                next_hop_addr: None,
                hops: 2,
                weight: 1,
            }],
            backup: None,
        });
        assert_eq!(wire_collision.validate(), Err(RoutingTableError::Payload));

        // Explicit JSON null for optional fields must be rejected.
        let null_backup = String::from_utf8(table.encode_payload().unwrap())
            .unwrap()
            .replace(r#""paths":["#, r#""backup":null,"paths":["#);
        let err = RoutingTable::decode_payload(null_backup.as_bytes()).unwrap_err();
        assert_eq!(err, RoutingTableError::Payload);

        // Inconsistent hops / tag pairs are rejected.
        let mut bad_tag_hops = table.clone();
        bad_tag_hops.forward[0].paths[0].hops = 1;
        assert_eq!(bad_tag_hops.validate(), Err(RoutingTableError::Payload));

        // Zero tag in transit rule is rejected.
        let mut zero_transit = table.clone();
        zero_transit.transit[0].tag = 0;
        assert_eq!(zero_transit.validate(), Err(RoutingTableError::Payload));

        // Out-of-range weight and share are rejected.
        let mut bad_weight = table.clone();
        bad_weight.forward[0].paths[0].weight = 0;
        assert_eq!(bad_weight.validate(), Err(RoutingTableError::Payload));
        let mut bad_share = table;
        bad_share.forward[0].share = MAX_MULTIHOP_SHARE + 1;
        assert_eq!(bad_share.validate(), Err(RoutingTableError::Payload));
    }

    #[test]
    fn hrw_selection_failover_and_transit_lookup_are_deterministic() {
        let table = full_sample_table();
        let exit_wire = relay_wire_id(NodeId::from_bytes([0x06; 32]));
        let mid_bravo = NodeId::from_bytes([0x05; 32]);
        let mid_delta = NodeId::from_bytes([0x07; 32]);
        let exit = NodeId::from_bytes([0x06; 32]);
        let net = relay_network_id(NetworkId::from_bytes([0x11; 16]));
        let src = NodeId::from_bytes([0x12; 32]);
        let dst = NodeId::from_bytes([0x13; 32]);

        let query = ForwardFlowQuery {
            exit: exit_wire,
            cp: 0,
            service_class: RelayServiceClass::Interactive,
            sender_network: net,
            src,
            dst,
        };

        // Deterministic known selection with all links healthy.
        let pick1 = table
            .select_forward_path(&query, |_, _| true)
            .expect("select primary path");
        let pick2 = table
            .select_forward_path(&query, |_, _| true)
            .expect("deterministic repeat");
        assert_eq!(pick1, pick2);
        assert!(!pick1.is_backup && !pick1.is_direct_fallback);
        assert_eq!(pick1.remaining_hops, 2);

        // Removing the non-selected path preserves the existing flow's selection (HRW property).
        let other_hop = if pick1.next_hop == mid_bravo {
            mid_delta
        } else {
            mid_bravo
        };
        let still_same = table
            .select_forward_path(&query, |hop, _| hop != other_hop)
            .expect("unrelated link down keeps flow");
        assert_eq!(still_same.path_tag, pick1.path_tag);

        // Failing both primary hops picks the rule's backup target.
        let backup_pick = table
            .select_forward_path(&query, |hop, _| hop == exit)
            .expect("backup path selected");
        assert!(backup_pick.is_backup);
        assert_eq!(backup_pick.path_tag, 0);
        assert_eq!(backup_pick.remaining_hops, 1);

        // Removing backup target address falls back directly to exit on default addr.
        let direct_fallback = table
            .select_forward_path(&query, |hop, addr| hop == exit && addr.is_none())
            .expect("direct fallback selected");
        assert!(direct_fallback.is_direct_fallback);
        assert_eq!(direct_fallback.next_hop, exit);
        assert_eq!(direct_fallback.remaining_hops, 1);

        // Intermediate transit lookup decrements hops and fails over to backup link.
        let step = table
            .lookup_transit(42, 2, exit_wire, |_, _| true)
            .expect("primary transit step");
        assert_eq!(step.remaining_hops, 1);
        assert!(!step.is_backup);

        let leased = EndpointAddr::new(Ipv4Addr::new(10, 8, 0, 6), 7301);
        let failover_step = table
            .lookup_transit(42, 2, exit_wire, |_, addr| addr != Some(leased))
            .expect("backup transit step");
        assert_eq!(failover_step.remaining_hops, 1);
        assert!(failover_step.is_backup);
        assert_eq!(
            failover_step.next_hop_addr,
            Some(EndpointAddr::new(Ipv4Addr::new(203, 0, 113, 6), 7301))
        );

        assert_eq!(
            table.lookup_transit(42, 1, exit_wire, |_, _| true),
            Err(ForwardReject::HopsExhausted)
        );
        assert_eq!(
            table.lookup_transit(42, 0, exit_wire, |_, _| true),
            Err(ForwardReject::HopsExhausted)
        );
        assert_eq!(
            table.lookup_transit(42, 3, exit_wire, |_, _| true),
            Err(ForwardReject::HopLimitExceeded)
        );
    }

    #[test]
    fn indexed_routing_table_matches_linear_lookups_across_all_paths() {
        let mut table = full_sample_table();
        let entry = table.relay;
        let entry_wire = relay_wire_id(entry);
        let mid_bravo = NodeId::from_bytes([0x05; 32]);
        let exit = NodeId::from_bytes([0x06; 32]);
        let exit_wire = relay_wire_id(exit);
        let unknown_exit = NodeId::from_bytes([0x09; 32]);
        let unknown_wire = relay_wire_id(unknown_exit);
        let leased = EndpointAddr::new(Ipv4Addr::new(10, 8, 0, 6), 7301);

        // Add an ineligible (share = 0) bulk rule to exercise NotOffered on a matched rule.
        table.forward.push(ForwardRule {
            exit,
            cp: 0,
            service_class: RelayServiceClass::Bulk,
            share: 0,
            paths: vec![ForwardPath {
                tag: 20,
                next_hop: mid_bravo,
                next_hop_addr: None,
                hops: 2,
                weight: 100,
            }],
            backup: None,
        });

        let indexed = IndexedRoutingTable::new(table.clone());
        assert_eq!(indexed.table(), &table);
        assert!(indexed.contains_neighbor(&exit));
        assert!(indexed.contains_neighbor(&mid_bravo));
        assert!(!indexed.contains_neighbor(&unknown_exit));

        let net = relay_network_id(NetworkId::from_bytes([0x11; 16]));
        let src = NodeId::from_bytes([0x12; 32]);
        let dst = NodeId::from_bytes([0x13; 32]);

        let queries = [
            // Active hit
            ForwardFlowQuery {
                exit: exit_wire,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                sender_network: net,
                src,
                dst,
            },
            // Matched rule, share = 0 (NotOffered)
            ForwardFlowQuery {
                exit: exit_wire,
                cp: 0,
                service_class: RelayServiceClass::Bulk,
                sender_network: net,
                src,
                dst,
            },
            // Missing rule (NotOffered)
            ForwardFlowQuery {
                exit: unknown_wire,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                sender_network: net,
                src,
                dst,
            },
            // Wrong cp (NotOffered)
            ForwardFlowQuery {
                exit: exit_wire,
                cp: 7,
                service_class: RelayServiceClass::Interactive,
                sender_network: net,
                src,
                dst,
            },
            // Self exit (NoRoute)
            ForwardFlowQuery {
                exit: entry_wire,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                sender_network: net,
                src,
                dst,
            },
        ];

        let health_cases: [&dyn Fn(NodeId, Option<EndpointAddr>) -> bool; 5] = [
            &|_, _| true,
            &|hop, _| hop != mid_bravo,
            &|hop, _| hop == exit,
            &|hop, addr| hop == exit && addr.is_none(),
            &|_, _| false,
        ];

        for query in &queries {
            for health in &health_cases {
                let linear = table.select_forward_path(query, health);
                let fast = indexed.select_forward_path(query, health);
                assert_eq!(fast, linear);

                if query.exit != entry_wire {
                    if let Some(rule) =
                        indexed.find_forward_rule(query.exit, query.cp, query.service_class)
                    {
                        assert_eq!(
                            indexed.select_forward_path_for_rule(rule, query, health),
                            linear
                        );
                    }
                }
            }
        }

        for (tag, hops, dest) in [
            (42, 2, exit_wire),
            (42, 2, unknown_wire),
            (42, 2, entry_wire),
            (42, 1, exit_wire),
            (42, 0, exit_wire),
            (42, 3, exit_wire),
            (0, 2, exit_wire),
            (999, 2, exit_wire),
        ] {
            for health in [
                (&|_, _| true) as &dyn Fn(NodeId, Option<EndpointAddr>) -> bool,
                &|_, addr| addr != Some(leased),
                &|_, _| false,
            ] {
                let linear = table.lookup_transit(tag, hops, dest, health);
                let fast = indexed.lookup_transit(tag, hops, dest, health);
                assert_eq!(fast, linear);
                let with_exit = indexed.lookup_transit_with_exit(tag, hops, dest, health);
                match (&linear, &with_exit) {
                    (Ok(step), Ok((resolved_exit, fast_step))) => {
                        assert_eq!(*resolved_exit, exit);
                        assert_eq!(fast_step, step);
                    }
                    (Err(e1), Err(e2)) => assert_eq!(e1, e2),
                    _ => panic!(
                        "mismatched transit result: linear={linear:?}, indexed={with_exit:?}"
                    ),
                }
            }
        }
    }
}
