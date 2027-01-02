//! Named upper bounds for every length the protocol accepts from a peer.
//!
//! Every decoder in this crate enforces one of these constants, and every
//! collection that grows because of a peer message is bounded by one. They are
//! part of the wire contract: a peer that exceeds a bound is rejected, not
//! truncated. The values are deliberately small enough that a single malicious
//! peer cannot make a node allocate unbounded memory, and large enough for the
//! intended target of one network with at most ten thousand nodes; the control
//! frame limit remains the ceiling every map has to fit inside.

/// Largest JSON payload of one control channel frame, excluding the four-byte
/// length prefix.
///
/// The framing layer rejects a longer payload before buffering its body.
pub const MAX_CONTROL_FRAME: usize = 1 << 20;

/// Largest frame payload a control connection may send before it has
/// registered: the largest `register` request.
///
/// Every string member is counted at its own limit with each byte written as a
/// six-byte `\\u00XX` escape, which some encoders do, and the two signed lock
/// objects as base64url of their widest form (four bytes for three). The last
/// term covers member names, punctuation and the numbers.
pub const MAX_REGISTER_FRAME: usize = 6
    * (MAX_JOIN_SECRET_LEN
        + MAX_NODE_NAME_LEN
        + MAX_HOSTNAME_LEN
        + MAX_OS_LEN
        + MAX_ARCH_LEN
        + MAX_CLIENT_VERSION_LEN
        + (MAX_SIGNED_GRANT + MAX_SIGNED_MEMBER) * 4 / 3)
    + 1024;

/// Widest signed lock grant: its tags and name, plus room for the prefix, the
/// fixed-width fields and the signature.
const MAX_SIGNED_GRANT: usize = MAX_TAGS_PER_NODE * (MAX_TAG_LEN + 1) + MAX_NODE_NAME_LEN + 256;

/// Widest signed member declaration: its name, plus the same room.
const MAX_SIGNED_MEMBER: usize = MAX_NODE_NAME_LEN + 256;

/// Largest number of requests a client may have in flight on one connection.
pub const MAX_INFLIGHT_REQUESTS: usize = 64;

/// Largest accepted join key, in characters.
///
/// A token may name four additional control endpoints and a locked network's
/// token also carries the network key and two signed objects, so the ceiling is
/// set by that combination: the payload ceiling below is the decoded size of
/// the worst accepted token, and base64url turns 2560 bytes into 3416
/// characters.
pub const MAX_JOIN_TOKEN_LEN: usize = 3584;

/// Largest accepted join key payload, in decoded bytes.
///
/// Worst case: the primary endpoint and four additional ones at the maximum
/// host name length (259 characters of `host:port`) plus the largest join
/// secret, 128 characters, comes to about 1520 bytes, and a locked token adds
/// the network key (64 hex characters), the largest grant (512 bytes) and the
/// largest admission key (96 bytes) as base64url, about 900 more.
pub const MAX_JOIN_TOKEN_PAYLOAD: usize = 2560;

/// Largest number of server keys a relay may trust at once.
///
/// A rotating deployment has the current key, the announced next key and the
/// previous one for the seven days after the switch; a standalone relay may be
/// configured with the same set. The bound keeps ticket verification linear in
/// a small constant.
pub const MAX_TRUSTED_SERVER_KEYS: usize = 4;

/// Longest `notice` text of a register result, in bytes.
///
/// The notice is for a person to read in `latchet status`; a node cuts a longer
/// one at a character boundary instead of refusing the registration.
pub const MAX_NOTICE_LEN: usize = 512;

/// Longest `network_name` of a register result, in bytes.
pub const MAX_NETWORK_NAME_LEN: usize = 128;

/// Largest number of additional control endpoints one join key may carry.
///
/// The token's own address `u` is not counted. Bounded so that a node's
/// connection attempts stay bounded: a token with five unreachable addresses
/// costs one connect timeout each, not an unbounded dial loop.
pub const MAX_JOIN_TOKEN_ENDPOINTS: usize = 4;

/// Smallest accepted join key, in characters.
pub const MIN_JOIN_SECRET_LEN: usize = 16;

/// Largest accepted join key, in characters.
pub const MAX_JOIN_SECRET_LEN: usize = 128;

/// Largest accepted short join key, in characters.
///
/// The prefix, the secret, the fingerprint and two dots take 63 characters, so
/// the rest is the discovery domain.
pub const MAX_SHORT_JOIN_KEY_LEN: usize = 128;

/// Largest accepted discovery domain, in characters.
pub const MAX_DISCOVERY_DOMAIN_LEN: usize = 64;

/// Largest accepted discovery document payload, in decoded bytes.
///
/// Five endpoints at the maximum host name length and the server key come to
/// about 1400 bytes of JSON.
pub const MAX_DISCOVERY_PAYLOAD: usize = 2048;

/// Largest accepted host name, in bytes.
pub const MAX_HOSTNAME_LEN: usize = 253;

/// Largest accepted operating system string, in bytes.
pub const MAX_OS_LEN: usize = 32;

/// Largest accepted CPU architecture string, in bytes.
pub const MAX_ARCH_LEN: usize = 16;

/// Largest accepted client version string, in bytes.
pub const MAX_CLIENT_VERSION_LEN: usize = 32;

/// Largest accepted node name, in bytes (DNS label limit).
pub const MAX_NODE_NAME_LEN: usize = 63;

/// Largest accepted tag, in bytes.
pub const MAX_TAG_LEN: usize = 63;

/// Largest number of peers in one network map.
///
/// The bound is the map's share of one control frame: a peer entry at its
/// widest is a few hundred bytes, so ten thousand of them still fit inside
/// [MAX_CONTROL_FRAME] with the routes and ingress lists the map also carries.
/// The frame limit stays the real ceiling; a policy that would push a map past
/// it is rejected at compile time.
pub const MAX_NETMAP_PEERS: usize = 10000;

/// Largest number of relays in one network map.
pub const MAX_NETMAP_RELAYS: usize = 64;

/// Largest payload carried by one routed ICMP echo request or reply, in bytes.
pub const MAX_ICMP_ECHO_PAYLOAD: usize = 1024;

/// Maximum routed ICMP echo requests one source node may send to a router per second.
pub const MAX_ICMP_ECHO_PER_SOURCE_PER_SEC: u32 = 20;

/// Maximum concurrent routed ICMP echo requests in flight per source on a router.
pub const MAX_ICMP_ECHO_CONCURRENT_PER_SOURCE: usize = 20;

/// Longest name of a name lookup sent to an exit node, in bytes: the DNS limit.
pub const MAX_LOOKUP_NAME_LEN: usize = 253;

/// Most addresses in the answer to a name lookup. They fit one classic DNS
/// message together with the longest name.
pub const MAX_LOOKUP_ADDRESSES: usize = 15;

// A device that restores a browser session asks for several hundred names
// within a second or two, and one exit node serves many devices. Lookups over
// these numbers wait for a place instead of being refused, and there is no
// limit per second: a connection already takes only so many new streams.

/// Maximum name lookups of one source node that an exit node runs at once.
pub const MAX_LOOKUPS_PER_SOURCE: usize = 64;

/// Maximum name lookups running for all sources together on an exit node. Each
/// holds a thread until the system resolver gives up, and the threads are shared
/// with other work.
pub const MAX_LOOKUPS: usize = 256;

/// Maximum name lookups of one source node that an exit node holds, running or
/// waiting for a place.
pub const MAX_PENDING_LOOKUPS_PER_SOURCE: usize = 512;

/// Maximum name lookups an exit node holds for all sources together. A held one
/// costs a task, a stream and a name of at most [MAX_LOOKUP_NAME_LEN] bytes.
pub const MAX_PENDING_LOOKUPS: usize = 2048;

/// How long an exit node takes to answer one name at most, waiting for a place
/// included, in seconds.
pub const LOOKUP_TIMEOUT_SECS: u64 = 3;

/// Largest reassembled network map event, in bytes.
///
/// A map that does not fit one control frame is delivered as `netmap_part`
/// events. This is the memory one connection may make the node hold for a map
/// that has not arrived yet; a policy that would make any node's map exceed it is
/// refused at apply time.
pub const MAX_NETMAP_REASSEMBLY: usize = 32 << 20;

/// Largest number of parts one map event may be split into.
///
/// The reassembly bound divided by the part payload bound is 48, so a map inside
/// [MAX_NETMAP_REASSEMBLY] always fits, with margin for a shorter last part.
pub const MAX_NETMAP_PARTS: usize = 64;

/// Largest slice of a map event one `netmap_part` carries, in decoded bytes.
///
/// Base64 turns 700000 bytes into 933334 characters, which fits one control frame
/// together with the envelope.
pub const MAX_NETMAP_PART_PAYLOAD: usize = 700_000;

/// How long a node reassembles the parts of one map before it gives up.
pub const NETMAP_PART_TIMEOUT_SECS: u64 = 30;

/// Largest number of peer entries one `netmap_delta` may carry, in either list.
pub const MAX_NETMAP_DELTA_ENTRIES: usize = MAX_NETMAP_PEERS;

/// Largest number of map versions the server remembers changes for.
pub const MAX_NETMAP_CHANGE_VERSIONS: usize = 1024;

/// Largest number of node entries the server remembers changes for.
pub const MAX_NETMAP_CHANGE_RECORDS: usize = 100_000;

/// Largest number of candidate addresses a node may report for itself.
pub const MAX_ENDPOINTS_PER_PEER: usize = 16;

/// Largest number of services a node may publish.
pub const MAX_SERVICES_PER_NODE: usize = 256;

/// Largest number of tags a node may carry.
pub const MAX_TAGS_PER_NODE: usize = 16;

/// Largest number of public ingress endpoints the server may assign in total.
pub const MAX_INGRESS_ENDPOINTS: usize = 256;

/// Largest number of public ingress endpoints one gateway node may serve.
pub const MAX_INGRESS_PER_GATEWAY: usize = 64;

/// Largest number of connection events accepted in one report_events batch.
pub const MAX_EVENTS_PER_BATCH: usize = 500;

/// Largest accepted policy file, in bytes.
pub const MAX_POLICY_FILE_BYTES: usize = 1 << 20;

/// Largest number of rules in a policy document.
pub const MAX_POLICY_RULES: usize = 4096;

/// Largest number of self tests in a policy document.
pub const MAX_POLICY_TESTS: usize = 4096;

/// Largest number of selectors in a single src or dst list.
pub const MAX_SELECTORS_PER_RULE: usize = 64;

/// Largest number of port specs in a single rule port list.
pub const MAX_PORTS_PER_RULE: usize = 64;

/// Largest number of compiled allow rules for one peer in either direction.
pub const MAX_ALLOW_ENTRIES: usize = 256;

/// Largest number of CIDR ranges attached to one public ingress endpoint.
pub const MAX_INGRESS_CIDRS: usize = 64;

/// Largest number of policy proposals waiting for approval.
pub const MAX_PENDING_PROPOSALS: usize = 64;

/// Largest application UDP payload, before fragmentation, in bytes.
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// Largest path control message, in bytes.
pub const MAX_PATH_MESSAGE: usize = 1024;

/// Largest number of candidate addresses in one CALLME message.
pub const MAX_PATH_CANDIDATES: usize = 16;

/// Largest datagram accepted on the node UDP socket, in bytes.
///
/// Anything longer cannot be a QUIC packet under the negotiated MTU or a relay
/// message carrying one, so it is dropped before parsing.
pub const MAX_UDP_DATAGRAM: usize = 2048;

/// Largest relay payload carried inside one relay message, in bytes.
///
/// Matches the path MTU ceiling: the relay only forwards opaque datagrams,
/// which are QUIC packets or path control messages.
pub const MAX_RELAY_PAYLOAD: usize = 1350;

/// Largest payload carried inside one peer-relay message (direct or chained), in bytes.
///
/// Leaves room for double encapsulation through a platform relay and multihop
/// transit while staying above QUIC v1's 1200-byte minimum datagram size.
pub const MAX_PEER_RELAY_PAYLOAD: usize = 1280;

/// Largest number of direct peers reported in one `report_paths` request.
pub const MAX_DIRECT_PATH_PEERS: usize = 256;

/// Maximum proactive peer-relay candidates selected by the control plane per client.
pub const MAX_PEER_RELAYS_PROACTIVE: usize = 4;

/// Maximum total peer-relay candidates in one `peer_relays` push event
/// (up to 4 proactive plus up to 4 on-demand wake entries).
pub const MAX_PEER_RELAYS_EVENT: usize = 8;

/// Maximum validated unicast UDP endpoints per peer-relay candidate or punch event.
pub const MAX_PEER_RELAY_UDP_ADDRS: usize = 4;

/// Maximum peer keys listed in one `peer_relays.relays[].peers` hint.
pub const MAX_PEER_RELAY_SCOPED_PEERS: usize = 256;

/// Default peer-relay ticket lifetime in seconds (30 minutes).
pub const DEFAULT_PEER_RELAY_TICKET_TTL_SECS: u64 = 1800;

/// Minimum server-configurable peer-relay ticket lifetime in seconds.
pub const MIN_PEER_RELAY_TICKET_TTL_SECS: u64 = 60;

/// Maximum server-configurable peer-relay ticket lifetime in seconds.
pub const MAX_PEER_RELAY_TICKET_TTL_SECS: u64 = 3600;

/// Largest relay datagram (payload plus the per-message header), in bytes.
pub const MAX_RELAY_DATAGRAM: usize = 1400;

/// Largest relay message carried inside the TCP fallback framing, in bytes.
pub const MAX_RELAY_TCP_MESSAGE: usize = MAX_RELAY_DATAGRAM;

/// Largest relay ticket payload accepted in one AUTH message, in bytes.
pub const MAX_TICKET_PAYLOAD: usize = 512;

/// Smallest relay ticket payload accepted in one AUTH message, in bytes.
pub const MIN_TICKET_PAYLOAD: usize = 1;

/// Largest number of networks one node may be shared into at the same time,
/// which is the longest `xn` claim of a relay ticket.
pub const MAX_SHARED_NETWORKS: usize = 8;

/// Largest number of ports one share may name.
pub const MAX_SHARE_PORTS: usize = 64;

/// Largest number of relays the control plane adds to a shared node's map.
pub const MAX_SHARED_RELAYS: usize = 8;

/// Largest number of peers from other networks in one shared node's map.
pub const MAX_SHARED_PEERS: usize = 1000;

/// Largest number of neighbor relays listed in one signed routing table.
pub const MAX_ROUTING_NEIGHBORS: usize = 128;

/// Largest number of ordered UDP link addresses pinned per neighbor relay.
pub const MAX_NEIGHBOR_LINK_ADDRS: usize = 4;

/// Largest number of entry forwarding rules in one signed routing table.
pub const MAX_FORWARD_RULES: usize = 1024;

/// Largest number of weighted candidate paths in one forward rule.
pub const MAX_PATHS_PER_FORWARD_RULE: usize = 8;

/// Maximum per-path selection weight in a forward rule.
pub const MAX_FORWARD_PATH_WEIGHT: u16 = 10_000;

/// Scale denominator (and upper bound, in thousandths) for multihop offer share.
pub const MAX_MULTIHOP_SHARE: u16 = 1_000;

/// Largest number of multihop offers one network map may carry.
pub const MAX_MULTIHOP_OFFERS: usize = 1024;

/// Largest number of transit label forwarding entries in one signed routing table.
pub const MAX_TRANSIT_RULES: usize = 4096;

/// Grace duration in seconds during which superseded transit labels stay valid
/// after a higher-version routing table replaces an active one.
pub const TRANSIT_LABEL_GRACE_SECS: u64 = 120;

/// Smallest inter-relay link probe or probe acknowledgement datagram, in bytes.
pub const MIN_LINK_PROBE_LEN: usize = 64;

/// Largest inter-relay link probe or probe acknowledgement datagram, in bytes.
pub const MAX_LINK_PROBE_LEN: usize = 1452;

/// Required padded probe size to confirm an inter-relay link can carry a
/// maximum-sized `TRANSIT` envelope before admitting it to multihop paths.
pub const LINK_MTU_PROBE_LEN: usize = crate::relay::MAX_RELAY_TRANSIT_MESSAGE;

/// Consecutive missed `LINK_PROBE` replies before marking a neighbor link unhealthy.
pub const LINK_PROBE_TIMEOUT_COUNT: u32 = 3;

/// Largest number of `(src_relay, dst_relay)` forwarding rate-limit pairs kept by a relay.
pub const MAX_RELAY_PAIR_ENTRIES: usize = 1024;

/// Largest number of per-pair multihop entries in one relay statistics snapshot.
pub const MAX_STATS_RELAY_PAIRS: usize = 1024;

/// Default per-relay-pair forwarded packet rate limit (packets per second).
pub const DEFAULT_PAIR_PACKETS_PER_SEC: u64 = 200_000;

/// Default per-relay-pair forwarded packet burst size.
pub const DEFAULT_PAIR_PACKETS_BURST: u64 = 20_000;

/// Default per-relay-pair forwarded byte rate limit (250 MiB/s).
pub const DEFAULT_PAIR_BYTES_PER_SEC: u64 = 250 * 1024 * 1024;

/// Default per-relay-pair forwarded byte burst size (16 MiB).
pub const DEFAULT_PAIR_BYTES_BURST: u64 = 16 * 1024 * 1024;

/// Largest number of concurrent UDP associations on one connection.
///
/// This is the normative per-connection bound from the session specification;
/// there is no separate per-peer flow limit.
pub const MAX_UDP_FLOWS: usize = 1024;

/// Largest number of routes a policy document may declare.
pub const MAX_ROUTES: usize = 256;

/// Largest number of targets in one route.
pub const MAX_ROUTE_TARGETS: usize = 64;

/// Largest number of port specifications in one route.
pub const MAX_ROUTE_PORTS: usize = 64;

/// Largest number of source selectors in one authored route.
pub const MAX_ROUTE_SOURCES: usize = 64;

/// Largest number of compiled routes a network map may carry for one node.
pub const MAX_ROUTES_PER_NODE: usize = 256;

/// Largest number of source nodes in one compiled route.
pub const MAX_ROUTE_SOURCE_NODES: usize = MAX_NETMAP_PEERS;

/// Largest route name, in bytes.
pub const MAX_ROUTE_NAME_LEN: usize = 63;

/// Largest number of router nodes one route may name, the first included.
pub const MAX_ROUTE_ROUTERS: usize = 8;

/// Largest target a VIA stream header may carry, in bytes.
pub const MAX_VIA_TARGET_LEN: usize = 255;

/// Largest host name pattern, in bytes.
pub const MAX_HOST_PATTERN_LEN: usize = 253;

/// Largest number of addresses one host name may resolve to before the router
/// filters the ones it is allowed to contact.
pub const MAX_VIA_RESOLVED_ADDRESSES: usize = 16;

/// Largest number of concurrent VIA connections one source node may hold on one
/// router.
///
/// Behind an exit node this is everything a whole device has open. It equals
/// the streams every peer connection carries at least.
pub const MAX_VIA_CONNECTIONS_PER_SOURCE: usize = 1024;

/// Largest number of host name resolutions a router may have in flight at once.
///
/// A resolution occupies a blocking thread, so an unauthenticated peer that
/// opens many routed streams to host names could otherwise exhaust the pool and
/// stall every other task of the process. Above this count requests are refused
/// instead of queued.
pub const MAX_VIA_CONCURRENT_RESOLUTIONS: usize = 128;

/// Largest number of those resolutions one source node may hold at a time.
pub const MAX_VIA_RESOLUTIONS_PER_SOURCE: usize = 64;

/// Largest number of new VIA connections one source node may open per second on
/// one router. A browser that restores its tabs opens hundreds at once.
pub const MAX_VIA_CONNECTIONS_PER_SECOND: u32 = 512;

/// Seconds a host name resolution may take on a router. The router still has to
/// connect and answer before [DIAL_STATUS_REUSED_TIMEOUT_SECS].
pub const VIA_RESOLVE_TIMEOUT_SECS: u64 = 3;

/// Largest number of nodes one delegated join key may admit.
pub const MAX_MINT_USES: u32 = 1024;

/// Largest number of concurrent bridged streams one cross-organization
/// authorization may allow.
pub const MAX_CROSS_ORG_STREAMS: u32 = 4096;

/// Largest number of new streams per second one cross-organization
/// authorization may allow.
pub const MAX_CROSS_ORG_NEW_STREAMS_PER_SEC: u16 = 1000;

/// Longest lifetime one delegated join key may grant, in seconds (30 days).
pub const MAX_MINT_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Largest number of live child nodes one delegating node may hold.
pub const MAX_DELEGATED_CHILDREN: u32 = 256;

/// How long a dial waits for the destination's status byte on a new session.
pub const DIAL_STATUS_TIMEOUT_SECS: u64 = 10;

/// How long a dial waits for the status when it reuses a cached session.
///
/// A router that restarted leaves a cached session that looks idle but can
/// never answer; a shorter deadline lets the dial notice that and redial
/// instead of making every request wait out the new-session deadline.
pub const DIAL_STATUS_REUSED_TIMEOUT_SECS: u64 = 5;

/// Largest signed policy object the control channel accepts, in bytes.
///
/// A signed policy travels inside one control frame, so it is bounded by the
/// frame limit even though its own limit is smaller.
pub const MAX_LOCK_POLICY_OBJECT: usize = crate::lock::MAX_SIGNED_POLICY_OBJECT;

/// Largest grant plus signature a join key may carry, in bytes.
///
/// The grant rides inside the token's JSON member, so its size is bounded both
/// by this and by the token payload limit.
pub const MAX_LOCK_GRANT_BYTES: usize = 512;

/// Largest member declaration plus signature, in bytes.
pub const MAX_LOCK_MEMBER_BYTES: usize = 256;

/// Largest admission key document a locked join key may carry, in bytes.
///
/// The token carries the admission private key so the node can sign its own
/// member declaration at join time. The bound covers both ed25519 PKCS#8 forms
/// ring writes: the 48 byte version 1 document and the 83 byte version 2 one
/// that also carries the public key.
pub const MAX_LOCK_ADMISSION_KEY_BYTES: usize = 96;

/// Largest number of peers a locked node verifies per network map.
///
/// One verification per peer per map is the cost the lock adds, so the bound
/// matches the map's own peer bound.
pub const MAX_LOCK_VERIFIED_PEERS: usize = MAX_NETMAP_PEERS;

/// Largest number of vendor node keys one cross-organisation authorization may
/// name as subjects.
pub const MAX_CROSS_ORG_SUBJECTS: usize = 256;

/// Largest number of service targets one cross-organization authorization may
/// list.
pub const MAX_CROSS_ORG_SERVICES: usize = 64;

/// Largest number of entries one cross-organisation revocation object may
/// carry.
pub const MAX_CROSS_ORG_REVOCATION_ENTRIES: usize = 4096;

/// Longest lifetime one cross-organization authorization may grant, in
/// seconds (30 days).
pub const MAX_CROSS_ORG_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Largest complete cross-organisation authorization object, in bytes.
///
/// The object lives only on local disk, so the ceiling is the size two full
/// signature blocks plus 256 subjects and 64 service entries can reach, with
/// margin for a host name of the largest accepted length.
pub const MAX_CROSS_ORG_AUTHORIZATION_BYTES: usize = 16 << 10;

/// Largest complete cross-organisation revocation object, in bytes.
///
/// Sized so the entry bound below always fits with margin: 4096 entries of 16
/// and 32 bytes plus headers stay far under this ceiling.
pub const MAX_CROSS_ORG_REVOCATION_BYTES: usize = 512 << 10;

/// Largest accepted access request target string, in bytes.
pub const MAX_ACCESS_REQUEST_TARGET_LEN: usize = MAX_HOSTNAME_LEN;

/// Largest accepted access request reason, in UTF-8 bytes.
pub const MAX_ACCESS_REQUEST_REASON_LEN: usize = 512;

/// Largest accepted access request identifier, in ASCII bytes.
pub const MAX_ACCESS_REQUEST_ID_LEN: usize = 64;

/// Largest accepted administrator note on an access request, in UTF-8 bytes.
pub const MAX_ACCESS_REQUEST_NOTE_LEN: usize = 256;

/// Largest number of access requests returned by one `list_access_requests` call.
pub const MAX_ACCESS_REQUESTS_LIST: usize = 32;

/// Largest number of active `pending` access requests one node may hold at once.
pub const MAX_PENDING_ACCESS_REQUESTS_PER_NODE: usize = 16;

/// Largest number of active `pending` access requests one network may hold at once.
pub const MAX_PENDING_ACCESS_REQUESTS_PER_NETWORK: usize = 256;

/// Largest total number of access request records stored per network.
pub const MAX_STORED_ACCESS_REQUESTS_PER_NETWORK: usize = 1000;

/// Default lifetime of an undecided `pending` access request, in seconds (7 days).
pub const ACCESS_REQUEST_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum `request_access` calls accepted per node in any 10-minute window.
pub const ACCESS_REQUEST_LIMIT_PER_10_MIN: u32 = 5;

/// Maximum `request_access` calls accepted per node in any 24-hour window.
pub const ACCESS_REQUEST_LIMIT_PER_DAY: u32 = 20;
