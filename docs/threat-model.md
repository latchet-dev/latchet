# Threat model

This document describes what Latchet protects, which parties it trusts, and what
an attacker gains by compromising one part of a deployment.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Node private key (`node.key`) | It is the node's identity. Whoever holds it can act as that node. |
| Application payload | The data that travels between two processes. It must stay confidential and unmodified while it crosses relays, the control plane and the public internet. |
| Policy | It decides which process may reach which published port. A wrong policy exposes a service. |
| Join keys | A join key lets a new node enter the network with the tags the key grants. It is a bearer credential until it expires or is revoked. |
| Node and service inventory | Names, addresses, published ports, tags and connection metadata. The server sends nodes the part they may see, with the compiled allow lists (the network map). It is sensitive even when payload is not. |
| Availability | The network must not be trivially turned off by an outsider or by one bad peer. |
| Server state | Nodes, keys, policy and the proposal history held by the control plane. |
| Approval log key (`audit.key`) | The control plane signs the policy-apply log with it. Whoever holds it can forge log entries and checkpoints. |

## 2. Trust boundaries

1. **Process to SDK.** The application and the SDK run in the same process. The
   SDK protects the network from the network side, not one process from
   another inside the same host.
2. **Node to node.** A QUIC connection with TLS 1.3, where each side shows a
   certificate holding its ed25519 node key and the other side checks that the
   key equals the expected node identity. No certificate authority is involved.
   This is the boundary that keeps payload private from relays and from the
   control plane.
3. **Node to control plane.** TLS 1.3 over TCP with mutual certificates. The
   node pins the server key it learned from the join key; the server accepts
   any node key and lets an unknown key do nothing but `register`, which checks
   a join key. A short join key carries only a 128-bit fingerprint of the
   server key; the node downloads the key over HTTPS without checking the
   certificate and accepts it only if it matches the fingerprint and signed the
   document, so whoever answers for the domain can make the join fail but
   cannot substitute another server.
4. **Node to relay.** The relay is authenticated by its own key and a ticket
   signed by the server; the node is authenticated by a cookie bound to its
   source address and a signature over the relay key. Until authentication
   succeeds the relay stores no per-client state.
5. **Admin to control plane.** On the hosted service, policy changes, public
   ingress changes, join key creation and node removal go through the
   authenticated web panel and REST API; on a self-hosted control server they
   exist only on a local Unix socket created with owner-only permissions. There
   is no path to those operations over the node control channel or SDK. The one
   bounded exception is child-token minting by a node that joined with a
   delegable key: it can only create narrower identities inside a scope a human
   set on its own key (section 6.2).
6. **Internet to gateway.** A public ingress listener is the only port Latchet
   opens to the internet, and it accepts only the source ranges in its policy
   entry. Anyone who can reach it is untrusted.
7. **Device to MCU gateway.** A microcontroller reaches its gateway over TLS 1.3 on
   the local network. Both sides pin each other's ECDSA P-256 public key; the
   gateway accepts an unknown key only while a person has claim mode open, and only
   into a pending list. Each device is a persistent child node whose Latchet key
   the gateway holds, so the gateway, not the device, is the end of the encrypted
   path into the network ([MCU gateway specification](spec/mcu-gateway.md); section
   6.4).

## 3. A compromised control plane

The control plane is the authority for identity and policy. If an attacker
controls it, they can:

- **Add a node of their own to a network and give it access.** Nodes trust the
  public keys, endpoints and compiled allow lists that the server puts in the
  network map. A malicious server can list an attacker node as a peer and claim
  that the policy allows it to reach a protected port. If the destination node
  publishes that port, the attacker node is accepted.
- **Remove nodes and change policy**, which is denial of service for the whole
  network.
- **Issue join keys** with any tags and lifetime the attacker wants, and
  mark them delegable, which also gives whoever holds them the bounded minting
  ability of section 6.2.
- **See the network inventory**: which nodes exist, their addresses, published
  ports, tags, and the connection events nodes report. The control plane
  already sees this metadata by design.
- **Substitute the relay list**, which lets it point every node at a relay it
  controls. Because node-to-node traffic is end-to-end encrypted and pinned to
  node keys, that relay still cannot read or forge payload; it can only drop,
  delay and observe (see section 4).
- **Announce a next server key of its own.** Whoever holds the current server
  private key can sign an announcement for any next key, and a node that
  verifies it with the key it pins accepts the switch. Rotation therefore does
  not defend against a leaked current key. It bounds how long a retiring key can
  be used, and it lets a healthy network change its server key without
  re-issuing every join key. If the current key may have leaked, the only
  recovery is a new join key after the switch, or the network lock, whose network
  key a server key rotation does not affect.

What a compromised control plane **cannot** do: read or modify application
payload, impersonate a node to another node (it has no node private keys), or
reach a port that the destination node does not publish.

**With the network lock enabled**, the trust in the control plane described
here goes away for admission and policy; see section 10. A locked network still
trusts the server for availability and metadata.

## 4. A compromised relay

A relay forwards opaque datagrams between authenticated nodes. Compromise gives
an attacker:

- **Denial of service.** Dropping, reordering or delaying traffic, closing
  sessions, or filling its rate limits. This affects the relay path only; a
  node with a working direct path keeps using it until its probes fail.
- **Metadata.** Which node keys talk to each other, from which source
  addresses, when, and how much. Payload stays inside the QUIC/TLS session
  between the two nodes, so the relay sees ciphertext.
- **Abuse of its own trust.** A relay can misroute within its own session
  table, but every forwarded message is addressed to a node that
  authenticated, and a node discards payload that does not decrypt.

What a compromised relay **cannot** do: read or modify payload, forge a node's
receipt, mint tickets (ticket signatures require the server key, which a relay
must not hold), or act as a node (it has no node key). Pre-authentication checks
store no per-client state and limit reply sizes to at most the request size.

On a shared relay, per-network limits are enforced from the network id in the
authenticated ticket after authentication succeeds: sessions per network (1000
by default), forwarded bytes per network (unlimited by default), and total
relay forwarded byte rate (unlimited by default). A network that exceeds its
byte cap drops packets; a network beyond its session cap is refused at AUTH
with `rate_limited`.

### 4.1 A compromised peer relay

An eligible daemon node may act as a peer relay for other nodes in its own
network ([Peer relay](spec/peer-relay.md)). A peer relay runs the same
ciphertext-only, zero-pre-auth-state, anti-amplification forwarding core as a
platform relay, scoped strictly to its own network via `peer-relay-ticket/1`
tickets.

Compromising a node that hosts peer relaying gives an attacker:

- **Transport metadata for flows that traverse it.** The peer relay sees the
  32-byte `NodeId` of each client that authenticates on it and the destination
  `NodeId` of each forwarded `SEND`, the source IP address and UDP port of
  directly connected clients (or the platform relay ID for chained clients),
  ciphertext datagram sizes, packet timing, counts, direction, and session
  duration, plus the ticket fields (`node`, `net`, `relay`, `exp`). It does NOT
  see platform ticket claims (`aud`, `mh`, `cp`), application plaintext, node
  names, tags, published ports, or policy rules.
  Nodes that reach each other directly also measure a peer relay now and then,
  and use it when it is clearly better, so it sees that such pairs exist and
  when they talk, and it can attract their flows by answering probes quickly.
- **Reduced peer-graph hiding for relayed flows.** Normally a compromised node
  learns only about peers that share a policy rule or route with it. When a
  peer relay forwards for two nodes `A` and `B` with which it has no policy
  relationship, it learns that `A`'s and `B`'s `NodeId`s belong to the same
  network and are exchanging ciphertext of observed timing and volume. Networks
  requiring strict metadata isolation between segments can exclude untrusted
  nodes or turn peer relay off at the administrator level (local
  `latchet set relay off` and admin exclusion switches only narrow).
- **Denial of service on its own relay path.** Dropping, delaying, reordering,
  or corrupting ciphertext, emitting spurious `PEER_GONE`, or refusing `AUTH`.
  Clients notice within 2 to 5 seconds (`clamp(max(2 s, 3 * srtt), 2 s, 5 s)`)
  that the peer acknowledges nothing, whatever else the relay sends,
  fail over automatically to direct UDP, another peer relay, or a platform relay,
  and place the host in exponential cooldown (30 s to 600 s).
- **Misrouting within its session table.** Delivering a packet to the wrong
  authenticated client or spoofing `RECV.src`. Receiving nodes reject mismatched
  ciphertext cryptographically via pinned QUIC/TLS 1.3 keys and Ed25519
  signatures on all path control messages.

What a compromised peer relay **cannot** do:

- **Read, modify, or forge application payload** (end-to-end QUIC/TLS 1.3 with
  pinned node keys and post-quantum hybrid key exchange where supported).
- **Bypass access control or reach ports on relayed peers.** Hosting peer
  relaying adds zero `allow_in`/`allow_out` entries and never inserts the peer
  relay into clients' `peers[]` list.
- **Impersonate any peer or platform relay**, or **mint or replay tickets** for
  another relay or network (`peer-relay-ticket/1` is signed by the server key
  and bound to `net` and `relay`; `AUTH.node_sig` binds `relay_key`, `cookie`,
  and `nonce`).
- **Poison reflexive endpoint discovery.** Clients ignore `observed_addr`
  reported by a peer relay when publishing `set_endpoints` candidates.
- **Allocate unbounded session state or amplify floods** beyond its built-in bounds (64
  sessions, bounded fair queues, `< 256 KiB` host tables,
  non-blocking drop-on-limit, zero pre-auth per-client state, replies no larger
  than requests). Authenticated sessions can use all spare bandwidth.
- **Subvert the network lock.** Under a locked network, membership and policy
  still depend solely on offline network-key signatures (section 10).

## 5. A compromised gateway (public ingress)

A gateway is an ordinary node that also listens on a public port and forwards
incoming connections to a published service inside the network. Compromise
gives an attacker:

- **Denial of service** on the ingress listeners it serves, and on the target
  service through them.
- **Metadata**: source addresses of public clients, timing, and volume.
- **The plaintext of the public connections it terminates.** A public client's
  TCP connection ends at the gateway and is carried to the target inside the
  end-to-end encrypted node session. The gateway is an endpoint of that
  session, so it sees the bytes it forwards. Public ingress forwards at the
  transport layer, so it is not a boundary against the gateway itself. If the
  application protocol inside carries its own TLS, the gateway sees ciphertext.
- **Reachability exactly as wide as its policy allows.** A gateway learns only
  the target ports of the entries it serves, so a compromised gateway cannot
  reach other in-network services.

Operators should treat a public ingress gateway as part of the internet-facing
attack surface and run it with as little else as possible. On the hosted
service at `https://app.latchet.dev`, public ingress is HTTPS-only and
terminates at hosted edge servers.

## 6. A compromised node inside the network

A node that has joined with a valid join key holds a node key and the tags
its join key granted. Compromise gives an attacker:

- **Impersonation of that node**, including its tags and its published ports.
- **Access to whatever the policy allows that node**, and nothing more: the
  destination node checks the peer identity against its applied map, checks the
  compiled allow list for the requested port, and checks that the port is
  published locally. A node cannot widen that by claiming more tags or ports;
  the server compiles the map and the destination enforces it.
- **Denial of service** against peers it can reach and against its own
  services, bounded by the rate limits and queue bounds described in
  [path](spec/path.md) and [session](spec/session.md).
- **Metadata about its own connections** only. It cannot observe other nodes'
  traffic; relays forward only to the addressed destination, and node sessions
  are pairwise authenticated.

Without the network lock, a compromised node that can reach the control plane's
join path can be admitted as a peer, so protect join keys and control-plane
access.

### 6.1 Memory peers can make a node hold

A peer can send data on its streams that the receiving application does not
read yet, or with gaps, so the node keeps it. What peers can make a node keep
this way is bounded, for one peer and for all of them together:

- **Data.** The QUIC receive window of a connection is 32 KiB until it carries a
  stream. The first four that do get 16 MiB each, the next four 8 MiB, the next
  eight 4 MiB and so on, so each time the number of such peers doubles, 32 MiB
  is added. No connection gets less than 384 KiB, so from the 129th on each one
  adds that much: about 1.7 GiB with 4,096 of them. Data of a connection that ended counts until the application lets go
  of it: a peer with such connections gets half the window for each when it
  connects again, so at most twice as much in all. One stream takes at most half
  of what the unread data of the other streams leaves of its connection's
  window, or 320 KiB where that is more.
- **What the data takes.** Every received datagram is copied into a buffer of
  its own, and data split by gaps is kept as separate pieces. A connection counts
  the buffers and the bookkeeping of all its streams. When they take more than
  twice its window and 96 KiB, it copies the data into exact-size buffers, and
  closes if that does not help. Between two counts the total can go half beyond
  that.
- **Streams.** A peer can have 1536 streams open at once, 1024 to a node in a
  mobile packet extension. A stream whose header
  is not complete after ten seconds is reset. At most 2048 streams of all peers
  together are being opened at a time; the others wait and take nothing beyond
  the window.
- **Connections.** The Latchet daemon keeps at most 4,096 connections with the
  nodes of one network, and fewer on a machine with less than 2 GB of memory. A
  new peer takes the place of a connection that is not in use.

For one peer that is about 50 MiB in the worst case. Only a member of the
network can do this, and closing the connection frees all of it.

A control server cannot make a node work without end either: network maps are
taken in with pauses, so that they get about a tenth of one processor, and only
the newest of them waits.

### 6.2 A compromised delegating node

A join key may carry a delegation scope, set only by a human on the admin side
([identity specification](spec/identity.md)). A node that joined with such a key
may mint child join keys through the control channel:

- The scope is fixed before the node can use it: which tags a child may carry, the
  longest lifetime and the largest number of live children. The server checks
  every request against it, and the node cannot mint outside it.
- A child token cannot delegate further and never admits a node that expires
  after the node that minted it. It is ephemeral unless the scope allows
  persistent children; a persistent child token admits one node, and the
  child's admission and removal are entries in the approval log. Removing the parent
  removes its children and revokes unused child tokens, so removing a whole
  subtree is one administrator action; one persistent child can also be removed
  on its own.
- The server shows a minted token only to the node that asked for it, and only
  once.

Consequence: **a compromised delegating node can mint child identities inside its
scope and leak their tokens.** Inside that scope the attacker gets the tags, the
lifetime and the child count the human allowed, without further approval, and
those children look like legitimate ones until the parent is removed. With a
persistent scope the children also stay after the attacker is gone, until they
are removed; the approval log lists every such child. The attacker
cannot widen its own tags, mint a longer lived identity than the scope allows,
re-delegate, or mint on a node without a delegable key. The mitigations are the
scope itself, the child limit, the short lifetimes delegation is meant for, and
removal of the parent. Give a delegable key only to an orchestrator that must
create sandboxes, and treat a compromise of that node as a compromise of every
child it created.

### 6.3 A node shared into another network

An administrator can share chosen ports of one node with another network of the
same control plane ([Sharing a node](spec/sharing.md)). What changes:

- **Nodes of the other network become clients of those ports.** Which of them is
  decided by the other network's policy, so a compromised node there reaches the
  shared ports as if it were allowed by name. It reaches nothing else: not the
  node's other ports, its routes, or another node of the network.
- **The shared node cannot open anything in the other network**, even when it is
  compromised. It learns the keys, names, online state and addresses of the
  nodes that may reach it, and they learn its own.
- **The mark, not the name, tells them apart.** A service that grants access by
  peer name or by "any member of my network" has to check `shared` in the peer
  information or TLV `0xE2` in the PROXY header.
- **The other network chooses the names of its nodes.** The shared node keeps
  them out of the hosts file, its resolver and the local proxy's rules, unless
  it may connect to that node, so they cannot stand in for a real host.
- **The end of a share is enforced by the shared node alone.** Without a
  connection to the control plane it drops every node of another network when its
  relay ticket expires, at most one hour later.
- **A relay forwards between the two networks** only for a ticket that names the
  other one. A relay that ignores this gains nothing: the node accepts a session
  only from a key in its map.
- **A compromised control plane** can share a node like it can add one
  (section 3). A node of a locked network refuses a map that names a node of
  another network.

### 6.4 A compromised MCU gateway

An MCU gateway ([specification](spec/mcu-gateway.md)) is a node that stands in for
microcontrollers on its local network. It holds a delegable key with a
persistent scope, holds the Latchet private key of every device's child node,
and terminates each device's TLS session, so device traffic is plaintext
inside the gateway process. An attacker who controls the gateway host or process
can:

- **Impersonate every device it serves.** It holds their node keys, so it can
  open and accept streams as any of them, with their names, tags and policy
  grants, while the devices themselves are offline or cut off.
- **Read and change all their traffic.** What a device sends and receives
  passes through the gateway in plaintext between the device link and the
  device's Latchet session.
- **Mint new persistent children** inside its scope, up to the child limit,
  each recorded in the approval log.

It cannot:

- **Reach more than its devices' policy allows.** Each device is its own node
  and the gateway enforces that node's compiled allow list; every other node
  enforces its own. The gateway gains no right of its own over the devices'
  destinations.
- **Widen the scope.** Tags, the child limit and the persistent right were set
  by a human on the gateway's key, and the server checks every mint against them.
- **Survive removal.** Removing the gateway node removes all of its children and
  revokes their unused tokens. Removing one child is final only while the gateway
  itself can be trusted, because its scope lets it admit another child. If the
  gateway is compromised, remove the gateway node.
- **Act as another gateway's devices.** A device pins its own gateway's public key,
  and a gateway accepts only the device keys a person approved on it.

Treat a gateway like the devices it serves: run it on a host you control,
give its key only the tags the devices need, keep the child limit close to the
number of devices, and remove the gateway as soon as you suspect it.

A machine [added by its address](operator/gateway.md#printers-cameras-and-other-machines) has no key at all. Two
things follow besides the above:

- **Its address is its identity.** Whoever answers at the address on the local
  network, by taking it over or by redirecting its traffic, receives what
  peers send to that machine's node and can answer for it. If the machine has a
  forward, whoever connects from its address gets the access of its node to the
  targets of its forwards. The gateway remembers the hardware address of the
  first machine that used one and refuses another. That stops a machine that is
  given the address later, not someone who copies both. The gateway sees only
  the hardware address of the last hop: behind a router, or a Wi-Fi repeater that
  uses its own, all machines look the same.
- **The last part of the way is not encrypted by Latchet.** Traffic between the
  gateway and the machine is as exposed as other traffic on that network.

The gateway serves only addresses in its own subnets, never its own addresses,
loopback or link-local ones. That guards against mistakes; a person with access
to the gateway host can reach the local network anyway.

## 7. A compromised local process, SDK or host

- **Same process as the SDK.** An attacker who can run code in the process
  reads its traffic, uses its node key and its grants. This is unavoidable: the
  SDK cannot defend a process from itself.
- **Same host, different process.** The node key and state file are owner-only
  on the filesystem, and the CLI daemon socket is owner-only, so another user
  on the same host cannot act as the node. A process running as the same user
  can, unless the platform isolates it. On Windows the installed service runs
  as SYSTEM; its pipe also admits administrators and the one account that ran
  the installer, which can then control the node but not read its key.
- **TUN mode.** The TUN device delivers decrypted IP packets to the host
  network stack. Any local process that can read the interface, and anyone with
  root on that host, sees the traffic. TUN mode is a convenience for tools that
  cannot import a library; it is not a way to protect a host from itself. The
  device only carries traffic of the machine it runs on: what the host forwards
  for another machine is dropped, unless the host masquerades it as its own.
- **Local addresses.** The IPv4 addresses TUN mode gives to peer names exist only
  on this machine. No other node, the server or a relay sees them, and they carry
  no authority: a program that copies one to another machine reaches nothing or a
  different peer. Each machine picks its block of addresses from a fixed list and
  moves to another block when other software takes it.
- **Publishing every TCP port.** `latchet expose add all` opens each TCP service on
  the machine to the nodes the policy allows, including services that listen only on
  `127.0.0.1` and skip authentication for that reason (a database without a
  password, a container engine's API). It is off until someone who controls the node
  runs it. The ports of the node's own forwards and proxies are left out, so a peer
  cannot connect through them under this node's identity. A program that other
  software runs as a proxy on `127.0.0.1` is an ordinary service and is not left out.
- **When TUN mode cannot start.** Without permission, a free block of addresses
  or a TUN device, the node does not exit: it opens the local proxy on a loopback
  address and stays online. Policy applies the same way, the proxy accepts only
  loopback connections (section 12), and the node does not widen access by itself.
- **Forwards opened to the local network.** `latchet forward add` with an
  address of the machine lets other machines on that network use one target with
  this node's identity and grants. They share it: the policy, the target's logs
  and audit records see the node, not the machine. Nothing on the way
  authenticates them beyond their source address, and the traffic between them
  and the node is not encrypted by Latchet. Only the subnet of the address is
  accepted unless other ranges are named, so on a network you do not control
  (the same address on another Wi-Fi) name the machines with `--from`, or do not
  open the forward. `--forward-bind` sets no source limit.
  A member of the network that has a route to that address through another router
  counts as a machine of that local network: its connections arrive from the
  router, so it can use the forward although the policy gives it no access to the
  target. Name the machines with `--from`, or keep the address out of the route.
- **What a compromised local process cannot do**: change policy, create join
  keys, create public ingress entries or remove nodes. Those operations exist
  only on the control plane's administration interface (the authenticated panel
  and REST API on the hosted service, or the local admin socket on a self-hosted
  server), which the client does not expose over any SDK or node control
  channel. A process on a node that joined
  with a delegable key can mint the bounded child tokens of section 6.2; that is
  the only key creation reachable from a node, and the command
  line exposes no way to call it.

## 8. Public clients of an ingress endpoint

A public client is outside every trust boundary above. It gets exactly one TCP
port on the gateway, restricted to the source ranges in the policy entry, until
the entry expires. It cannot address other in-network ports through the
gateway, and its connection reaches the target as a normal network connection
subject to the target's policy and publish check. The gateway forwards only to a
port the target published by name; a port open only through
`latchet expose add all` is refused. The target sees the
connection as coming from the gateway node, and the gateway records the public
source address in its connection events.

## 9. Known limitations

- Node names, TUN ping and traceroute, and DNS answers support IPv4 (the local addresses of TUN mode) and derived IPv6 (`fd00::/8`).
- Off-network routed targets and TUN exit routes are IPv4-only.
- An exit route covers every public address, including the router's own. A service that listens on that address sees these connections as coming from the router itself, so a firewall rule for traffic from the internet does not apply to them.
- Control and relay endpoints support IPv4 and IPv6.
- An outbound proxy sees destination, timing and traffic volume; pinned TLS excludes proxies that terminate TLS.
- The control plane sees network metadata, and platform or peer relays see transport metadata for flows that traverse them; none of them sees application payload. A peer relay can observe `NodeId`s, source addresses, timing, and volume for same-network flows routed through it even when it shares no policy rule with those peers; administrators can exclude nodes or disable peer relay per network ([Peer relay](spec/peer-relay.md)).
- Network lock is experimental and off by default; see [network lock](#10-when-the-network-lock-is-enabled) before relying on it.
- Packet sizes and timing are visible on the path.
- Ticket and identity expiry depend on synchronized clocks.
- Treat join keys and delegated tokens as bearer credentials.
- Key exchange is post-quantum hybrid (X25519 plus ML-KEM-768) for peer sessions, the control connection and the relay TCP fallback, when both ends and the CPU support it. Traffic recorded today cannot be opened later by a quantum computer through the key exchange.
- Node identity and handshake signatures are Ed25519 and are not post-quantum.
- A peer or CPU without the hybrid group falls back to X25519 without an error. `latchet status --json` shows the group in use (`control_kx`, and `kx` on each peer).
- A TUN host sees plaintext.
- Public ingress is an internet-facing listener, limited by policy to its configured source ranges.
- After node removal reaches a peer, existing streams can drain for up to 1500 ms; new streams and datagrams are refused.
- Rate limits and bounded queues reduce denial-of-service risk, but floods and compromised infrastructure can disrupt availability.

## 10. When the network lock is enabled

The network lock is opt-in per network and experimental: a network is locked
when it was created with a network key, and only a join key that carries the
lock material can join it. It removes the control plane from the trust base for
two things: **who is a member** and **what the policy is**.

- **The network key never reaches the server.** The operator holds one ed25519
  key in a file of their choosing. The server stores the public half and the
  signed objects it was given; it has no code path that reads the private half,
  and the key file is never in the data directory. Losing that file means the
  network can no longer be changed; leaking it is equivalent to the operator
  account being compromised.
- **Membership is a signed chain.** Each join key carries an admission key and a
  grant signed by the network key; the joining node signs a declaration with the
  admission key and keeps only the signature. Every node verifies every peer's
  chain against the pinned network key and ignores a peer whose chain is
  missing, forged, expired or revoked. A compromised server can therefore add a
  node only by submitting a chain it cannot forge.
- **Names are signed, and a grant can fix them.** The declaration carries the
  name the node is admitted under. `node:` selectors, a route's `via`, and an
  ingress gateway and target all resolve against the signed name, never against
  the map's name. A peer whose map name differs from its signed name is ignored,
  and a map that renames the node itself is refused whole, so a compromised
  server cannot redirect or widen access by renaming a member. A grant that
  fixes a name removes the holder's choice: the joining node must sign that one
  name, and a chain whose declaration signed another name is invalid. A grant
  that fixes nothing still lets the holder choose, and a compromised server
  working with such a holder can admit the holder under a name a selector,
  route or ingress entry uses and hide the real member, though a name two
  verified members signed resolves to nothing, so the stolen name stops working
  the moment the real member is visible. Give nodes whose names appear in policy
  a single-use join key whose grant fixes the name; write access-critical rules
  with tags when that is not possible.
- **Tags come from the grant, not the map.** A peer's tags are the ones its
  signed grant carried. Flipping a tag in the map changes nothing.
- **Policy is signed and versioned.** The server can carry a signed policy but
  cannot write one. A node verifies the signature under its pinned key and
  refuses any version below the highest it has accepted, so replaying an older,
  wider policy fails. The version floor is persisted in the node's state
  directory; a node running entirely in memory loses that protection, which is
  why ephemeral locked nodes are weaker.
- **Access decisions are local.** A locked node parses the verified policy and
  computes the allow lists, routes and public ingress itself instead of using
  the ones the server compiled. Before dialling, it requires that its own
  computed allow list permits the port.
- **Addresses are not part of the lock.** A node's `ip6` is derived from its
  public key and the network, and the IPv4 addresses of TUN mode are chosen by
  each machine; neither is signed or assigned by the server. Access control in a
  locked network never relies on an IP: selectors match names and tags from
  signed objects, and the dial gate uses the locally computed allow list. In
  the system-level access mode the application sees source addresses the
  operating system produces, so they must not be used for authentication.

A compromised server can still, by design:

- **Deny service and hide nodes.** It can drop maps, refuse registrations, list
  no peers, or point traffic at a relay it controls. No lock can prevent that.
- **Observe metadata.** It still sees the inventory, addresses, endpoints,
  published ports, relay tickets and the connection events nodes report.
- **Substitute the relay list**, within the same limits as section 4.
- **Delay a revocation.** Removing a node or revoking a key under a lock takes
  full effect for every node when the operator applies a signed policy that
  lists it (the admin tooling signs the server's pending revocation lists and
  refuses anything else). Until then the server itself refuses to admit the
  chain, but existing peers may still accept it.

What a compromised server cannot do in a locked network: add a node without a
network-key-signed grant, change a node's tags, rename a member to move a
selector, route or ingress entry (without the help of a join key holder whose
grant does not fix the name, as above), widen or replace the policy, or replay
an older policy version. Delegation is not available in a locked network.

## 11. The approval log

The self-hosted control plane records every successful policy apply in an append-only
verifiable log in its data directory with a signed C2SP
`tlog-checkpoint` after each entry. The checkpoint is signed with a separate
ed25519 key (`audit.key`, mode 0600) that is not the server identity key. The
operator exports the log with `latchet-server admin audit export --out DIR`; the
`latchet` command verifies it offline with `latchet audit verify DIR --log-key HEX
[--previous CHECKPOINT]` ([Verify an approval log](audit.md)).

Each entry carries the policy version, the SHA-256 of the exact policy document,
the approved proposal id, the apply time and the operating-system uid of the
local admin client that ran the apply. It contains no keys, secrets, tickets or
payload.

What an auditor can conclude offline:

- the exported entries hash to the signed tree head, so the export was not
  edited after the control plane signed it;
- with a checkpoint file the auditor kept from an earlier export, the earlier
  tree head is a prefix of the later one (an RFC 6962 consistency proof), so
  between the two exports the log only grew by appending;
- the checkpoint was signed by the log key whose public half the operator gave
  the auditor out of band.

What an auditor cannot conclude:

- **that every apply was logged.** A compromised control plane can withhold an
  entry, stop appending, refuse to export, or refuse to start (all denial of
  service). A gap where an operator observed policy version `n` while the log
  stops at `n - 1` is detected only by comparing exported entries against the
  applied policy versions and earlier checkpoints kept off-host.
- **that a policy document was the approved one.** The log records a digest and
  a version, not the document; the auditor matches them against the proposal the
  operator approved.
- **who approved.** The recorded operator is an operating-system uid on the
  control host, not a person and not a signature by one.
- **when.** The timestamps are the control plane's wall clock.

The log key lives in the server data directory next to the state file and the
proposals. Whoever can read that directory can forge entries and checkpoints, so
the log protects against tampering from elsewhere (an edited export, a
compromised node, a restored backup) and, with earlier checkpoints kept
off-host, against a later rewrite on the server. It is not a defence against a
compromised control host, and it does not replace the network lock: the log
records what the server did, while the lock decides what a node accepts
(section 10).

## 12. Resolver configuration on the host

With `--dns`, TUN mode points the host's name resolution at the in-network
answerer for the names the network owns: the network suffix, the custom names an
administrator added that this node can see, the host names of its routes, and the
reverse zone of the local address block.

- **With a per-domain resolver**, the daemon connects the device to it with that
  resolver's own commands: systemd-resolved (`resolvectl dns`, `domain` and
  `dnssec <device> no`, and `resolvectl revert` on exit), NetworkManager in its dnsmasq
  mode (`nmcli device modify`) or the dnsmasq of an
  OpenWrt router (`uci add_list` and `del_list`). None of them touches
  `/etc/resolv.conf`. The trust here is the host's own: a replaced command on
  `PATH` runs with the daemon's privileges (that is already host compromise), and
  the resolver itself decides what the configuration means. With systemd-resolved
  and NetworkManager the configuration disappears with the device if the daemon
  dies; the OpenWrt entries are removed by the next start of the daemon.
- **Without one**, nothing is connected and only the hosts block names the peers.
- **With `--dns=resolv-conf`**, where openresolv owns the resolver file, the
  daemon adds an entry with `resolvconf -a` and removes it with `-d` on exit;
  otherwise it writes a marked block into
  `/etc/resolv.conf` that puts the answerer first and keeps the host's own name
  servers after it, and restores the file byte for byte on exit; a symlinked
  resolver file stays a symlink. This is not the default because the answerer then
  sees every query of the machine, and a daemon that dies leaves every lookup
  waiting for it first.
- **On Windows**, the daemon adds one rule to the Name Resolution Policy Table
  (NRPT) with the DnsClient PowerShell cmdlets, and sets a connection-specific
  suffix on its adapter.
  - The rule lives in the registry, not in the process. Its comment starts with
    `latchet`, ends with `: managed rule, removed when latchet stops`, and holds a
    short tag of the daemon's state directory, so two daemons on one machine do
    not remove each other's rules.
  - If the daemon is killed or the machine loses power, the rule stays and
    sends the network's names to an address nobody answers. It goes when the
    daemon starts again (it removes old rules first) or when you remove it by
    hand with the [uninstall steps](operator/install.md#uninstall). The adapter,
    its address and its suffix go away with the process.
  - A rule from Group Policy wins over this one for the same domain.
  - The daemon runs PowerShell with the system modules only and reads the script
    from its standard input, so no name is parsed by a command line.
- **On macOS**, the file the daemon writes for the network suffix in
  `/etc/resolver` has a `search` line. The system then also tries every
  one-label name the machine looks up, such as `intranet`, as that name under
  the suffix, and the query goes to the answerer. Windows does the same through
  the adapter's suffix. A name nobody owns is answered with "no such name", and
  the system goes on to its other search domains.

**`wintun.dll`** is the adapter driver of the WireGuard project, loaded into the
daemon, which runs with administrator rights. The installer downloads it from
`www.wintun.net`, checks the archive's SHA-256 and the WireGuard LLC signature,
and puts it next to `latchet.exe`. The daemon loads that exact path and refuses
the file unless its SHA-256 is that of the pinned release for the machine's
architecture. A copy someone else put there is not loaded. For a per-user
install the folder is writable by that user only, and that user's rights are what
the daemon has anyway.

In all cases, queries for the names the answerer owns are sent in plaintext to
the answerer inside the node over the TUN path, so the host can read them like any
other plaintext of an application that uses the TUN interface (section 7). A name
under the network suffix that nobody owns is answered with "no such name" and never
reaches the host's resolver, so a typo of a private DNS name does not leak to the public
DNS. Names outside the answerer's domains keep using the host's resolver, which is
outside Latchet's trust boundary: a hostile or misconfigured host resolver sees
everything the host resolves, and Latchet does not change that. An exit node is the exception: while it is
on and looks up names, every other public name goes to it. Whoever runs the exit
node, and its network, sees those names and decides what the addresses are; the
node drops special-use addresses, its own, and private ones unless an approved
subnet route leads to them through that exit node. Nothing is validated with
DNSSEC. The exit node in turn answers only the sources of its exit routes and
drops the same addresses, so they do not learn the private addresses of its
network from names.

A custom name the node cannot see is not in its map and adds no routing domain, so
the node resolves it through its own resolver like any other name. Which names a
node sees is decided by the server's visibility rule, never by the node.

With `--dns-listen`, the same answerer also answers on one local address for the
containers of the host. Anything that can send a datagram to that address can ask
for the node names, their local addresses and the custom names of this node, and
can open connections through the local addresses it gets as this node. The address
is meant to be a bridge address that only the host's own containers reach; the
option is off by default and refuses `0.0.0.0`. The address also passes names the
network does not own to the host's name servers, so it works as a DNS forwarder for
its clients: only queries from private, loopback, link-local and shared
(`100.64.0.0/10`) sources are forwarded, so every machine that shares such a network
with the address can use it, and only plain IN-class queries for names outside this
network's own names and reverse zones. Each source is limited to 200 queries per
second and at most 64 are in flight. An answer to a query without EDNS0 that is
larger than 512 bytes is cut to its question with the truncation bit set, so a small
query cannot be turned into a large datagram; a query that asks for EDNS0 gets the
upstream's answer as it is.

With `--local-proxy`, the node also listens on one loopback address for HTTP and
SOCKS5, with no password, and for DNS. The listener refuses any address that is not
loopback.

- **Who can use it.** Any program on the machine.
- **What goes through the network.** The nodes the map shows, the custom names,
  every name under the network suffix, and the host names and networks of the
  node's routes. An exit route does not widen that. Every other destination is
  connected directly from this machine, which any local program could do without
  the proxy.
- **What it adds.** Nothing the node could not reach with `--tun`. A policy that
  allows less on this node allows less through the proxy.
- **Web pages.** A page gains nothing from it. The browser sends only private DNS
  names and routed addresses through the proxy, and only when the local proxy is
  enabled and either Latchet set the system automatic proxy URL in user mode or the
  user set the proxy. Public requests go direct.
- **Plain requests.** A plain request to the port is answered only for the
  documents it serves. They carry names and networks only, and answer only when the
  `Host` header names the listener, so a name that an attacker points at the
  loopback address cannot read them.
- **System proxy setting.** In user mode (a non-root, non-ephemeral node), when no
  other system proxy, PAC or WPAD setting is active, Latchet sets the automatic
  proxy URL (PAC) and restores the previous setting on stop. An existing proxy is
  never overwritten, and the local proxy never changes the system's DNS setting.
  System services, root runs and `--ephemeral` nodes never modify system proxy
  settings.
- **Scope of that setting.** On Windows and Linux (GNOME and KDE) it is per-user.
  On macOS, `networksetup` writes the system-wide network service configuration,
  which applies to all local users, so on a shared Mac other users' browsers can
  reach the loopback proxy while it runs.
- **When the daemon stops.** Browsers fall back to direct connections if the local
  proxy is unreachable.

## 13. What this model does not cover

- Malicious code inside the application that legitimately uses the SDK.
- A compromised operating system, hypervisor or hardware of a node.
- Compromise of the machine that runs the admin socket beyond its ability to
  issue admin commands.
- Physical access to a device.
- Supply chain attacks on third-party dependencies.

## 14. Server backups and cross-organization access

A server backup bundle contains `server.key`, the policy, the approval log, and
lock state in plaintext (written mode `0600`); restore verifies digests and the
checkpoint before writing, though anyone who can read the bundle holds the
server key. Out-of-band verification of the audit key fingerprint protects against
a forged bundle.

In [cross-organization authorization](spec/cross-org.md), trust rests on the
offline customer (CAK) and vendor (VAK) keys pinned on the connector: control
planes cannot create, widen, or renew authorizations, revocations travel via the
customer's file channel, and the connector sees traffic and enforces expiry and
revocations on its local clock.
