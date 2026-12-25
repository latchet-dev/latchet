//! Packet mode: the host owns the virtual network device.
//!
//! A mobile system extension or a desktop daemon creates the virtual interface
//! itself and hands this library whole IP packets: outbound packets come back
//! through a callback, inbound packets go in through [latchet_packet_input]. The
//! packet stack behind the interface is the same device independent one the
//! daemon uses: TCP is terminated locally and becomes a network stream, UDP
//! becomes a network association. ICMP echo to the network's own addresses is
//! answered in the stack; echo to any other address is sent through the router
//! whose route allows `icmp` there, and stays unanswered without one. Nothing
//! a peer sends is ever parsed as an IP packet; the only producer of packets into
//! this path is the host's own kernel.
//!
//! # Lifetime and capacity
//!
//! One node can have at most one packet interface attached: two stacks writing
//! the same node's connections would race. Attaching reserves a bounded inbound
//! queue ([PACKET_QUEUE] packets), a bounded event queue between the stack and
//! the flow tasks, and the stack's own configured limits. Input that arrives
//! while the queue is full is refused with a status code instead of being
//! buffered, so a host that stops reading can only lose packets it was told
//! about. [latchet_packet_detach] stops the interface and releases everything it
//! holds; the node handle may be released before or after it.
//!
//! # Attach and detach
//!
//! Attach reserves the node's one interface slot first and starts the packet
//! loop only once the slot is its own, so a second attach that loses the race
//! never starts a loop and its callback is never called.
//!
//! Detach returns when the write callback can no longer run: it stops the
//! loop and waits until the loop has really ended, which includes a callback
//! that was in progress. Until then the interface is "detaching": input is
//! refused, the node still counts as having an interface, and another thread
//! that calls detach on the same handle waits for the same end instead of
//! returning early. So after any detach call returned successfully, the caller
//! may release whatever the callback's context points at.
//!
//! # Threading
//!
//! [latchet_packet_input] may be called from any thread. The write callback is
//! invoked from the library's runtime threads, one packet at a time and never
//! concurrently with itself; it must not block, and it must not call
//! [latchet_packet_detach] (detach waits for that thread, so the call is
//! refused with an error) although it may call [latchet_packet_input]. A non-zero return means the host did not take the
//! packet; the stack treats the packet as lost, which TCP retransmits and UDP
//! tolerates.
//!
//! # Exit routes
//!
//! `routes` in [latchet_packet_config_json] never holds the default route.
//! `exit` says whether an approved route offers it; the host decides, usually
//! after asking the user, whether to add `0.0.0.0/0` to its interface. Once it
//! does, the host has to take care of the following.
//!
//! The library's own sockets (control server, relays, direct paths) must stay
//! outside the tunnel, or the tunnel carries itself. The library has no
//! per-socket protect hook and does not hand out its socket descriptors, so
//! `VpnService.protect` cannot be applied to them.
//!
//! - Android: exclude the app that runs the library with
//!   `VpnService.Builder.addDisallowedApplication(getPackageName())`, or do not
//!   use an allow list that contains it. That app's own traffic then bypasses
//!   the tunnel too.
//! - iOS: run the node inside the packet tunnel provider. The system is
//!   understood to keep a provider's own sockets out of its tunnel; this
//!   library has not verified that on a device. A node in the containing app is
//!   not excluded.
//!
//! The interface carries IPv4 only, and an exit route is IPv4 only. IPv6 keeps
//! using the physical network unless the host also captures `::/0`; the stack
//! drops what it then receives.
//!
//! A router refuses private addresses under an exit route, so the host should
//! leave the local network's ranges outside the tunnel, while keeping every
//! entry of `routes` inside it. TCP to an address and port no route allows is
//! accepted locally and then reset; UDP is dropped. Nothing is sent to the
//! physical network in either case.
//!
//! The resolver at `dns` answers only the network's own names and refuses all
//! others. While exit mode is enabled via [latchet_packet_set_exit], the
//! library intercepts refused non-mesh UDP and TCP DNS queries and forwards
//! only the normalized question through the exit router (`udp:53` and
//! `tcp:53`), failing closed when the exit node is unreachable or blocks port
//! 53. When exit mode is disabled, queries forwarded by the host from a socket
//! outside the tunnel use the device's physical network.
//!
//! # Buffers
//!
//! The input buffer is copied before it is queued, so the caller keeps ownership
//! of its memory and may reuse it as soon as the call returns. Each packet must
//! be at most [MTU] bytes; a longer one is refused instead of truncated.

use std::ffi::{c_char, c_void};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Node, NodeEvent, Target};
use latchet_core::state::{self, LocalNamesWriter, StateLocation};
use latchet_proto::identity::NodeId as ProtoNodeId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{
    check_host_icmp_dial, check_ip_icmp_dial, HostPattern, RouteOut, RouteTarget,
};
use latchet_tun::block::{self, HostAddress, HostFacts, LocalBlock};
use latchet_tun::dns::Records;
use latchet_tun::mapping::{ipv4_route_targets, route_for_hostname, MappingTable};
use latchet_tun::pinned::PinnedNames;
use latchet_tun::stack::{echo_reply_with_payload, echo_request};
use latchet_tun::{
    lock_responder, run_controlled, Config as StackConfig, Event, IpPacketIo, Responder, Stack,
    StackUpdate, TcpFlow, UdpFlow,
};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::convert::{require_out, write_out, write_string_out};
use crate::error::FfiError;
use crate::handle::{registry, Entry};
use crate::{call, node_of, runtime, LatchetNode};

/// An opaque handle to one attached packet interface.
///
/// The host keeps the virtual interface; this handle names the packet stack that
/// terminates what the interface carries.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetPacket(u64);

impl LatchetPacket {
    /// Builds a handle value. Any integer can be built; only a value the library
    /// returned addresses a live packet interface.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// Largest IP packet the interface accepts and produces.
pub const MTU: usize = 1500;

/// How many inbound packets wait between the host and the stack.
const PACKET_QUEUE: usize = 64;

/// How many new flows wait between the stack and the flow tasks.
const EVENT_QUEUE: usize = 32;

/// How many routed echo requests wait for their answer at once.
const PING_LIMIT: usize = 8;

/// How long a routed echo request waits for its answer.
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Public recursive resolver dialed through the exit router for non-mesh DNS
/// queries while exit mode is active.
const EXIT_DNS_UPSTREAM: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// Maximum number of concurrent tunneled DNS exchanges while exit mode is active.
const EXIT_DNS_LIMIT: usize = 32;

/// Short deadline for one tunneled DNS exchange over the exit node.
const EXIT_DNS_TIMEOUT: Duration = Duration::from_secs(4);

/// Default time an attach waits for the first network map, in milliseconds.
const ATTACH_TIMEOUT_MS: u64 = 30_000;

/// The C callback that receives one outbound IP packet.
///
/// `context` is the pointer the caller passed to `latchet_packet_attach`,
/// `packet` points at the packet and `len` is its length. The function returns
/// zero when it took the packet, and any other value to report that the packet
/// was dropped. It is called on a library thread, one packet at a time.
pub type LatchetPacketWrite =
    Option<unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32>;

/// Where one packet interface is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The slot is taken but the packet loop has not started; the handle has
    /// not been given to the caller yet.
    Reserved,
    /// The packet loop runs and the callback may be called.
    Attached,
    /// A detach is stopping the loop; the callback may still be running.
    Detaching,
    /// The loop has ended; the callback will not be called again.
    Detached,
}

/// State behind one packet interface.
pub(crate) struct PacketState {
    /// Inbound packets on their way to the stack.
    inbound: mpsc::Sender<Vec<u8>>,
    /// The node handle this interface was attached to, so a second attach can be
    /// refused.
    node_handle: u64,
    /// The phase, and the signal every waiting detach listens to.
    phase: Mutex<Phase>,
    phase_changed: Condvar,
    /// Tasks the interface owns and stops when it is released.
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The block and seed the running interface uses. The configuration the
    /// host reads while the interface runs has to describe this block, not a
    /// new choice: the stack, the answerer and the pinned names stay on it
    /// until detach.
    addresses: Mutex<Option<LocalAddresses>>,
    dns: OnceLock<Arc<Mutex<LiveDns>>>,
    /// True while the host is routing internet traffic through an exit node.
    /// When set, refused non-mesh DNS queries are forwarded through the exit
    /// tunnel instead of the host's physical network.
    exiting: Arc<AtomicBool>,
    /// The node is held so the interface keeps working even when the caller
    /// releases the node handle first.
    _node: Option<Arc<Node>>,
}

impl PacketState {
    /// A reserved interface: the slot is taken, nothing runs yet.
    fn reserved(inbound: mpsc::Sender<Vec<u8>>, node_handle: u64, node: Option<Arc<Node>>) -> Self {
        Self {
            inbound,
            node_handle,
            phase: Mutex::new(Phase::Reserved),
            phase_changed: Condvar::new(),
            tasks: Mutex::new(Vec::new()),
            addresses: Mutex::new(None),
            dns: OnceLock::new(),
            exiting: Arc::new(AtomicBool::new(false)),
            _node: node,
        }
    }

    fn set_exiting(&self, exiting: bool) {
        self.exiting.store(exiting, Ordering::Release);
    }

    fn is_exiting(&self) -> bool {
        self.exiting.load(Ordering::Acquire)
    }

    /// The node handle this interface was attached to.
    pub(crate) fn node_handle(&self) -> u64 {
        self.node_handle
    }

    /// The block and seed the interface runs on, once it has them.
    fn addresses(&self) -> Option<LocalAddresses> {
        *self
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_addresses(&self, addresses: LocalAddresses) {
        *self
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(addresses);
    }

    fn phase(&self) -> std::sync::MutexGuard<'_, Phase> {
        self.phase
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// True while packets may be fed in.
    fn accepts_input(&self) -> bool {
        *self.phase() == Phase::Attached
    }

    /// Starts the interface's tasks, unless the reservation is already gone.
    ///
    /// `spawn` runs under the phase lock, so a detach either sees the
    /// interface before any task exists or after all of them are recorded.
    fn start(&self, spawn: impl FnOnce() -> Vec<JoinHandle<()>>) -> bool {
        let mut phase = self.phase();
        if *phase != Phase::Reserved {
            return false;
        }
        *self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = spawn();
        *phase = Phase::Attached;
        true
    }

    /// Stops the interface and returns once the callback cannot run any more.
    ///
    /// The first caller does the work; a caller that arrives while it is in
    /// progress waits for the same end. Aborting a task only takes effect at
    /// one of its await points, so a task that is inside the write callback
    /// finishes that call first: waiting for the task handles is what makes
    /// "the callback is not called again" true.
    fn detach(&self) -> Result<(), FfiError> {
        {
            let mut phase = self.phase();
            loop {
                match *phase {
                    Phase::Detached => return Ok(()),
                    Phase::Detaching => {
                        phase = self
                            .phase_changed
                            .wait(phase)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                    Phase::Reserved | Phase::Attached => {
                        *phase = Phase::Detaching;
                        break;
                    }
                }
            }
        }
        let tasks = {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *tasks)
        };
        for task in &tasks {
            task.abort();
        }
        // The end is signalled even when the wait below fails, so a second
        // detach can never wait for ever.
        let waited = runtime().map(|runtime| {
            runtime.block_on(async move {
                for task in tasks {
                    let _ = task.await;
                }
            });
        });
        *self.phase() = Phase::Detached;
        self.phase_changed.notify_all();
        waited
    }
}

impl std::fmt::Debug for PacketState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PacketState")
            .finish_non_exhaustive()
    }
}

impl Drop for PacketState {
    fn drop(&mut self) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

/// The write callback with the pointer already turned into an integer.
///
/// A raw pointer is not `Send`, so the context is stored as an address and
/// turned back into a pointer at the point of the call. The caller guaranteed
/// that the pointer stays valid until detach.
#[derive(Clone, Copy)]
struct WriteHandle {
    function: unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32,
    context: usize,
}

impl WriteHandle {
    fn write(&self, packet: &[u8]) -> bool {
        let context = self.context as *mut c_void;
        // SAFETY: the caller supplied the function and the context pointer and
        // promised the context stays valid until detach; the packet slice is
        // valid for the duration of the call.
        unsafe { (self.function)(context, packet.as_ptr(), packet.len()) == 0 }
    }
}

/// The attribute of a `PacketIo` that makes it transportable between tasks.
///
/// The callback is copied out of the caller's pointer before the task starts, so
/// the only shared value is the integer address the caller promised to keep
/// valid.
unsafe impl Send for WriteHandle {}

/// One packet interface as the stack's packet source and sink.
struct PacketIo {
    inbound: mpsc::Receiver<Vec<u8>>,
    write: WriteHandle,
    dns: Ipv4Addr,
    exiting: Arc<AtomicBool>,
    exit_dns: mpsc::Sender<Vec<u8>>,
}

impl AsyncRead for PacketIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.inbound.poll_recv(context) {
            Poll::Ready(Some(packet)) => {
                if buffer.remaining() < packet.len() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "the packet does not fit the stack's read buffer",
                    )));
                }
                buffer.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            // The sender is gone: the interface was detached.
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // In exit mode, intercept the stack's own REFUSED replies for non-mesh
        // UDP DNS queries so they are tunneled through the exit node instead of
        // reaching the host's physical-network forwarder.
        if self.exiting.load(Ordering::Acquire) && is_refused_udp_dns(buffer, self.dns) {
            let _ = self.exit_dns.try_send(buffer.to_vec());
            return Poll::Ready(Ok(buffer.len()));
        }
        let _accepted = self.write.write(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl IpPacketIo for PacketIo {}

/// The local address block and the seed that spreads names over it.
///
/// Every address the interface hands out lives in this one block; none of them
/// comes from the network. The block is chosen once for the node and kept in
/// the state directory, so a restart gives the same addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalAddresses {
    block: LocalBlock,
    seed: [u8; 16],
}

/// What the phone already uses, as far as a library can see.
///
/// A mobile system does not let an app read its routing table, so only the
/// interface addresses and the routes of this network are known. An address in
/// the carrier-grade NAT range (cellular networks hand those out) rules out the
/// candidates inside it. The address a candidate gives to the tunnel itself is
/// ignored: once the host has configured its interface, that address is on the
/// device and must not push the choice to another block.
fn host_facts(interfaces: &[(String, Ipv4Addr)], route_targets: &[(Ipv4Addr, u8)]) -> HostFacts {
    let own: Vec<Ipv4Addr> = LocalBlock::candidates()
        .iter()
        .map(LocalBlock::self_addr)
        .collect();
    let mut facts = HostFacts::default();
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    for (name, address) in interfaces {
        if own.contains(address) || address.is_loopback() {
            continue;
        }
        if cgnat.contains(*address) && facts.cgnat_occupied.is_none() {
            facts.cgnat_occupied = Some(format!("the interface {name}"));
        }
        facts.addresses.push(HostAddress {
            address: *address,
            owner: format!("the interface {name}"),
        });
    }
    facts.route_targets = route_targets
        .iter()
        .filter(|(_, prefix)| *prefix != 0)
        .map(|(network, prefix)| Ipv4Cidr::new(*network, *prefix))
        .collect();
    facts
}

/// The IPv4 addresses of the device's interfaces.
fn interface_addresses() -> Vec<(String, Ipv4Addr)> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|interface| match interface.addr {
            if_addrs::IfAddr::V4(v4) => Some((interface.name, v4.ip)),
            if_addrs::IfAddr::V6(_) => None,
        })
        .collect()
}

/// Picks the block: the stored one while it is still usable, else the first
/// usable candidate.
fn pick_block(stored: Option<Ipv4Addr>, facts: &HostFacts) -> Result<LocalBlock, FfiError> {
    let stored = stored.and_then(LocalBlock::candidate);
    block::choose(&LocalBlock::candidates(), stored, facts).map_err(|blocked| {
        let reasons: Vec<String> = blocked
            .iter()
            .map(|entry| format!("{}: {}", entry.block, entry.reason))
            .collect();
        FfiError::unsupported(
            format!(
                "No local address block is free on this device ({}).",
                reasons.join("; ")
            ),
            "Disconnect the other VPN or tunnel that uses these address ranges, then attach again.",
        )
    })
}

/// Chooses the block for this node and returns it with the node's address
/// seed, remembering both in the state directory when there is one.
///
/// The seed is the same random one the desktop daemon keeps, so the slots the
/// names land on cannot be worked out from anything public.
fn local_addresses(node: &Node) -> Result<LocalAddresses, FfiError> {
    let location = node
        .runtime_unstable()
        .state_dir()
        .map(StateLocation::directory)
        .unwrap_or(StateLocation::Memory);
    // A damaged preferences file is the daemon's to report; here it only means
    // nothing was stored, and nothing is written over it.
    let preferences = state::load_preferences(&location).unwrap_or_default();
    let routes = ipv4_route_targets(&node.runtime_unstable().routes());
    let facts = host_facts(&interface_addresses(), &routes);
    let block = pick_block(preferences.local_block, &facts)?;
    // The choice is a cache: when it cannot be written the next attach
    // chooses again, so a failure to keep it is not an error here.
    let kept = state::keep_local_block(&location, block.network())
        .map_err(|error| FfiError::internal(error.message))?;
    Ok(LocalAddresses {
        block,
        seed: kept.seed,
    })
}

/// The block the host configures: the running interface's when one is
/// attached, so the routes and the resolver match what the stack answers;
/// otherwise a choice made now.
fn config_block(
    node_handle: u64,
    choose: impl FnOnce() -> Result<LocalAddresses, FfiError>,
) -> Result<LocalBlock, FfiError> {
    let attached = registry()
        .packet_for(node_handle)
        .and_then(|state| state.addresses());
    match attached {
        Some(addresses) => Ok(addresses.block),
        None => choose().map(|addresses| addresses.block),
    }
}

/// The full names of the node's peers in a network map, as the pinned table
/// keys them.
fn peer_names(map: &latchet_proto::netmap::Netmap) -> Vec<String> {
    map.named_peers()
        .map(|peer| {
            format!(
                "{}.{}",
                peer.name.as_str().to_ascii_lowercase(),
                map.network.suffix
            )
        })
        .collect()
}

/// Builds the name records from the node's current view, pinning every peer
/// name to its local address first and saving the table when it changed.
fn dns_records(map: &Netmap, names: &Names) -> Records {
    let mut pinned = names
        .pinned
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let peers = peer_names(map);
    pinned.sync(peers.iter().map(String::as_str));
    if let Some(writer) = &names.writer {
        if let Some(bytes) = pinned.take_unsaved() {
            writer.save(bytes);
        }
    }
    Records::from_block(map, names.block, &pinned).without_v6()
}

// Both the map watcher and configuration reader take this lock before
// sampling the map. An older queued update cannot overwrite newer records.
struct LiveDns {
    responder: Arc<Mutex<Responder>>,
    names: Names,
    version: u64,
}

impl LiveDns {
    fn apply(&mut self, map: &Netmap) {
        if self.version != map.version {
            let records = dns_records(map, &self.names);
            lock_responder(&self.responder).set_records(records);
            self.version = map.version;
        }
    }

    fn refresh(&mut self, node: &Node) {
        if let Some(map) = node.runtime_unstable().netmap() {
            self.apply(&map);
        }
    }
}

/// Where the interface sends a connection to one destination address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    /// A host name that was mapped to an address for a while.
    Mapped(String),
    /// A node, by its full name.
    Node(String),
    /// An address of the network's routes, outside the local block.
    Outside,
}

/// The tables that turn a destination address back into a name.
#[derive(Clone)]
struct Names {
    block: LocalBlock,
    mapping: Arc<MappingTable>,
    pinned: Arc<Mutex<PinnedNames>>,
    /// Saves the pinned table after a change, when the node has a state
    /// directory; dropped with the last copy, which leaves the latest table
    /// on disk.
    writer: Option<Arc<LocalNamesWriter>>,
}

impl Names {
    /// Classifies a destination address.
    ///
    /// An address inside the local block has to be one this node handed out:
    /// anything else is refused, and never falls through to a lookup by
    /// literal address.
    fn destination(&self, address: Ipv4Addr, now_ms: u64) -> Result<Destination, Error> {
        if let Some(name) = self.mapping.lookup(address, now_ms) {
            return Ok(Destination::Mapped(name));
        }
        if !self.block.contains(address) {
            return Ok(Destination::Outside);
        }
        let pinned = self
            .pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match pinned.name_of(address) {
            Some(name) => Ok(Destination::Node(name.to_owned())),
            None => Err(Error::new(
                ErrorCode::NotFound,
                format!("{address} is not the address of any name this device resolved."),
            )
            .with_hint("Connect by name; the address comes from the interface's resolver.")),
        }
    }
}

fn unknown_packet() -> FfiError {
    FfiError::argument(
        "The packet interface handle is not valid.",
        "Use the handle latchet_packet_attach returned, and release it once with latchet_packet_detach.",
    )
}

fn packet_of(handle: LatchetPacket) -> Result<Arc<PacketState>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_packet());
    }
    registry().packet(handle.raw()).ok_or_else(unknown_packet)
}

/// Waits until the node has applied its first network map.
///
/// The packet interface needs the node's own address and the peer addresses
/// before it can answer anything, and a node that just joined may still be
/// waiting for its first map. Attach blocks for a bounded time instead of
/// returning an interface that would drop the first packets.
fn wait_for_map(node: &Node, timeout: Duration) -> Result<(), FfiError> {
    let runtime = runtime()?;
    let started = Instant::now();
    loop {
        if node.status().map_version > 0 {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(FfiError::timeout(
                "Waiting for the first network map",
                timeout.as_millis() as u64,
            ));
        }
        runtime.block_on(tokio::time::sleep(Duration::from_millis(50)));
    }
}

/// Attaches one packet interface to a running node.
///
/// The callback receives every IP packet the node wants to send to the local
/// kernel; `context` is passed back to it unchanged and must stay valid until
/// detach. On success `out_handle` holds the interface handle, which the caller
/// releases with `latchet_packet_detach`. A node can have one interface attached
/// at a time.
///
/// # Safety
///
/// `out_handle` must be writable for one handle, `write_function` must not be
/// null, and `context` must stay valid until the handle is detached.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_attach(
    node: LatchetNode,
    write_function: LatchetPacketWrite,
    context: *mut c_void,
    out_handle: *mut LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_handle = node.raw();
        let node = node_of(node)?;
        let Some(function) = write_function else {
            return Err(FfiError::argument(
                "write_function must not be null.",
                "Pass a C function that takes one outbound IP packet.",
            ));
        };
        require_out(out_handle, "out_handle")?;
        wait_for_map(&node, Duration::from_millis(ATTACH_TIMEOUT_MS))?;

        // The slot is reserved before anything is started: the check and the
        // insert happen under one lock, so of two concurrent attaches only one
        // goes on, and the other never starts a packet loop whose callback
        // could fire after its attach had already failed.
        let (inbound, inbound_queue) = mpsc::channel(PACKET_QUEUE);
        let state = Arc::new(PacketState::reserved(
            inbound,
            node_handle,
            Some(node.clone()),
        ));
        let identifier = {
            let mut registry = registry();
            if registry.packet_for(node_handle).is_some() {
                return Err(FfiError::argument(
                    "This node already has a packet interface attached.",
                    "Detach the existing interface with latchet_packet_detach before attaching another.",
                ));
            }
            registry.insert(Entry::Packet(Arc::clone(&state)))
        };
        // From here on a failure has to give the slot back.
        let started = start_interface(&state, &node, function, context, inbound_queue);
        if let Err(error) = started {
            let taken = registry().take_packet(identifier);
            drop(taken);
            return Err(error);
        }
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_handle, LatchetPacket(identifier), "out_handle")? };
        Ok(())
    })
}

/// Builds the packet stack of a reserved interface and starts its tasks.
fn start_interface(
    state: &PacketState,
    node: &Arc<Node>,
    function: unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32,
    context: *mut c_void,
    inbound_queue: mpsc::Receiver<Vec<u8>>,
) -> Result<(), FfiError> {
    let addresses = local_addresses(node)?;
    let LocalAddresses { block, seed } = addresses;
    let mut config = StackConfig::for_block(block);
    config.mtu = MTU;
    // Keep room for QUIC, the network map and the system extension itself.
    #[cfg(feature = "packet-extension")]
    {
        config.max_connections = 64;
        config.max_pending_handshakes = 16;
        config.max_udp_associations = 32;
        config.flow_channel_len = 2;
    }
    let stack = Stack::new(config).map_err(|error| {
        FfiError::internal(format!(
            "The packet stack rejected its configuration: {error}."
        ))
    })?;
    let location = node
        .runtime_unstable()
        .state_dir()
        .map(StateLocation::directory)
        .unwrap_or(StateLocation::Memory);
    let saved = state::load_local_names(&location).map_err(|error| error.message);
    let pinned = Arc::new(Mutex::new(PinnedNames::restore(block, seed, saved)));
    let resolver = stack
        .responder()
        .ok_or_else(|| FfiError::internal("The packet stack did not create its DNS responder."))?;
    let mapping = lock_responder(&resolver).mapping().clone();
    let names = Names {
        block,
        mapping,
        pinned,
        writer: LocalNamesWriter::start(&location).map(Arc::new),
    };
    let dns = Arc::new(Mutex::new(LiveDns {
        responder: resolver.clone(),
        names: names.clone(),
        version: 0,
    }));
    dns.lock().unwrap_or_else(|e| e.into_inner()).refresh(node);
    let _ = state.dns.set(dns.clone());
    state.set_addresses(addresses);

    let mut stack = stack;
    stack.set_defer_routed_icmp(true);
    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let (updates, update_queue) = mpsc::channel(PING_LIMIT + EXIT_DNS_LIMIT);
    let (exit_dns, exit_dns_queue) = mpsc::channel(EXIT_DNS_LIMIT);
    let exiting = Arc::clone(&state.exiting);
    let io = PacketIo {
        inbound: inbound_queue,
        write: WriteHandle {
            function,
            context: context as usize,
        },
        dns: block.dns(),
        exiting: Arc::clone(&exiting),
        exit_dns,
    };
    let runtime = runtime()?;
    let started = state.start(|| {
        let packet_task = runtime.spawn(async move {
            // The loop ends when the host detaches: the inbound queue closes and
            // the stack reads end of file, or the stack reports a device error.
            let _ = run_controlled(stack, io, events, update_queue).await;
        });
        let pump_task = runtime.spawn(pump_flows(
            event_queue,
            exit_dns_queue,
            updates,
            node.clone(),
            names,
            resolver,
            exiting,
        ));
        // The extension consumes map notifications itself. Only publish
        // records when it takes the matching system settings snapshot.
        if cfg!(feature = "packet-extension") {
            vec![packet_task, pump_task]
        } else {
            let watch_task = runtime.spawn(watch_netmap(node.clone(), dns));
            vec![packet_task, pump_task, watch_task]
        }
    });
    if started {
        Ok(())
    } else {
        Err(unknown_packet())
    }
}

/// Feeds one inbound IP packet into the attached interface.
///
/// The packet must be one whole IPv4 packet no longer than the interface MTU,
/// exactly as the host's kernel handed it over. The bytes are copied before the
/// call returns. A full queue is reported as an error instead of growing without
/// bound; the packet is then the host's to drop.
///
/// # Safety
///
/// `bytes` must point at `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_input(
    handle: LatchetPacket,
    bytes: *const u8,
    len: usize,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        if bytes.is_null() {
            return Err(FfiError::argument(
                "bytes must not be null.",
                "Pass the address of one IP packet.",
            ));
        }
        if len == 0 || len > MTU {
            return Err(FfiError::argument(
                format!("A packet must be between 1 and {MTU} bytes, not {len}."),
                "Pass one whole IPv4 packet from the virtual interface, up to the interface MTU.",
            ));
        }
        if !state.accepts_input() {
            return Err(unknown_packet());
        }
        // SAFETY: the caller guarantees the pointer is readable for len bytes.
        let packet = unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec();
        match state.inbound.try_send(packet) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(FfiError::full(
                "The packet queue is full; the packet was dropped.",
                "Call latchet_packet_input from the interface read loop as packets arrive; TCP retransmits a dropped packet.",
            )),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(unknown_packet()),
        }
    })
}

/// Updates whether the attached packet interface is routing internet traffic
/// through an exit node.
///
/// When `exiting` is non-zero, refused non-mesh UDP and TCP DNS queries are
/// forwarded through the exit tunnel and fail closed if the exit node is
/// unreachable or blocks port 53. When zero, refused queries are left for the
/// host resolver.
///
/// # Safety
///
/// `handle` must be a value returned by `latchet_packet_attach`.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_set_exit(
    handle: LatchetPacket,
    exiting: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        if !state.accepts_input() {
            return Err(unknown_packet());
        }
        state.set_exiting(exiting != 0);
        Ok(())
    })
}

/// Detaches one packet interface and releases its handle.
///
/// When this returns `LATCHET_OK` the write callback is not running and will
/// not be called again, so the caller may release whatever `context` points
/// at. That holds for every caller: a detach that arrives while another one is
/// in progress waits for the same end. Detaching a handle that is not attached
/// (zero, or one that was already detached) does nothing and reports success,
/// so the call is safe to repeat.
///
/// The write callback must not call this function: it would wait for itself.
/// Such a call is refused with an error and the interface stays attached.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_packet_attach` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_detach(
    handle: LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(FfiError::argument(
                "latchet_packet_detach was called from the write callback.",
                "Detach from one of your own threads; the callback only has to return.",
            ));
        }
        // The registry lock is released before the interface is stopped: a
        // write callback that calls latchet_packet_input needs the registry,
        // and holding the lock while waiting for the packet loop would
        // deadlock the two.
        let state = { registry().packet(handle.raw()) };
        let Some(state) = state else {
            return Ok(());
        };
        let outcome = state.detach();
        // The entry leaves the table only now, so the node keeps counting as
        // having an interface for as long as the callback could still run.
        let taken = registry().take_packet(handle.raw());
        drop(taken);
        outcome
    })
}

/// The routes the host points at its interface: the one local block, which
/// holds every name this node resolves, the DNS address and the mapped ranges,
/// plus the routed targets.
///
/// No route is listed per peer: a peer's address is chosen on this device, so
/// the block covers it. A route's catch-all target is left out on purpose: an
/// approval alone must never capture all of a device's traffic, so the host
/// adds the default route itself after reading `exit`.
fn config_routes(block: LocalBlock, targets: &[(Ipv4Addr, u8)]) -> Vec<String> {
    let mut routes: Vec<String> = vec![block.cidr().to_string()];
    routes.extend(
        targets
            .iter()
            .filter(|(_, prefix)| *prefix != 0)
            .map(|(target, prefix)| format!("{target}/{prefix}")),
    );
    routes.dedup();
    routes
}

/// Waits for a map change or a three-second status heartbeat.
/// Call on a worker thread with the last map version seen by the host.
/// On return, read status and apply the packet configuration if it changed.
/// Returns a non-zero status once the node has stopped.
#[no_mangle]
pub extern "C" fn latchet_packet_wait(node: LatchetNode, version: u64) -> i32 {
    call(std::ptr::null_mut(), || {
        let node = node_of(node)?;
        let mut events = node.events();
        // Subscribe before comparing so updates during settings installation
        // or before this wait cannot slip through.
        let status = node.status();
        if matches!(status.state, latchet::ConnectionState::Stopped) {
            return Err(FfiError::protocol(latchet::Error::new(
                latchet::ErrorCode::Cancelled,
                "The node has stopped.",
            )));
        }
        if status.map_version == version {
            let ended = runtime()?.block_on(async {
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), events.recv()).await,
                    Ok(None)
                )
            });
            if ended {
                return Err(FfiError::protocol(latchet::Error::new(
                    latchet::ErrorCode::Cancelled,
                    "The node has stopped.",
                )));
            }
        }
        Ok(())
    })
}

/// Returns 1 only if the current attached resolver permits forwarding
/// this DNS question to the system resolver. Recheck queued refusals just
/// before forwarding, since the network may now own the name.
///
/// # Safety
///
/// `bytes` must be readable for `len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_can_forward(
    node: LatchetNode,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if bytes.is_null() || len == 0 || len > MTU {
        return 0;
    }
    let mut allowed = false;
    call(std::ptr::null_mut(), || {
        // SAFETY: the caller supplies a readable buffer for this call.
        let message = unsafe { std::slice::from_raw_parts(bytes, len) };
        let Ok(query) = latchet_tun::dns::parse_query(message) else {
            return Ok(());
        };
        let Some(state) = registry().packet_for(node.raw()) else {
            return Ok(());
        };
        if state.is_exiting() {
            return Ok(());
        }
        if let Some(dns) = state.dns.get() {
            let live = dns.lock().unwrap_or_else(|e| e.into_inner());
            let node = node_of(node)?;
            allowed = node.runtime_unstable().netmap().is_some_and(|map| {
                map.version == live.version && !lock_responder(&live.responder).owns(&query.name)
            });
        }
        Ok(())
    });
    i32::from(allowed)
}

/// Who carries the traffic when the host opts into an approved exit route.
#[derive(Serialize)]
struct ExitDocument {
    via: Vec<String>,
}

/// The routers of the routes that offer the default route, preferred first.
fn exit_document(map: &Netmap) -> Option<ExitDocument> {
    let mut via: Vec<String> = Vec::new();
    let exits = map.self_node.routes_out.iter().flatten().filter(|route| {
        route
            .targets
            .iter()
            .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
    });
    for router in exits.flat_map(|route| route.routers()) {
        if let Some(peer) = map.peers.iter().find(|peer| peer.key == router) {
            let name = peer.name.as_str().to_owned();
            if !via.contains(&name) {
                via.push(name);
            }
        }
    }
    (!via.is_empty()).then_some(ExitDocument { via })
}

fn packet_config(
    block: LocalBlock,
    map: Option<&Netmap>,
    live: Option<&mut LiveDns>,
) -> Result<String, FfiError> {
    let mut domains = None;
    let mut suffix = String::new();
    let mut targets = Vec::new();
    if let Some(map) = map {
        suffix = map.network.suffix.clone();
        targets = ipv4_route_targets(map.self_node.routes_out.as_deref().unwrap_or_default());
        // Hosts that route all DNS compare the entire JSON to decide whether
        // to rebuild the interface. Only split DNS needs per-zone changes.
        if let Some(dns) = live {
            dns.apply(map);
            if cfg!(feature = "packet-extension") {
                domains = Some(lock_responder(&dns.responder).records().domains().route);
            }
        } else if cfg!(feature = "packet-extension") {
            domains = Some(Records::block_domains(map, block).route);
        }
    }
    let routes = config_routes(block, &targets);
    #[derive(Serialize)]
    struct PacketConfigDocument {
        address: String,
        prefix_len: u8,
        mtu: usize,
        dns: String,
        dns_port: u16,
        suffix: String,
        mapping: String,
        flow_identities: String,
        routes: Vec<String>,
        exit: Option<ExitDocument>,
        #[serde(skip_serializing_if = "Option::is_none")]
        domains: Option<Vec<String>>,
    }
    let document = PacketConfigDocument {
        address: block.self_addr().to_string(),
        prefix_len: 32,
        mtu: MTU,
        dns: block.dns().to_string(),
        dns_port: latchet_tun::dns::PORT,
        suffix,
        mapping: block.dynamic().to_string(),
        flow_identities: block.flow_identities().to_string(),
        domains,
        routes,
        exit: map.and_then(exit_document),
    };
    serde_json::to_string(&document)
        .map_err(|error| FfiError::internal(format!("Failed to encode config: {error}")))
}

/// Returns what the host has to configure on its virtual interface as JSON.
///
/// The object carries the interface address with prefix length 32, the MTU,
/// the resolver address and port, the network suffix, the reserved host mapping
/// and flow identity ranges, and the routes the host has to point at the
/// interface: the one local address block, followed by the routed targets. All
/// local addresses come from that block, which the library picks so that it does
/// not collide with an address already on the device, and keeps for the node
/// (in the state directory when there is one). A peer that joins adds no route.
/// A route's catch-all target is never listed. When an approved route offers
/// one, `exit` is `{"via": [router names, preferred first]}`, otherwise `null`;
/// it says nothing about whether those routers are online. See the module
/// documentation for what a host must do before it routes `0.0.0.0/0` here. The
/// routed targets and `exit` come from the node's current network map, so the
/// host should call it again after the map changes.
///
/// While an interface is attached the block is the one it runs on: the call
/// does not choose again and writes nothing, even when the device moved to a
/// network whose addresses overlap the block. The block changes only when the
/// host detaches and attaches again.
///
/// The string is owned by the caller and must be released with
/// `latchet_string_free`.
///
/// # Safety
///
/// `out_json` must be writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_config_json(
    node: LatchetNode,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_handle = node.raw();
        let node = node_of(node)?;
        let block = config_block(node_handle, || local_addresses(&node))?;
        let attached = registry().packet_for(node_handle);
        let mut live = attached
            .as_ref()
            .and_then(|state| state.dns.get())
            .map(|dns| dns.lock().unwrap_or_else(|e| e.into_inner()));
        let map = node.runtime_unstable().netmap();
        let encoded = packet_config(block, map.as_deref(), live.as_deref_mut())?;
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &encoded, "out_json")? };
        Ok(())
    })
}

/// Serves new flows until the event queue closes.
async fn pump_flows(
    mut events: mpsc::Receiver<Event>,
    mut exit_dns: mpsc::Receiver<Vec<u8>>,
    updates: mpsc::Sender<StackUpdate>,
    node: Arc<Node>,
    names: Names,
    resolver: Arc<Mutex<Responder>>,
    exiting: Arc<AtomicBool>,
) {
    let mut flows = JoinSet::new();
    let pings = Arc::new(Semaphore::new(PING_LIMIT));
    let exit_dns_limit = Arc::new(Semaphore::new(EXIT_DNS_LIMIT));
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Tcp(flow)) => {
                    if flow.remote_addr() == std::net::SocketAddr::from((names.block.dns(), latchet_tun::dns::PORT)) {
                        flows.spawn(crate::sys::serve_dns(
                            flow,
                            resolver.clone(),
                            node.clone(),
                            exiting.clone(),
                            exit_dns_limit.clone(),
                        ));
                    } else {
                        flows.spawn(serve_tcp(flow, node.clone(), names.clone()));
                    }
                }
                Some(Event::Udp(flow)) => {
                    flows.spawn(serve_udp(flow, node.clone(), names.clone()));
                }
                Some(Event::Icmp { destination: std::net::IpAddr::V4(destination), packet, .. }) => {
                    if let Ok(permit) = pings.clone().try_acquire_owned() {
                        let (node, names, updates) = (node.clone(), names.clone(), updates.clone());
                        flows.spawn(async move {
                            serve_ping(destination, packet, &node, &names, &updates).await;
                            drop(permit);
                        });
                    }
                }
                Some(Event::TcpConnect { .. })
                | Some(Event::Icmp { .. })
                | Some(Event::Probe { .. }) => {
                    // Packet-mode FFI does not run the deferred TUN stack, so
                    // this path is explicit rather than a silent wildcard.
                }
                None => break,
            },
            Some(refused) = exit_dns.recv() => {
                if let Ok(permit) = exit_dns_limit.clone().try_acquire_owned() {
                    let (node, updates) = (node.clone(), updates.clone());
                    flows.spawn(async move {
                        serve_udp_dns_exit(refused, &node, &updates).await;
                        drop(permit);
                    });
                } else if let Some(reply) = build_udp_dns_reply(
                    &refused,
                    &servfail_answer(&normalize_refused_question(&refused[28..])),
                ) {
                    let _ = updates.try_send(StackUpdate::Packet(reply));
                }
            }
            Some(_finished) = flows.join_next(), if !flows.is_empty() => {}
        }
    }
    flows.shutdown().await;
}

/// True when `packet` is one of the stack's own UDP DNS `REFUSED` replies.
fn is_refused_udp_dns(packet: &[u8], resolver: Ipv4Addr) -> bool {
    packet.len() >= 40
        && packet[0] == 0x45
        && packet[9] == 17
        && packet[12..16] == resolver.octets()
        && packet[20..22] == [0, latchet_tun::dns::PORT as u8]
        && packet[30] & 0x80 != 0
        && packet[31] & 0x0f == 5
}

/// Turns a `REFUSED` reply produced by `latchet_tun::Responder` into the
/// normalized recursive query that may be forwarded upstream.
fn normalize_refused_question(refused_dns: &[u8]) -> Vec<u8> {
    let mut query = refused_dns.to_vec();
    query[2] = 1;
    query[3] = 0;
    query
}

/// Builds a `SERVFAIL` response for a normalized DNS question so exit-mode
/// failures fail closed immediately instead of falling back to the host.
fn servfail_answer(question: &[u8]) -> Vec<u8> {
    let mut reply = question.to_vec();
    reply[2] = 0x81; // QR=1, RD=1
    reply[3] = 0x82; // RA=1, RCODE=SERVFAIL
    reply
}

/// Enforces the 512-byte UDP answer limit and prevents an upstream `REFUSED`
/// from re-entering exit-mode interception.
fn udp_dns_answer(question: &[u8], answer: &[u8]) -> Vec<u8> {
    if answer.len() < 12 || answer[3] & 0x0f == 5 {
        return servfail_answer(question);
    }
    if answer.len() <= latchet_tun::dns::MAX_MESSAGE {
        let mut out = answer.to_vec();
        out[..2].copy_from_slice(&question[..2]);
        return out;
    }
    let mut truncated = question.to_vec();
    truncated[2] = 0x83; // QR=1, TC=1, RD=1
    truncated[3] = 0x80; // RA=1, RCODE=NOERROR
    truncated
}

/// Wraps a DNS payload into the IPv4+UDP headers of the original local reply.
fn build_udp_dns_reply(refused_packet: &[u8], dns_payload: &[u8]) -> Option<Vec<u8>> {
    if refused_packet.len() < 28
        || dns_payload.len() < 12
        || dns_payload.len() > latchet_tun::dns::MAX_MESSAGE
    {
        return None;
    }
    let total_len = 28usize.checked_add(dns_payload.len())?;
    if total_len > MTU {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&refused_packet[..28]);
    out.extend_from_slice(dns_payload);
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[24..26].copy_from_slice(&((total_len - 20) as u16).to_be_bytes());
    out[26..28].copy_from_slice(&[0, 0]);
    out[10..12].copy_from_slice(&[0, 0]);
    let mut sum: u32 = out[..20]
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    out[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    Some(out)
}

/// Sends one normalized DNS question over UDP through the exit tunnel.
async fn exit_dns_udp(node: &Node, question: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let socket = node
            .dial_udp_to(EXIT_DNS_UPSTREAM, latchet_tun::dns::PORT)
            .await
            .ok()?;
        let sent = socket.send(question).is_ok();
        let reply = if sent {
            loop {
                let datagram = socket.recv().await?;
                if datagram.len() >= 12 && datagram[2] & 0x80 != 0 && datagram[..2] == question[..2]
                {
                    break Some(datagram);
                }
            }
        } else {
            None
        };
        socket.close();
        reply
    })
    .await
    .ok()
    .flatten()
}

/// Forwards one refused UDP DNS query over the exit tunnel and injects the
/// answer (or `SERVFAIL`) back into the local stack.
async fn serve_udp_dns_exit(
    refused_packet: Vec<u8>,
    node: &Node,
    updates: &mpsc::Sender<StackUpdate>,
) {
    let question = normalize_refused_question(&refused_packet[28..]);
    let payload = match exit_dns_udp(node, &question, EXIT_DNS_TIMEOUT).await {
        Some(answer) => udp_dns_answer(&question, &answer),
        None => servfail_answer(&question),
    };
    if let Some(reply) = build_udp_dns_reply(&refused_packet, &payload) {
        let _ = updates.send(StackUpdate::Packet(reply)).await;
    }
}

/// Performs one length-prefixed TCP DNS exchange on an upstream stream.
#[cfg(any(target_os = "android", test))]
async fn exchange_tcp_dns_upstream<S>(stream: &mut S, question: &[u8]) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let qlen = u16::try_from(question.len()).ok()?;
    stream.write_u16(qlen).await.ok()?;
    stream.write_all(question).await.ok()?;
    let alen = usize::from(stream.read_u16().await.ok()?);
    if alen < 12 {
        return None;
    }
    let mut answer = vec![0; alen];
    stream.read_exact(&mut answer).await.ok()?;
    let _ = stream.shutdown().await;
    if answer[2] & 0x80 == 0 || answer[..2] != question[..2] {
        return None;
    }
    Some(answer)
}

/// Sends one normalized DNS question over TCP through the exit tunnel.
#[cfg(target_os = "android")]
async fn exit_dns_tcp(node: &Node, question: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let mut stream = node
            .dial_to(EXIT_DNS_UPSTREAM, latchet_tun::dns::PORT)
            .await
            .ok()?;
        exchange_tcp_dns_upstream(&mut stream, question).await
    })
    .await
    .ok()
    .flatten()
}

/// Serves one TCP DNS connection to the local resolver address.
///
/// Owned mesh, custom, and routed names are answered locally. Refused non-mesh
/// queries are forwarded over the exit tunnel when `exiting` is set (failing
/// closed with `SERVFAIL` on error), or through `system_forwarder` otherwise.
#[cfg(target_os = "android")]
pub(crate) async fn serve_dns_tcp<F, Fut>(
    flow: TcpFlow,
    resolver: Arc<Mutex<Responder>>,
    node: Arc<Node>,
    exiting: Arc<AtomicBool>,
    limit: Arc<Semaphore>,
    system_forwarder: F,
) where
    F: Fn(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    serve_dns_tcp_with(
        flow,
        resolver,
        exiting,
        limit,
        move |question| {
            let node = Arc::clone(&node);
            async move { exit_dns_tcp(&node, &question, EXIT_DNS_TIMEOUT).await }
        },
        system_forwarder,
    )
    .await;
}

#[cfg(any(target_os = "android", test))]
async fn serve_dns_tcp_with<Flow, E, EFut, S, SFut>(
    mut flow: Flow,
    resolver: Arc<Mutex<Responder>>,
    exiting: Arc<AtomicBool>,
    limit: Arc<Semaphore>,
    exit_forwarder: E,
    system_forwarder: S,
) where
    Flow: AsyncRead + AsyncWrite + Unpin,
    E: Fn(Vec<u8>) -> EFut,
    EFut: std::future::Future<Output = Option<Vec<u8>>>,
    S: Fn(Vec<u8>) -> SFut,
    SFut: std::future::Future<Output = Option<Vec<u8>>>,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn exchange<Flow, E, EFut, S, SFut>(
        flow: &mut Flow,
        resolver: &Mutex<Responder>,
        exiting: &AtomicBool,
        limit: &Semaphore,
        exit_forwarder: &E,
        system_forwarder: &S,
    ) -> Option<()>
    where
        Flow: AsyncRead + AsyncWrite + Unpin,
        E: Fn(Vec<u8>) -> EFut,
        EFut: std::future::Future<Output = Option<Vec<u8>>>,
        S: Fn(Vec<u8>) -> SFut,
        SFut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let len = usize::from(flow.read_u16().await.ok()?);
        if len > latchet_tun::dns::MAX_MESSAGE {
            return None;
        }
        let mut query = vec![0; len];
        flow.read_exact(&mut query).await.ok()?;
        let answer = lock_responder(resolver).packet_answer(&query, latchet_tun::now_ms())?;
        let answer = if answer[3] & 15 == 5 {
            // Send only the normalized question produced by the responder.
            let question = normalize_refused_question(&answer);
            if exiting.load(Ordering::Acquire) {
                match limit.try_acquire() {
                    Ok(_permit) => exit_forwarder(question.clone())
                        .await
                        .unwrap_or_else(|| servfail_answer(&question)),
                    Err(_) => servfail_answer(&question),
                }
            } else {
                system_forwarder(question).await?
            }
        } else {
            answer
        };
        let reply_len = u16::try_from(answer.len()).ok()?;
        flow.write_u16(reply_len).await.ok()?;
        flow.write_all(&answer).await.ok()
    }

    while let Ok(Some(())) = tokio::time::timeout(
        Duration::from_secs(15),
        exchange(
            &mut flow,
            &resolver,
            &exiting,
            &limit,
            &exit_forwarder,
            &system_forwarder,
        ),
    )
    .await
    {}
    let _ = flow.shutdown().await;
}

/// The one router whose routes allow ICMP to an address, or to the host name
/// behind a mapped address. Two candidates are as good as none, as on the
/// desktop.
fn icmp_router(routes: &[RouteOut], address: Ipv4Addr, host: Option<&str>) -> Option<ProtoNodeId> {
    let pattern = match host {
        Some(host) => Some(HostPattern::parse(host).ok()?),
        None => None,
    };
    let mut found = None;
    for route in routes {
        let allowed = match &pattern {
            Some(pattern) => check_host_icmp_dial(routes, route.via, pattern).is_ok(),
            None => check_ip_icmp_dial(routes, route.via, address).is_ok(),
        };
        if allowed && found.replace(route.via).is_some_and(|via| via != route.via) {
            return None;
        }
    }
    found
}

/// Answers one deferred echo request when the target, reached through its
/// router, answered.
async fn serve_ping(
    address: Ipv4Addr,
    request: Vec<u8>,
    node: &Node,
    names: &Names,
    updates: &mpsc::Sender<StackUpdate>,
) {
    let host = match names.destination(address, latchet_tun::now_ms()) {
        // A custom name stands for a node of this network, not a routed target.
        Ok(Destination::Mapped(name)) if is_custom_name(node, &name) => {
            let answered = true;
            let _ = updates
                .send(StackUpdate::IcmpReply { request, answered })
                .await;
            return;
        }
        Ok(Destination::Mapped(name)) => Some(name),
        Ok(Destination::Outside) => None,
        Ok(Destination::Node(_)) | Err(_) => return,
    };
    let routes = node.runtime_unstable().routes();
    let Some(router) = icmp_router(&routes, address, host.as_deref()) else {
        return;
    };
    let Some((id, sequence, payload)) = echo_request(&request) else {
        return;
    };
    let target = host.unwrap_or_else(|| address.to_string());
    let echo =
        node.runtime_unstable()
            .icmp_echo_via(router, &target, id, sequence, payload.to_vec());
    if let Ok(Ok(outcome)) = tokio::time::timeout(PING_TIMEOUT, echo).await {
        if let Some(reply) = echo_reply_with_payload(&request, &outcome.payload) {
            let _ = updates.send(StackUpdate::Packet(reply)).await;
        }
    }
}

/// Keeps the answerer's names current as network maps arrive.
async fn watch_netmap(node: Arc<Node>, dns: Arc<Mutex<LiveDns>>) {
    let mut events = node.events();
    dns.lock().unwrap_or_else(|e| e.into_inner()).refresh(&node);
    while let Some(event) = events.recv().await {
        if matches!(
            event,
            NodeEvent::NetmapApplied { .. } | NodeEvent::Lagged { .. }
        ) {
            dns.lock().unwrap_or_else(|e| e.into_inner()).refresh(&node);
        }
    }
}

/// The error a mapped address without a covering route produces.
fn no_route(name: &str, port: u16) -> Error {
    Error::new(
        ErrorCode::PolicyDenied,
        format!("No route allows a connection to {name} on port {port}."),
    )
    .with_hint("Ask an administrator for a route that covers this host name and port.")
}

/// The router a route names, as a dial target.
fn router_of(route: &latchet_proto::routes::RouteOut) -> Target {
    Target::from(latchet::NodeId::from_bytes(*route.via.as_bytes()))
}

/// True when the network's custom names cover the name: such a name picks its
/// target when the connection is made.
fn is_custom_name(node: &Node, name: &str) -> bool {
    node.runtime_unstable().netmap().is_some_and(|map| {
        map.names
            .as_deref()
            .is_some_and(|names| latchet_proto::names::lookup_name(names, name).is_some())
    })
}

/// Opens the network stream behind one terminated TCP connection.
///
/// A destination in the reserved host mapping range is not a real address: it
/// stands for a host name that a route covers, so the request is routed through
/// the router the route names and carries the name instead of the address.
async fn dial(
    node: &Node,
    names: &Names,
    address: Ipv4Addr,
    port: u16,
) -> Result<latchet::TcpStream, Error> {
    match names.destination(address, latchet_tun::now_ms())? {
        Destination::Mapped(name) => {
            if is_custom_name(node, &name) {
                return node.dial(name.as_str(), port).await;
            }
            let routes = node.runtime_unstable().routes();
            let route = route_for_hostname(&routes, &name, Proto::Tcp, port)
                .ok_or_else(|| no_route(&name, port))?;
            node.dial_via(router_of(route), &name, port).await
        }
        Destination::Node(name) => node.dial(name.as_str(), port).await,
        Destination::Outside => node.dial_to(address, port).await,
    }
}

/// Opens the network association behind one UDP flow, with the same routing
/// rule as [dial].
async fn dial_udp(
    node: &Node,
    names: &Names,
    address: Ipv4Addr,
    port: u16,
) -> Result<latchet::UdpSocket, Error> {
    match names.destination(address, latchet_tun::now_ms())? {
        Destination::Mapped(name) => {
            if is_custom_name(node, &name) {
                return node.dial_udp(name.as_str(), port).await;
            }
            let routes = node.runtime_unstable().routes();
            let route = route_for_hostname(&routes, &name, Proto::Udp, port)
                .ok_or_else(|| no_route(&name, port))?;
            node.dial_udp_via(router_of(route), &name, port).await
        }
        Destination::Node(name) => node.dial_udp(name.as_str(), port).await,
        Destination::Outside => node.dial_udp_to(address, port).await,
    }
}

/// Serves one terminated TCP connection by copying it to a network stream.
async fn serve_tcp(mut flow: TcpFlow, node: Arc<Node>, names: Names) {
    use tokio::io::AsyncWriteExt;
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        flow.abort();
        return;
    };
    match dial(&node, &names, peer, remote.port()).await {
        Ok(mut stream) => {
            let _ = tokio::io::copy_bidirectional(&mut flow, &mut stream).await;
            let _ = stream.shutdown().await;
        }
        Err(_error) => {
            flow.abort();
        }
    }
}

/// Serves one UDP flow by pumping it through one network association.
async fn serve_udp(mut flow: UdpFlow, node: Arc<Node>, names: Names) {
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        return;
    };
    let socket = match dial_udp(&node, &names, peer, remote.port()).await {
        Ok(socket) => socket,
        Err(_error) => {
            return;
        }
    };
    loop {
        tokio::select! {
            datagram = flow.recv() => match datagram {
                Some(payload) => {
                    if socket.send(&payload).is_err() {
                        break;
                    }
                }
                None => break,
            },
            reply = socket.recv() => match reply {
                Some(payload) => {
                    if flow.send(payload).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
    socket.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc as sync_mpsc;
    use std::time::Duration;

    #[test]
    fn names_from_another_network_get_no_address() {
        let (_, _, mut map) = latchet_tun::dns::block_fixture();
        assert_eq!(
            peer_names(&map),
            ["db.latchet.internal", "web.latchet.internal"]
        );
        map.peers[0].shared = true;
        assert_eq!(peer_names(&map), ["web.latchet.internal"]);
    }

    /// Registers an attached interface whose one task behaves like the packet
    /// loop: it runs `body` over and over, the way the loop calls the write
    /// callback, and can only be stopped between two runs.
    fn attached_with(body: impl Fn() + Send + 'static) -> (LatchetPacket, Arc<PacketState>) {
        let runtime = runtime().expect("the runtime starts");
        let (inbound, _receiver) = mpsc::channel(1);
        let state = Arc::new(PacketState::reserved(inbound, u64::MAX - 1, None));
        let started = state.start(|| {
            vec![runtime.spawn(async move {
                loop {
                    body();
                    tokio::task::yield_now().await;
                }
            })]
        });
        assert!(started);
        let identifier = registry().insert(Entry::Packet(Arc::clone(&state)));
        (LatchetPacket::from_raw(identifier), state)
    }

    fn detach(handle: LatchetPacket) -> i32 {
        // SAFETY: the handle is a value from the registry or an invalid one,
        // and a null out_error is allowed.
        unsafe { latchet_packet_detach(handle, std::ptr::null_mut()) }
    }

    /// Detach releases the registry lock before it stops the packet loop. A
    /// callback that calls latchet_packet_input needs the registry, and a
    /// detach that held it while waiting for the loop would deadlock the two
    /// against each other.
    #[test]
    fn detach_does_not_deadlock_when_a_callback_reaches_the_registry() {
        let (handle, _state) = attached_with(|| {
            // Exactly what latchet_packet_input does from a callback.
            let _ = registry().packet(u64::MAX);
        });
        // Let the task reach the registry once, so the race below is about the
        // lock and not about who runs first.
        std::thread::sleep(Duration::from_millis(50));
        let (sender, receiver) = sync_mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(detach(handle));
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(3)),
            Ok(crate::error::STATUS_OK),
            "detach deadlocked while a callback reached the registry"
        );
        // SAFETY: the handle was just detached, and an invalid handle is refused
        // before the packet bytes are read.
        let status =
            unsafe { latchet_packet_input(handle, [0u8; 20].as_ptr(), 20, std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    }

    /// Two threads detach the same interface while its callback is still
    /// running. The second one used to find the handle already removed and
    /// return at once, so its caller could free the callback's context while
    /// the first detach was still waiting for the callback to return. Both
    /// must return only after the callback has ended.
    #[test]
    fn a_concurrent_detach_waits_until_the_callback_has_ended() {
        let in_callback = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let callback_ended = Arc::new(AtomicBool::new(false));
        let (handle, state) = {
            let in_callback = Arc::clone(&in_callback);
            let release = Arc::clone(&release);
            let callback_ended = Arc::clone(&callback_ended);
            attached_with(move || {
                // A callback that takes a while, as a host's write can.
                in_callback.store(true, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                callback_ended.store(true, Ordering::SeqCst);
            })
        };
        while !in_callback.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }

        let returned = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let returned = Arc::clone(&returned);
                let callback_ended = Arc::clone(&callback_ended);
                std::thread::spawn(move || {
                    let status = detach(handle);
                    // What the caller is allowed to assume the moment detach
                    // returns: the callback is over.
                    let ended = callback_ended.load(Ordering::SeqCst);
                    returned.fetch_add(1, Ordering::SeqCst);
                    (status, ended)
                })
            })
            .collect();

        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            returned.load(Ordering::SeqCst),
            0,
            "a detach returned while the callback was still running"
        );
        // The interface is detaching: it takes no input, and the node still
        // counts as having an interface.
        assert!(!state.accepts_input());
        assert!(registry().packet_for(u64::MAX - 1).is_some());

        release.store(true, Ordering::SeqCst);
        for thread in threads {
            let (status, ended) = thread.join().expect("the detach thread");
            assert_eq!(status, crate::error::STATUS_OK);
            assert!(ended, "detach returned before the callback had ended");
        }
        assert!(registry().packet_for(u64::MAX - 1).is_none());
        // A detach after the end is a no-op that still reports success.
        assert_eq!(detach(handle), crate::error::STATUS_OK);
    }

    /// An interface whose slot is reserved but whose loop never started (the
    /// attach lost a race or failed) starts nothing later: once it has been
    /// detached, a late start is refused, so no callback can run for it.
    #[test]
    fn a_reserved_interface_that_was_detached_never_starts() {
        let (inbound, _receiver) = mpsc::channel(1);
        let state = PacketState::reserved(inbound, u64::MAX - 2, None);
        assert!(!state.accepts_input());
        state.detach().expect("detach");
        let spawned = AtomicBool::new(false);
        let started = state.start(|| {
            spawned.store(true, Ordering::SeqCst);
            Vec::new()
        });
        assert!(!started);
        assert!(!spawned.load(Ordering::SeqCst));
    }

    /// Detach waits for the runtime's threads, so calling it from one of them
    /// (which is where the write callback runs) is refused instead of blocking
    /// the thread on itself.
    #[test]
    fn detach_from_a_runtime_thread_is_refused() {
        let (handle, state) = attached_with(|| {});
        let runtime = runtime().expect("the runtime starts");
        let status = runtime.block_on(async move {
            tokio::spawn(async move { detach(handle) })
                .await
                .expect("the task")
        });
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
        assert!(state.accepts_input(), "the interface stays attached");
        assert_eq!(detach(handle), crate::error::STATUS_OK);
    }

    fn names_for(block: LocalBlock, peers: &[&str]) -> Names {
        let mut pinned = PinnedNames::new(block, [7; 16]);
        pinned.sync(peers.iter().copied());
        Names {
            block,
            mapping: Arc::new(MappingTable::new(block.dynamic(), 8, 60_000)),
            pinned: Arc::new(Mutex::new(pinned)),
            writer: None,
        }
    }

    #[test]
    fn publishing_a_new_zone_also_changes_the_live_answerer() {
        let (block, _, mut map) = latchet_tun::dns::block_fixture();
        let custom = map.names.take();
        let mut dns = LiveDns {
            responder: Arc::new(Mutex::new(Responder::for_block(block, 8, 60_000))),
            names: names_for(block, &[]),
            version: 0,
        };
        let before = packet_config(block, Some(&map), Some(&mut dns)).unwrap();
        assert!(!lock_responder(&dns.responder).owns("api.example.com"));
        map.version += 1;
        map.names = custom;
        let after = packet_config(block, Some(&map), Some(&mut dns)).unwrap();
        if cfg!(feature = "packet-extension") {
            assert_ne!(before, after);
        } else {
            assert_eq!(before, after);
        }
        let resolver = lock_responder(&dns.responder);
        assert!(resolver.owns("api.example.com"));
        assert!(!resolver.owns("other.api.example.com"));
    }

    /// The host routes the one local block and the routed targets. A peer adds
    /// no route, so a phone with many peers still installs a handful of routes
    /// and takes nothing else from the other apps and tunnels on the device.
    #[test]
    fn the_config_carries_one_block_route_and_no_peer_routes() {
        let block = LocalBlock::candidates()[0];
        let routes = config_routes(
            block,
            &[
                (Ipv4Addr::new(198, 51, 100, 0), 24),
                (Ipv4Addr::UNSPECIFIED, 0),
            ],
        );
        assert_eq!(routes, ["100.127.0.0/16", "198.51.100.0/24"]);
        assert_eq!(config_routes(block, &[]), ["100.127.0.0/16"]);
    }

    /// Carriers hand out addresses in 100.64.0.0/10 to phones, so the first
    /// candidate inside that range is skipped; the tunnel's own address on the
    /// device does not count against its block.
    #[test]
    fn a_cellular_cgnat_address_moves_the_tunnel_off_100_127() {
        let candidates = LocalBlock::candidates();
        let wifi = ("en0".to_owned(), Ipv4Addr::new(192, 168, 1, 20));
        let facts = host_facts(std::slice::from_ref(&wifi), &[]);
        assert_eq!(pick_block(None, &facts).expect("block"), candidates[0]);

        let cellular = ("pdp_ip0".to_owned(), Ipv4Addr::new(100, 80, 3, 9));
        let facts = host_facts(&[wifi.clone(), cellular], &[]);
        assert_eq!(pick_block(None, &facts).expect("block"), candidates[1]);

        // A block stored while the phone was on wifi gives way to a new one.
        let stored = Some(candidates[0].network());
        let cellular = ("pdp_ip0".to_owned(), Ipv4Addr::new(100, 80, 3, 9));
        let facts = host_facts(&[cellular], &[]);
        assert_eq!(pick_block(stored, &facts).expect("block"), candidates[1]);

        // The address the host configured on the tunnel itself is not a rival.
        let own = ("utun4".to_owned(), candidates[0].self_addr());
        let facts = host_facts(&[wifi, own], &[]);
        assert_eq!(pick_block(stored, &facts).expect("block"), candidates[0]);

        // A routed target that overlaps a candidate moves the tunnel as well.
        let facts = host_facts(&[], &[(Ipv4Addr::new(198, 19, 4, 0), 24)]);
        assert_eq!(pick_block(None, &facts).expect("block"), candidates[0]);
        let facts = host_facts(&[], &[(Ipv4Addr::new(100, 127, 4, 0), 24)]);
        assert_eq!(pick_block(None, &facts).expect("block"), candidates[1]);
    }

    /// An address inside the block resolves through the pinned table by name;
    /// one the table never handed out is refused instead of being dialled as a
    /// literal address, and an address outside the block is a routed target.
    #[test]
    fn a_dial_target_inside_the_block_must_be_a_pinned_name() {
        let block = LocalBlock::candidates()[0];
        let names = names_for(block, &["db.corp.test"]);
        let pinned = names
            .pinned
            .lock()
            .unwrap()
            .address_of("db.corp.test")
            .expect("pinned address");
        assert!(block.pinned().contains(pinned));
        assert_eq!(
            names.destination(pinned, 0).expect("a node"),
            Destination::Node("db.corp.test".to_owned())
        );
        let unpinned = Ipv4Addr::from(u32::from(block.pinned().network()) + 20_000);
        assert!(names.destination(unpinned, 0).is_err());
        assert!(names.destination(block.self_addr(), 0).is_err());
        assert_eq!(
            names
                .destination(Ipv4Addr::new(10, 20, 0, 6), 0)
                .expect("outside"),
            Destination::Outside
        );
        let mapped = names.mapping.bind("http.corp.internal", 0).expect("mapped");
        assert_eq!(
            names.destination(mapped, 0).expect("mapped"),
            Destination::Mapped("http.corp.internal".to_owned())
        );
    }

    /// While an interface is attached the configuration describes its block,
    /// whatever a new choice would give now (a phone that moved to a carrier
    /// network would choose another one); the choice is made only without an
    /// interface, and again after detach.
    #[test]
    fn the_config_keeps_the_attached_block() {
        let node_handle = u64::MAX - 3;
        let candidates = LocalBlock::candidates();
        let attached = LocalAddresses {
            block: candidates[0],
            seed: [1; 16],
        };
        let moved = LocalAddresses {
            block: candidates[1],
            seed: [1; 16],
        };
        assert_eq!(
            config_block(node_handle, || Ok(moved)).expect("chosen"),
            candidates[1]
        );
        let (inbound, _receiver) = mpsc::channel(1);
        let state = Arc::new(PacketState::reserved(inbound, node_handle, None));
        state.set_addresses(attached);
        let identifier = registry().insert(Entry::Packet(Arc::clone(&state)));
        for _ in 0..2 {
            let block = config_block(node_handle, || -> Result<LocalAddresses, FfiError> {
                panic!("an attached interface must not choose again")
            })
            .expect("attached");
            assert_eq!(block, candidates[0]);
        }
        state.detach().expect("detach");
        drop(registry().take_packet(identifier));
        assert_eq!(
            config_block(node_handle, || Ok(moved)).expect("chosen"),
            candidates[1]
        );
    }

    fn exit_map() -> (LocalBlock, Netmap) {
        let (block, _, mut map) = latchet_tun::dns::block_fixture();
        let route = |name: &str, via: u8, target: &str, ports: &str| {
            let via = format!("{via:02x}").repeat(32);
            let text = format!(
                r#"{{"name":"{name}","via":"{via}","targets":["{target}"],"ports":[{ports}]}}"#
            );
            latchet_proto::json::from_slice::<RouteOut>(text.as_bytes()).expect("route")
        };
        map.self_node.routes_out = Some(vec![
            route("lan", 3, "10.20.0.0/24", r#""tcp:22","icmp""#),
            route("out", 2, "0.0.0.0/0", r#""tcp:443","udp:53","icmp""#),
        ]);
        (block, map)
    }

    /// The exit route is reported by router name and changes no route: a host
    /// that does not know the field captures exactly what it did before.
    #[test]
    fn an_approved_exit_route_is_offered_and_not_installed() {
        let (block, mut map) = exit_map();
        let read = |map: &Netmap| -> serde_json::Value {
            serde_json::from_str(&packet_config(block, Some(map), None).expect("config"))
                .expect("json")
        };
        let config = read(&map);
        assert_eq!(config["exit"], serde_json::json!({"via": ["db"]}));
        assert_eq!(
            config["routes"],
            serde_json::json!([block.cidr().to_string(), "10.20.0.0/24"])
        );
        map.self_node.routes_out.as_mut().expect("routes").pop();
        assert_eq!(read(&map)["exit"], serde_json::Value::Null);
    }

    fn ipv4(protocol: u8, destination: Ipv4Addr, source: Ipv4Addr, body: &[u8]) -> Vec<u8> {
        fn checksum(bytes: &[u8]) -> [u8; 2] {
            let mut sum: u32 = bytes
                .chunks(2)
                .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            (!(sum as u16)).to_be_bytes()
        }
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        packet[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
        packet.extend(source.octets());
        packet.extend(destination.octets());
        let header = checksum(&packet);
        packet[10..12].copy_from_slice(&header);
        let mut body = body.to_vec();
        if protocol == 1 {
            let sum = checksum(&body);
            body[2..4].copy_from_slice(&sum);
        }
        packet.extend(body);
        packet
    }

    /// With the default route on the interface, what a phone sends to public
    /// addresses leaves the stack as flows and echo requests for the exit
    /// router. Nothing is answered locally except names.
    #[tokio::test]
    async fn public_packets_are_handed_on_for_routing() {
        let (block, _) = exit_map();
        let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
        stack.set_defer_routed_icmp(true);
        let app = block.self_addr();
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let mut written = Vec::new();

        let udp = [0x9c, 0x40, 0, 53, 0, 9, 0, 0, 1];
        stack.ingest(&ipv4(17, public, app, &udp), 0);
        let flow = stack.take_udp_flow().expect("a UDP flow");
        assert_eq!(flow.remote_addr(), std::net::SocketAddr::from((public, 53)));
        let names = names_for(block, &[]);
        assert_eq!(
            names.destination(public, 0).expect("outside"),
            Destination::Outside
        );

        // Type 8, code 0, identifier 7, sequence 9.
        let echo = [8, 0, 0, 0, 0, 7, 0, 9, 42];
        stack.ingest(&ipv4(1, public, app, &echo), 0);
        stack.poll(1, &mut |packet| written.push(packet.to_vec()));
        assert!(written.is_empty(), "a public address was answered locally");
        let (destination, _, request) = stack.take_icmp_event().expect("an echo request");
        assert_eq!(destination, std::net::IpAddr::V4(public));
        assert_eq!(echo_request(&request), Some((7, 9, &[42u8][..])));

        // The interface's own address is still answered in the stack.
        stack.ingest(&ipv4(1, app, app, &echo), 2);
        stack.poll(3, &mut |packet| written.push(packet.to_vec()));
        assert_eq!(written.len(), 1);
        assert!(stack.take_icmp_event().is_none());
    }

    #[test]
    fn public_echo_goes_to_the_exit_router_only_when_the_route_allows_it() {
        let (_, mut map) = exit_map();
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let mut routes = map.self_node.routes_out.take().expect("routes");
        assert_eq!(icmp_router(&routes, public, None), Some(routes[1].via));
        // Private addresses are not reachable through an exit route.
        assert_eq!(
            icmp_router(&routes, Ipv4Addr::new(192, 168, 1, 1), None),
            None
        );
        routes.pop();
        assert_eq!(icmp_router(&routes, public, None), None);
    }

    fn dns_query_bytes(id: u16, name: &str) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&latchet_tun::dns::TYPE_A.to_be_bytes());
        msg.extend_from_slice(&latchet_tun::dns::CLASS_IN.to_be_bytes());
        msg
    }

    fn udp_dns_reply_packet(
        resolver: Ipv4Addr,
        app: Ipv4Addr,
        app_port: u16,
        dns: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::with_capacity(8 + dns.len());
        udp.extend_from_slice(&latchet_tun::dns::PORT.to_be_bytes());
        udp.extend_from_slice(&app_port.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(dns);
        ipv4(17, app, resolver, &udp)
    }

    #[test]
    fn set_exit_toggles_state_and_rejects_invalid_or_detached_handle() {
        let (handle, state) = attached_with(|| {});
        assert!(!state.is_exiting());
        // SAFETY: handle is valid and null out_error is allowed.
        assert_eq!(
            unsafe { latchet_packet_set_exit(handle, 1, std::ptr::null_mut()) },
            crate::error::STATUS_OK
        );
        assert!(state.is_exiting());
        // SAFETY: handle is valid and null out_error is allowed.
        assert_eq!(
            unsafe { latchet_packet_set_exit(handle, 0, std::ptr::null_mut()) },
            crate::error::STATUS_OK
        );
        assert!(!state.is_exiting());
        assert_eq!(detach(handle), crate::error::STATUS_OK);
        // SAFETY: detached handle is rejected.
        assert_eq!(
            unsafe { latchet_packet_set_exit(handle, 1, std::ptr::null_mut()) },
            crate::error::STATUS_INVALID_ARGUMENT
        );
    }

    #[test]
    fn udp_dns_answer_truncates_over_512_and_converts_upstream_refused_to_servfail() {
        let question = dns_query_bytes(0x1234, "example.com");

        let mut small = question.clone();
        small[0..2].copy_from_slice(&[0x99, 0x99]);
        small[2] = 0x81;
        small[3] = 0x80;
        let out = udp_dns_answer(&question, &small);
        assert_eq!(&out[..2], &[0x12, 0x34]);
        assert_eq!(out[3] & 0x0f, 0);

        let big = vec![0x80u8; 600];
        let truncated = udp_dns_answer(&question, &big);
        assert_eq!(&truncated[..2], &[0x12, 0x34]);
        assert_eq!(truncated[2], 0x83);
        assert_eq!(truncated[3], 0x80);
        assert_eq!(&truncated[4..], &question[4..]);

        let mut upstream_refused = question.clone();
        upstream_refused[2] = 0x81;
        upstream_refused[3] = 0x85;
        let servfail = udp_dns_answer(&question, &upstream_refused);
        assert_eq!(&servfail[..2], &[0x12, 0x34]);
        assert_eq!(servfail[3] & 0x0f, 2);
    }

    #[tokio::test]
    async fn packet_io_intercepts_refused_udp_dns_only_when_exiting() {
        use tokio::io::AsyncWriteExt;

        static WRITTEN: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
        unsafe extern "C" fn capture(_ctx: *mut c_void, packet: *const u8, len: usize) -> i32 {
            // SAFETY: PacketIo passes a valid slice for the call.
            let slice = unsafe { std::slice::from_raw_parts(packet, len) };
            WRITTEN.lock().unwrap().push(slice.to_vec());
            0
        }

        let block = LocalBlock::candidates()[0];
        let resolver = block.dns();
        let app = block.self_addr();
        let question = dns_query_bytes(0x4242, "public.example");
        let mut refused_dns = question.clone();
        refused_dns[2] = 0x85;
        refused_dns[3] = 0x05;
        let refused_pkt = udp_dns_reply_packet(resolver, app, 54321, &refused_dns);
        assert!(is_refused_udp_dns(&refused_pkt, resolver));

        let mut ok_dns = question.clone();
        ok_dns[2] = 0x85;
        ok_dns[3] = 0x80;
        let ok_pkt = udp_dns_reply_packet(resolver, app, 54321, &ok_dns);
        assert!(!is_refused_udp_dns(&ok_pkt, resolver));

        let (_in_tx, in_rx) = mpsc::channel(1);
        let (dns_tx, mut dns_rx) = mpsc::channel(1);
        let exiting = Arc::new(AtomicBool::new(true));
        let mut io = PacketIo {
            inbound: in_rx,
            write: WriteHandle {
                function: capture,
                context: 0,
            },
            dns: resolver,
            exiting: Arc::clone(&exiting),
            exit_dns: dns_tx,
        };
        WRITTEN.lock().unwrap().clear();

        // While exiting: refused UDP DNS is intercepted, non-refused passes through.
        io.write_all(&refused_pkt).await.unwrap();
        assert!(WRITTEN.lock().unwrap().is_empty());
        assert_eq!(dns_rx.try_recv().unwrap(), refused_pkt);

        // When the bounded exit_dns queue is full, refused UDP DNS is dropped, not leaked.
        io.write_all(&refused_pkt).await.unwrap();
        io.write_all(&refused_pkt).await.unwrap();
        assert!(WRITTEN.lock().unwrap().is_empty());
        let _ = dns_rx.try_recv();

        // Non-refused local answer passes straight to the host write callback.
        io.write_all(&ok_pkt).await.unwrap();
        assert_eq!(WRITTEN.lock().unwrap().len(), 1);
        assert_eq!(WRITTEN.lock().unwrap()[0], ok_pkt);
        WRITTEN.lock().unwrap().clear();

        // When exiting is toggled off, refused UDP DNS passes to the host again.
        exiting.store(false, Ordering::Release);
        io.write_all(&refused_pkt).await.unwrap();
        assert_eq!(WRITTEN.lock().unwrap().len(), 1);
        assert_eq!(WRITTEN.lock().unwrap()[0], refused_pkt);
        assert!(dns_rx.try_recv().is_err());

        // Built SERVFAIL reply has valid IPv4 header checksum and is not intercepted.
        let sf = build_udp_dns_reply(&refused_pkt, &servfail_answer(&question)).unwrap();
        assert!(!is_refused_udp_dns(&sf, resolver));
        assert_eq!(sf[31] & 0x0f, 2);
    }

    #[tokio::test]
    async fn tcp_dns_routes_refused_queries_through_exit_and_fails_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (block, _, map) = latchet_tun::dns::block_fixture();
        let mut responder = Responder::for_block(block, 8, 60_000);
        let names = names_for(block, &["db.latchet.internal", "web.latchet.internal"]);
        let records = dns_records(&map, &names);
        responder.set_records(records);
        let resolver = Arc::new(Mutex::new(responder));

        async fn roundtrip(client: &mut tokio::io::DuplexStream, query: &[u8]) -> Vec<u8> {
            client.write_u16(query.len() as u16).await.unwrap();
            client.write_all(query).await.unwrap();
            let len = usize::from(client.read_u16().await.unwrap());
            let mut reply = vec![0u8; len];
            client.read_exact(&mut reply).await.unwrap();
            reply
        }

        // 1. Exiting = true: mesh name resolves locally; public name uses exit forwarder
        //    only (supporting >512B TCP answers); exit failure returns SERVFAIL without
        //    calling the system forwarder.
        let exit_calls = Arc::new(AtomicUsize::new(0));
        let sys_calls = Arc::new(AtomicUsize::new(0));
        let fail_exit = Arc::new(AtomicBool::new(false));
        let exiting = Arc::new(AtomicBool::new(true));
        let limit = Arc::new(Semaphore::new(1));
        let (mut client, server) = tokio::io::duplex(4096);

        let task = {
            let resolver = Arc::clone(&resolver);
            let exiting = Arc::clone(&exiting);
            let limit = Arc::clone(&limit);
            let exit_calls = Arc::clone(&exit_calls);
            let sys_calls = Arc::clone(&sys_calls);
            let fail_exit = Arc::clone(&fail_exit);
            tokio::spawn(async move {
                serve_dns_tcp_with(
                    server,
                    resolver,
                    exiting,
                    limit,
                    move |q| {
                        let exit_calls = Arc::clone(&exit_calls);
                        let fail_exit = Arc::clone(&fail_exit);
                        async move {
                            exit_calls.fetch_add(1, Ordering::SeqCst);
                            if fail_exit.load(Ordering::SeqCst) {
                                return None;
                            }
                            // Return a large (>512 byte) TCP answer to verify framing.
                            let mut ans = vec![0u8; 700];
                            ans[..2].copy_from_slice(&q[..2]);
                            ans[2] = 0x81;
                            ans[3] = 0x80;
                            Some(ans)
                        }
                    },
                    move |q| {
                        let sys_calls = Arc::clone(&sys_calls);
                        async move {
                            sys_calls.fetch_add(1, Ordering::SeqCst);
                            let mut ans = q;
                            ans[2] = 0x81;
                            ans[3] = 0x80;
                            Some(ans)
                        }
                    },
                )
                .await;
            })
        };

        // Mesh name: answered locally, zero forwarder calls.
        let mesh_q = dns_query_bytes(0x0001, "db.latchet.internal");
        let mesh_r = roundtrip(&mut client, &mesh_q).await;
        assert_eq!(mesh_r[3] & 0x0f, 0);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 0);
        assert_eq!(sys_calls.load(Ordering::SeqCst), 0);

        // Public name while exiting: goes to exit forwarder, never system forwarder.
        let pub_q = dns_query_bytes(0x0002, "example.com");
        let pub_r = roundtrip(&mut client, &pub_q).await;
        assert_eq!(pub_r.len(), 700);
        assert_eq!(&pub_r[..2], &[0x00, 0x02]);
        assert_eq!(pub_r[3] & 0x0f, 0);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 1);
        assert_eq!(sys_calls.load(Ordering::SeqCst), 0);

        // Exit node offline / blocked: fails closed with SERVFAIL, never system forwarder.
        fail_exit.store(true, Ordering::SeqCst);
        let offline_q = dns_query_bytes(0x0003, "offline.example");
        let offline_r = roundtrip(&mut client, &offline_q).await;
        assert_eq!(&offline_r[..2], &[0x00, 0x03]);
        assert_eq!(offline_r[3] & 0x0f, 2);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 2);
        assert_eq!(sys_calls.load(Ordering::SeqCst), 0);

        // Concurrency limit exhausted: fails closed with SERVFAIL without calling either.
        fail_exit.store(false, Ordering::SeqCst);
        let held = limit.acquire().await.unwrap();
        let busy_q = dns_query_bytes(0x0004, "busy.example");
        let busy_r = roundtrip(&mut client, &busy_q).await;
        assert_eq!(&busy_r[..2], &[0x00, 0x04]);
        assert_eq!(busy_r[3] & 0x0f, 2);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 2);
        assert_eq!(sys_calls.load(Ordering::SeqCst), 0);
        drop(held);

        // Toggling exit mode off restores system forwarder without restarting.
        exiting.store(false, Ordering::Release);
        let normal_q = dns_query_bytes(0x0005, "normal.example");
        let normal_r = roundtrip(&mut client, &normal_q).await;
        assert_eq!(&normal_r[..2], &[0x00, 0x05]);
        assert_eq!(normal_r[3] & 0x0f, 0);
        assert_eq!(exit_calls.load(Ordering::SeqCst), 2);
        assert_eq!(sys_calls.load(Ordering::SeqCst), 1);

        drop(client);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_dns_upstream_exchange_validates_id_and_response_flag() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let question = dns_query_bytes(0xabcd, "example.com");

        // Valid response passes.
        let (mut client, mut server) = tokio::io::duplex(2048);
        let q_clone = question.clone();
        let peer = tokio::spawn(async move {
            let len = usize::from(server.read_u16().await.unwrap());
            let mut got = vec![0u8; len];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got, q_clone);
            let mut ans = vec![0u8; 640];
            ans[..2].copy_from_slice(&q_clone[..2]);
            ans[2] = 0x81;
            ans[3] = 0x80;
            server.write_u16(ans.len() as u16).await.unwrap();
            server.write_all(&ans).await.unwrap();
        });
        let ans = exchange_tcp_dns_upstream(&mut client, &question)
            .await
            .unwrap();
        assert_eq!(ans.len(), 640);
        peer.await.unwrap();

        // Mismatched transaction ID is rejected.
        let (mut client, mut server) = tokio::io::duplex(2048);
        let peer = tokio::spawn(async move {
            let len = usize::from(server.read_u16().await.unwrap());
            let mut got = vec![0u8; len];
            server.read_exact(&mut got).await.unwrap();
            let mut ans = vec![0u8; 20];
            ans[..2].copy_from_slice(&[0x00, 0x00]);
            ans[2] = 0x81;
            server.write_u16(ans.len() as u16).await.unwrap();
            server.write_all(&ans).await.unwrap();
        });
        assert!(exchange_tcp_dns_upstream(&mut client, &question)
            .await
            .is_none());
        peer.await.unwrap();
    }
}
