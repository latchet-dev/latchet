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
//! rejects non-Latchet IPv6 packets it receives with ICMPv6 destination
//! unreachable (administratively prohibited).
//!
//! A router refuses private addresses under an exit route, so the host should
//! leave the local network's ranges outside the tunnel, while keeping every
//! entry of `routes` inside it. TCP to an address and port no route allows is
//! accepted locally and then reset; UDP is dropped. Nothing is sent to the
//! physical network in either case.
//!
//! The resolver at `dns` answers only the network's own names and refuses all
//! others, and the library chooses no public resolver. Queries the host sends
//! to a public resolver address through the interface go through the exit
//! router, which needs `udp:53` (and `tcp:53` for large answers) in the route.
//! Queries the host forwards from a socket outside the tunnel do not.
//!
//! # Buffers
//!
//! The input buffer is copied before it is queued, so the caller keeps ownership
//! of its memory and may reuse it as soon as the call returns. Each packet must
//! be at most [MTU] bytes; a longer one is refused instead of truncated.

use std::ffi::{c_char, c_void};
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Node, NodeEvent};
use latchet_core::node::Target as CoreTarget;
use latchet_core::session::TcpStream as CoreTcpStream;
use latchet_core::state::{self, LocalNamesWriter, StateLocation};
use latchet_core::udp::UdpSocket as CoreUdpSocket;
use latchet_proto::errors::ErrorObject;
use latchet_proto::identity::NodeId as ProtoNodeId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{
    check_host_icmp_dial, check_ip_dial, check_ip_icmp_dial, HostPattern, RouteOut, RouteTarget,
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
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::convert::{optional_string_in, require_out, write_out, write_string_out};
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
    /// Optional node key of the user-chosen exit router for default-route
    /// (`0.0.0.0/0`) traffic. `None` means automatic router selection.
    pinned_exit: watch::Sender<Option<ProtoNodeId>>,
    /// The node is held so the interface keeps working even when the caller
    /// releases the node handle first.
    _node: Option<Arc<Node>>,
}

impl PacketState {
    /// A reserved interface: the slot is taken, nothing runs yet.
    fn reserved(inbound: mpsc::Sender<Vec<u8>>, node_handle: u64, node: Option<Arc<Node>>) -> Self {
        let (pinned_exit, _) = watch::channel(None);
        Self {
            inbound,
            node_handle,
            phase: Mutex::new(Phase::Reserved),
            phase_changed: Condvar::new(),
            tasks: Mutex::new(Vec::new()),
            addresses: Mutex::new(None),
            dns: OnceLock::new(),
            pinned_exit,
            _node: node,
        }
    }

    fn set_pinned_exit(&self, router: Option<ProtoNodeId>) -> Result<(), FfiError> {
        if self.pinned_exit.is_closed() {
            return Err(FfiError::protocol(Error::new(
                ErrorCode::Cancelled,
                "The packet interface is no longer running.",
            )));
        }
        self.pinned_exit.send_if_modified(|current| {
            if *current != router {
                *current = router;
                true
            } else {
                false
            }
        });
        Ok(())
    }

    #[cfg(test)]
    fn pinned_exit(&self) -> Option<ProtoNodeId> {
        *self.pinned_exit.borrow()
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
    let (updates, update_queue) = mpsc::channel(PING_LIMIT);
    let io = PacketIo {
        inbound: inbound_queue,
        write: WriteHandle {
            function,
            context: context as usize,
        },
    };
    let runtime = runtime()?;
    let started = state.start(|| {
        let packet_task = runtime.spawn(async move {
            // The loop ends when the host detaches: the inbound queue closes and
            // the stack reads end of file, or the stack reports a device error.
            let _ = run_controlled(stack, io, events, update_queue).await;
        });
        let exit_watch = state.pinned_exit.subscribe();
        let pump_task = runtime.spawn(pump_flows(
            event_queue,
            updates,
            node.clone(),
            names,
            resolver,
            exit_watch,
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

/// Sets or clears the chosen exit router for default-route traffic.
///
/// Pass a router's 64-character lowercase hexadecimal node key to send
/// default-route (`0.0.0.0/0`) traffic through that router only (failing if it
/// is unreachable rather than failing over to a standby router), or `NULL` (or
/// an empty string) to clear the choice and return to automatic router
/// selection. Changing the choice closes existing default-route connections;
/// narrower routes are not affected.
///
/// A new attach starts with no chosen exit, so call this before the first
/// packet and after every attach. An unknown key is accepted, but nothing then
/// leaves through the default route until a valid online exit router is chosen
/// or the choice is cleared.
///
/// # Safety
///
/// `router` must be null or point to a readable, NUL-terminated UTF-8 string of
/// at most `64 KiB`.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_set_exit(
    handle: LatchetPacket,
    router: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        if !state.accepts_input() {
            return Err(unknown_packet());
        }
        // SAFETY: the caller guarantees `router` is null or a readable
        // NUL-terminated UTF-8 string within the cap.
        let raw = unsafe { optional_string_in(router, "router") }?.filter(|text| !text.is_empty());
        let pinned = match raw {
            Some(text) => Some(ProtoNodeId::from_hex(&text).map_err(|_| {
                FfiError::argument(
                    "router must be a 64-character lowercase hexadecimal node key.",
                    "Pass the router's node key, or NULL to clear the chosen exit.",
                )
            })?),
            None => None,
        };
        state.set_pinned_exit(pinned)?;
        Ok(())
    })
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
    updates: mpsc::Sender<StackUpdate>,
    node: Arc<Node>,
    names: Names,
    resolver: Arc<Mutex<Responder>>,
    exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let mut flows = JoinSet::new();
    let pings = Arc::new(Semaphore::new(PING_LIMIT));
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Tcp(flow)) => {
                    if flow.remote_addr() == std::net::SocketAddr::from((names.block.dns(), latchet_tun::dns::PORT)) {
                        flows.spawn(crate::sys::serve_dns(flow, resolver.clone()));
                    } else {
                        flows.spawn(serve_tcp(flow, node.clone(), names.clone(), exit_watch.clone()));
                    }
                }
                Some(Event::Udp(flow)) => {
                    flows.spawn(serve_udp(flow, node.clone(), names.clone(), exit_watch.clone()));
                }
                Some(Event::Icmp { destination: std::net::IpAddr::V4(destination), packet, .. }) => {
                    if let Ok(permit) = pings.clone().try_acquire_owned() {
                        let (node, names, updates, exit_watch) = (
                            node.clone(),
                            names.clone(),
                            updates.clone(),
                            exit_watch.clone(),
                        );
                        flows.spawn(async move {
                            serve_ping(destination, packet, &node, &names, &updates, exit_watch).await;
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
            Some(_finished) = flows.join_next(), if !flows.is_empty() => {}
        }
    }
    flows.shutdown().await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowKind {
    Tcp(u16),
    Udp(u16),
    Icmp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OutsideRoute {
    /// Covered by a narrower (non-default) route that allows this flow's
    /// protocol and port. Never uses the chosen exit, never closes on an exit
    /// change, and never fails over to the default route's standbys.
    Specific(Vec<ProtoNodeId>),
    /// Default-route traffic using a user-chosen exit router (single router
    /// only, no failover; closes on exit change).
    ExitPinned(ProtoNodeId),
    /// Default-route traffic using automatic router selection (closes on exit
    /// change).
    ExitAuto,
}

impl OutsideRoute {
    fn is_exit(&self) -> bool {
        matches!(self, Self::ExitPinned(_) | Self::ExitAuto)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowDecision {
    Node(String),
    MappedCustom(String),
    MappedRoute(ProtoNodeId, String),
    Outside(OutsideRoute),
}

impl FlowDecision {
    fn is_exit(&self) -> bool {
        matches!(self, Self::Outside(route) if route.is_exit())
    }
}

fn is_default_route(route: &RouteOut) -> bool {
    route
        .targets
        .iter()
        .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
}

fn narrowed_route(route: &RouteOut) -> Option<RouteOut> {
    let targets: Vec<RouteTarget> = route
        .targets
        .iter()
        .filter(|target| !matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
        .cloned()
        .collect();
    if targets.is_empty() {
        return None;
    }
    let mut narrowed = route.clone();
    narrowed.targets = targets;
    Some(narrowed)
}

fn route_allows(route: &RouteOut, router: ProtoNodeId, address: Ipv4Addr, kind: FlowKind) -> bool {
    let one = std::slice::from_ref(route);
    match kind {
        FlowKind::Tcp(port) => check_ip_dial(one, router, address, Proto::Tcp, port).is_ok(),
        FlowKind::Udp(port) => check_ip_dial(one, router, address, Proto::Udp, port).is_ok(),
        FlowKind::Icmp => check_ip_icmp_dial(one, router, address).is_ok(),
    }
}

/// Decides once per flow how an outside IPv4 destination is routed.
///
/// A narrower (non-default) route takes precedence only when it allows the
/// flow's protocol and port, and carries only its own routers so it never fails
/// over to a default route's standbys. Otherwise the flow uses the default exit
/// route: either the chosen exit router (failing closed if unavailable or
/// disallowed) or automatic selection.
fn decide_outside_route(
    map: Option<&Netmap>,
    routes: &[RouteOut],
    address: Ipv4Addr,
    kind: FlowKind,
    pinned: Option<ProtoNodeId>,
) -> Option<OutsideRoute> {
    let mut specific_primary: Option<ProtoNodeId> = None;
    let mut specific_routers: Vec<ProtoNodeId> = Vec::new();
    for route in routes {
        let Some(narrowed) = narrowed_route(route) else {
            continue;
        };
        if !route_allows(&narrowed, narrowed.via, address, kind) {
            continue;
        }
        if specific_primary.is_some_and(|via| via != narrowed.via) {
            return None;
        }
        specific_primary = Some(narrowed.via);
        for router in narrowed.routers() {
            if !specific_routers.contains(&router) {
                specific_routers.push(router);
            }
        }
    }
    if specific_primary.is_some() {
        if specific_routers.len() > 1 {
            let (mut ready, waiting): (Vec<_>, Vec<_>) =
                specific_routers.into_iter().partition(|router| {
                    map.and_then(|map| map.peers.iter().find(|peer| peer.key == *router))
                        .is_some_and(|peer| peer.online && !peer.paused)
                });
            ready.extend(waiting);
            specific_routers = ready;
        }
        return Some(OutsideRoute::Specific(specific_routers));
    }

    let Some(key) = pinned else {
        return Some(OutsideRoute::ExitAuto);
    };
    let online = map
        .and_then(|map| map.peers.iter().find(|peer| peer.key == key))
        .is_some_and(|peer| peer.online && !peer.paused);
    if !online {
        return None;
    }
    let allowed = routes.iter().any(|route| {
        is_default_route(route) && route.served_by(key) && route_allows(route, key, address, kind)
    });
    allowed.then_some(OutsideRoute::ExitPinned(key))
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

/// Decides once per flow where the flow goes and whether it uses the default
/// exit route.
fn decide_flow(
    node: &Node,
    names: &Names,
    address: Ipv4Addr,
    kind: FlowKind,
    pinned: Option<ProtoNodeId>,
) -> Option<FlowDecision> {
    let destination = names.destination(address, latchet_tun::now_ms()).ok()?;
    let core = node.runtime_unstable();
    match destination {
        Destination::Node(name) => Some(FlowDecision::Node(name)),
        Destination::Mapped(name) => {
            if is_custom_name(node, &name) {
                return Some(FlowDecision::MappedCustom(name));
            }
            let routes = core.routes();
            let router = match kind {
                FlowKind::Tcp(port) => {
                    route_for_hostname(&routes, &name, Proto::Tcp, port).map(router_of)?
                }
                FlowKind::Udp(port) => {
                    route_for_hostname(&routes, &name, Proto::Udp, port).map(router_of)?
                }
                FlowKind::Icmp => icmp_router(&routes, address, Some(&name))?,
            };
            Some(FlowDecision::MappedRoute(router, name))
        }
        Destination::Outside => {
            let routes = core.routes();
            let map = core.netmap();
            let route = decide_outside_route(map.as_deref(), &routes, address, kind, pinned)?;
            Some(FlowDecision::Outside(route))
        }
    }
}

async fn send_ping(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    id: u16,
    sequence: u16,
    payload: Vec<u8>,
) -> Option<latchet_core::sys::IcmpEchoOutcome> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::MappedRoute(router, name) => core
            .icmp_echo_via(router, &name, id, sequence, payload)
            .await
            .ok(),
        FlowDecision::Outside(OutsideRoute::Specific(routers)) => {
            let target = address.to_string();
            for router in routers {
                if let Ok(outcome) = core
                    .icmp_echo_via_only(router, &target, id, sequence, payload.clone())
                    .await
                {
                    return Some(outcome);
                }
            }
            None
        }
        FlowDecision::Outside(OutsideRoute::ExitPinned(router)) => {
            let target = address.to_string();
            core.icmp_echo_via_only(router, &target, id, sequence, payload)
                .await
                .ok()
        }
        FlowDecision::Outside(OutsideRoute::ExitAuto) => {
            let routes = core.routes();
            let router = icmp_router(&routes, address, None)?;
            let target = address.to_string();
            core.icmp_echo_via(router, &target, id, sequence, payload)
                .await
                .ok()
        }
        FlowDecision::Node(_) | FlowDecision::MappedCustom(_) => None,
    }
}

/// Answers one deferred echo request when the target, reached through its
/// router, answered.
async fn serve_ping(
    address: Ipv4Addr,
    request: Vec<u8>,
    node: &Node,
    names: &Names,
    updates: &mpsc::Sender<StackUpdate>,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let pinned = *exit_watch.borrow_and_update();
    let Some(decision) = decide_flow(node, names, address, FlowKind::Icmp, pinned) else {
        return;
    };
    match decision {
        // A custom name stands for a node of this network, not a routed target.
        FlowDecision::MappedCustom(_) => {
            let _ = updates
                .send(StackUpdate::IcmpReply {
                    request,
                    answered: true,
                })
                .await;
            return;
        }
        FlowDecision::Node(_) => return,
        _ => {}
    }
    let Some((id, sequence, payload)) = echo_request(&request) else {
        return;
    };
    let is_exit = decision.is_exit();
    let echo = send_ping(node, decision, address, id, sequence, payload.to_vec());
    let outcome = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => None,
        result = tokio::time::timeout(PING_TIMEOUT, echo) => result.ok().flatten(),
    };
    if let Some(outcome) = outcome {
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

/// The router a route names, as a dial target.
fn router_of(route: &latchet_proto::routes::RouteOut) -> ProtoNodeId {
    route.via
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
async fn dial(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    port: u16,
) -> Result<CoreTcpStream, ErrorObject> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::Node(name) | FlowDecision::MappedCustom(name) => {
            core.dial_tcp_target(&CoreTarget::from(name.as_str()), port)
                .await
        }
        FlowDecision::MappedRoute(router, name) => core.dial_tcp_via(router, &name, port).await,
        FlowDecision::Outside(OutsideRoute::Specific(routers)) => {
            let ip = address.to_string();
            let mut last_error = ErrorObject::from_code(ErrorCode::PeerUnreachable);
            for router in routers {
                match core.dial_tcp_via_only(router, &ip, port).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = error,
                }
            }
            Err(last_error)
        }
        FlowDecision::Outside(OutsideRoute::ExitPinned(router)) => {
            let ip = address.to_string();
            core.dial_tcp_via_only(router, &ip, port).await
        }
        FlowDecision::Outside(OutsideRoute::ExitAuto) => core.dial_tcp_to(address, port).await,
    }
}

/// Opens the network association behind one UDP flow, with the same routing
/// rule as [dial].
async fn dial_udp(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    port: u16,
) -> Result<CoreUdpSocket, ErrorObject> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::Node(name) | FlowDecision::MappedCustom(name) => {
            core.dial_udp_target(&CoreTarget::from(name.as_str()), port)
                .await
        }
        FlowDecision::MappedRoute(router, name) => core.dial_udp_via(router, &name, port).await,
        FlowDecision::Outside(OutsideRoute::Specific(routers)) => {
            let ip = address.to_string();
            let mut last_error = ErrorObject::from_code(ErrorCode::PeerUnreachable);
            for router in routers {
                match core.dial_udp_via_only(router, &ip, port).await {
                    Ok(socket) => return Ok(socket),
                    Err(error) => last_error = error,
                }
            }
            Err(last_error)
        }
        FlowDecision::Outside(OutsideRoute::ExitPinned(router)) => {
            let ip = address.to_string();
            core.dial_udp_via_only(router, &ip, port).await
        }
        FlowDecision::Outside(OutsideRoute::ExitAuto) => core.dial_udp_to(address, port).await,
    }
}

async fn bridge_tcp(
    mut flow: TcpFlow,
    mut stream: CoreTcpStream,
    is_exit: bool,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    use tokio::io::AsyncWriteExt;
    if is_exit {
        tokio::select! {
            biased;
            _ = exit_watch.changed() => {
                stream.reset();
                flow.abort();
            }
            _ = tokio::io::copy_bidirectional(&mut flow, &mut stream) => {
                let _ = stream.shutdown().await;
            }
        }
    } else {
        let _ = tokio::io::copy_bidirectional(&mut flow, &mut stream).await;
        let _ = stream.shutdown().await;
    }
}

/// Serves one terminated TCP connection by copying it to a network stream.
async fn serve_tcp(
    flow: TcpFlow,
    node: Arc<Node>,
    names: Names,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        flow.abort();
        return;
    };
    let pinned = *exit_watch.borrow_and_update();
    let Some(decision) = decide_flow(&node, &names, peer, FlowKind::Tcp(remote.port()), pinned)
    else {
        flow.abort();
        return;
    };
    let is_exit = decision.is_exit();
    let dialed = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => None,
        result = dial(&node, decision, peer, remote.port()) => Some(result),
    };
    match dialed {
        Some(Ok(stream)) => {
            bridge_tcp(flow, stream, is_exit, exit_watch).await;
        }
        Some(Err(_)) | None => {
            flow.abort();
        }
    }
}

async fn bridge_udp(
    mut flow: UdpFlow,
    socket: CoreUdpSocket,
    is_exit: bool,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    loop {
        tokio::select! {
            biased;
            _ = exit_watch.changed(), if is_exit => {
                break;
            }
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

/// Serves one UDP flow by pumping it through one network association.
async fn serve_udp(
    flow: UdpFlow,
    node: Arc<Node>,
    names: Names,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        return;
    };
    let pinned = *exit_watch.borrow_and_update();
    let Some(decision) = decide_flow(&node, &names, peer, FlowKind::Udp(remote.port()), pinned)
    else {
        return;
    };
    let is_exit = decision.is_exit();
    let socket = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => return,
        result = dial_udp(&node, decision, peer, remote.port()) => match result {
            Ok(socket) => socket,
            Err(_) => return,
        },
    };
    bridge_udp(flow, socket, is_exit, exit_watch).await;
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
        attached_with_node(u64::MAX - 1, body)
    }

    fn attached_with_node(
        node_handle: u64,
        body: impl Fn() + Send + 'static,
    ) -> (LatchetPacket, Arc<PacketState>) {
        let runtime = runtime().expect("the runtime starts");
        let (inbound, _receiver) = mpsc::channel(1);
        let state = Arc::new(PacketState::reserved(inbound, node_handle, None));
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

    #[test]
    fn set_exit_updates_and_clears_pinned_router() {
        let (handle, state) = attached_with_node(u64::MAX - 10, || {});
        let _keep_alive = state.pinned_exit.subscribe();
        assert_eq!(state.pinned_exit(), None);

        let key = ProtoNodeId::from_bytes([0xab; 32]);
        let router = std::ffi::CString::new(key.to_hex()).expect("cstr");
        // SAFETY: handle is attached and router is a valid NUL-terminated string.
        let status =
            unsafe { latchet_packet_set_exit(handle, router.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_OK);
        assert_eq!(state.pinned_exit(), Some(key));

        // Empty string clears the pin back to automatic selection.
        let empty = std::ffi::CString::new("").expect("cstr");
        // SAFETY: handle is attached and empty is a valid NUL-terminated string.
        let status =
            unsafe { latchet_packet_set_exit(handle, empty.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_OK);
        assert_eq!(state.pinned_exit(), None);

        // Setting again, then clearing with NULL.
        // SAFETY: handle is attached and router is a valid NUL-terminated string.
        let status =
            unsafe { latchet_packet_set_exit(handle, router.as_ptr(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_OK);
        assert_eq!(state.pinned_exit(), Some(key));
        // SAFETY: handle is attached and NULL is explicitly allowed to clear the pin.
        let status =
            unsafe { latchet_packet_set_exit(handle, std::ptr::null(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_OK);
        assert_eq!(state.pinned_exit(), None);

        assert_eq!(detach(handle), crate::error::STATUS_OK);
        // Detached handle is rejected.
        // SAFETY: invalid/detached handle is rejected before dereferencing router.
        let status =
            unsafe { latchet_packet_set_exit(handle, std::ptr::null(), std::ptr::null_mut()) };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
    }

    #[test]
    fn decide_outside_route_matches_protocol_port_and_node_key() {
        let (_, mut map) = exit_map();
        let primary_key = map
            .peers
            .iter()
            .find(|p| p.name.as_str() == "db")
            .expect("db")
            .key;
        let standby_key = map
            .peers
            .iter()
            .find(|p| p.name.as_str() == "web")
            .expect("web")
            .key;
        let primary = primary_key.to_hex();
        let standby = standby_key.to_hex();
        let multi_exit: RouteOut = latchet_proto::json::from_slice(
            format!(
                r#"{{"name":"out","via":"{primary}","standby":["{standby}"],"targets":["0.0.0.0/0"],"ports":["tcp:80","tcp:443","udp:53","icmp"]}}"#
            )
            .as_bytes(),
        )
        .expect("exit route");
        let specific_host: RouteOut = latchet_proto::json::from_slice(
            format!(
                r#"{{"name":"host","via":"{primary}","targets":["93.184.216.34"],"ports":["tcp:443"]}}"#
            )
            .as_bytes(),
        )
        .expect("host route");
        let lan = map.self_node.routes_out.as_ref().expect("routes")[0].clone();
        let routes = vec![lan, specific_host, multi_exit];
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let lan_ip = Ipv4Addr::new(10, 20, 0, 5);
        let host_ip = Ipv4Addr::new(93, 184, 216, 34);

        // Auto mode (no pin) uses ExitAuto for default-route destinations.
        assert_eq!(
            decide_outside_route(Some(&map), &routes, public, FlowKind::Tcp(443), None),
            Some(OutsideRoute::ExitAuto)
        );

        // Pinning standby by node key selects it for default-route traffic.
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                public,
                FlowKind::Tcp(443),
                Some(standby_key)
            ),
            Some(OutsideRoute::ExitPinned(standby_key))
        );

        // Narrower host route matches tcp:443 ONLY and carries only its own router
        // (never the default route's standby).
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                host_ip,
                FlowKind::Tcp(443),
                Some(standby_key)
            ),
            Some(OutsideRoute::Specific(vec![primary_key]))
        );
        // Same host on port 80, UDP 53, or ICMP is NOT allowed by the host route,
        // so it uses the chosen exit router instead of falling back to automatic selection.
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                host_ip,
                FlowKind::Tcp(80),
                Some(standby_key)
            ),
            Some(OutsideRoute::ExitPinned(standby_key))
        );
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                host_ip,
                FlowKind::Udp(53),
                Some(standby_key)
            ),
            Some(OutsideRoute::ExitPinned(standby_key))
        );
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                host_ip,
                FlowKind::Icmp,
                Some(standby_key)
            ),
            Some(OutsideRoute::ExitPinned(standby_key))
        );

        // Narrower LAN route for tcp:22 skips the chosen exit; disallowed port on LAN fails closed.
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                lan_ip,
                FlowKind::Tcp(22),
                Some(primary_key)
            ),
            Some(OutsideRoute::Specific(vec![standby_key]))
        );
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                lan_ip,
                FlowKind::Tcp(443),
                Some(primary_key)
            ),
            None
        );

        // Unknown node key blocks default-route traffic while narrower routes still work.
        let unknown_key = ProtoNodeId::from_bytes([0xee; 32]);
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                public,
                FlowKind::Tcp(443),
                Some(unknown_key)
            ),
            None
        );
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                host_ip,
                FlowKind::Tcp(443),
                Some(unknown_key)
            ),
            Some(OutsideRoute::Specific(vec![primary_key]))
        );

        // Offline chosen router fails closed even when another exit router is online.
        map.peers
            .iter_mut()
            .find(|p| p.key == standby_key)
            .expect("web")
            .online = false;
        assert_eq!(
            decide_outside_route(
                Some(&map),
                &routes,
                public,
                FlowKind::Tcp(443),
                Some(standby_key)
            ),
            None
        );
    }

    #[test]
    fn set_exit_reports_failures_to_caller() {
        let take_error = |ptr: *mut c_char| -> String {
            assert!(!ptr.is_null(), "expected out_error to be populated");
            // SAFETY: latchet_packet_set_exit allocated this NUL-terminated error string.
            let text = unsafe { std::ffi::CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: pointer came from the FFI library's out_error parameter.
            unsafe { crate::latchet_string_free(ptr) };
            text
        };

        // Invalid handle reports STATUS_INVALID_ARGUMENT and populates out_error.
        let mut err = std::ptr::null_mut();
        // SAFETY: invalid handle is rejected before dereferencing router; err is writable.
        let status = unsafe {
            latchet_packet_set_exit(LatchetPacket::from_raw(0), std::ptr::null(), &mut err)
        };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
        let json = take_error(err);
        assert!(
            json.contains("invalid_argument"),
            "unexpected error: {json}"
        );

        // Invalid UTF-8 reports STATUS_INVALID_ARGUMENT and populates out_error.
        let (handle, state) = attached_with_node(u64::MAX - 11, || {});
        let keep_alive = state.pinned_exit.subscribe();
        let bad_utf8 = [0xffu8, 0xfe, 0x00];
        let mut err = std::ptr::null_mut();
        // SAFETY: handle is attached, bad_utf8 is NUL-terminated, err is writable.
        let status = unsafe {
            latchet_packet_set_exit(handle, bad_utf8.as_ptr().cast::<c_char>(), &mut err)
        };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
        let json = take_error(err);
        assert!(
            json.contains("invalid_argument"),
            "unexpected error: {json}"
        );

        // A peer name (not a 64-char lowercase hex node key) is rejected.
        let name = std::ffi::CString::new("eu-central-1").expect("cstr");
        let mut err = std::ptr::null_mut();
        // SAFETY: handle is attached, name is NUL-terminated, err is writable.
        let status = unsafe { latchet_packet_set_exit(handle, name.as_ptr(), &mut err) };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
        let json = take_error(err);
        assert!(
            json.contains("invalid_argument"),
            "unexpected error: {json}"
        );

        // When the flow pump has stopped (all exit receivers dropped), set_exit
        // fails and reports the error to the caller.
        drop(keep_alive);
        let key = ProtoNodeId::from_bytes([0x11; 32]).to_hex();
        let router = std::ffi::CString::new(key).expect("cstr");
        let mut err = std::ptr::null_mut();
        // SAFETY: handle is attached, router is NUL-terminated, err is writable.
        let status = unsafe { latchet_packet_set_exit(handle, router.as_ptr(), &mut err) };
        assert_eq!(status, crate::error::STATUS_ERROR);
        let json = take_error(err);
        assert!(json.contains("cancelled"), "unexpected error: {json}");

        assert_eq!(detach(handle), crate::error::STATUS_OK);
    }

    // --------------------------------------------------------- packet-path harness

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RouterBehavior {
        Echo,
        Refuse,
        Hold,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedDial {
        router: ProtoNodeId,
        kind: &'static str,
        target: String,
        port: u16,
    }

    #[derive(Debug)]
    struct AllowAnyPeer;

    impl latchet_core::tls::PeerFilter for AllowAnyPeer {
        fn allows(&self, _key: &latchet_core::tls::NodeKey) -> bool {
            true
        }
    }

    struct FakeRouter {
        key: ProtoNodeId,
        addr: std::net::SocketAddr,
        behavior: Arc<Mutex<RouterBehavior>>,
        release_hold: Arc<tokio::sync::Notify>,
        dials: Arc<Mutex<Vec<RecordedDial>>>,
        tcp_resets: Arc<AtomicUsize>,
        tcp_fins: Arc<AtomicUsize>,
        tcp_bytes: Arc<Mutex<Vec<u8>>>,
        udp_datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
        endpoint: quinn::Endpoint,
        proxy_task: JoinHandle<()>,
        task: JoinHandle<()>,
    }

    impl FakeRouter {
        async fn start(dials: Arc<Mutex<Vec<RecordedDial>>>) -> Self {
            let identity = Arc::new(latchet_core::tls::Identity::generate().expect("identity"));
            let key = ProtoNodeId::from_bytes(identity.node_key());
            let signer = Arc::new(
                ring::signature::Ed25519KeyPair::from_pkcs8(&identity.to_pkcs8()).expect("signer"),
            );
            let tls_cfg = latchet_core::tls::server_config(&identity, Arc::new(AllowAnyPeer))
                .expect("tls server config");
            let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("quic tls"),
            ));
            let mut transport = quinn::TransportConfig::default();
            transport.datagram_receive_buffer_size(Some(65536));
            transport.datagram_send_buffer_size(65536);
            server_config.transport_config(Arc::new(transport));

            let mut ep_cfg = quinn::EndpointConfig::default();
            ep_cfg.grease_quic_bit(false);
            let quic_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind quic udp");
            let quic_addr = quic_sock.local_addr().expect("quic addr");
            let endpoint = quinn::Endpoint::new(
                ep_cfg,
                Some(server_config),
                quic_sock,
                Arc::new(quinn::TokioRuntime),
            )
            .expect("quinn endpoint");

            // Front UDP socket on a non-loopback host IPv4 (direct path ignores
            // loopback candidates) that answers Latchet path PING probes with a
            // signed PONG and forwards QUIC packets to/from the quinn endpoint.
            let bind_ip = interface_addresses()
                .into_iter()
                .find(|(_, ip)| !ip.is_loopback() && !ip.is_link_local())
                .map(|(_, ip)| ip)
                .unwrap_or(Ipv4Addr::LOCALHOST);
            let front = tokio::net::UdpSocket::bind((bind_ip, 0))
                .await
                .expect("bind front udp");
            let addr = front.local_addr().expect("front addr");
            let back = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind back udp");
            let proxy_task = tokio::spawn(async move {
                let mut fbuf = [0u8; 2048];
                let mut bbuf = [0u8; 2048];
                let mut peer_addr: Option<std::net::SocketAddr> = None;
                loop {
                    tokio::select! {
                        res = front.recv_from(&mut fbuf) => {
                            let Ok((n, from)) = res else { break };
                            let pkt = &fbuf[..n];
                            if let Ok(ping) = latchet_proto::path::Ping::decode(pkt) {
                                let obs = latchet_proto::ip::EndpointAddr::parse(&from.to_string())
                                    .expect("obs addr");
                                let mut pong = latchet_proto::path::Pong::new(
                                    ping.tx_id,
                                    key,
                                    ping.from,
                                    obs,
                                );
                                let sig = signer.sign(&pong.signing_bytes());
                                pong.sig.copy_from_slice(sig.as_ref());
                                let _ = front.send_to(&pong.encode(), from).await;
                            } else {
                                peer_addr = Some(from);
                                let _ = back.send_to(pkt, quic_addr).await;
                            }
                        }
                        res = back.recv_from(&mut bbuf) => {
                            let Ok((n, _)) = res else { break };
                            if let Some(to) = peer_addr {
                                let _ = front.send_to(&bbuf[..n], to).await;
                            }
                        }
                    }
                }
            });

            let behavior = Arc::new(Mutex::new(RouterBehavior::Echo));
            let release_hold = Arc::new(tokio::sync::Notify::new());
            let tcp_resets = Arc::new(AtomicUsize::new(0));
            let tcp_fins = Arc::new(AtomicUsize::new(0));
            let tcp_bytes = Arc::new(Mutex::new(Vec::new()));
            let udp_datagrams = Arc::new(Mutex::new(Vec::new()));

            let ep = endpoint.clone();
            let b = Arc::clone(&behavior);
            let hold = Arc::clone(&release_hold);
            let rec = Arc::clone(&dials);
            let resets = Arc::clone(&tcp_resets);
            let fins = Arc::clone(&tcp_fins);
            let bytes = Arc::clone(&tcp_bytes);
            let dgrams = Arc::clone(&udp_datagrams);
            let task = tokio::spawn(async move {
                while let Some(incoming) = ep.accept().await {
                    let b = Arc::clone(&b);
                    let hold = Arc::clone(&hold);
                    let rec = Arc::clone(&rec);
                    let resets = Arc::clone(&resets);
                    let fins = Arc::clone(&fins);
                    let bytes = Arc::clone(&bytes);
                    let dgrams = Arc::clone(&dgrams);
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else {
                            return;
                        };
                        let conn_d = conn.clone();
                        let dgrams_rx = Arc::clone(&dgrams);
                        tokio::spawn(async move {
                            while let Ok(raw) = conn_d.read_datagram().await {
                                if !raw.is_empty() {
                                    dgrams_rx.lock().unwrap().push(raw.to_vec());
                                    let _ = conn_d.send_datagram(raw);
                                }
                            }
                        });
                        let next_flow = Arc::new(AtomicUsize::new(1));
                        loop {
                            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                                break;
                            };
                            let b = Arc::clone(&b);
                            let hold = Arc::clone(&hold);
                            let rec = Arc::clone(&rec);
                            let resets = Arc::clone(&resets);
                            let fins = Arc::clone(&fins);
                            let bytes = Arc::clone(&bytes);
                            let next_flow = Arc::clone(&next_flow);
                            tokio::spawn(async move {
                                let mut hdr = [0u8; 300];
                                if recv.read_exact(&mut hdr[..1]).await.is_err() {
                                    return;
                                }
                                let used = match hdr[0] {
                                    latchet_proto::session::STREAM_TCP_CONNECT_VIA
                                    | latchet_proto::session::STREAM_UDP_ASSOC_VIA => {
                                        if recv.read_exact(&mut hdr[1..4]).await.is_err() {
                                            return;
                                        }
                                        let len = hdr[3] as usize;
                                        if recv.read_exact(&mut hdr[4..4 + len]).await.is_err() {
                                            return;
                                        }
                                        4 + len
                                    }
                                    latchet_proto::session::STREAM_ICMP_ECHO_VIA => {
                                        if recv.read_exact(&mut hdr[1..2]).await.is_err() {
                                            return;
                                        }
                                        let len = hdr[1] as usize;
                                        if recv.read_exact(&mut hdr[2..2 + len]).await.is_err() {
                                            return;
                                        }
                                        2 + len
                                    }
                                    latchet_proto::session::STREAM_PING => {
                                        if recv.read_exact(&mut hdr[1..9]).await.is_err() {
                                            return;
                                        }
                                        let _ = send.write_all(&hdr[1..9]).await;
                                        let _ = send.finish();
                                        return;
                                    }
                                    _ => return,
                                };
                                let Ok((parsed, _)) =
                                    latchet_proto::session::StreamHeader::decode(&hdr[..used])
                                else {
                                    return;
                                };
                                let (kind, target, port) = match parsed {
                                    latchet_proto::session::StreamHeader::TcpConnectVia {
                                        port,
                                        target,
                                    } => ("tcp", target.to_string(), port),
                                    latchet_proto::session::StreamHeader::UdpAssocVia {
                                        port,
                                        target,
                                    } => ("udp", target.to_string(), port),
                                    latchet_proto::session::StreamHeader::IcmpEchoVia {
                                        target,
                                    } => ("icmp", target.to_string(), 0),
                                    _ => return,
                                };
                                rec.lock().unwrap().push(RecordedDial {
                                    router: key,
                                    kind,
                                    target,
                                    port,
                                });
                                let mode = *b.lock().unwrap();
                                match mode {
                                    RouterBehavior::Refuse => {
                                        let _ = send
                                            .write_all(&[
                                                latchet_proto::session::StreamStatus::PortNotPublished
                                                    as u8,
                                            ])
                                            .await;
                                        let _ = send.finish();
                                        return;
                                    }
                                    RouterBehavior::Hold => {
                                        hold.notified().await;
                                        return;
                                    }
                                    RouterBehavior::Echo => {}
                                }
                                match kind {
                                    "tcp" => {
                                        let _ = send
                                            .write_all(&[
                                                latchet_proto::session::StreamStatus::Success as u8,
                                            ])
                                            .await;
                                        let mut buf = [0u8; 1024];
                                        loop {
                                            match recv.read(&mut buf).await {
                                                Ok(Some(n)) => {
                                                    bytes
                                                        .lock()
                                                        .unwrap()
                                                        .extend_from_slice(&buf[..n]);
                                                    let _ = send.write_all(&buf[..n]).await;
                                                }
                                                Ok(None) => {
                                                    fins.fetch_add(1, Ordering::SeqCst);
                                                    let _ = send.finish();
                                                    break;
                                                }
                                                Err(quinn::ReadError::Reset(_)) => {
                                                    resets.fetch_add(1, Ordering::SeqCst);
                                                    break;
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                    }
                                    "udp" => {
                                        let flow_id =
                                            next_flow.fetch_add(1, Ordering::SeqCst) as u64;
                                        let reply =
                                            latchet_proto::session::UdpAssocReply::Accepted {
                                                flow_id,
                                            }
                                            .encode()
                                            .expect("encode udp reply");
                                        let _ = send.write_all(&reply).await;
                                        let _ = recv.read_to_end(16).await;
                                    }
                                    "icmp" => {
                                        let mut prefix = [0u8; 7];
                                        if recv.read_exact(&mut prefix).await.is_err() {
                                            return;
                                        }
                                        let plen =
                                            u16::from_be_bytes([prefix[5], prefix[6]]) as usize;
                                        let mut raw = vec![0u8; 7 + plen];
                                        raw[..7].copy_from_slice(&prefix);
                                        if plen > 0 && recv.read_exact(&mut raw[7..]).await.is_err()
                                        {
                                            return;
                                        }
                                        let Ok(req) =
                                            latchet_proto::session::IcmpEchoRequest::decode(&raw)
                                        else {
                                            return;
                                        };
                                        let reply = latchet_proto::session::IcmpEchoReply::Reply {
                                            rtt_us: 100,
                                            payload: req.payload,
                                        }
                                        .encode()
                                        .expect("encode icmp reply");
                                        let _ = send.write_all(&reply).await;
                                        let _ = send.finish();
                                    }
                                    _ => {}
                                }
                            });
                        }
                    });
                }
            });

            Self {
                key,
                addr,
                behavior,
                release_hold,
                dials,
                tcp_resets,
                tcp_fins,
                tcp_bytes,
                udp_datagrams,
                endpoint,
                proxy_task,
                task,
            }
        }

        fn set_behavior(&self, mode: RouterBehavior) {
            *self.behavior.lock().unwrap() = mode;
        }

        fn clear_dials(&self) {
            self.dials.lock().unwrap().clear();
        }
    }

    impl Drop for FakeRouter {
        fn drop(&mut self) {
            self.release_hold.notify_waiters();
            self.proxy_task.abort();
            self.task.abort();
            self.endpoint.close(0u32.into(), b"");
        }
    }

    #[derive(Clone)]
    struct TestControlHandler {
        network: latchet_proto::netmap::Network,
        signer: Arc<ring::signature::Ed25519KeyPair>,
        state: Arc<Mutex<TestControlState>>,
        notify: watch::Sender<u64>,
    }

    struct TestControlState {
        version: u64,
        client_key: Option<ProtoNodeId>,
        primary_key: ProtoNodeId,
        primary_addr: std::net::SocketAddr,
        primary_name: String,
        standby_key: ProtoNodeId,
        standby_addr: std::net::SocketAddr,
        standby_name: String,
    }

    impl TestControlHandler {
        fn new(
            identity: &latchet_core::tls::Identity,
            primary: &FakeRouter,
            standby: &FakeRouter,
        ) -> Self {
            let (notify, _) = watch::channel(1u64);
            let signer =
                ring::signature::Ed25519KeyPair::from_pkcs8(&identity.to_pkcs8()).expect("ed25519");
            Self {
                network: latchet_proto::netmap::Network {
                    id: latchet_proto::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw")
                        .expect("net id"),
                    suffix: "pkt-test.internal".to_owned(),
                },
                signer: Arc::new(signer),
                state: Arc::new(Mutex::new(TestControlState {
                    version: 1,
                    client_key: None,
                    primary_key: primary.key,
                    primary_addr: primary.addr,
                    primary_name: "exit-a".to_owned(),
                    standby_key: standby.key,
                    standby_addr: standby.addr,
                    standby_name: "exit-b".to_owned(),
                })),
                notify,
            }
        }

        fn swap_router_names(&self) -> u64 {
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            std::mem::swap(&mut st.primary_name, &mut st.standby_name);
            st.version += 1;
            let v = st.version;
            drop(guard);
            let _ = self.notify.send(v);
            v
        }
    }

    impl latchet_control::Handler for TestControlHandler {
        async fn register(
            &self,
            key: latchet_core::tls::NodeKey,
            params: latchet_proto::control::RegisterParams,
            _peer: std::net::SocketAddr,
        ) -> Result<latchet_proto::control::RegisterResult, ErrorObject> {
            let id = ProtoNodeId::from_bytes(key);
            let name = params
                .name
                .unwrap_or_else(|| latchet_proto::identity::NodeName::parse("client").unwrap());
            {
                let mut st = self.state.lock().unwrap();
                st.client_key = Some(id);
                st.version += 1;
                let _ = self.notify.send(st.version);
            }
            Ok(latchet_proto::control::RegisterResult {
                name,
                tags: Vec::new(),
                network: self.network.clone(),
                expires_at: None,
                notice: None,
                control_endpoints: None,
                network_name: Some("pkt-test".to_owned()),
                latest_version: None,
            })
        }

        async fn set_endpoints(
            &self,
            _key: latchet_core::tls::NodeKey,
            _params: latchet_proto::control::SetEndpointsParams,
        ) -> Result<(), ErrorObject> {
            Ok(())
        }

        async fn set_services(
            &self,
            _key: latchet_core::tls::NodeKey,
            _params: latchet_proto::control::SetServicesParams,
        ) -> Result<(), ErrorObject> {
            Ok(())
        }

        async fn report_events(
            &self,
            _key: latchet_core::tls::NodeKey,
            _params: latchet_proto::control::ReportEventsParams,
        ) -> Result<(), ErrorObject> {
            Ok(())
        }

        async fn logout(&self, _key: latchet_core::tls::NodeKey) -> Result<(), ErrorObject> {
            Ok(())
        }

        async fn mint_child_key(
            &self,
            _key: latchet_core::tls::NodeKey,
            _params: latchet_proto::control::MintChildKeyParams,
        ) -> Result<latchet_proto::control::MintChildKeyResult, ErrorObject> {
            Err(ErrorObject::from_code(ErrorCode::UnknownMethod))
        }

        fn subscribe(&self, _network: &latchet_proto::identity::NetworkId) -> watch::Receiver<u64> {
            self.notify.subscribe()
        }

        async fn netmap_for(
            &self,
            _network: &latchet_proto::identity::NetworkId,
            key: latchet_core::tls::NodeKey,
            request: latchet_control::NetmapRequest,
        ) -> Result<Option<latchet_control::NetmapPush>, ErrorObject> {
            let self_id = ProtoNodeId::from_bytes(key);
            let st = self.state.lock().unwrap();
            if !request.force_full && request.last_version >= st.version {
                return Ok(None);
            }
            let allow_all = latchet_proto::policy::AllowList::parse(vec![
                latchet_proto::policy::PortSpec::parse("*").unwrap(),
            ])
            .unwrap();
            let make_peer = |pkey: ProtoNodeId, pname: &str, addr: std::net::SocketAddr| {
                latchet_proto::netmap::Peer {
                    key: pkey,
                    name: latchet_proto::identity::NodeName::parse(pname).unwrap(),
                    ip6: latchet_proto::names::node_ip6(&self.network.id, &pkey),
                    tags: Vec::new(),
                    online: true,
                    endpoints: vec![latchet_proto::netmap::Endpoint {
                        addr: latchet_proto::ip::EndpointAddr::parse(&addr.to_string())
                            .expect("endpoint addr"),
                        kind: latchet_proto::netmap::EndpointKind::Host,
                    }],
                    home_relay: None,
                    services: Vec::new(),
                    allow_in: allow_all.clone(),
                    allow_out: allow_all.clone(),
                    lock: None,
                    offers: latchet_proto::netmap::Offers::with_router(true),
                    paused: false,
                    shared: false,
                }
            };
            let host_route: RouteOut = latchet_proto::json::from_slice(
                format!(
                    r#"{{"name":"host","via":"{}","targets":["93.184.216.34"],"ports":["tcp:443"]}}"#,
                    st.primary_key.to_hex()
                )
                .as_bytes(),
            )
            .expect("host route");
            let exit_route: RouteOut = latchet_proto::json::from_slice(
                format!(
                    r#"{{"name":"exit","via":"{}","standby":["{}"],"targets":["0.0.0.0/0"],"ports":["tcp:80","tcp:443","udp:53","icmp"]}}"#,
                    st.primary_key.to_hex(),
                    st.standby_key.to_hex()
                )
                .as_bytes(),
            )
            .expect("exit route");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let payload = latchet_proto::netmap::RelayTicketPayload::new(
                self_id,
                self.network.id,
                now + 3600,
            )
            .encode()
            .expect("ticket");
            let sig_in = latchet_proto::sign::relay_ticket_signing_input(&payload);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(self.signer.sign(&sig_in).as_ref());
            let mut peers = vec![
                make_peer(st.primary_key, &st.primary_name, st.primary_addr),
                make_peer(st.standby_key, &st.standby_name, st.standby_addr),
            ];
            peers.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
            let mut routes = vec![exit_route, host_route];
            routes.sort_by(|a, b| a.name.cmp(&b.name));
            let netmap = Netmap {
                version: st.version,
                network: self.network.clone(),
                self_node: latchet_proto::netmap::SelfNode {
                    key: self_id,
                    name: latchet_proto::identity::NodeName::parse("client").unwrap(),
                    ip6: latchet_proto::names::node_ip6(&self.network.id, &self_id),
                    tags: Vec::new(),
                    expires_at: None,
                    routes_out: Some(routes),
                    routes_in: None,
                },
                peers,
                relays: Vec::new(),
                relay_ticket: latchet_proto::netmap::RelayTicket::from_raw(&payload, &sig),
                endpoints: Vec::new(),
                server_time: now,
                server_key_next: None,
                lock_policy: None,
                names: None,
                multihop_offers: None,
            };
            drop(st);
            netmap.validate().expect("valid netmap");
            let push = latchet_control::netmap::push_map(&netmap)?;
            Ok(Some(push))
        }

        async fn disconnected(&self, _key: latchet_core::tls::NodeKey, _counted: bool) {}
    }

    fn tcp_packet_with_payload(
        (src, src_port): (Ipv4Addr, u16),
        (dst, dst_port): (Ipv4Addr, u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20 + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&tcp);
        let mut sum: u32 = pseudo
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        ipv4(6, dst, src, &tcp)
    }

    fn open_tcp_flow_with_data(
        stack: &mut Stack,
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        data: &[u8],
    ) -> TcpFlow {
        let client_seq = 1u32;
        stack.ingest(
            &tcp_packet_with_payload((src, src_port), (dst, dst_port), client_seq, 0, 0x02, &[]),
            0,
        );
        let mut syn_ack = None;
        stack.poll(0, &mut |pkt| {
            if pkt.len() >= 40
                && pkt[9] == 6
                && u16::from_be_bytes([pkt[20], pkt[21]]) == dst_port
                && u16::from_be_bytes([pkt[22], pkt[23]]) == src_port
                && (pkt[33] & 0x12) == 0x12
            {
                syn_ack = Some(pkt.to_vec());
            }
        });
        let syn_ack = syn_ack.expect("SYN-ACK from stack");
        let server_seq = u32::from_be_bytes(syn_ack[24..28].try_into().expect("seq"));
        stack.ingest(
            &tcp_packet_with_payload(
                (src, src_port),
                (dst, dst_port),
                client_seq + 1,
                server_seq.wrapping_add(1),
                0x10,
                &[],
            ),
            1,
        );
        stack.poll(1, &mut |_| {});
        let flow = stack.take_tcp_flow().expect("established tcp flow");
        if !data.is_empty() {
            stack.ingest(
                &tcp_packet_with_payload(
                    (src, src_port),
                    (dst, dst_port),
                    client_seq + 1,
                    server_seq.wrapping_add(1),
                    0x18,
                    data,
                ),
                2,
            );
            stack.poll(2, &mut |_| {});
        }
        flow
    }

    fn udp_packet(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = vec![0u8; 8 + payload.len()];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);
        ipv4(17, dst, src, &udp)
    }

    async fn start_packet_test_env() -> (
        Arc<Node>,
        Arc<TestControlHandler>,
        FakeRouter,
        FakeRouter,
        Arc<Mutex<Vec<RecordedDial>>>,
        watch::Sender<bool>,
        JoinHandle<()>,
    ) {
        let dials = Arc::new(Mutex::new(Vec::new()));
        let primary = FakeRouter::start(Arc::clone(&dials)).await;
        let standby = FakeRouter::start(Arc::clone(&dials)).await;
        let identity = Arc::new(latchet_core::tls::Identity::generate().expect("server identity"));
        let server_key = ProtoNodeId::from_bytes(identity.node_key());
        let handler = Arc::new(TestControlHandler::new(&identity, &primary, &standby));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind control");
        let control_addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = Arc::new(latchet_control::ControlServer::new(
            move || Arc::clone(&identity),
            Arc::clone(&handler),
            latchet_control::Config::default(),
        ));
        let control_task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });

        let endpoint =
            latchet_proto::identity::ControlEndpoint::parse(&control_addr.to_string()).unwrap();
        let secret =
            latchet_proto::identity::JoinSecret::parse("42424242424242424242424242424242").unwrap();
        let token = latchet_proto::identity::JoinToken::new(endpoint, server_key, secret).encode();
        let node = tokio::time::timeout(
            Duration::from_secs(5),
            Node::builder()
                .join_token(&token)
                .ephemeral()
                .name("client")
                .build(),
        )
        .await
        .expect("node build timeout")
        .expect("node build");
        // Wait for the initial netmap with our routes.
        let deadline = Instant::now() + Duration::from_secs(5);
        while node.runtime_unstable().routes().is_empty() {
            assert!(Instant::now() < deadline, "timed out waiting for routes");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (
            Arc::new(node),
            handler,
            primary,
            standby,
            dials,
            shutdown_tx,
            control_task,
        )
    }

    #[tokio::test]
    async fn packet_path_pinned_exit_dials_chosen_router_for_tcp_udp_and_ping_without_failover() {
        let (node, handler, primary, standby, dials, shutdown_tx, control_task) =
            start_packet_test_env().await;
        let block = LocalBlock::candidates()[0];
        let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
        stack.set_defer_routed_icmp(true);
        let app = block.self_addr();
        let names = names_for(block, &[]);
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let host_ip = Ipv4Addr::new(93, 184, 216, 34);
        let (exit_tx, exit_rx) = watch::channel::<Option<ProtoNodeId>>(None);
        let (updates_tx, mut updates_rx) = mpsc::channel(16);

        // 1. Choose standby by node key: TCP, UDP, and ICMP to default route all dial standby ONLY.
        exit_tx.send_replace(Some(standby.key));
        primary.clear_dials();

        let tcp_flow = open_tcp_flow_with_data(&mut stack, app, 41001, public, 443, b"hi");
        let tcp_task = tokio::spawn(serve_tcp(
            tcp_flow,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials
            .lock()
            .unwrap()
            .iter()
            .all(|d| d.kind != "tcp" || d.target != "1.1.1.1")
        {
            assert!(Instant::now() < deadline, "TCP dial not observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tcp_task.abort();

        stack.ingest(&udp_packet(app, 41002, public, 53, b"dns"), 0);
        let udp_flow = stack.take_udp_flow().expect("udp flow");
        let udp_task = tokio::spawn(serve_udp(
            udp_flow,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials.lock().unwrap().iter().all(|d| d.kind != "udp") {
            assert!(Instant::now() < deadline, "UDP dial not observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        udp_task.abort();

        let echo = [8, 0, 0, 0, 0, 7, 0, 1, 0xaa, 0xbb];
        let icmp_pkt = ipv4(1, public, app, &echo);
        serve_ping(
            public,
            icmp_pkt.clone(),
            &node,
            &names,
            &updates_tx,
            exit_rx.clone(),
        )
        .await;
        let reply = updates_rx.try_recv().expect("ICMP reply from chosen exit");
        assert!(matches!(reply, StackUpdate::Packet(_)));

        {
            let recorded = dials.lock().unwrap();
            assert!(
                recorded.iter().all(|d| d.router == standby.key),
                "expected all default-route dials to hit standby, got: {recorded:?}"
            );
            assert!(recorded.iter().any(|d| d.kind == "tcp"));
            assert!(recorded.iter().any(|d| d.kind == "udp"));
            assert!(recorded.iter().any(|d| d.kind == "icmp"));
        }

        // 2. Narrower host route allows ONLY tcp:443 (via primary).
        //    - tcp:80 to host_ip must use chosen exit (standby).
        //    - tcp:443 to host_ip must use narrower route (primary).
        primary.clear_dials();
        let host_80 = open_tcp_flow_with_data(&mut stack, app, 41003, host_ip, 80, b"x");
        let t80 = tokio::spawn(serve_tcp(
            host_80,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials.lock().unwrap().iter().all(|d| d.port != 80) {
            assert!(Instant::now() < deadline, "host:80 dial not observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        t80.abort();
        assert_eq!(
            dials.lock().unwrap().last().map(|d| d.router),
            Some(standby.key),
            "disallowed port on narrower host route must use chosen exit"
        );

        primary.clear_dials();
        let host_443 = open_tcp_flow_with_data(&mut stack, app, 41004, host_ip, 443, b"y");
        let t443 = tokio::spawn(serve_tcp(
            host_443,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials.lock().unwrap().iter().all(|d| d.port != 443) {
            assert!(Instant::now() < deadline, "host:443 dial not observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        t443.abort();
        assert_eq!(
            dials.lock().unwrap().last().map(|d| d.router),
            Some(primary.key),
            "allowed port on narrower host route must use narrower route"
        );

        // 3. When primary refuses, narrower host route (tcp:443) MUST NOT fail over
        //    to the default route's standby.
        primary.set_behavior(RouterBehavior::Refuse);
        primary.clear_dials();
        let host_443_fail = open_tcp_flow_with_data(&mut stack, app, 41005, host_ip, 443, b"z");
        tokio::time::timeout(
            Duration::from_secs(2),
            serve_tcp(
                host_443_fail,
                Arc::clone(&node),
                names.clone(),
                exit_rx.clone(),
            ),
        )
        .await
        .expect("narrower host route must fail rather than failover to standby");
        {
            let recorded = dials.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "expected only primary dial: {recorded:?}"
            );
            assert_eq!(recorded[0].router, primary.key);
        }

        // 4. Pin primary while primary refuses and standby is healthy:
        //    TCP, UDP, and ICMP MUST dial primary ONLY and fail without failing over to standby.
        exit_tx.send_replace(Some(primary.key));
        primary.clear_dials();
        let fail_tcp = open_tcp_flow_with_data(&mut stack, app, 41006, public, 443, b"a");
        tokio::time::timeout(
            Duration::from_secs(2),
            serve_tcp(fail_tcp, Arc::clone(&node), names.clone(), exit_rx.clone()),
        )
        .await
        .expect("pinned TCP must fail rather than failover to standby");

        stack.ingest(&udp_packet(app, 41007, public, 53, b"b"), 0);
        stack.poll(0, &mut |_| {});
        let fail_udp = stack.take_udp_flow().expect("fail udp");
        tokio::time::timeout(
            Duration::from_secs(2),
            serve_udp(fail_udp, Arc::clone(&node), names.clone(), exit_rx.clone()),
        )
        .await
        .expect("pinned UDP must fail rather than failover to standby");

        serve_ping(
            public,
            icmp_pkt.clone(),
            &node,
            &names,
            &updates_tx,
            exit_rx.clone(),
        )
        .await;
        assert!(
            updates_rx.try_recv().is_err(),
            "refused ping must not reply"
        );
        {
            let recorded = dials.lock().unwrap();
            assert!(
                recorded.iter().all(|d| d.router == primary.key),
                "pinned primary failed over to standby: {recorded:?}"
            );
            assert!(recorded.iter().any(|d| d.kind == "tcp"));
            assert!(recorded.iter().any(|d| d.kind == "udp"));
            assert!(recorded.iter().any(|d| d.kind == "icmp"));
        }

        // 5. Unknown valid key blocks all default-route dials.
        exit_tx.send_replace(Some(ProtoNodeId::from_bytes([0xfe; 32])));
        primary.clear_dials();
        let blocked_tcp = open_tcp_flow_with_data(&mut stack, app, 41008, public, 443, b"c");
        serve_tcp(
            blocked_tcp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        )
        .await;
        serve_ping(
            public,
            icmp_pkt,
            &node,
            &names,
            &updates_tx,
            exit_rx.clone(),
        )
        .await;
        assert!(
            dials.lock().unwrap().is_empty(),
            "unknown key must not dial any router"
        );

        // 6. Renaming peers does not move a key-pinned exit to another device.
        primary.set_behavior(RouterBehavior::Echo);
        exit_tx.send_replace(Some(standby.key));
        let target_ver = handler.swap_router_names();
        let deadline = Instant::now() + Duration::from_secs(3);
        while node.status().map_version < target_ver {
            assert!(Instant::now() < deadline, "netmap rename not applied");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        primary.clear_dials();
        let mut stack2 = Stack::new(StackConfig::for_block(block)).expect("stack2");
        let renamed_tcp = open_tcp_flow_with_data(&mut stack2, app, 41009, public, 443, b"r");
        let t_ren = tokio::spawn(serve_tcp(
            renamed_tcp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "renamed dial not observed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        t_ren.abort();
        assert_eq!(
            dials.lock().unwrap()[0].router,
            standby.key,
            "rename moved key-pinned exit to another router"
        );

        let _ = shutdown_tx.send(true);
        control_task.abort();
        let _ = node.shutdown().await;
    }

    #[tokio::test]
    async fn packet_path_exit_change_cancels_inflight_dials_resets_tcp_and_stops_old_flows() {
        let (node, _handler, primary, standby, dials, shutdown_tx, control_task) =
            start_packet_test_env().await;
        let block = LocalBlock::candidates()[0];
        let mut stack = Stack::new(StackConfig::for_block(block)).expect("stack");
        stack.set_defer_routed_icmp(true);
        let app = block.self_addr();
        let names = names_for(block, &[]);
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let host_ip = Ipv4Addr::new(93, 184, 216, 34);
        let (exit_tx, exit_rx) = watch::channel::<Option<ProtoNodeId>>(Some(primary.key));
        let (updates_tx, _updates_rx) = mpsc::channel(16);

        // 1. In-flight TCP, UDP, and ICMP dials are cancelled immediately on exit change.
        primary.set_behavior(RouterBehavior::Hold);
        primary.clear_dials();

        let inflight_tcp = open_tcp_flow_with_data(&mut stack, app, 42001, public, 443, b"");
        let tcp_dial = tokio::spawn(serve_tcp(
            inflight_tcp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));

        stack.ingest(&udp_packet(app, 42002, public, 53, b"q"), 0);
        let inflight_udp = stack.take_udp_flow().expect("inflight udp");
        let udp_dial = tokio::spawn(serve_udp(
            inflight_udp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));

        let echo = [8, 0, 0, 0, 0, 9, 0, 1, 1, 2, 3];
        let icmp_pkt = ipv4(1, public, app, &echo);
        let node_ping = Arc::clone(&node);
        let names_ping = names.clone();
        let updates_ping = updates_tx.clone();
        let rx_ping = exit_rx.clone();
        let ping_dial = tokio::spawn(async move {
            serve_ping(
                public,
                icmp_pkt,
                &node_ping,
                &names_ping,
                &updates_ping,
                rx_ping,
            )
            .await;
        });

        // Wait until primary has received all 3 in-flight dials.
        let deadline = Instant::now() + Duration::from_secs(3);
        while dials.lock().unwrap().len() < 3 {
            assert!(Instant::now() < deadline, "in-flight dials did not arrive");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Change exit while dials are held: all 3 must cancel promptly.
        exit_tx.send_replace(Some(standby.key));
        tokio::time::timeout(Duration::from_millis(500), tcp_dial)
            .await
            .expect("TCP dial did not cancel on exit change")
            .expect("tcp join");
        tokio::time::timeout(Duration::from_millis(500), udp_dial)
            .await
            .expect("UDP dial did not cancel on exit change")
            .expect("udp join");
        tokio::time::timeout(Duration::from_millis(500), ping_dial)
            .await
            .expect("ICMP dial did not cancel on exit change")
            .expect("ping join");
        primary.release_hold.notify_waiters();
        primary.set_behavior(RouterBehavior::Echo);

        // 2. Active exit TCP stream is RESET (not FINished) on exit change, active exit UDP
        //    closes, and a narrower-route TCP flow stays open.
        let exit_tcp = open_tcp_flow_with_data(&mut stack, app, 42003, public, 443, b"upload");
        let exit_tcp_task = tokio::spawn(serve_tcp(
            exit_tcp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        let host_tcp = open_tcp_flow_with_data(&mut stack, app, 42004, host_ip, 443, b"keep");
        let host_tcp_task = tokio::spawn(serve_tcp(
            host_tcp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));
        stack.ingest(&udp_packet(app, 42005, public, 53, b"u1"), 0);
        stack.poll(0, &mut |_| {});
        let exit_udp = stack.take_udp_flow().expect("active exit udp");
        let exit_udp_task = tokio::spawn(serve_udp(
            exit_udp,
            Arc::clone(&node),
            names.clone(),
            exit_rx.clone(),
        ));

        let deadline = Instant::now() + Duration::from_secs(3);
        while standby.tcp_bytes.lock().unwrap().is_empty()
            || primary.tcp_bytes.lock().unwrap().is_empty()
            || standby.udp_datagrams.lock().unwrap().is_empty()
        {
            assert!(
                Instant::now() < deadline,
                "active flows did not establish (standby_tcp={}, primary_tcp={}, standby_udp={})",
                standby.tcp_bytes.lock().unwrap().len(),
                primary.tcp_bytes.lock().unwrap().len(),
                standby.udp_datagrams.lock().unwrap().len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Change exit to Auto: exit TCP resets, exit UDP closes, narrower-route TCP stays open.
        exit_tx.send_replace(None);
        tokio::time::timeout(Duration::from_secs(2), exit_tcp_task)
            .await
            .expect("exit TCP did not close")
            .expect("exit tcp join");
        tokio::time::timeout(Duration::from_secs(2), exit_udp_task)
            .await
            .expect("exit UDP did not close")
            .expect("exit udp join");
        let deadline = Instant::now() + Duration::from_secs(2);
        while standby.tcp_resets.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < deadline,
                "expected QUIC reset on cut exit TCP stream (fins={})",
                standby.tcp_fins.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            standby.tcp_fins.load(Ordering::SeqCst),
            0,
            "cut exit TCP stream must be reset, not finished with FIN"
        );
        assert!(
            !host_tcp_task.is_finished(),
            "narrower-route TCP flow must stay open across exit change"
        );
        host_tcp_task.abort();

        // 3. Biased select: a ready UDP datagram or TCP payload MUST NOT be sent after an
        //    exit change, and bridge_udp exits when the watch channel closes.
        standby.udp_datagrams.lock().unwrap().clear();
        let udp_sock = node
            .runtime_unstable()
            .dial_udp_via_only(standby.key, "1.1.1.1", 53)
            .await
            .expect("udp sock");
        stack.ingest(&udp_packet(app, 42006, public, 53, b"stale"), 0);
        stack.poll(0, &mut |_| {});
        let stale_udp = stack.take_udp_flow().expect("stale udp");
        let (stale_tx, mut stale_rx) = watch::channel(Some(standby.key));
        let _ = stale_rx.borrow_and_update();
        stale_tx.send_replace(None);
        bridge_udp(stale_udp, udp_sock, true, stale_rx).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            standby.udp_datagrams.lock().unwrap().is_empty(),
            "biased select must not send datagrams after exit change"
        );

        standby.tcp_bytes.lock().unwrap().clear();
        let tcp_stream = node
            .runtime_unstable()
            .dial_tcp_via_only(standby.key, "1.1.1.1", 443)
            .await
            .expect("tcp stream");
        let stale_tcp = open_tcp_flow_with_data(&mut stack, app, 42008, public, 443, b"stale-tcp");
        let (stale_tcp_tx, mut stale_tcp_rx) = watch::channel(Some(standby.key));
        let _ = stale_tcp_rx.borrow_and_update();
        stale_tcp_tx.send_replace(None);
        bridge_tcp(stale_tcp, tcp_stream, true, stale_tcp_rx).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            standby.tcp_bytes.lock().unwrap().is_empty(),
            "biased select must not send TCP data after exit change"
        );

        let udp_sock2 = node
            .runtime_unstable()
            .dial_udp_via_only(standby.key, "1.1.1.1", 53)
            .await
            .expect("udp sock 2");
        stack.ingest(&udp_packet(app, 42007, public, 53, b"w"), 0);
        stack.poll(0, &mut |_| {});
        let close_udp = stack.take_udp_flow().expect("close udp");
        let (close_tx, mut close_rx) = watch::channel(Some(standby.key));
        let _ = close_rx.borrow_and_update();
        drop(close_tx);
        tokio::time::timeout(
            Duration::from_secs(1),
            bridge_udp(close_udp, udp_sock2, true, close_rx),
        )
        .await
        .expect("bridge_udp must break when watch channel closes");

        let _ = shutdown_tx.send(true);
        control_task.abort();
        let _ = node.shutdown().await;
    }
}
