//! Packet mode: the host owns the virtual network device.
//!
//! A mobile system extension or a desktop daemon creates the virtual interface
//! itself and hands this library whole IP packets: outbound packets come back
//! through a callback, inbound packets go in through [latchet_packet_input]. The
//! packet stack behind the interface is the same device independent one the
//! daemon uses: TCP is terminated locally and becomes a network stream, UDP
//! becomes a network association, and ICMP echo is answered in the stack. Nothing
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
//! # Buffers
//!
//! The input buffer is copied before it is queued, so the caller keeps ownership
//! of its memory and may reuse it as soon as the call returns. Each packet must
//! be at most [MTU] bytes; a longer one is refused instead of truncated.

use std::ffi::{c_char, c_void};
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Node, NodeEvent, Target};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::policy::Proto;
use latchet_tun::dns::Records;
use latchet_tun::mapping::{
    ipv4_route_targets, route_for_hostname, MappingTable, FLOW_IDENTITY_CIDR, HOST_MAPPING_CIDR,
    MAPPED_RANGES_CIDR,
};
use latchet_tun::{
    run_controlled, Config as StackConfig, Event, IpPacketIo, Stack, StackUpdate, TcpFlow, UdpFlow,
};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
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

/// How many network map updates wait between the watcher and the stack.
const UPDATE_QUEUE: usize = 4;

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
            _node: node,
        }
    }

    /// The node handle this interface was attached to.
    pub(crate) fn node_handle(&self) -> u64 {
        self.node_handle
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

/// The overlay subnet and prefix the node's address belongs to.
///
/// The default range of the product covers every address a server assigns unless
/// it was configured with another range. The network map does not carry the
/// server's range, so a node outside the default one falls back to the /24 its
/// address is in; the host only needs a range that contains its own address and
/// the peers it talks to, and every peer of one network is assigned from the same
/// pool. The fallback is documented in the module report.
fn overlay_of(address: Ipv4Addr) -> (Ipv4Cidr, bool) {
    let default = Ipv4Cidr::parse(latchet_proto::naming::OVERLAY_IPV4_CIDR)
        .unwrap_or(Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10));
    if default.contains(address) {
        return (default, true);
    }
    (Ipv4Cidr::new(address, 24), false)
}

/// Builds the name records from the node's current view.
fn dns_records(node: &Node) -> Records {
    let status = node.status();
    let suffix = match status.network.as_ref() {
        Some(network) => network.suffix.clone(),
        None => return Records::empty(),
    };
    let mut nodes: Vec<(String, Ipv4Addr)> = Vec::new();
    if let (Some(name), Some(ip)) = (status.name.as_ref(), status.ip) {
        nodes.push((name.as_str().to_owned(), ip));
    }
    for peer in node.peers() {
        nodes.push((peer.name.as_str().to_owned(), peer.ip));
    }
    Records::from_parts(&suffix, &nodes, &node.runtime_unstable().routes())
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
    let status = node.status();
    let address = status.ip.ok_or_else(|| {
        FfiError::internal("The node has no overlay address after applying a network map.")
    })?;
    let (overlay, _) = overlay_of(address);
    let mut config = StackConfig::new(overlay.network(), overlay.prefix());
    config.mtu = MTU;
    config.dns = Some(latchet_proto::naming::DNS_OVERLAY_ADDR);
    let mut stack = Stack::new(config).map_err(|error| {
        FfiError::internal(format!(
            "The packet stack rejected its configuration: {error}."
        ))
    })?;
    stack.set_dns_records(dns_records(node));
    let mapping = stack.mapping().ok_or_else(|| {
        FfiError::internal("The packet stack did not create its name mapping table.")
    })?;

    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let (updates, update_queue) = mpsc::channel(UPDATE_QUEUE);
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
        let pump_task = runtime.spawn(pump_flows(event_queue, node.clone(), mapping));
        let watch_task = runtime.spawn(watch_netmap(node.clone(), updates));
        vec![packet_task, pump_task, watch_task]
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

/// The routes the host points at its interface: one host route per peer, the
/// reserved DNS address and mapped ranges, and the routed targets.
///
/// No range is listed for the overlay: the network may use any private range
/// (the map does not say which), and routing a whole range would take it from
/// everything else on the device that uses it. A route's catch-all target is
/// left out on purpose: installing it as the host's default route would capture
/// the control channel too, so an exit route is reached through the proxy.
fn config_routes(peers: &[Ipv4Addr], targets: &[(Ipv4Addr, u8)]) -> Vec<String> {
    let mut routes: Vec<String> = vec![
        format!("{}/32", latchet_proto::naming::DNS_OVERLAY_ADDR),
        // Both reserved ranges are covered by one route.
        MAPPED_RANGES_CIDR.to_string(),
    ];
    routes.extend(peers.iter().map(|peer| format!("{peer}/32")));
    routes.extend(
        targets
            .iter()
            .filter(|(_, prefix)| *prefix != 0)
            .map(|(target, prefix)| format!("{target}/{prefix}")),
    );
    routes.sort();
    routes.dedup();
    routes
}

/// Returns what the host has to configure on its virtual interface as JSON.
///
/// The object carries the interface address with prefix length 32, the overlay
/// subnet the packet stack assumes, the MTU, the reserved DNS address and the
/// network suffix, the reserved host mapping and flow identity ranges, and the
/// routes the host has to point at the interface: one host route per peer, the
/// DNS address, the mapped ranges and the routed targets. No range is listed
/// for the overlay, so the rest of it stays with the other apps and tunnels of
/// the device. A route's catch-all target is left out on purpose: installing it
/// as the host's default route would capture the control channel too, so an
/// exit route is reached through the proxy. Everything in the object is derived
/// from the node's current network map, so the host should call it again after
/// the map changes; a peer that joins adds a route.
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
        let node = node_of(node)?;
        let status = node.status();
        let address = status.ip.ok_or_else(|| {
            FfiError::internal("The node has no overlay address after applying a network map.")
        })?;
        let suffix = status
            .network
            .as_ref()
            .map(|network| network.suffix.clone())
            .unwrap_or_default();
        let (overlay, default_range) = overlay_of(address);
        let peers: Vec<Ipv4Addr> = node
            .peers()
            .iter()
            .map(|peer| peer.ip)
            .filter(|ip| *ip != address)
            .collect();
        let routes = config_routes(
            &peers,
            &ipv4_route_targets(&node.runtime_unstable().routes()),
        );
        #[derive(Serialize)]
        struct PacketConfigDocument {
            address: String,
            prefix_len: u8,
            overlay: String,
            overlay_is_default_range: bool,
            mtu: usize,
            dns: String,
            dns_port: u16,
            suffix: String,
            mapping: String,
            flow_identities: String,
            routes: Vec<String>,
        }
        let document = PacketConfigDocument {
            address: address.to_string(),
            prefix_len: 32,
            overlay: overlay.to_string(),
            overlay_is_default_range: default_range,
            mtu: MTU,
            dns: latchet_proto::naming::DNS_OVERLAY_ADDR.to_string(),
            dns_port: latchet_tun::dns::PORT,
            suffix,
            mapping: HOST_MAPPING_CIDR.to_string(),
            flow_identities: FLOW_IDENTITY_CIDR.to_string(),
            routes,
        };
        let encoded = serde_json::to_string(&document)
            .map_err(|error| FfiError::internal(format!("Failed to encode config: {error}")))?;
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &encoded, "out_json")? };
        Ok(())
    })
}

/// Serves new flows until the event queue closes.
async fn pump_flows(
    mut events: mpsc::Receiver<Event>,
    node: Arc<Node>,
    mapping: Arc<MappingTable>,
) {
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Tcp(flow)) => {
                    flows.spawn(serve_tcp(flow, node.clone(), mapping.clone()));
                }
                Some(Event::Udp(flow)) => {
                    flows.spawn(serve_udp(flow, node.clone(), mapping.clone()));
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

/// Keeps the answerer's names current as network maps arrive.
async fn watch_netmap(node: Arc<Node>, updates: mpsc::Sender<StackUpdate>) {
    let mut events = node.events();
    while let Some(event) = events.recv().await {
        if matches!(event, NodeEvent::NetmapApplied { .. }) {
            // A full channel still has a newer map queued; the stack only needs
            // the latest names, and dropping this update is safe because the
            // next one replaces it.
            let _ = updates.try_send(StackUpdate::DnsRecords(Box::new(dns_records(&node))));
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
    mapping: &MappingTable,
    address: Ipv4Addr,
    port: u16,
) -> Result<latchet::TcpStream, Error> {
    if let Some(name) = mapping.lookup(address, latchet_tun::now_ms()) {
        if is_custom_name(node, &name) {
            return node.dial(name.as_str(), port).await;
        }
        let routes = node.runtime_unstable().routes();
        let route = route_for_hostname(&routes, &name, Proto::Tcp, port)
            .ok_or_else(|| no_route(&name, port))?;
        return node.dial_via(router_of(route), &name, port).await;
    }
    node.dial_to(address, port).await
}

/// Opens the network association behind one UDP flow, with the same routing
/// rule as [dial].
async fn dial_udp(
    node: &Node,
    mapping: &MappingTable,
    address: Ipv4Addr,
    port: u16,
) -> Result<latchet::UdpSocket, Error> {
    if let Some(name) = mapping.lookup(address, latchet_tun::now_ms()) {
        if is_custom_name(node, &name) {
            return node.dial_udp(name.as_str(), port).await;
        }
        let routes = node.runtime_unstable().routes();
        let route = route_for_hostname(&routes, &name, Proto::Udp, port)
            .ok_or_else(|| no_route(&name, port))?;
        return node.dial_udp_via(router_of(route), &name, port).await;
    }
    node.dial_udp_to(address, port).await
}

/// Serves one terminated TCP connection by copying it to a network stream.
async fn serve_tcp(mut flow: TcpFlow, node: Arc<Node>, mapping: Arc<MappingTable>) {
    use tokio::io::AsyncWriteExt;
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        flow.abort();
        return;
    };
    match dial(&node, &mapping, peer, remote.port()).await {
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
async fn serve_udp(mut flow: UdpFlow, node: Arc<Node>, mapping: Arc<MappingTable>) {
    let remote = flow.remote_addr();
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        return;
    };
    let socket = match dial_udp(&node, &mapping, peer, remote.port()).await {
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

    /// The mobile host routes each peer by itself and never the whole shared
    /// range, which would take 100.64.0.0/10 (or the network's own range) from
    /// every other app and tunnel on the phone.
    #[test]
    fn the_config_routes_peers_one_by_one_and_no_overlay_range() {
        let routes = config_routes(
            &[Ipv4Addr::new(10, 235, 0, 7), Ipv4Addr::new(10, 235, 0, 3)],
            &[
                (Ipv4Addr::new(198, 51, 100, 0), 24),
                (Ipv4Addr::UNSPECIFIED, 0),
            ],
        );
        assert_eq!(
            routes,
            [
                "10.235.0.3/32",
                "10.235.0.7/32",
                "100.127.128.0/17",
                "100.127.255.53/32",
                "198.51.100.0/24"
            ]
        );
    }
}
