//! The QUIC engine's view of the path layer.
//!
//! A node has exactly one real UDP socket, owned by the path layer. QUIC must
//! nevertheless believe it talks to one stable address per peer, otherwise a
//! path change (direct to relay, or the other way around) would look like a
//! peer migration and could break the connection. This adapter provides that
//! view:
//!
//! * every registered peer gets a stable virtual address
//!   `127.0.0.1:<port>` that is handed to the QUIC engine and never bound;
//! * outbound datagrams are passed to a `Sender` callback together with the
//!   peer key, and the path layer chooses the actual path;
//! * inbound datagrams are handed in by the path layer through
//!   `PeerSocket::deliver` together with the peer key it has already
//!   authenticated, and are queued for the QUIC engine.
//!
//! Inbound datagrams are queued as `Bytes` and are never copied merely to be
//! queued. The path layer may receive several datagrams in one syscall (UDP
//! receive offload) and hand the whole run over with its stride, as one queue
//! entry. A run that arrives in a pooled buffer is not copied at all: the queue
//! holds a zero-copy view of that buffer and the memory returns to the pool once
//! QUIC has copied the run out. QUIC is given one datagram per buffer, so what
//! it keeps of a datagram never holds on to the rest of its run.
//!
//! Everything is bounded. The peer table, the inbound queue (counted in
//! datagrams, with every segment of a run counted) and the largest accepted
//! datagram all have explicit limits, so a peer cannot make us grow without
//! bound. The receive buffers themselves come from a small per-socket pool with
//! a fixed maximum size.
//!
//! Outbound datagrams are handed to the path layer immediately and are never
//! queued here. A path layer that cannot send a datagram right now drops it,
//! because that is how a congested or broken path behaves and QUIC is built to
//! recover from loss. Reporting a hard error from the callback would instead
//! tear down the QUIC connection, and reporting backpressure is not possible
//! through this interface without letting one congested peer stall the others:
//! QUIC polls a single writability signal per connection, but the path layer's
//! queues are per path and per peer.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::hash::BuildHasher;
use std::io;
use std::io::IoSliceMut;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

/// Identity of a peer: the 32 byte ed25519 public key of its node key.
pub type PeerKey = [u8; 32];

/// First port handed out for virtual peer addresses.
///
/// The address is only a token inside the QUIC engine; nothing binds it and it
/// is never resolved to the network, so the exact value only has to be unique
/// per peer and stable for the lifetime of the peer.
const VIRTUAL_PORT_BASE: u16 = 20000;
/// Last port handed out before the allocator gives up. The gap to 65535 is
/// headroom for the free list and keeps the counter from wrapping.
const VIRTUAL_PORT_LAST: u16 = 65000;

/// Datagrams one transmit may carry when segmentation offload is available.
///
/// QUIC usually hands over around ten packets at a time; a cap keeps the shared
/// transmit buffer and the per-send work bounded.
const SEGMENTS_PER_SEND: usize = 24;

/// Packets up to this size also go through the relay during the dual-send
/// window after a network change or a doubt about the direct path. ACKs and
/// small application messages fit; full-size data packets do not, so bulk data
/// is never sent twice.
pub const DUAL_SEND_MAX_LEN: usize = 300;

/// Recent small direct datagrams remembered per peer while the peer also sends
/// through the relay, to recognise the relayed copy of a dual-sent packet.
///
/// The relayed copy trails its direct twin by the extra relay hop; at the
/// acknowledgement rate of a fast upload this covers tens of milliseconds.
const TWIN_SLOTS: usize = 256;

/// Small direct datagrams recorded after the last relayed one before the
/// fingerprints are dropped again, so a peer that stopped dual-sending costs
/// no memory or hashing.
const TWIN_WATCH: u32 = 4096;

/// Default cap on registered peers for one socket: every peer of a network map.
pub const DEFAULT_MAX_PEERS: usize = latchet_proto::limits::MAX_NETMAP_PEERS;
/// Default cap on queued inbound datagrams.
pub const DEFAULT_INBOUND_QUEUE: usize = 1024;
/// Bounded queue slot that accommodates the largest direct QUIC datagram.
pub const DEFAULT_MAX_DATAGRAM: usize = 2048;

/// Idle ticks (1 s each) without receive-pool activity before spare pooled
/// buffers are dropped back to the allocator.
const POOL_IDLE_TICKS: usize = 3;

/// Size of one receive buffer.
///
/// The kernel can join up to 64 datagrams of one flow into a single read (UDP
/// receive offload), which is at most full-MTU datagrams; a buffer of this size
/// holds such a run without truncating it.
const RECEIVE_BUFFER: usize = 96 * 1024;

/// How many receive buffers one socket may allocate.
///
/// A buffer whose datagrams are still queued cannot be reused, so this is the
/// bound on receive memory a stalled queue can pin. Past it the path layer
/// copies the run instead of keeping the buffer.
const RECEIVE_BUFFERS_LIVE: usize = if crate::sys::MEMORY_FIRST { 4 } else { 8 };

/// How many receive buffers the pool keeps for reuse when they become free.
/// Matching the live cap avoids repeatedly allocating and zero-filling 96 KiB
/// buffers during sustained bursts; buffers are only allocated on demand.
const RECEIVE_BUFFERS_FREE: usize = RECEIVE_BUFFERS_LIVE;

/// Stack batch size for `PeerSocket::poll_recv`, matching quinn's receive batch
/// so ordinary polls never allocate a temporary `Vec`.
const POLL_RECV_STACK_BATCH: usize = 32;

/// Limits for one peer socket.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Maximum number of peers registered at the same time.
    pub max_peers: usize,
    /// Maximum number of inbound datagrams held before new ones are dropped.
    ///
    /// A coalesced run counts once per datagram in it, so the memory bound does
    /// not depend on how the kernel happens to batch a burst.
    pub inbound_queue: usize,
    /// Largest inbound or outbound datagram that is accepted.
    pub max_datagram: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_MAX_PEERS,
            inbound_queue: DEFAULT_INBOUND_QUEUE,
            max_datagram: DEFAULT_MAX_DATAGRAM,
        }
    }
}

/// Hands one outbound datagram to the path layer.
///
/// Implementations must not block. They are called from the QUIC driver task,
/// once per QUIC packet.
pub trait Sender: fmt::Debug + Send + Sync {
    /// A route-specific wire ceiling below Quinn's normal discovery limit.
    fn udp_payload_ceiling(&self, _peer: PeerKey) -> Option<usize> {
        None
    }

    /// Send `datagram` to `Peer` through the path layer's current best path.
    ///
    /// If the path layer cannot send the datagram right now it must drop it and
    /// count the drop; it must not wait and must not panic. QUIC treats the
    /// loss as congestion and recovers on its own. This method has no error
    /// return on purpose: see the module documentation.
    fn send(&self, peer: PeerKey, datagram: &[u8]);

    /// Send one buffer as `segment_size` sized datagrams.
    ///
    /// The default splits the buffer and calls [Sender::send] once per piece.
    /// A platform layer that supports UDP segmentation offload can send the
    /// whole buffer with one syscall instead.
    fn send_segmented(&self, peer: PeerKey, datagram: &[u8], segment_size: usize) {
        for chunk in datagram.chunks(segment_size.max(1)) {
            self.send(peer, chunk);
        }
    }

    /// A connection to `peer` is being dialled or was accepted.
    ///
    /// Paired with exactly one later [Sender::connection_closed]. The path
    /// layer probes a peer only while at least one of these is open, so the
    /// probing cost follows the sessions a node has, not the size of the map.
    fn connection_opened(&self, _peer: PeerKey) {}

    /// A connection reported by [Sender::connection_opened] is gone.
    fn connection_closed(&self, _peer: PeerKey) {}
}

/// Marks one connection to a peer, dialling or established, until dropped.
///
/// Dropping it is what tells the path layer the connection is gone. It lives
/// as long as the connection's last handle, and a QUIC connection closes when
/// that handle goes, so the mark never ends before the connection does; a
/// handle kept a little past the close only costs a few more probes.
#[derive(Debug)]
pub struct PeerHold {
    socket: Arc<PeerSocket>,
    peer: PeerKey,
}

impl Drop for PeerHold {
    fn drop(&mut self) {
        self.socket.sender.connection_closed(self.peer);
    }
}

/// Outcome of handing an inbound datagram to the QUIC engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// The datagram was queued for the QUIC engine.
    Queued,
    /// The peer has no virtual address, so the datagram belongs to nobody.
    UnknownPeer,
    /// The datagram is larger than `Config::max_datagram`.
    Oversize,
    /// The inbound queue is full. The datagram was dropped; the queued ones are
    /// kept so that a burst cannot discard the older data still in flight.
    QueueFull,
}

/// Counters for one socket, for status reporting and tests.
#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    /// Transmits sent with one segmentation-offload syscall.
    sent_segmented: AtomicU64,
    send_oversize: AtomicU64,
    send_unknown_peer: AtomicU64,
    delivered: AtomicU64,
    deliver_unknown_peer: AtomicU64,
    deliver_oversize: AtomicU64,
    deliver_queue_full: AtomicU64,
    poll_oversize: AtomicU64,
}

/// A snapshot of the counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Transmits sent with one segmentation-offload syscall.
    pub sent_segmented: u64,
    /// Datagrams handed to the path layer.
    pub sent: u64,
    /// Outbound datagrams dropped for being too large.
    pub send_oversize: u64,
    /// Outbound datagrams addressed to an unregistered peer.
    pub send_unknown_peer: u64,
    /// Inbound datagrams accepted from the path layer, counting every datagram
    /// of a coalesced run.
    pub delivered: u64,
    /// Inbound datagrams dropped because the peer was not registered.
    pub deliver_unknown_peer: u64,
    /// Inbound datagrams dropped for being too large.
    pub deliver_oversize: u64,
    /// Inbound datagrams dropped because the queue was full.
    pub deliver_queue_full: u64,
    /// Queued datagrams dropped because QUIC's receive buffer was too small for
    /// them, which should not happen with a correctly sized QUIC configuration.
    pub poll_oversize: u64,
}

/// Backing bytes of a queued receive run.
///
/// A pooled run moves its `ReceiveBuf` directly into the queue without the
/// heap allocation that `Bytes::from_owner` needs, and returns the buffer to
/// the pool as soon as QUIC copies the last segment out.
enum InboundPayload {
    Pooled {
        buf: ReceiveBuf,
        start: usize,
        len: usize,
    },
    Owned(Bytes),
}

impl InboundPayload {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled { buf, start, len } => &buf.as_slice(*start + *len)[*start..],
            Self::Owned(bytes) => bytes,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Pooled { len, .. } => *len,
            Self::Owned(bytes) => bytes.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn advance(&mut self, count: usize) {
        match self {
            Self::Pooled { start, len, .. } => {
                *start += count;
                *len -= count;
            }
            Self::Owned(bytes) => {
                *bytes = bytes.slice(count..);
            }
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Pooled { len, .. } => *len = 0,
            Self::Owned(bytes) => *bytes = Bytes::new(),
        }
    }
}

/// One queued receive: a datagram, or a run the kernel coalesced.
struct QueuedDatagram {
    addr: SocketAddr,
    datagram: InboundPayload,
    /// Bytes per datagram inside `datagram`; the last one may be shorter.
    stride: usize,
}

impl QueuedDatagram {
    /// How many datagrams this entry accounts for in the queue bound.
    fn segments(&self) -> usize {
        segments_of(self.datagram.len(), self.stride)
    }
}

/// Datagrams covered by `len` bytes at `stride` per datagram.
fn segments_of(len: usize, stride: usize) -> usize {
    len.div_ceil(stride.max(1)).max(1)
}

struct Inbound {
    queue: VecDeque<QueuedDatagram>,
    /// Queued datagrams, counting every segment of a coalesced run.
    queued: usize,
    waker: Option<Waker>,
}

#[derive(Debug, Default)]
struct ReceiveFree {
    slabs: Vec<Box<[u8]>>,
    /// Lowest `slabs.len()` observed since the previous trim window reset.
    ///
    /// Tracking the per-window floor rather than a single activity boolean lets
    /// `trim_idle` release unused slabs even when periodic probes or keepalives
    /// keep borrowing one slab between bursts.
    untouched_min: usize,
    idle_ticks: usize,
}

/// Free receive buffers of one socket.
///
/// The pool is bounded: it never holds more than `RECEIVE_BUFFERS_FREE` spare
/// buffers and never allocates more than `RECEIVE_BUFFERS_LIVE` in total.
#[derive(Debug)]
struct ReceivePool {
    free: Mutex<ReceiveFree>,
    live: AtomicUsize,
}

impl ReceivePool {
    fn new() -> Self {
        Self {
            free: Mutex::new(ReceiveFree::default()),
            live: AtomicUsize::new(0),
        }
    }

    /// A buffer for one receive, or None when every buffer is still queued.
    fn acquire(self: &Arc<Self>) -> Option<ReceiveBuf> {
        let popped = {
            let mut free = self.free.lock().unwrap_or_else(|error| error.into_inner());
            let item = free.slabs.pop();
            // Record demand against the window floor without blocking reuse of
            // the remaining untouched slabs.
            free.untouched_min = free.untouched_min.min(free.slabs.len());
            item
        };
        if let Some(data) = popped {
            return Some(ReceiveBuf {
                data: Some(data),
                pool: self.clone(),
            });
        }
        if self.live.fetch_add(1, Ordering::Relaxed) >= RECEIVE_BUFFERS_LIVE {
            self.live.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(ReceiveBuf {
            data: Some(vec![0u8; RECEIVE_BUFFER].into_boxed_slice()),
            pool: self.clone(),
        })
    }

    /// Takes a buffer back, or drops it when the pool is full.
    fn recycle(&self, data: Box<[u8]>) {
        if data.len() == RECEIVE_BUFFER {
            let mut free = self.free.lock().unwrap_or_else(|error| error.into_inner());
            if free.slabs.len() < RECEIVE_BUFFERS_FREE {
                free.slabs.push(data);
                return;
            }
        }
        self.live.fetch_sub(1, Ordering::Relaxed);
    }

    /// Releases spare slabs that stayed completely unused across `POOL_IDLE_TICKS`
    /// consecutive idle checks while keeping the active tail warm.
    fn trim_idle(&self) -> usize {
        let (dropped_slabs, dropped) = {
            let mut free = self.free.lock().unwrap_or_else(|error| error.into_inner());
            let excess = free.untouched_min.min(free.slabs.len());
            if excess == 0 {
                free.idle_ticks = 0;
                free.untouched_min = free.slabs.len();
                return 0;
            }
            free.idle_ticks += 1;
            if free.idle_ticks < POOL_IDLE_TICKS {
                return 0;
            }
            let keep = free.slabs.len() - excess;
            let removed: Vec<Box<[u8]>> = free.slabs.drain(keep..).collect();
            free.slabs.shrink_to_fit();
            let dropped = removed.len();
            self.live.fetch_sub(dropped, Ordering::Relaxed);
            free.idle_ticks = 0;
            free.untouched_min = free.slabs.len();
            (removed, dropped)
        };
        drop(dropped_slabs);
        dropped
    }
}

/// One receive buffer borrowed from a socket's pool.
///
/// Dropping it unused returns the memory to the pool; freezing it hands the
/// received prefix to the queue as a zero-copy `Bytes` view, and the buffer
/// returns to the pool when the last view of it is dropped.
pub struct ReceiveBuf {
    data: Option<Box<[u8]>>,
    pool: Arc<ReceivePool>,
}

impl ReceiveBuf {
    /// The whole buffer, as the destination of one receive syscall.
    pub fn buffer(&mut self) -> &mut [u8] {
        self.data
            .as_mut()
            .expect("a borrowed receive buffer holds its memory")
    }

    /// The first `len` received bytes as a borrowed slice.
    pub fn as_slice(&self, len: usize) -> &[u8] {
        &self
            .data
            .as_deref()
            .expect("a borrowed receive buffer holds its memory")[..len]
    }

    /// The first `len` received bytes as a `Bytes` view, without copying.
    pub fn into_bytes(mut self, len: usize) -> Bytes {
        let slab = ReceiveSlab {
            data: self.data.take(),
            pool: self.pool.clone(),
        };
        Bytes::from_owner(slab).slice(..len)
    }
}

impl Drop for ReceiveBuf {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            self.pool.recycle(data);
        }
    }
}

/// The owned allocation behind a `Bytes` view of a receive buffer.
struct ReceiveSlab {
    data: Option<Box<[u8]>>,
    pool: Arc<ReceivePool>,
}

impl AsRef<[u8]> for ReceiveSlab {
    fn as_ref(&self) -> &[u8] {
        self.data
            .as_deref()
            .expect("a receive buffer holds its memory")
    }
}

impl Drop for ReceiveSlab {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            self.pool.recycle(data);
        }
    }
}

/// Reads the frames the QUIC engine authenticated from a peer's live
/// connection so far; `None` without one.
pub type FramesQuery = Arc<dyn Fn(&PeerKey) -> Option<u64> + Send + Sync>;

/// One registered peer.
#[derive(Debug)]
struct PeerSlot {
    addr: SocketAddr,
    /// Bytes of the datagrams delivered for the peer not from a verified
    /// direct address, except relayed copies of datagrams that already arrived
    /// directly. Bytes rather than datagrams because every frame the engine
    /// counts takes at least one byte of its datagram, so this bounds how many
    /// frames those datagrams can explain.
    indirect: u64,
    /// Fingerprints of the latest small direct datagrams, kept only while the
    /// peer also sends through the relay.
    twins: Option<Box<Twins>>,
}

/// Keyed fingerprints of recent small datagrams from a peer's direct address.
///
/// A peer in doubt about its direct path sends its small packets both ways.
/// Its acknowledgements are all small, so while it receives a bulk upload
/// every packet it sends has a relayed copy. A relayed datagram whose exact
/// bytes already arrived on the direct address proves nothing against the
/// direct path: the engine took the direct copy and drops this one as a
/// duplicate. Only someone who saw the peer's ciphertext could produce such a
/// twin; an off-path sender who forges the peer's address cannot.
#[derive(Debug)]
struct Twins {
    slots: [u64; TWIN_SLOTS],
    next: usize,
    /// Small direct datagrams still to record before the fingerprints are
    /// dropped; every relayed datagram renews it.
    watch: u32,
}

impl Twins {
    fn new() -> Box<Self> {
        Box::new(Self {
            slots: [0; TWIN_SLOTS],
            next: 0,
            watch: TWIN_WATCH,
        })
    }

    fn record(&mut self, fingerprint: u64) {
        self.slots[self.next] = fingerprint;
        self.next = (self.next + 1) % TWIN_SLOTS;
        self.watch = self.watch.saturating_sub(1);
    }

    fn contains(&self, fingerprint: u64) -> bool {
        // Zero marks an empty slot; a real fingerprint of zero only costs one
        // missed match.
        fingerprint != 0 && self.slots.contains(&fingerprint)
    }
}

struct Peers {
    by_key: HashMap<PeerKey, PeerSlot>,
    by_addr: HashMap<SocketAddr, PeerKey>,
    next_port: u16,
    free_ports: Vec<u16>,
}

/// The peer table's own spelling of an address.
///
/// A dual-stack socket reports an IPv4 peer as an IPv4-mapped IPv6 address; the
/// table stores plain IPv4, so lookups have to normalise first.
fn canonical_peer(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, v6.port())),
            None => address,
        },
        SocketAddr::V4(_) => address,
    }
}

impl Peers {
    fn new() -> Self {
        Self {
            by_key: HashMap::new(),
            by_addr: HashMap::new(),
            next_port: VIRTUAL_PORT_BASE,
            free_ports: Vec::new(),
        }
    }

    fn alloc_addr(&mut self) -> Option<SocketAddr> {
        let port = match self.free_ports.pop() {
            Some(port) => port,
            None => {
                if self.next_port > VIRTUAL_PORT_LAST {
                    return None;
                }
                let port = self.next_port;
                self.next_port += 1;
                port
            }
        };
        Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
    }

    fn release_addr(&mut self, addr: SocketAddr) {
        if let SocketAddr::V4(v4) = addr {
            let port = v4.port();
            if (VIRTUAL_PORT_BASE..=VIRTUAL_PORT_LAST).contains(&port) {
                self.free_ports.push(port);
            }
        }
    }
}

/// The QUIC engine's socket: a virtual address per peer on top of the path
/// layer's one real UDP socket.
pub struct PeerSocket {
    local: SocketAddr,
    config: Config,
    sender: Arc<dyn Sender>,
    peers: Mutex<Peers>,
    frames: RwLock<Option<FramesQuery>>,
    /// Per-process key for the dual-send twin fingerprints, so nobody can
    /// aim a forged datagram at a fingerprint.
    twin_key: RandomState,
    inbound: Mutex<Inbound>,
    /// Buffers the receive path may fill and hand to the queue without a copy.
    receive_pool: Arc<ReceivePool>,
    counters: Counters,
    /// How many datagrams one transmit may carry, when the kernel can split
    /// them (UDP segmentation offload). One means the portable path.
    max_transmit_segments: usize,
}

impl PeerSocket {
    pub(super) fn udp_payload_ceiling(&self, peer: PeerKey) -> Option<usize> {
        self.sender.udp_payload_ceiling(peer)
    }

    /// Create the adapter for the path layer's real socket.
    ///
    /// `local` is the address of that socket and is only reported to the QUIC
    /// engine through `AsyncUdpSocket::local_addr`; no I/O happens here.
    pub fn new(local: SocketAddr, sender: Arc<dyn Sender>, config: Config) -> Arc<Self> {
        // Segmentation offload is a kernel and NIC property; the sys layer
        // probes it once. Without it QUIC must keep one datagram per send.
        let max_transmit_segments = if latchet_sys::segmentation_offload_supported() {
            SEGMENTS_PER_SEND
        } else {
            1
        };
        // The node-side offload check: this line says whether the kernel
        // accepted the segmentation-offload probe and how many datagrams one
        // send may carry.
        tracing::debug!(
            max_transmit_segments,
            "UDP segmentation offload configured for the QUIC socket"
        );
        Arc::new(Self {
            local,
            config,
            sender,
            peers: Mutex::new(Peers::new()),
            frames: RwLock::new(None),
            twin_key: RandomState::new(),
            inbound: Mutex::new(Inbound {
                queue: VecDeque::new(),
                queued: 0,
                waker: None,
            }),
            receive_pool: Arc::new(ReceivePool::new()),
            counters: Counters::default(),
            max_transmit_segments,
        })
    }

    /// How many datagrams one transmit can carry on this host.
    pub fn max_transmit_segments(&self) -> usize {
        self.max_transmit_segments
    }

    /// The size of one pooled receive buffer.
    pub fn receive_buffer_len(&self) -> usize {
        RECEIVE_BUFFER
    }

    /// A receive buffer from this socket's bounded pool.
    ///
    /// None means every buffer is still queued for the QUIC engine; the caller
    /// then receives into a buffer of its own and the datagrams are copied, so
    /// memory stays bounded and traffic keeps flowing.
    pub fn receive_buffer(&self) -> Option<ReceiveBuf> {
        self.receive_pool.acquire()
    }

    /// Releases spare receive buffers and empty queue capacity after bursts settle.
    pub(crate) fn trim_idle_buffers(&self) {
        self.receive_pool.trim_idle();
        let mut inbound = self.lock_inbound();
        crate::shrink_deque_if_empty(&mut inbound.queue, 32);
    }

    /// The address of the real UDP socket underneath.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The configured limits.
    pub fn config(&self) -> Config {
        self.config
    }

    /// Current counters.
    pub fn stats(&self) -> Stats {
        Stats {
            sent: self.counters.sent.load(Ordering::Relaxed),
            sent_segmented: self.counters.sent_segmented.load(Ordering::Relaxed),
            send_oversize: self.counters.send_oversize.load(Ordering::Relaxed),
            send_unknown_peer: self.counters.send_unknown_peer.load(Ordering::Relaxed),
            delivered: self.counters.delivered.load(Ordering::Relaxed),
            deliver_unknown_peer: self.counters.deliver_unknown_peer.load(Ordering::Relaxed),
            deliver_oversize: self.counters.deliver_oversize.load(Ordering::Relaxed),
            deliver_queue_full: self.counters.deliver_queue_full.load(Ordering::Relaxed),
            poll_oversize: self.counters.poll_oversize.load(Ordering::Relaxed),
        }
    }

    /// Give a peer a stable virtual address, or return the existing one.
    ///
    /// The path layer registers a peer once it has authenticated it (from the
    /// network map, or from the relay framing of the first datagram) and before
    /// it delivers any datagram for that peer. Registering more than
    /// `Config::max_peers` peers fails instead of growing without bound.
    pub fn register_peer(&self, peer: PeerKey) -> io::Result<SocketAddr> {
        let mut peers = self.lock_peers();
        if let Some(slot) = peers.by_key.get(&peer) {
            return Ok(slot.addr);
        }
        if peers.by_key.len() >= self.config.max_peers {
            return Err(io::Error::other("peer table is full"));
        }
        let addr = peers
            .alloc_addr()
            .ok_or_else(|| io::Error::other("virtual address space is exhausted"))?;
        peers.by_key.insert(
            peer,
            PeerSlot {
                addr,
                indirect: 0,
                twins: None,
            },
        );
        peers.by_addr.insert(addr, peer);
        Ok(addr)
    }

    /// Marks a connection to `peer` as open until the returned hold is dropped.
    pub fn hold(self: &Arc<Self>, peer: PeerKey) -> PeerHold {
        self.sender.connection_opened(peer);
        PeerHold {
            socket: Arc::clone(self),
            peer,
        }
    }

    /// Forget a peer and drop datagrams still queued for it.
    pub fn release_peer(&self, peer: &PeerKey) -> Option<SocketAddr> {
        let mut peers = self.lock_peers();
        let addr = peers.by_key.remove(peer)?.addr;
        peers.by_addr.remove(&addr);
        peers.release_addr(addr);
        crate::shrink_map_if_sparse(&mut peers.by_key, 16);
        crate::shrink_map_if_sparse(&mut peers.by_addr, 16);
        if peers.free_ports.is_empty() && peers.free_ports.capacity() > 64 {
            peers.free_ports.shrink_to_fit();
        }
        drop(peers);
        let mut inbound = self.lock_inbound();
        inbound.queue.retain(|queued| queued.addr != addr);
        inbound.queued = inbound.queue.iter().map(QueuedDatagram::segments).sum();
        crate::shrink_deque_if_empty(&mut inbound.queue, 32);
        Some(addr)
    }

    /// The virtual address of a registered peer.
    pub fn peer_addr(&self, peer: &PeerKey) -> Option<SocketAddr> {
        self.lock_peers().by_key.get(peer).map(|slot| slot.addr)
    }

    /// The peer a virtual address belongs to.
    pub fn peer_for_addr(&self, addr: SocketAddr) -> Option<PeerKey> {
        self.lock_peers()
            .by_addr
            .get(&canonical_peer(addr))
            .copied()
    }

    /// Number of registered peers.
    pub fn peer_count(&self) -> usize {
        self.lock_peers().by_key.len()
    }

    /// Hand one inbound datagram to the QUIC engine.
    ///
    /// The path layer calls this after it has attributed the datagram to a peer,
    /// either from the relay framing or from a verified address.
    pub fn deliver(&self, peer: PeerKey, datagram: &[u8]) -> Delivered {
        self.deliver_segments(peer, Bytes::copy_from_slice(datagram), datagram.len())
    }

    /// Hand one datagram that arrived from the peer's verified direct address
    /// to the QUIC engine.
    ///
    /// Every other way of delivering counts as indirect bytes in
    /// [`Self::authenticated_progress`], except a relayed copy of a small
    /// datagram that already arrived this way.
    pub fn deliver_direct(&self, peer: PeerKey, datagram: &[u8]) -> Delivered {
        let len = datagram.len();
        self.deliver_payload(
            peer,
            InboundPayload::Owned(Bytes::copy_from_slice(datagram)),
            len,
            true,
        )
    }

    /// [`Self::deliver_segments`] for a run from the peer's verified direct
    /// address.
    pub fn deliver_direct_segments(
        &self,
        peer: PeerKey,
        datagram: Bytes,
        stride: usize,
    ) -> Delivered {
        self.deliver_payload(peer, InboundPayload::Owned(datagram), stride, true)
    }

    /// [`Self::deliver_pooled`] for a run from the peer's verified direct
    /// address.
    pub fn deliver_direct_pooled(
        &self,
        peer: PeerKey,
        buf: ReceiveBuf,
        len: usize,
        stride: usize,
    ) -> Delivered {
        self.deliver_payload(
            peer,
            InboundPayload::Pooled { buf, start: 0, len },
            stride,
            true,
        )
    }

    /// Installs the source of [`Self::authenticated_progress`]: the frames the
    /// QUIC engine authenticated from a peer's live connection so far.
    pub fn set_frames_query(&self, query: FramesQuery) {
        *self.frames.write().unwrap_or_else(|e| e.into_inner()) = Some(query);
    }

    /// The QUIC engine's progress with `peer`: the frames it authenticated from
    /// the peer's live connection so far, and the bytes of the datagrams
    /// delivered for the peer not from its verified direct address (relayed
    /// ones, mostly), leaving out relayed copies of datagrams that already
    /// arrived directly.
    ///
    /// A frame is only counted once its packet decrypted, so the path layer
    /// compares the two to tell whether direct traffic is what the engine
    /// accepted. `None` without a live connection.
    pub fn authenticated_progress(&self, peer: &PeerKey) -> Option<(u64, u64)> {
        let query = self
            .frames
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        // Frames first: an indirect datagram the frame count already reflects
        // is then always in the indirect count read after it.
        let frames = query(peer)?;
        let indirect = self.lock_peers().by_key.get(peer)?.indirect;
        Some((frames, indirect))
    }

    /// Hand one inbound datagram to the QUIC engine without copying it.
    ///
    /// A relayed RECV already holds its payload in a fresh buffer, so taking
    /// ownership of it removes the copy the borrowed form has to make.
    pub fn deliver_owned(&self, peer: PeerKey, datagram: Vec<u8>) -> Delivered {
        let len = datagram.len();
        self.deliver_segments(peer, Bytes::from(datagram), len)
    }

    /// Hand one datagram, or a coalesced run of them, to the QUIC engine.
    ///
    /// `stride` is the size of one datagram inside `datagram`, as the kernel
    /// reported it for a coalesced run; zero or the full length means one
    /// datagram. A run is queued as one buffer and copied out once, so a burst
    /// costs one allocation instead of one per datagram. The run is admitted as
    /// a unit: when the queue cannot hold every datagram of it, the whole run is
    /// dropped, which keeps the queue bound exact.
    pub fn deliver_segments(&self, peer: PeerKey, datagram: Bytes, stride: usize) -> Delivered {
        self.deliver_payload(peer, InboundPayload::Owned(datagram), stride, false)
    }

    /// Hand a pooled receive buffer directly to the QUIC engine without any
    /// heap allocation.
    pub fn deliver_pooled(
        &self,
        peer: PeerKey,
        buf: ReceiveBuf,
        len: usize,
        stride: usize,
    ) -> Delivered {
        self.deliver_payload(
            peer,
            InboundPayload::Pooled { buf, start: 0, len },
            stride,
            false,
        )
    }

    fn deliver_payload(
        &self,
        peer: PeerKey,
        datagram: InboundPayload,
        stride: usize,
        direct: bool,
    ) -> Delivered {
        let addr = {
            let mut peers = self.lock_peers();
            match peers.by_key.get_mut(&peer) {
                Some(slot) => {
                    // Counted before the size and queue checks: a datagram that
                    // is then refused never reaches the engine, and counting it
                    // anyway only makes a direct credit less likely.
                    if direct {
                        self.record_twins(slot, datagram.as_slice(), stride);
                    } else if !self.is_twin(slot, datagram.as_slice()) {
                        slot.indirect = slot.indirect.wrapping_add(datagram.len() as u64);
                    }
                    slot.addr
                }
                None => {
                    self.counters
                        .deliver_unknown_peer
                        .fetch_add(1, Ordering::Relaxed);
                    return Delivered::UnknownPeer;
                }
            }
        };
        // The limit is per datagram, not per run: a coalesced run is several
        // datagrams sharing one buffer.
        let total = datagram.len();
        let stride = if stride == 0 || stride > total {
            total
        } else {
            stride
        };
        if stride > self.config.max_datagram {
            self.counters
                .deliver_oversize
                .fetch_add(1, Ordering::Relaxed);
            return Delivered::Oversize;
        }

        let segments = segments_of(total, stride);
        let mut inbound = self.lock_inbound();
        if inbound.queued + segments > self.config.inbound_queue {
            self.counters
                .deliver_queue_full
                .fetch_add(1, Ordering::Relaxed);
            return Delivered::QueueFull;
        }
        inbound.queued += segments;
        inbound.queue.push_back(QueuedDatagram {
            addr,
            datagram,
            stride,
        });
        if let Some(waker) = inbound.waker.take() {
            waker.wake();
        }
        self.counters
            .delivered
            .fetch_add(segments as u64, Ordering::Relaxed);
        Delivered::Queued
    }

    /// Remembers the small datagrams of a direct delivery while the peer also
    /// sends through the relay.
    fn record_twins(&self, slot: &mut PeerSlot, run: &[u8], stride: usize) {
        let Some(twins) = slot.twins.as_mut() else {
            return;
        };
        let stride = if stride == 0 { run.len() } else { stride };
        if stride <= DUAL_SEND_MAX_LEN {
            for datagram in run.chunks(stride.max(1)) {
                twins.record(self.twin_key.hash_one(datagram));
            }
        }
        if twins.watch == 0 {
            slot.twins = None;
        }
    }

    /// True when a datagram delivered another way is the relayed copy of a
    /// dual-sent one that already arrived from the peer's direct address.
    /// Starts remembering direct datagrams for the copies that follow.
    fn is_twin(&self, slot: &mut PeerSlot, datagram: &[u8]) -> bool {
        let twins = slot.twins.get_or_insert_with(Twins::new);
        twins.watch = TWIN_WATCH;
        datagram.len() <= DUAL_SEND_MAX_LEN && twins.contains(self.twin_key.hash_one(datagram))
    }

    fn lock_peers(&self) -> MutexGuard<'_, Peers> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_inbound(&self) -> MutexGuard<'_, Inbound> {
        self.inbound.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl fmt::Debug for PeerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSocket")
            .field("local", &self.local)
            .field("config", &self.config)
            .field("peers", &self.peer_count())
            .field("stats", &self.stats())
            .finish()
    }
}

impl AsyncUdpSocket for PeerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let contents = transmit.contents;
        if contents.is_empty() {
            return Ok(());
        }

        let Some(peer) = self.peer_for_addr(transmit.destination) else {
            // QUIC only sends to addresses this socket handed it, so this is a
            // programming error, not peer input. Dropping is still the safe
            // answer: never panic on the driver task.
            self.counters
                .send_unknown_peer
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                destination = ?transmit.destination,
                len = contents.len(),
                "dropped a QUIC send for an unregistered peer"
            );
            return Ok(());
        };

        // One datagram may not exceed the configured maximum. When the kernel
        // can segment a transmit, `contents` holds several datagrams and the
        // per-datagram size is `segment_size` instead.
        let segment = transmit.segment_size.unwrap_or(contents.len()).max(1);
        if segment > self.config.max_datagram
            || contents.len() > segment.saturating_mul(self.max_transmit_segments)
        {
            self.counters.send_oversize.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                len = contents.len(),
                segment,
                max_datagram = self.config.max_datagram,
                max_segments = self.max_transmit_segments,
                "dropped an oversized QUIC send"
            );
            return Ok(());
        }

        if segment >= contents.len() {
            self.sender.send(peer, contents);
            self.counters.sent.fetch_add(1, Ordering::Relaxed);
        } else {
            // The kernel splits this buffer into `segment` sized datagrams, so
            // one syscall replaces one per datagram on a supported host.
            self.sender.send_segmented(peer, contents, segment);
            self.counters
                .sent
                .fetch_add(contents.len().div_ceil(segment) as u64, Ordering::Relaxed);
            self.counters.sent_segmented.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = bufs.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }

        // Entries are taken out of the queue under the lock and copied after it
        // is released: the copy is the expensive part and the path layer needs
        // the same lock to queue the next burst. Only as many entries as can
        // fill the offered buffers are taken, so at most the last one is put
        // back partly copied. Keep ordinary batches on the stack so each poll
        // avoids a heap allocation.
        let cap = limit.min(POLL_RECV_STACK_BATCH);
        let mut stack_taken: [Option<QueuedDatagram>; POLL_RECV_STACK_BATCH] =
            std::array::from_fn(|_| None);
        let mut count = 0usize;
        {
            let mut inbound = self.lock_inbound();
            let mut datagrams = 0usize;
            while count < cap && datagrams < limit {
                let Some(entry) = inbound.queue.pop_front() else {
                    break;
                };
                // The segments are in flight until their copy succeeds; take
                // them out of the queue budget now and put back whatever is not
                // copied below.
                inbound.queued -= entry.segments();
                datagrams += entry.segments();
                stack_taken[count] = Some(entry);
                count += 1;
            }
            if count == 0 {
                inbound.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }

        let mut written = 0usize;
        let mut deferred: Vec<QueuedDatagram> = Vec::new();
        // Set once a run could not be copied completely: everything after it
        // goes back to the queue so the datagram order is preserved.
        let mut spill = false;
        for slot in &mut stack_taken[..count] {
            let entry = slot.take().expect("taken slot is populated");
            if spill {
                deferred.push(entry);
                continue;
            }
            let stride = entry.stride.max(1);
            let addr = entry.addr;
            let mut remaining = entry.datagram;
            // One datagram per buffer, even from a coalesced run. QUIC copies
            // each buffer into an allocation of its own, and a STREAM frame it
            // keeps buffered holds that whole allocation. Handing over a run in
            // one buffer would let a peer keep a whole run alive with one tiny
            // frame per run; one datagram per allocation is also what lets
            // QUIC count kept data at the size of what it holds.
            while written < limit && !remaining.is_empty() {
                let take = stride.min(remaining.len());
                if take > bufs[written].len() {
                    // The datagram does not fit the buffer QUIC offered. A cut
                    // datagram would corrupt the connection state, so the rest
                    // of the run is dropped.
                    self.counters.poll_oversize.fetch_add(1, Ordering::Relaxed);
                    remaining.clear();
                    break;
                }
                bufs[written][..take].copy_from_slice(&remaining.as_slice()[..take]);
                meta[written] = RecvMeta {
                    addr,
                    len: take,
                    stride: take,
                    ecn: None,
                    dst_ip: None,
                };
                written += 1;
                if take == remaining.len() {
                    remaining.clear();
                } else {
                    remaining.advance(take);
                }
            }
            if !remaining.is_empty() {
                deferred.push(QueuedDatagram {
                    addr,
                    datagram: remaining,
                    stride: entry.stride,
                });
                spill = true;
            }
        }
        if !deferred.is_empty() {
            let mut inbound = self.lock_inbound();
            for entry in deferred.into_iter().rev() {
                inbound.queued += entry.segments();
                inbound.queue.push_front(entry);
            }
        }
        if written == 0 {
            // Nothing could be copied; wake this poll once there is something
            // new to try.
            let mut inbound = self.lock_inbound();
            inbound.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(written))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        // Peers get IPv4 virtual addresses, so the QUIC engine must see an
        // IPv4 local address even when the real socket is dual-stack. Handing
        // it the IPv6 wildcard makes it rewrite every destination into its
        // IPv4-mapped form, which no longer matches the peer table and made
        // every QUIC send look like it came from an unknown peer.
        Ok(match self.local {
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, v6.port()))
            }
            other => other,
        })
    }

    fn max_transmit_segments(&self) -> usize {
        self.max_transmit_segments
    }

    fn max_receive_segments(&self) -> usize {
        // `poll_recv` hands over one datagram per buffer, which also sizes
        // QUIC's own receive buffer to one datagram per batch entry.
        1
    }

    fn may_fragment(&self) -> bool {
        // The path layer encapsulates QUIC packets and must not let IP
        // fragmentation happen under it; telling QUIC that fragments are not
        // acceptable is also what enables path MTU discovery.
        false
    }
}

/// QUIC only asks about writability when the path layer once refused a
/// datagram, and that never happens here, so the socket is always writable.
#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct RecordingSender {
        sent: Mutex<Vec<(PeerKey, Vec<u8>)>>,
        segmented: Mutex<Vec<(PeerKey, Vec<u8>, usize)>>,
    }

    impl Sender for RecordingSender {
        fn send(&self, peer: PeerKey, datagram: &[u8]) {
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((peer, datagram.to_vec()));
        }

        fn send_segmented(&self, peer: PeerKey, datagram: &[u8], segment_size: usize) {
            self.segmented
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((peer, datagram.to_vec(), segment_size));
        }
    }

    #[test]
    fn every_peer_of_a_full_network_map_has_a_place() {
        let sock = PeerSocket::new(
            "127.0.0.1:1".parse().expect("address"),
            Arc::new(RecordingSender::default()),
            Config::default(),
        );
        for peer in 0..latchet_proto::limits::MAX_NETMAP_PEERS {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&peer.to_le_bytes());
            sock.register_peer(key).expect("register");
        }
    }

    #[test]
    fn a_segmented_transmit_uses_the_offload_path_when_the_host_supports_it() {
        let sender = Arc::new(RecordingSender::default());
        let sock = socket(sender.clone());
        sock.register_peer([1u8; 32]).expect("register");
        let address = sock.peer_addr(&[1u8; 32]).expect("address");

        if sock.max_transmit_segments() > 1 {
            // Linux can hand a coalesced run to the kernel in one call.
            let payload = vec![7u8; 300];
            let transmit = Transmit {
                destination: address,
                ecn: None,
                contents: &payload,
                segment_size: Some(100),
                src_ip: None,
            };
            sock.try_send(&transmit).expect("send");
            let stats = sock.stats();
            assert_eq!(stats.sent, 3, "three datagrams left the socket");
            let segmented = sender.segmented.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(segmented.len(), 1, "one offload syscall carries the burst");
            assert_eq!(
                segmented[0].2, 100,
                "the segment size is handed to the kernel"
            );
            assert_eq!(stats.sent_segmented, 1);
        } else {
            // macOS has no segmented-send offload; quinn never hands it a
            // burst, so the test sends one datagram and checks the plain path.
            let payload = vec![7u8; 100];
            let transmit = Transmit {
                destination: address,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            };
            sock.try_send(&transmit).expect("send");
            let stats = sock.stats();
            assert_eq!(stats.sent, 1, "one datagram, one send");
            assert_eq!(stats.sent_segmented, 0, "no offload path on this host");
            assert!(sender
                .segmented
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty());
        }
    }

    fn socket(sender: Arc<dyn Sender>) -> Arc<PeerSocket> {
        PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            sender,
            Config::default(),
        )
    }

    #[test]
    fn peers_get_stable_and_distinct_virtual_addresses() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let a = sock.register_peer([1u8; 32]).expect("register");
        let b = sock.register_peer([2u8; 32]).expect("register");
        assert_ne!(a, b);
        assert_eq!(sock.register_peer([1u8; 32]).expect("again"), a);
        assert_eq!(sock.peer_addr(&[2u8; 32]), Some(b));
        assert_eq!(sock.peer_for_addr(a), Some([1u8; 32]));
        assert_eq!(sock.peer_count(), 2);

        sock.release_peer(&[1u8; 32]).expect("release");
        assert_eq!(sock.peer_count(), 1);
        assert_eq!(sock.peer_addr(&[1u8; 32]), None);
    }

    #[test]
    fn peer_table_is_bounded_and_reuses_freed_addresses() {
        let sock = PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            Arc::new(RecordingSender::default()),
            Config {
                max_peers: 2,
                ..Config::default()
            },
        );
        let first = sock.register_peer([1u8; 32]).expect("register");
        sock.register_peer([2u8; 32]).expect("register");
        assert!(sock.register_peer([3u8; 32]).is_err());
        sock.release_peer(&[1u8; 32]);
        let replacement = sock.register_peer([4u8; 32]).expect("register");
        assert_eq!(replacement, first);
    }

    #[test]
    fn delivering_for_an_unregistered_peer_is_refused() {
        let sock = socket(Arc::new(RecordingSender::default()));
        assert_eq!(sock.deliver([3u8; 32], b"x"), Delivered::UnknownPeer);
        assert_eq!(sock.stats().deliver_unknown_peer, 1);
    }

    #[test]
    fn inbound_queue_is_bounded() {
        let sock = PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            Arc::new(RecordingSender::default()),
            Config {
                inbound_queue: 2,
                ..Config::default()
            },
        );
        sock.register_peer([1u8; 32]).expect("register");
        assert_eq!(sock.deliver([1u8; 32], b"a"), Delivered::Queued);
        assert_eq!(sock.deliver([1u8; 32], b"b"), Delivered::Queued);
        assert_eq!(sock.deliver([1u8; 32], b"c"), Delivered::QueueFull);
        assert_eq!(sock.stats().deliver_queue_full, 1);
    }

    #[test]
    fn oversize_datagrams_are_refused() {
        let sock = PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            Arc::new(RecordingSender::default()),
            Config {
                max_datagram: 4,
                ..Config::default()
            },
        );
        sock.register_peer([1u8; 32]).expect("register");
        assert_eq!(sock.deliver([1u8; 32], b"12345"), Delivered::Oversize);
        assert_eq!(sock.stats().deliver_oversize, 1);

        let addr = sock.peer_addr(&[1u8; 32]).expect("addr");
        let transmit = Transmit {
            destination: addr,
            ecn: None,
            contents: b"12345",
            segment_size: None,
            src_ip: None,
        };
        AsyncUdpSocket::try_send(&*sock, &transmit).expect("send");
        assert_eq!(sock.stats().send_oversize, 1);
        assert_eq!(sock.stats().sent, 0);
    }

    #[test]
    fn outbound_datagrams_reach_the_sender_with_the_peer_key() {
        let sender = Arc::new(RecordingSender::default());
        let sock = socket(sender.clone());
        let addr = sock.register_peer([5u8; 32]).expect("register");
        let transmit = Transmit {
            destination: addr,
            ecn: None,
            contents: b"\xc0quic",
            segment_size: None,
            src_ip: None,
        };
        AsyncUdpSocket::try_send(&*sock, &transmit).expect("send");
        let sent = sender.sent.lock().expect("lock");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, [5u8; 32]);
        assert_eq!(sent[0].1, b"\xc0quic");
    }

    #[test]
    fn releasing_a_peer_drops_its_queued_datagrams() {
        let sock = socket(Arc::new(RecordingSender::default()));
        sock.register_peer([1u8; 32]).expect("register");
        sock.deliver([1u8; 32], b"stale");
        sock.release_peer(&[1u8; 32]);
        assert!(sock.lock_inbound().queue.is_empty());
    }
    #[test]
    fn a_mapped_destination_finds_the_registered_peer() {
        // A dual-stack socket makes the QUIC engine address its peer with the
        // IPv4-mapped form of the virtual address. Losing that send is what
        // kept IPv6-only and dual-stack nodes from ever finishing a handshake.
        let sender = Arc::new(RecordingSender::default());
        let sock = PeerSocket::new(
            "[::]:41000".parse().expect("dual-stack address"),
            sender.clone(),
            Config::default(),
        );
        assert_eq!(
            AsyncUdpSocket::local_addr(sock.as_ref()).expect("local address"),
            "0.0.0.0:41000".parse().expect("ipv4 address"),
            "the QUIC engine must see the IPv4 form of a dual-stack socket"
        );
        let peer = [9u8; 32];
        let address = sock.register_peer(peer).expect("register");
        let mapped = match address {
            SocketAddr::V4(v4) => {
                SocketAddr::new(std::net::IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            other => other,
        };
        let datagram = vec![7u8; 1200];
        sock.try_send(&Transmit {
            destination: mapped,
            ecn: None,
            contents: &datagram,
            segment_size: None,
            src_ip: None,
        })
        .expect("send");
        assert_eq!(
            sender.sent.lock().expect("sent").len(),
            1,
            "the mapped QUIC send must reach the path layer"
        );
        assert_eq!(sock.stats().send_unknown_peer, 0);
    }

    /// A waker that does nothing, for polling the socket in tests.
    struct NoopWaker;

    impl std::task::Wake for NoopWaker {
        fn wake(self: Arc<Self>) {}
        fn wake_by_ref(self: &Arc<Self>) {}
    }

    fn context() -> std::task::Context<'static> {
        static WAKER: std::sync::LazyLock<std::task::Waker> =
            std::sync::LazyLock::new(|| std::task::Waker::from(Arc::new(NoopWaker)));
        std::task::Context::from_waker(&WAKER)
    }

    fn poll_once(
        sock: &PeerSocket,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        AsyncUdpSocket::poll_recv(sock, &mut context(), bufs, metas)
    }

    #[test]
    fn a_coalesced_run_is_handed_over_one_datagram_per_buffer() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [4u8; 32];
        sock.register_peer(peer).expect("register");
        let run: Vec<u8> = (0..4u8).flat_map(|value| [value; 100]).collect();

        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(run), 100),
            Delivered::Queued
        );
        assert_eq!(
            sock.stats().delivered,
            4,
            "every datagram of a run is accounted for"
        );

        // QUIC keeps each buffer's copy alive as long as any frame from it is
        // buffered, so a buffer must never carry more than one datagram.
        let mut storage = vec![[0u8; 1024]; 4];
        let mut bufs: Vec<IoSliceMut<'_>> = storage
            .iter_mut()
            .map(|buffer| IoSliceMut::new(buffer))
            .collect();
        let mut metas = [RecvMeta::default(); 4];
        let count = match poll_once(sock.as_ref(), &mut bufs, &mut metas) {
            Poll::Ready(Ok(count)) => count,
            other => panic!("expected one queued run, got {other:?}"),
        };
        assert_eq!(count, 4);
        drop(bufs);
        for (index, meta) in metas.iter().enumerate() {
            assert_eq!((meta.len, meta.stride), (100, 100));
            assert_eq!(meta.addr, sock.peer_addr(&peer).expect("address"));
            assert_eq!(&storage[index][..100], &[index as u8; 100][..]);
        }
        assert_eq!(sock.lock_inbound().queued, 0);
    }

    #[test]
    fn the_rest_of_a_run_waits_for_the_next_poll() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [5u8; 32];
        sock.register_peer(peer).expect("register");
        let run: Vec<u8> = (0..3u8).flat_map(|value| [value; 100]).collect();
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(run), 100),
            Delivered::Queued
        );

        // Two buffers for a run of three datagrams: the third stays queued, in
        // order, and still counts against the queue bound.
        let mut first = vec![0u8; 250];
        let mut second = vec![0u8; 250];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let mut metas = [RecvMeta::default(); 2];
        let count = match poll_once(sock.as_ref(), &mut bufs, &mut metas) {
            Poll::Ready(Ok(count)) => count,
            other => panic!("expected a split run, got {other:?}"),
        };
        assert_eq!(count, 2);
        assert_eq!((metas[0].len, metas[0].stride), (100, 100));
        assert_eq!((metas[1].len, metas[1].stride), (100, 100));
        assert_eq!(&first[..100], &[0u8; 100][..]);
        assert_eq!(&second[..100], &[1u8; 100][..]);
        assert_eq!(sock.lock_inbound().queued, 1);

        let mut third = vec![0u8; 250];
        let mut bufs = [IoSliceMut::new(&mut third)];
        let mut metas = [RecvMeta::default(); 1];
        assert!(matches!(
            poll_once(sock.as_ref(), &mut bufs, &mut metas),
            Poll::Ready(Ok(1))
        ));
        assert_eq!((metas[0].len, metas[0].stride), (100, 100));
        assert_eq!(&third[..100], &[2u8; 100][..]);
        assert_eq!(sock.lock_inbound().queued, 0);
    }

    #[test]
    fn the_queue_bound_counts_every_datagram_of_a_run() {
        let sock = PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            Arc::new(RecordingSender::default()),
            Config {
                inbound_queue: 5,
                ..Config::default()
            },
        );
        let peer = [6u8; 32];
        sock.register_peer(peer).expect("register");
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 300]), 100),
            Delivered::Queued,
            "a three datagram run takes three slots"
        );
        assert_eq!(sock.deliver(peer, &[0u8; 16]), Delivered::Queued);
        assert_eq!(sock.deliver(peer, &[0u8; 16]), Delivered::Queued);
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 200]), 100),
            Delivered::QueueFull,
            "a run that does not fit as a whole is refused"
        );
        assert_eq!(sock.lock_inbound().queued, 5);
        assert_eq!(sock.stats().deliver_queue_full, 1);
    }

    #[test]
    fn a_run_whose_datagrams_are_too_large_is_refused() {
        let sock = PeerSocket::new(
            "127.0.0.1:41000".parse().expect("addr"),
            Arc::new(RecordingSender::default()),
            Config {
                max_datagram: 100,
                ..Config::default()
            },
        );
        let peer = [7u8; 32];
        sock.register_peer(peer).expect("register");
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 300]), 100),
            Delivered::Queued,
            "the limit applies per datagram, not per run"
        );
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 202]), 101),
            Delivered::Oversize
        );
        assert_eq!(sock.stats().deliver_oversize, 1);
    }

    #[test]
    fn a_datagram_larger_than_the_quic_buffer_is_dropped() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [8u8; 32];
        sock.register_peer(peer).expect("register");
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 300]), 100),
            Delivered::Queued
        );
        let mut buffer = vec![0u8; 50];
        let mut bufs = [IoSliceMut::new(&mut buffer)];
        let mut metas = [RecvMeta::default(); 1];
        assert!(matches!(
            poll_once(sock.as_ref(), &mut bufs, &mut metas),
            Poll::Pending
        ));
        assert_eq!(sock.stats().poll_oversize, 1);
        assert_eq!(sock.lock_inbound().queued, 0);
    }

    #[test]
    fn receive_buffers_are_bounded_and_recycled() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let mut buffers = Vec::new();
        for _ in 0..RECEIVE_BUFFERS_LIVE {
            buffers.push(sock.receive_buffer().expect("a pooled receive buffer"));
        }
        assert!(
            sock.receive_buffer().is_none(),
            "the pool never grows past its bound"
        );
        let returned = buffers.pop().expect("a buffer");
        drop(returned);
        assert!(
            sock.receive_buffer().is_some(),
            "a released buffer comes back instead of a new allocation"
        );
    }

    #[test]
    fn a_received_buffer_becomes_a_bytes_view_without_a_copy() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let payload = b"latchet";
        let mut buffer = sock.receive_buffer().expect("a receive buffer");
        buffer.buffer()[..payload.len()].copy_from_slice(payload);
        let bytes = buffer.into_bytes(payload.len());
        assert_eq!(&bytes[..], payload);
        // A second view shares the same allocation, which is still pinned.
        let second = bytes.clone();
        drop(bytes);
        let mut fresh = sock.receive_buffer().expect("a buffer");
        assert_ne!(
            fresh.buffer()[..payload.len()],
            *payload,
            "a pinned buffer is not handed out again"
        );
        drop(fresh);
        drop(second);
        let mut reused = sock.receive_buffer().expect("a recycled buffer");
        assert_eq!(
            reused.buffer()[..payload.len()],
            *payload,
            "the buffer is pooled, not reallocated"
        );
    }

    #[test]
    fn deliver_pooled_hands_off_and_recycles_buffer_without_extra_allocation() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [7u8; 32];
        let vaddr = sock.register_peer(peer).expect("register");
        let mut buf = sock.receive_buffer().expect("pooled buffer");
        let run = b"aaaabbbbcc";
        buf.buffer()[..run.len()].copy_from_slice(run);
        assert_eq!(
            sock.deliver_pooled(peer, buf, run.len(), 4),
            Delivered::Queued
        );
        // The pooled buffer is pinned until poll_recv copies it out.
        let mut fresh = sock.receive_buffer().expect("second buffer");
        assert_ne!(&fresh.buffer()[..run.len()], run);
        drop(fresh);

        let mut storage = [[0u8; 64]; 3];
        let [first, second, third] = &mut storage;
        let mut bufs = [
            IoSliceMut::new(first),
            IoSliceMut::new(second),
            IoSliceMut::new(third),
        ];
        let mut metas = [RecvMeta::default(); 3];
        let ready = poll_once(sock.as_ref(), &mut bufs, &mut metas);
        assert!(matches!(ready, Poll::Ready(Ok(3))));
        let lens: Vec<_> = metas.iter().map(|meta| (meta.len, meta.stride)).collect();
        assert_eq!(lens, [(4, 4), (4, 4), (2, 2)]);
        assert!(metas.iter().all(|meta| meta.addr == vaddr));
        assert_eq!(&storage[0][..4], b"aaaa");
        assert_eq!(&storage[1][..4], b"bbbb");
        assert_eq!(&storage[2][..2], b"cc");

        // Dropping the consumed entry returned the original buffer to the pool.
        let mut recycled = sock.receive_buffer().expect("recycled buffer");
        assert_eq!(&recycled.buffer()[..run.len()], run);
    }

    #[test]
    fn releasing_a_peer_forgets_its_datagrams_in_the_bound() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [9u8; 32];
        sock.register_peer(peer).expect("register");
        assert_eq!(
            sock.deliver_segments(peer, Bytes::from(vec![0u8; 300]), 100),
            Delivered::Queued
        );
        sock.release_peer(&peer).expect("release");
        let inbound = sock.lock_inbound();
        assert!(inbound.queue.is_empty());
        assert_eq!(inbound.queued, 0);
    }

    #[test]
    fn receive_pool_releases_idle_buffers_after_idle_window_and_reallocates() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let mut buffers = Vec::new();
        for _ in 0..RECEIVE_BUFFERS_LIVE {
            buffers.push(sock.receive_buffer().expect("pooled buffer"));
        }
        buffers.clear();
        assert_eq!(
            sock.receive_pool.live.load(Ordering::Relaxed),
            RECEIVE_BUFFERS_LIVE
        );
        // Active flag was set by recent acquire/recycle, so the first tick only resets it.
        for _ in 0..super::POOL_IDLE_TICKS {
            sock.trim_idle_buffers();
            assert_eq!(
                sock.receive_pool.live.load(Ordering::Relaxed),
                RECEIVE_BUFFERS_LIVE
            );
        }
        // After POOL_IDLE_TICKS consecutive quiet ticks, spare slabs are freed.
        sock.trim_idle_buffers();
        assert_eq!(sock.receive_pool.live.load(Ordering::Relaxed), 0);
        assert_eq!(
            sock.receive_pool
                .free
                .lock()
                .expect("free")
                .slabs
                .capacity(),
            0
        );
        // Demand after idle reallocates cleanly up to RECEIVE_BUFFERS_LIVE.
        let fresh = sock.receive_buffer().expect("reallocated after idle");
        assert_eq!(sock.receive_pool.live.load(Ordering::Relaxed), 1);
        drop(fresh);
    }

    #[test]
    fn receive_pool_trims_untouched_slabs_while_keeping_single_active_slab_and_sparing_bursts() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let mut buffers = Vec::new();
        for _ in 0..RECEIVE_BUFFERS_LIVE {
            buffers.push(sock.receive_buffer().expect("pooled buffer"));
        }
        buffers.clear();
        assert_eq!(
            sock.receive_pool.live.load(Ordering::Relaxed),
            RECEIVE_BUFFERS_LIVE
        );

        // First tick records the burst floor (0) and arms the window.
        sock.trim_idle_buffers();
        assert_eq!(
            sock.receive_pool.live.load(Ordering::Relaxed),
            RECEIVE_BUFFERS_LIVE
        );

        // A burst that borrows all slabs resets the idle window so zero slabs trim.
        for _ in 0..(super::POOL_IDLE_TICKS - 1) {
            sock.trim_idle_buffers();
        }
        for _ in 0..RECEIVE_BUFFERS_LIVE {
            buffers.push(sock.receive_buffer().expect("burst buffer"));
        }
        buffers.clear();
        sock.trim_idle_buffers();
        assert_eq!(
            sock.receive_pool.live.load(Ordering::Relaxed),
            RECEIVE_BUFFERS_LIVE
        );

        // Now touch only one slab per tick (e.g., periodic keepalives/probes):
        // the unused tail trims after POOL_IDLE_TICKS while keeping the 1 active slab.
        sock.trim_idle_buffers();
        for _ in 0..super::POOL_IDLE_TICKS {
            let probe = sock.receive_buffer().expect("single probe buffer");
            drop(probe);
            sock.trim_idle_buffers();
        }
        assert_eq!(sock.receive_pool.live.load(Ordering::Relaxed), 1);

        // Continued single-slab probes keep that 1 slab warm without freeing it.
        for _ in 0..super::POOL_IDLE_TICKS {
            let probe = sock.receive_buffer().expect("warm probe buffer");
            drop(probe);
            sock.trim_idle_buffers();
        }
        assert_eq!(sock.receive_pool.live.load(Ordering::Relaxed), 1);

        // Truly quiet ticks then release the final slab down to zero.
        sock.trim_idle_buffers();
        for _ in 0..super::POOL_IDLE_TICKS {
            sock.trim_idle_buffers();
        }
        assert_eq!(sock.receive_pool.live.load(Ordering::Relaxed), 0);
        assert_eq!(
            sock.receive_pool
                .free
                .lock()
                .expect("free")
                .slabs
                .capacity(),
            0
        );
    }

    #[test]
    fn releasing_many_peers_shrinks_peer_tables() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let mut keys = Vec::new();
        for i in 0u8..100 {
            let mut key = [0u8; 32];
            key[0] = i;
            key[1] = 1;
            sock.register_peer(key).expect("register");
            keys.push(key);
        }
        let peak_cap = sock.lock_peers().by_key.capacity();
        assert!(peak_cap >= 100);
        for key in &keys {
            sock.release_peer(key).expect("release");
        }
        let peers = sock.lock_peers();
        assert!(peers.by_key.is_empty());
        assert_eq!(peers.by_key.capacity(), 0);
        assert_eq!(peers.by_addr.capacity(), 0);
    }

    fn indirect(sock: &PeerSocket, peer: &PeerKey) -> u64 {
        sock.authenticated_progress(peer).expect("progress").1
    }

    #[test]
    fn a_relayed_copy_of_a_direct_datagram_does_not_count_as_indirect() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [1u8; 32];
        sock.register_peer(peer).expect("register");
        sock.set_frames_query(Arc::new(|_| Some(0)));

        // The peer starts dual-sending: the first relayed packet has no
        // remembered twin yet and counts with its size.
        sock.deliver_owned(peer, vec![1u8; 60]);
        assert_eq!(indirect(&sock, &peer), 60);

        // An acknowledgement arrives directly, then its relayed copy.
        sock.deliver_direct(peer, &[2u8; 60]);
        sock.deliver_owned(peer, vec![2u8; 60]);
        assert_eq!(
            indirect(&sock, &peer),
            60,
            "the relayed twin is not counted"
        );

        // Coalesced direct runs are remembered per datagram.
        let run = [[3u8; 50], [4u8; 50]].concat();
        sock.deliver_direct_segments(peer, Bytes::from(run), 50);
        sock.deliver_owned(peer, vec![4u8; 50]);
        assert_eq!(indirect(&sock, &peer), 60);

        // A relayed datagram that never arrived directly still counts, and so
        // does one whose direct copy only comes afterwards: the engine took
        // the relayed one.
        sock.deliver_owned(peer, vec![5u8; 40]);
        sock.deliver_owned(peer, vec![6u8; 45]);
        sock.deliver_direct(peer, &[6u8; 45]);
        assert_eq!(indirect(&sock, &peer), 145);

        // Only small packets are ever dual-sent; a large relayed one always
        // counts even with an identical direct copy.
        let large = vec![7u8; DUAL_SEND_MAX_LEN + 1];
        sock.deliver_direct(peer, &large);
        sock.deliver_owned(peer, large);
        assert_eq!(indirect(&sock, &peer), 145 + DUAL_SEND_MAX_LEN as u64 + 1);
    }

    #[test]
    fn twin_fingerprints_are_dropped_once_the_relay_goes_quiet() {
        let sock = socket(Arc::new(RecordingSender::default()));
        let peer = [1u8; 32];
        sock.register_peer(peer).expect("register");
        sock.set_frames_query(Arc::new(|_| Some(0)));

        // Without relayed traffic nothing is remembered.
        sock.deliver_direct(peer, &[1u8; 60]);
        assert!(sock.lock_peers().by_key[&peer].twins.is_none());

        sock.deliver_owned(peer, vec![2u8; 60]);
        assert!(sock.lock_peers().by_key[&peer].twins.is_some());
        for _ in 0..TWIN_WATCH {
            sock.deliver_direct(peer, &[3u8; 60]);
        }
        assert!(sock.lock_peers().by_key[&peer].twins.is_none());
    }
}
