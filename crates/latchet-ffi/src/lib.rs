//! C ABI for the Latchet SDK.
//!
//! A process links this library, calls [`latchet_up`] to join a network and uses
//! the handles it gets back to publish ports, dial members and forward local
//! ports. Control operations block with an explicit deadline and return a
//! status code. Every such function takes `out_error` as its last parameter:
//! when the status is not success and the pointer is not null, it receives a
//! JSON error object with a stable code, a message and a hint.
//!
//! The data plane is delivered as file descriptors: [`latchet_dial`] and
//! [`latchet_accept`] hand out one end of a local socket pair whose other end is
//! connected to the network stream. The caller wraps that descriptor in its own
//! language's socket type, so deadlines, half-close and non-blocking mode are
//! the operating system's semantics and no bytes cross the ABI per message. The
//! descriptor belongs to the caller; closing it ends the stream. It is
//! close-on-exec. The same calls return a stream handle, which is what
//! [`latchet_stream_wait_closed`] takes: a descriptor number is reused by the
//! operating system as soon as it is closed, a handle never is.
//!
//! UDP is a datagram interface: [`latchet_bind_udp`] publishes a port and
//! [`latchet_udp_recv_from`] hands the caller one datagram with the peer that sent
//! it, and [`latchet_dial_udp`] opens an association that sends and receives one
//! datagram per call. A datagram has no stream to inherit, so it crosses the ABI
//! one call and one copy at a time.
//!
//! Strings returned through an out parameter are allocated by this library and
//! must be released with [`latchet_string_free`]. Handles are opaque and must be
//! released with their matching free function. A handle is never reused, so a
//! stale handle is rejected instead of addressing a different object.
//!
//! The functions are written in Rust but defined for C, so they are `unsafe`
//! for Rust callers: they dereference caller supplied pointers. Every export
//! catches Rust panics and turns them into an `internal` error, so a defect
//! cannot unwind into the caller's stack.
#![deny(missing_docs)]
// The pointer contract of every function is in the generated header and in the
// Safety section of its documentation; repeating it on each export would be
// noise, so the lint that wants a "# Safety" heading on every unsafe function
// is switched off here deliberately.
#![allow(clippy::missing_safety_doc)]

mod bridge;
mod convert;
mod error;
mod handle;
mod json;
#[cfg(feature = "packet")]
mod packet;
mod sys;
#[cfg(feature = "track-alloc")]
mod track_alloc;

#[cfg(feature = "track-alloc")]
#[global_allocator]
static TRACK_ALLOC: track_alloc::TrackAlloc = track_alloc::TrackAlloc;

use std::ffi::c_char;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use latchet::{Node, Target, TcpListener, UdpListener, UdpSocket};
use tokio::sync::mpsc;

#[cfg(feature = "packet")]
pub use packet::{
    latchet_packet_add, latchet_packet_attach, latchet_packet_can_forward, latchet_packet_changed,
    latchet_packet_choose_exit, latchet_packet_config_json, latchet_packet_describe,
    latchet_packet_detach, latchet_packet_input, latchet_packet_may_forward, latchet_packet_open,
    latchet_packet_release, latchet_packet_remove, latchet_packet_reserve,
    latchet_packet_reset_all, latchet_packet_reset_routes, latchet_packet_set_exit,
    latchet_packet_wait, LatchetPacket, LatchetPacketWrite,
};

use crate::convert::{
    datagram_in, datagram_out, free_string, optional_string_in, require_out, string_in, write_out,
    write_string_out,
};
use crate::error::{FfiError, STATUS_OK};
use crate::handle::{
    registry, Entry, EventStreamState, Incoming, ListenerState, ServiceState, StreamState,
};

/// The version of this ABI.
///
/// It changes when a function is removed or changes its signature or meaning.
/// Adding a function, or a field at the end of [`LatchetOptions`], does not
/// change it.
pub const LATCHET_ABI_VERSION: u32 = 2;

/// `latchet_options.flags`: keep the node key in memory and write no state to
/// disk.
const FLAG_EPHEMERAL: u32 = 0x1;
/// `latchet_options.flags`: serve the public ingress entries the network map
/// assigns.
const FLAG_GATEWAY: u32 = 0x2;
/// Largest `latchet_options.size` accepted. A caller compiled against a newer
/// header may pass a longer structure; anything beyond this is a mistake.
const MAX_OPTIONS_SIZE: usize = 4096;

/// Default deadline for a control operation, in milliseconds.
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Default deadline for joining a network, in milliseconds.
const UP_TIMEOUT_MS: u64 = 120_000;
/// Longest deadline accepted, in milliseconds.
const MAX_TIMEOUT_MS: u64 = 600_000;
/// How many accepted connections wait for the caller before the accept loop
/// stops taking new ones off the network.
const ACCEPT_QUEUE: usize = 64;
/// How long releasing a node waits for its shutdown, in milliseconds.
const SHUTDOWN_TIMEOUT_MS: u64 = 10_000;
/// Default deadline for waiting until a peer acknowledged a stream.
const WAIT_CLOSED_TIMEOUT_MS: u64 = 60_000;
/// Largest payload one UDP datagram may carry, in bytes.
///
/// The protocol limit is the same in every SDK and in the C ABI. A payload above
/// it is dropped silently by the Rust SDK, which treats UDP loss as normal; the
/// C ABI, like the Python and Node.js SDKs, reports the mistake with the
/// `frame_too_large` error before anything is sent.
pub const LATCHET_UDP_MAX_PAYLOAD: usize = latchet_proto::limits::MAX_UDP_PAYLOAD;

/// `latchet_set_power_mode`: the application is in the foreground.
pub const LATCHET_POWER_FOREGROUND: i32 = 1;
/// `latchet_set_power_mode`: the application is in the background.
pub const LATCHET_POWER_BACKGROUND: i32 = 2;
/// `latchet_set_power_mode`: the application is paused in silent mode.
pub const LATCHET_POWER_SILENT: i32 = 3;

/// Default network I/O thread count, overridable with `LATCHET_WORKER_THREADS`.
const WORKER_THREADS: usize = latchet_core::runtime::SDK_WORKER_THREADS;

// --- options ---------------------------------------------------------------

/// How to start a node, passed to [`latchet_up`].
///
/// The caller sets `size` to `sizeof(latchet_options)` and zeroes the rest
/// before filling in what it needs. The size is how the library tells which
/// fields the caller knows: a field past the caller's size reads as zero, and a
/// later library version can add fields at the end without breaking a program
/// built against this one.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LatchetOptions {
    /// `sizeof(latchet_options)` as the caller compiled it.
    pub size: u32,
    /// Bitwise or of the `LATCHET_FLAG_*` values.
    pub flags: u32,
    /// The join key; null or empty reads it from the environment.
    pub join_token: *const c_char,
    /// The directory that keeps the node key; null only with the ephemeral
    /// flag.
    pub state_dir: *const c_char,
    /// The requested node name; null or empty lets the network assign one.
    pub name: *const c_char,
    /// Deadline for joining, in milliseconds; zero selects the default.
    pub timeout_ms: i32,
    /// How long a shutdown waits for in-flight data, in milliseconds; zero
    /// selects the default of 2000.
    pub shutdown_timeout_ms: i32,
}

impl LatchetOptions {
    /// Options with the size set and everything else zero.
    pub fn zeroed() -> Self {
        Self {
            size: std::mem::size_of::<Self>() as u32,
            flags: 0,
            join_token: std::ptr::null(),
            state_dir: std::ptr::null(),
            name: std::ptr::null(),
            timeout_ms: 0,
            shutdown_timeout_ms: 0,
        }
    }
}

/// Copies the caller's options into this library's layout.
///
/// A shorter structure is completed with zeroes. A longer one comes from a
/// caller built against a newer header: its extra bytes must be zero, because
/// a field this library does not know could ask for something it would then
/// silently not do.
///
/// # Safety
///
/// `options` must be null or point to a readable structure whose first member
/// is its own size in bytes.
unsafe fn options_in(options: *const LatchetOptions) -> Result<LatchetOptions, FfiError> {
    if options.is_null() {
        return Err(FfiError::argument(
            "options must not be null.",
            "Pass a latchet_options structure with its size member set.",
        ));
    }
    // SAFETY: the caller guarantees the structure starts with its size, which
    // is a u32 at offset zero; an unaligned read makes no layout assumption.
    let size = unsafe { options.cast::<u32>().read_unaligned() } as usize;
    let known = std::mem::size_of::<LatchetOptions>();
    // A size that ends inside a member would leave part of a pointer behind.
    let ends_at_member = [
        std::mem::offset_of!(LatchetOptions, flags),
        std::mem::offset_of!(LatchetOptions, join_token),
        std::mem::offset_of!(LatchetOptions, state_dir),
        std::mem::offset_of!(LatchetOptions, name),
        std::mem::offset_of!(LatchetOptions, timeout_ms),
        std::mem::offset_of!(LatchetOptions, shutdown_timeout_ms),
    ]
    .contains(&size);
    if !(ends_at_member || (known..=MAX_OPTIONS_SIZE).contains(&size)) {
        return Err(FfiError::argument(
            format!("options.size is {size}, which is not a size of latchet_options."),
            "Set options.size to sizeof(latchet_options) before the call.",
        ));
    }
    let mut copy = LatchetOptions::zeroed();
    // SAFETY: the caller guarantees `size` readable bytes at `options`; at most
    // `known` of them are copied into a local structure of exactly that size.
    unsafe {
        std::ptr::copy_nonoverlapping(
            options.cast::<u8>(),
            (&mut copy as *mut LatchetOptions).cast::<u8>(),
            size.min(known),
        );
    }
    if size > known {
        // SAFETY: the bytes between `known` and `size` are inside the structure
        // the caller described.
        let extra =
            unsafe { std::slice::from_raw_parts(options.cast::<u8>().add(known), size - known) };
        if extra.iter().any(|byte| *byte != 0) {
            return Err(FfiError::unsupported(
                "The options set a field this version of the library does not know.",
                "Use a library at least as new as the header the program was built with.",
            ));
        }
    }
    Ok(copy)
}

// --- handles ---------------------------------------------------------------

/// An opaque handle to one TCP stream handed out as a descriptor.
///
/// The descriptor carries the bytes; the handle is how the caller refers to
/// the stream afterwards. It is released with [`latchet_stream_free`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetStream(u64);

impl LatchetStream {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live stream.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to a running node.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetNode(u64);

impl LatchetNode {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live node.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to a published port.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetListener(u64);

impl LatchetListener {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live listener.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to one published UDP port.
///
/// The port stays published until the handle is released with
/// [`latchet_udp_listener_free`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetUdpListener(u64);

impl LatchetUdpListener {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live UDP port.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to one UDP association this node opened.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetUdpSocket(u64);

impl LatchetUdpSocket {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live association.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to a local service: an exposed port, a forward or the
/// loopback proxy.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetService(u64);

impl LatchetService {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live service.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// An opaque handle to a node event stream subscription.
///
/// The subscription stays active until released with [`latchet_events_close`]
/// or [`latchet_events_free`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetEventStream(u64);

impl LatchetEventStream {
    /// Builds a handle value. Any integer can be built; only a value the
    /// library returned addresses a live event stream.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

// --- shared state ----------------------------------------------------------

static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

/// The runtime every node of this process shares.
fn runtime() -> Result<&'static tokio::runtime::Runtime, FfiError> {
    let slot = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(latchet_core::runtime::worker_threads_from_env(
                WORKER_THREADS,
            ))
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
    });
    match slot {
        Ok(runtime) => Ok(runtime),
        Err(message) => Err(FfiError::internal(format!(
            "The network runtime could not start: {message}."
        ))),
    }
}

/// Runs one pinned future to completion with a deadline without
/// monomorphizing Tokio's runtime entry point per return type or caller.
#[inline(never)]
fn block_on_pinned(
    timeout_ms: i32,
    default_ms: u64,
    what: &str,
    future: std::pin::Pin<&mut dyn Future<Output = Result<(), FfiError>>>,
) -> Result<(), FfiError> {
    let timeout = timeout_of(timeout_ms, default_ms)?;
    let runtime = runtime()?;
    match runtime.block_on(async { tokio::time::timeout(timeout, future).await }) {
        Ok(result) => result,
        Err(_) => Err(FfiError::timeout(what, timeout.as_millis() as u64)),
    }
}

/// Runs one future to completion with a deadline.
fn block_on<T>(
    timeout_ms: i32,
    default_ms: u64,
    what: &str,
    future: impl Future<Output = Result<T, latchet::Error>>,
) -> Result<T, FfiError> {
    let mut slot = None;
    {
        let mut work = std::pin::pin!(async {
            slot = Some(future.await.map_err(FfiError::protocol)?);
            Ok(())
        });
        block_on_pinned(timeout_ms, default_ms, what, work.as_mut())?;
    }
    slot.ok_or_else(|| FfiError::internal("The operation finished without producing a result."))
}

/// Turns the caller's timeout argument into a duration.
///
/// Zero selects the operation's default; a negative value is a caller mistake;
/// an absurdly large value is clamped so the arithmetic cannot overflow.
fn timeout_of(timeout_ms: i32, default_ms: u64) -> Result<Duration, FfiError> {
    if timeout_ms < 0 {
        return Err(FfiError::argument(
            "timeout_ms must not be negative.",
            "Pass 0 for the default deadline, or a positive number of milliseconds.",
        ));
    }
    let millis = if timeout_ms == 0 {
        default_ms
    } else {
        timeout_ms as u64
    };
    Ok(Duration::from_millis(millis.min(MAX_TIMEOUT_MS)))
}

/// Non-generic C-ABI call boundary so panic catching and error serialization
/// are emitted once rather than duplicated across every export.
#[inline(never)]
fn call_dyn(out_error: *mut *mut c_char, body: &mut dyn FnMut() -> Result<(), FfiError>) -> i32 {
    if !out_error.is_null() {
        // SAFETY: the caller guarantees a non-null out_error is writable for
        // one string pointer.
        unsafe { out_error.write(std::ptr::null_mut()) };
    }
    let error = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(Ok(())) => return STATUS_OK,
        Ok(Err(error)) => error,
        Err(_) => FfiError::internal("The library caught a panic inside an operation."),
    };
    if !out_error.is_null() {
        let text = error::into_c_string(&error.json()).into_raw();
        // SAFETY: as above; the caller releases the string with
        // latchet_string_free.
        unsafe { out_error.write(text) };
    }
    error.status()
}

/// Runs one export body, turning a panic into an error instead of an unwind
/// across the C ABI, and hands the error object to the caller.
///
/// `out_error` is cleared first, so a caller can test it after any call
/// without having initialised it.
fn call(out_error: *mut *mut c_char, body: impl FnOnce() -> Result<(), FfiError>) -> i32 {
    let mut slot = Some(body);
    call_dyn(out_error, &mut || {
        slot.take()
            .expect("call_dyn invokes the closure exactly once")()
    })
}

#[inline(never)]
fn release_dyn(body: &mut dyn FnMut()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).is_err() {
        // A void C release function cannot return an error or unwind across
        // the ABI; write a diagnostic so a defect inside a free function is
        // never silent.
        eprintln!("latchet-ffi: caught a panic inside a release function");
    }
}

/// Runs a release function, which has no way to report a failure, without
/// letting a panic unwind into the caller.
fn release(body: impl FnOnce()) {
    let mut slot = Some(body);
    release_dyn(&mut || {
        if let Some(run) = slot.take() {
            run();
        }
    });
}

fn node_of(handle: LatchetNode) -> Result<Arc<Node>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_node());
    }
    registry().node(handle.raw()).ok_or_else(unknown_node)
}

fn unknown_node() -> FfiError {
    FfiError::argument(
        "The node handle is not valid.",
        "Use the handle latchet_up returned, and release it only once with latchet_node_free.",
    )
}

fn listener_of(handle: LatchetListener) -> Result<Arc<ListenerState>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_listener());
    }
    registry()
        .listener(handle.raw())
        .ok_or_else(unknown_listener)
}

fn unknown_listener() -> FfiError {
    FfiError::argument(
        "The listener handle is not valid.",
        "Use the handle latchet_listen returned, and release it only once with latchet_listener_free.",
    )
}

fn udp_listener_of(handle: LatchetUdpListener) -> Result<Arc<UdpListener>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_udp_listener());
    }
    registry()
        .udp_listener(handle.raw())
        .ok_or_else(unknown_udp_listener)
}

fn unknown_udp_listener() -> FfiError {
    FfiError::argument(
        "The UDP listener handle is not valid.",
        "Use the handle latchet_bind_udp returned, and release it only once with latchet_udp_listener_free.",
    )
}

fn event_stream_of(handle: LatchetEventStream) -> Result<Arc<EventStreamState>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_event_stream());
    }
    registry()
        .event_stream(handle.raw())
        .ok_or_else(unknown_event_stream)
}

fn unknown_event_stream() -> FfiError {
    FfiError::argument(
        "The event stream handle is not valid.",
        "Use the handle latchet_events_subscribe returned, and release it only once with latchet_events_free.",
    )
}

fn udp_socket_of(handle: LatchetUdpSocket) -> Result<Arc<UdpSocket>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_udp_socket());
    }
    registry()
        .udp_socket(handle.raw())
        .ok_or_else(unknown_udp_socket)
}

fn unknown_udp_socket() -> FfiError {
    FfiError::argument(
        "The UDP association handle is not valid.",
        "Use the handle latchet_dial_udp returned, and release it only once with latchet_udp_socket_free.",
    )
}

/// Reads the peer key of a send target.
///
/// # Safety
///
/// `pointer` must be null or NUL terminated UTF-8.
fn peer_id_in(pointer: *const c_char, what: &str) -> Result<latchet::NodeId, FfiError> {
    // SAFETY: the pointer contract is documented above.
    let text = unsafe { string_in(pointer, what)? };
    latchet::NodeId::from_hex(text.trim()).map_err(|_| {
        FfiError::argument(
            format!("{what} is not a node id."),
            "Pass the 64 character hexadecimal key of the peer, as a receive reported it.",
        )
    })
}

fn stream_of(stream: LatchetStream) -> Result<Arc<StreamState>, FfiError> {
    registry().stream(stream.raw()).ok_or_else(|| {
        FfiError::argument(
            "The stream handle is not valid.",
            "Use the handle latchet_dial or latchet_accept returned, and release it only once with latchet_stream_free.",
        )
    })
}

/// The caller's end of one bridged stream: the handle and the descriptor.
struct Bridged {
    handle: u64,
    descriptor: i32,
}

/// Puts a stream behind a fresh local socket pair and starts the copy.
///
/// Everything that can fail happens before the socket pair exists, and the
/// caller has already checked its out parameters, so a descriptor that was
/// created is always handed over: none is left open with nobody owning it.
/// `wanted` says whether the caller asked for a stream handle; without one
/// nothing is registered and there is nothing to release.
fn spawn_bridge<S>(
    mut stream: S,
    ack: Option<latchet::SendAck>,
    wanted: bool,
) -> Result<Bridged, FfiError>
where
    S: latchet_core::cut::Carried + 'static,
{
    let runtime = runtime()?;
    // This runs on the caller's thread, not on a runtime worker, and wrapping a
    // descriptor in a Tokio stream needs the runtime context. The guard is
    // dropped before the caller gets control back.
    let _entered = runtime.enter();
    let (descriptor, local) = sys::pair().map_err(|error| match error.kind() {
        std::io::ErrorKind::Unsupported => FfiError::unsupported(
            "Descriptor based streams are not available on this platform.",
            "Use a platform that supports Unix socket pairs for the data plane.",
        ),
        _ => FfiError::internal(format!(
            "A local socket pair could not be created: {error}."
        )),
    })?;
    let state = wanted.then(|| {
        Arc::new(StreamState {
            ack: ack.clone(),
            ending: local.ending(),
            ..Default::default()
        })
    });
    let handle = state
        .as_ref()
        .map_or(0, |s| registry().insert(Entry::Stream(s.clone())));
    runtime.spawn(async move {
        // Record failure before dropping the stream can finish a short send.
        let sent = async {
            if let Some(ack) = ack {
                // This runs once the caller is gone. A peer that reads nothing
                // would otherwise keep the stream for good.
                let _ = tokio::time::timeout(latchet_core::cut::DRAIN_TIME, ack.wait()).await;
            }
        };
        if bridge::run(&mut stream, local, sent).await.is_err() {
            if let Some(state) = state {
                state.copy_failed.store(true, Ordering::Release);
            }
        }
    });
    Ok(Bridged { handle, descriptor })
}

/// Bridges an SDK stream, keeping its acknowledgement handle for the wait.
fn bridge_stream(stream: latchet::TcpStream, wanted: bool) -> Result<Bridged, FfiError> {
    let ack = stream.send_ack();
    spawn_bridge(stream.reset_unless_finished(), Some(ack), wanted)
}

/// Writes the two results of a bridged stream.
///
/// # Safety
///
/// `out_fd` must be writable for one integer and `out_stream` null or writable
/// for one handle; both were checked by the caller before the stream existed.
unsafe fn write_bridged(
    bridged: Bridged,
    out_stream: *mut LatchetStream,
    out_fd: *mut i32,
) -> Result<(), FfiError> {
    if !out_stream.is_null() {
        // SAFETY: the pointer contract is documented above.
        unsafe { out_stream.write(LatchetStream(bridged.handle)) };
    }
    // SAFETY: as above.
    unsafe { write_out(out_fd, bridged.descriptor, "out_fd") }
}

/// Reads and validates the destination target and port for a direct dial.
///
/// # Safety
///
/// `target` must be null or point to a readable, NUL terminated UTF-8 byte
/// sequence of at most [`convert::MAX_C_STRING`] bytes.
unsafe fn validate_dial_args(target: *const c_char, port: u16) -> Result<String, FfiError> {
    // SAFETY: the pointer contract is documented above.
    let target = unsafe { string_in(target, "target")? };
    if target.trim().is_empty() {
        return Err(FfiError::argument(
            "target must not be empty.",
            "Pass a member name, a suffixed name or a node id.",
        ));
    }
    if port == 0 {
        return Err(FfiError::argument(
            "Port 0 is not a valid destination port.",
            "Pass a port between 1 and 65535.",
        ));
    }
    Ok(target)
}

/// Reads and validates the router, external target and port for a routed dial.
///
/// # Safety
///
/// `router` and `target` must each be null or point to a readable, NUL
/// terminated UTF-8 byte sequence of at most [`convert::MAX_C_STRING`] bytes.
unsafe fn validate_routed_dial_args(
    router: *const c_char,
    target: *const c_char,
    port: u16,
) -> Result<(String, String), FfiError> {
    // SAFETY: the pointer contract is documented above.
    let router = unsafe { string_in(router, "router")? };
    // SAFETY: as above.
    let target = unsafe { string_in(target, "target")? };
    if router.trim().is_empty() {
        return Err(FfiError::argument(
            "router must not be empty.",
            "Pass the name of the member that routes the connection.",
        ));
    }
    if target.trim().is_empty() {
        return Err(FfiError::argument(
            "target must not be empty.",
            "Pass an address or a host name outside the network.",
        ));
    }
    if port == 0 {
        return Err(FfiError::argument(
            "Port 0 is not a valid destination port.",
            "Pass a port between 1 and 65535.",
        ));
    }
    Ok((router, target))
}

/// Takes accepted connections off the network and hands them to the caller.
async fn accept_loop(mut listener: TcpListener, sender: mpsc::Sender<Incoming>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let peer_json = json::peer_text(&peer);
                if sender.send(Incoming { stream, peer_json }).await.is_err() {
                    return;
                }
            }
            // The listener was closed by the node going away; the sender is
            // dropped with this task and the caller sees the end of the queue.
            Err(_) => return,
        }
    }
}

// --- exported functions ----------------------------------------------------

/// Returns the library version as a static NUL terminated string.
///
/// The string is owned by the library; do not free it.
#[no_mangle]
pub extern "C" fn latchet_version() -> *const c_char {
    latchet_proto::naming::FFI_VERSION_CSTR.as_ptr() as *const c_char
}

/// Returns the short git commit identifier of this build as a static NUL
/// terminated string.
///
/// The string is owned by the library; do not free it.
#[no_mangle]
pub extern "C" fn latchet_commit() -> *const c_char {
    latchet_proto::naming::BUILD_COMMIT_CSTR.as_ptr() as *const c_char
}

/// Returns the version of this ABI, [`LATCHET_ABI_VERSION`] of the library
/// that is actually loaded.
///
/// A program compares it with the `LATCHET_ABI_VERSION` it was compiled with
/// before making any other call: a different number means the two do not
/// agree on what the functions take.
#[no_mangle]
pub extern "C" fn latchet_abi_version() -> u32 {
    LATCHET_ABI_VERSION
}

/// Releases a string this library returned.
///
/// Passing null does nothing. Every string the ABI returns must be released
/// exactly once with this function.
///
/// # Safety
///
/// `text` must be null or a pointer returned by this library that has not been
/// released yet.
#[no_mangle]
pub unsafe extern "C" fn latchet_string_free(text: *mut c_char) {
    release(|| {
        // SAFETY: the pointer contract is documented above and enforced by the
        // caller; free_string accepts null.
        unsafe { free_string(text) };
    });
}

/// Starts a node and blocks until it has joined the network.
///
/// `options` says how: see `latchet_options`. A node needs to be told where
/// its key lives, so either `state_dir` or the ephemeral flag must be set, and
/// not both.
///
/// On success the node handle is written to `out_node` and the call returns
/// `LATCHET_OK`.
///
/// # Safety
///
/// `options` must point to a structure whose `size` member is set, its string
/// members must be null or NUL terminated UTF-8, and `out_node` must be
/// writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_up(
    options: *const LatchetOptions,
    out_node: *mut LatchetNode,
    out_error: *mut *mut c_char,
) -> i32 {
    #[cfg(feature = "track-alloc")]
    track_alloc::init_from_env();
    call(out_error, || {
        // Checked before anything starts: a node that joined and could then
        // not be handed over would keep running with nobody owning it.
        require_out(out_node, "out_node")?;
        // SAFETY: the pointer contract is documented above.
        let options = unsafe { options_in(options)? };
        let join = unsafe { optional_string_in(options.join_token, "join_token")? };
        let directory = unsafe { optional_string_in(options.state_dir, "state_dir")? };
        let requested_name = unsafe { optional_string_in(options.name, "name")? };
        let flags = options.flags;
        if flags & !(FLAG_EPHEMERAL | FLAG_GATEWAY) != 0 {
            return Err(FfiError::argument(
                format!("Unknown node flags 0x{flags:x}."),
                "Pass only the documented LATCHET_FLAG_* values.",
            ));
        }
        if options.shutdown_timeout_ms < 0 {
            return Err(FfiError::argument(
                "shutdown_timeout_ms must not be negative.",
                "Pass the milliseconds to wait for in-flight data, or 0 for the default.",
            ));
        }
        let ephemeral = flags & FLAG_EPHEMERAL != 0;
        let directory = directory.filter(|directory| !directory.is_empty());
        let mut builder = Node::builder();
        builder = match (ephemeral, directory) {
            (true, Some(_)) => {
                return Err(FfiError::argument(
                    "A node is either ephemeral or keeps a state directory, not both.",
                    "Pass a state directory, or set the ephemeral flag, but not both.",
                ));
            }
            (false, None) => {
                return Err(FfiError::argument(
                    "The node has no state directory and was not made ephemeral.",
                    "Pass a state directory, or choose ephemeral explicitly.",
                ));
            }
            (true, None) => builder.ephemeral(),
            (false, Some(directory)) => builder.state_dir(directory),
        };
        builder = match join.as_deref().map(str::trim) {
            Some(token) if !token.is_empty() => builder.join_token(token),
            _ => builder.join_from_env(),
        };
        if let Some(requested) = requested_name.filter(|name| !name.is_empty()) {
            builder = builder.name(&requested);
        }
        if flags & FLAG_GATEWAY != 0 {
            builder = builder.gateway(true);
        }
        if options.shutdown_timeout_ms > 0 {
            builder =
                builder.shutdown_timeout(Duration::from_millis(options.shutdown_timeout_ms as u64));
        }

        let node = block_on(
            options.timeout_ms,
            UP_TIMEOUT_MS,
            "Joining the network",
            builder.build(),
        )?;
        let identifier = registry().insert(Entry::Node(Arc::new(node)));
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_node, LatchetNode(identifier), "out_node")? };
        Ok(())
    })
}

fn finish_event_streams_for(node_handle: u64) {
    let streams = registry().event_streams_for(node_handle);
    for stream in streams {
        stream.finish();
    }
}

fn close_node_handle(node: LatchetNode) -> Result<(), FfiError> {
    let raw = node.raw();
    let taken = registry().take_node(raw);
    if let Some(node) = taken {
        let result = wait_for_shutdown(node.shutdown());
        finish_event_streams_for(raw);
        result?;
    }
    Ok(())
}

fn wait_for_shutdown(
    shutdown: impl Future<Output = Result<(), latchet::Error>>,
) -> Result<(), FfiError> {
    block_on(
        SHUTDOWN_TIMEOUT_MS as i32,
        SHUTDOWN_TIMEOUT_MS,
        "Shutting the node down",
        shutdown,
    )
}

/// Stops a node, releases its handle, and reports any internal failure instead
/// of swallowing it.
///
/// The call waits up to ten seconds for the node's shutdown. Releasing a
/// handle that is not a live node succeeds and does nothing.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_up` or zero. `out_error`
/// may be null or point to a writable `char *`.
#[no_mangle]
pub unsafe extern "C" fn latchet_node_close(node: LatchetNode, out_error: *mut *mut c_char) -> i32 {
    call(out_error, || close_node_handle(node))
}

/// Stops a node and releases its handle.
///
/// The call waits up to ten seconds for the node's shutdown. The shutdown
/// belongs to the node: if it takes longer, it still runs to its end after
/// this call returned. Releasing a handle that is not a live node does
/// nothing, so the call is safe to repeat. Prefer `latchet_node_close` when
/// the caller can handle an error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_up` or zero; nothing else is
/// dereferenced.
#[no_mangle]
pub unsafe extern "C" fn latchet_node_free(node: LatchetNode) {
    release(|| {
        let _ = close_node_handle(node);
    });
}

/// Publishes a TCP port to the network and starts accepting connections.
///
/// Accepted connections are queued for `latchet_accept`; releasing the listener
/// stops publishing the port and fails a pending accept.
///
/// # Safety
///
/// `out_listener` must be writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_listen(
    node: LatchetNode,
    port: u16,
    timeout_ms: i32,
    out_listener: *mut LatchetListener,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_listener, "out_listener")?;
        let node = node_of(node)?;
        if port == 0 {
            return Err(FfiError::argument(
                "Port 0 is not a valid published port.",
                "Pass a port between 1 and 65535.",
            ));
        }
        let listener = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Publishing the port",
            node.listen(port),
        )?;
        let (sender, receiver) = mpsc::channel(ACCEPT_QUEUE);
        let task = runtime()?.spawn(accept_loop(listener, sender));
        let state = Arc::new(ListenerState {
            incoming: tokio::sync::Mutex::new(receiver),
            task: std::sync::Mutex::new(task),
        });
        let identifier = registry().insert(Entry::Listener(state));
        // SAFETY: the out parameter is checked against null by write_out.
        unsafe { write_out(out_listener, LatchetListener(identifier), "out_listener")? };
        Ok(())
    })
}

fn close_listener_handle(listener: LatchetListener) {
    if let Some(state) = registry().take_listener(listener.raw()) {
        state
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .abort();
    }
}

/// Stops publishing a port and releases the listener handle, reporting any
/// internal failure through `out_error`.
///
/// A connection already handed out stays open until its descriptor is closed.
/// Closing an invalid or already-closed handle succeeds without error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_listen` or zero, and
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_listener_close(
    listener: LatchetListener,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_listener_handle(listener);
        Ok(())
    })
}

/// Stops publishing a port and releases the listener handle.
///
/// A connection already handed out stays open until its descriptor is closed.
/// Releasing an invalid handle does nothing. Prefer `latchet_listener_close`
/// when the caller can handle an error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_listen` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_listener_free(listener: LatchetListener) {
    release(|| close_listener_handle(listener));
}

/// Waits for the next connection on a published port and hands it to the
/// caller as a file descriptor.
///
/// On success `out_fd` holds a close-on-exec descriptor and `out_peer_json`
/// holds the peer identity as `{"key","name","tags","ip6","shared"}`. The caller owns
/// the descriptor: reading, writing, setting deadlines, half-closing and
/// closing it are ordinary socket operations, and closing it ends the network
/// stream. `out_stream` receives the stream handle for
/// `latchet_stream_wait_closed`; pass null when the handle is not needed, and
/// release a handle that was returned with `latchet_stream_free`. Exactly one
/// accept may wait on one listener at a time.
///
/// # Safety
///
/// `out_fd` and `out_peer_json` must be writable for one value each and
/// `out_stream` null or writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_accept(
    listener: LatchetListener,
    timeout_ms: i32,
    out_stream: *mut LatchetStream,
    out_fd: *mut i32,
    out_peer_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        // Checked before a connection is taken off the queue: a connection
        // that could not be handed over would be lost, descriptor included.
        require_out(out_fd, "out_fd")?;
        require_out(out_peer_json, "out_peer_json")?;
        let listener = listener_of(listener)?;
        let mut incoming_slot = None;
        {
            let mut work = std::pin::pin!(async {
                let mut receiver = listener.incoming.lock().await;
                let Some(item) = receiver.recv().await else {
                    return Err(FfiError::protocol(
                        latchet::Error::new(
                            latchet::ErrorCode::NotRunning,
                            "The listener is no longer accepting connections.",
                        )
                        .with_hint("Create a new listener on a running node."),
                    ));
                };
                incoming_slot = Some(item);
                Ok(())
            });
            block_on_pinned(
                timeout_ms,
                DEFAULT_TIMEOUT_MS,
                "Waiting for a connection",
                work.as_mut(),
            )?;
        }
        let incoming = incoming_slot.ok_or_else(|| {
            FfiError::internal("Accept completed without delivering a connection.")
        })?;
        let bridged = bridge_stream(incoming.stream, !out_stream.is_null())?;
        // SAFETY: the out parameters were checked against null above.
        unsafe { write_bridged(bridged, out_stream, out_fd)? };
        unsafe { write_string_out(out_peer_json, &incoming.peer_json, "out_peer_json")? };
        Ok(())
    })
}

/// Opens a TCP connection to a port another node published.
///
/// The target may be a member name, a suffixed name or a node id. On success
/// `out_fd` holds a close-on-exec descriptor connected to
/// the network stream; closing it closes the stream. `out_stream` receives the
/// stream handle for `latchet_stream_wait_closed`; pass null when the handle is
/// not needed, and release a handle that was returned with
/// `latchet_stream_free`. The dial blocks until the connection is established
/// or the deadline expires.
///
/// # Safety
///
/// `target` must be NUL terminated UTF-8, `out_fd` writable for one integer
/// and `out_stream` null or writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_dial(
    node: LatchetNode,
    target: *const c_char,
    port: u16,
    timeout_ms: i32,
    out_stream: *mut LatchetStream,
    out_fd: *mut i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_fd, "out_fd")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let target = unsafe { validate_dial_args(target, port)? };
        let stream = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Dialling the member",
            node.dial(Target::from(target.as_str()), port),
        )?;
        let bridged = bridge_stream(stream, !out_stream.is_null())?;
        // SAFETY: the out parameters were checked against null above.
        unsafe { write_bridged(bridged, out_stream, out_fd)? };
        Ok(())
    })
}

/// Opens a TCP connection to a target outside the network through a router
/// member.
///
/// `router` names the member that routes, `target` is an address or a host name
/// outside the network and `port` is the destination port. The route has to be
/// in this node's route list and the router has to serve it; either failure is
/// reported before any stream is opened, and the returned error carries the
/// protocol code. On success `out_fd` holds a descriptor connected to the
/// stream and `out_stream` its handle, exactly like `latchet_dial`.
///
/// # Safety
///
/// `router` and `target` must be NUL terminated UTF-8, `out_fd` writable for
/// one integer and `out_stream` null or writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_dial_via(
    node: LatchetNode,
    router: *const c_char,
    target: *const c_char,
    port: u16,
    timeout_ms: i32,
    out_stream: *mut LatchetStream,
    out_fd: *mut i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_fd, "out_fd")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let (router, target) = unsafe { validate_routed_dial_args(router, target, port)? };
        let stream = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Dialling through the router",
            node.dial_via(Target::from(router.as_str()), &target, port),
        )?;
        let bridged = bridge_stream(stream, !out_stream.is_null())?;
        // SAFETY: the out parameters were checked against null above.
        unsafe { write_bridged(bridged, out_stream, out_fd)? };
        Ok(())
    })
}

/// Publishes an overlay port and forwards every connection to a local service.
///
/// `local_addr` is a literal `IP:PORT` on this host, for example
/// `127.0.0.1:8000`. Releasing the returned service stops publishing the port;
/// connections already open stay open until either side closes them.
///
/// # Safety
///
/// `local_addr` must be NUL terminated UTF-8 and `out_service` writable for
/// one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_expose(
    node: LatchetNode,
    overlay_port: u16,
    local_addr: *const c_char,
    timeout_ms: i32,
    out_service: *mut LatchetService,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_service, "out_service")?;
        let node = node_of(node)?;
        if overlay_port == 0 {
            return Err(FfiError::argument(
                "Port 0 is not a valid published port.",
                "Pass a port between 1 and 65535.",
            ));
        }
        // SAFETY: the pointer contract is documented above.
        let local = unsafe { string_in(local_addr, "local_addr")? };
        let handle = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Exposing the local service",
            node.expose(overlay_port, local),
        )?;
        let identifier = registry().insert(Entry::Service(ServiceState::Expose(handle)));
        // SAFETY: the out parameter is checked against null by write_out.
        unsafe { write_out(out_service, LatchetService(identifier), "out_service")? };
        Ok(())
    })
}

/// Listens on the loopback interface and forwards every connection to a member.
///
/// The listener binds `127.0.0.1:<local_port>`; pass 0 to let the operating
/// system choose a port and read it back from `out_local_port` (which may be
/// null when the caller does not need it). The listen address is loopback only:
/// the forward is for local tools, not for the host's network.
///
/// # Safety
///
/// `target` must be NUL terminated UTF-8, `out_service` writable for one
/// handle and `out_local_port` null or writable for one port.
#[no_mangle]
pub unsafe extern "C" fn latchet_forward(
    node: LatchetNode,
    local_port: u16,
    target: *const c_char,
    target_port: u16,
    timeout_ms: i32,
    out_service: *mut LatchetService,
    out_local_port: *mut u16,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_service, "out_service")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let target = unsafe { string_in(target, "target")? };
        if target.trim().is_empty() {
            return Err(FfiError::argument(
                "target must not be empty.",
                "Pass a member name, a suffixed name or a node id.",
            ));
        }
        if target_port == 0 {
            return Err(FfiError::argument(
                "Port 0 is not a valid destination port.",
                "Pass a port between 1 and 65535.",
            ));
        }
        let listen = format!("127.0.0.1:{local_port}");
        let handle = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Starting the forward",
            node.forward(listen, Target::from(target.as_str()), target_port),
        )?;
        let bound = handle.local_addr().port();
        let identifier = registry().insert(Entry::Service(ServiceState::Forward(handle)));
        // SAFETY: the out parameters are checked against null by the helpers.
        unsafe { write_out(out_service, LatchetService(identifier), "out_service")? };
        if !out_local_port.is_null() {
            unsafe { write_out(out_local_port, bound, "out_local_port")? };
        }
        Ok(())
    })
}

/// Starts the loopback proxy and returns its HTTP and SOCKS5 URLs.
///
/// Both strings are owned by the caller and must be released with
/// `latchet_string_free`. The URLs carry a random token, so another local
/// process cannot use the proxy by accident. Releasing the service stops the
/// proxy.
///
/// # Safety
///
/// The three out parameters must be writable for one value each.
#[no_mangle]
pub unsafe extern "C" fn latchet_proxy(
    node: LatchetNode,
    timeout_ms: i32,
    out_service: *mut LatchetService,
    out_url: *mut *mut c_char,
    out_socks5_url: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_service, "out_service")?;
        require_out(out_url, "out_url")?;
        require_out(out_socks5_url, "out_socks5_url")?;
        let node = node_of(node)?;
        let proxy = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Starting the proxy",
            node.proxy(),
        )?;
        let http = proxy.to_string();
        let socks5 = proxy.socks5_url().to_owned();
        let identifier = registry().insert(Entry::Service(ServiceState::Proxy(proxy)));
        // SAFETY: the out parameters are checked against null by the helpers.
        unsafe { write_out(out_service, LatchetService(identifier), "out_service")? };
        unsafe { write_string_out(out_url, &http, "out_url")? };
        unsafe { write_string_out(out_socks5_url, &socks5, "out_socks5_url")? };
        Ok(())
    })
}

fn close_service_handle(service: LatchetService) {
    // The entry leaves the table before it is dropped, so the registry lock is
    // not held while the service stops. Dropping the SDK handle is what stops
    // the service.
    let taken = registry().take_service(service.raw());
    drop(taken);
}

/// Releases a local service handle, reporting any internal failure through
/// `out_error`.
///
/// Exposing and forwarding stop taking new connections; the proxy stops
/// listening. Closing an invalid or already-closed handle succeeds without
/// error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_expose`, `latchet_forward` or
/// `latchet_proxy`, or zero, and `out_error` must be null or writable for one
/// string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_service_close(
    service: LatchetService,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_service_handle(service);
        Ok(())
    })
}

/// Releases a local service handle.
///
/// Exposing and forwarding stop taking new connections; the proxy stops
/// listening. Releasing an invalid handle does nothing.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_expose`, `latchet_forward` or
/// `latchet_proxy`, or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_service_free(service: LatchetService) {
    release(|| close_service_handle(service));
}

/// Publishes a UDP port to the network.
///
/// The port stays published until the handle is released with
/// latchet_udp_listener_free. A datagram only arrives when the sender is allowed
/// by the policy of this node, exactly as for a published TCP port.
///
/// # Safety
///
/// `out_listener` must be writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_bind_udp(
    node: LatchetNode,
    port: u16,
    timeout_ms: i32,
    out_listener: *mut LatchetUdpListener,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_listener, "out_listener")?;
        let node = node_of(node)?;
        if port == 0 {
            return Err(FfiError::argument(
                "Port 0 is not a valid published port.",
                "Pass a port between 1 and 65535.",
            ));
        }
        let listener = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Publishing the UDP port",
            node.bind_udp(port),
        )?;
        let identifier = registry().insert(Entry::UdpListener(Arc::new(listener)));
        // SAFETY: the out parameter is checked against null by write_out.
        unsafe { write_out(out_listener, LatchetUdpListener(identifier), "out_listener")? };
        Ok(())
    })
}

fn close_udp_listener_handle(listener: LatchetUdpListener) {
    let taken = registry().take_udp_listener(listener.raw());
    if let Some(listener) = taken {
        // The close is what wakes a pending receive; the port is unpublished
        // when the last reference to the listener goes.
        listener.close();
    }
}

/// Stops publishing a UDP port and releases its handle, reporting any internal
/// failure through `out_error`.
///
/// A receive that is already waiting wakes up and reports the `cancelled`
/// error. Closing an invalid or already-closed handle succeeds without error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_bind_udp` or zero, and
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_listener_close(
    listener: LatchetUdpListener,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_udp_listener_handle(listener);
        Ok(())
    })
}

/// Stops publishing a UDP port and releases its handle.
///
/// A receive that is already waiting wakes up and reports the `cancelled`
/// error. Releasing an invalid handle does nothing.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_bind_udp` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_listener_free(listener: LatchetUdpListener) {
    release(|| close_udp_listener_handle(listener));
}

/// Waits for the next datagram on a published UDP port.
///
/// On success `buffer` receives the payload, `out_len` its length and
/// `out_peer_json` the sender as `{"key","name","tags","ip6","shared"}`, exactly the
/// object `latchet_accept` returns. A `timeout_ms` of zero waits up to the
/// default deadline of 30 seconds and reports `timeout` when nothing arrived;
/// call again to keep waiting.
///
/// `buffer` must hold at least `LATCHET_UDP_MAX_PAYLOAD` bytes; a smaller
/// buffer is reported as an argument error instead of truncating the datagram.
///
/// # Safety
///
/// `buffer` must be writable for `capacity` bytes, `out_len` writable for one
/// integer and `out_peer_json` writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_recv_from(
    listener: LatchetUdpListener,
    buffer: *mut u8,
    capacity: usize,
    timeout_ms: i32,
    out_len: *mut usize,
    out_peer_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_len, "out_len")?;
        require_out(out_peer_json, "out_peer_json")?;
        let listener = udp_listener_of(listener)?;
        let datagram = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Waiting for a datagram",
            async move { listener.recv_from().await },
        )?;
        // SAFETY: the buffer contract is documented above.
        let written = unsafe { datagram_out(buffer, capacity, &datagram.data, "buffer")? };
        // SAFETY: the out parameters are checked against null by the helpers.
        unsafe { write_out(out_len, written, "out_len")? };
        let peer = json::peer_text(&datagram.peer);
        unsafe { write_string_out(out_peer_json, &peer, "out_peer_json")? };
        Ok(())
    })
}

/// Sends one datagram back to a peer that has an association with this port.
///
/// `peer` is a node id in hexadecimal, as a receive reported it in `key`. A
/// peer that has not sent to this port has no association yet and is reported
/// as `not_found`. A payload over `LATCHET_UDP_MAX_PAYLOAD` bytes is refused
/// with `frame_too_large`; datagrams are unreliable, so a payload that is lost
/// on the way is not reported.
///
/// # Safety
///
/// `peer` must be NUL terminated UTF-8 and `data` must be readable for `len`
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_send_to(
    listener: LatchetUdpListener,
    peer: *const c_char,
    data: *const u8,
    len: usize,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        // SAFETY: the pointer contracts are documented above.
        let payload = unsafe { datagram_in(data, len, "data")? };
        let peer = peer_id_in(peer, "peer")?;
        let listener = udp_listener_of(listener)?;
        listener
            .send_to(peer, &payload)
            .map_err(FfiError::protocol)?;
        Ok(())
    })
}

/// Opens a UDP association to a port another node published.
///
/// The target may be a member name, a suffixed name or a node id. A port the
/// destination does not publish is reported with the
/// `port_not_published` code, the same code the other SDKs use. Datagrams are
/// unreliable: a payload that is lost on the way is not reported as an error.
///
/// # Safety
///
/// `target` must be NUL terminated UTF-8 and `out_socket` writable for one
/// handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_dial_udp(
    node: LatchetNode,
    target: *const c_char,
    port: u16,
    timeout_ms: i32,
    out_socket: *mut LatchetUdpSocket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_socket, "out_socket")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let target = unsafe { validate_dial_args(target, port)? };
        let socket = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Opening the UDP association",
            node.dial_udp(Target::from(target.as_str()), port),
        )?;
        let identifier = registry().insert(Entry::UdpSocket(Arc::new(socket)));
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_socket, LatchetUdpSocket(identifier), "out_socket")? };
        Ok(())
    })
}

/// Opens a UDP association to an external target through a router member.
///
/// `router` names the member that routes, `target` is an address or a host name
/// outside the network and `port` is the destination port. The route has to be
/// in this node's route list and the router has to serve it; either failure is
/// reported before an association is opened. On success `out_socket` holds a
/// `latchet_udp_socket` handle usable with `latchet_udp_send`,
/// `latchet_udp_recv`, `latchet_udp_socket_close`, and
/// `latchet_udp_socket_free`.
///
/// # Safety
///
/// `router` and `target` must be NUL terminated UTF-8 and `out_socket` writable
/// for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_dial_udp_via(
    node: LatchetNode,
    router: *const c_char,
    target: *const c_char,
    port: u16,
    timeout_ms: i32,
    out_socket: *mut LatchetUdpSocket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_socket, "out_socket")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let (router, target) = unsafe { validate_routed_dial_args(router, target, port)? };
        let socket = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Opening the routed UDP association",
            node.dial_udp_via(Target::from(router.as_str()), &target, port),
        )?;
        let identifier = registry().insert(Entry::UdpSocket(Arc::new(socket)));
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_socket, LatchetUdpSocket(identifier), "out_socket")? };
        Ok(())
    })
}

fn close_udp_socket_handle(socket: LatchetUdpSocket) {
    let taken = registry().take_udp_socket(socket.raw());
    if let Some(socket) = taken {
        // Ending the association is what wakes a pending receive.
        socket.close();
    }
}

/// Releases a UDP association, reporting any internal failure through
/// `out_error`.
///
/// A receive that is already waiting wakes up and reports the end of the
/// association. Closing an invalid or already-closed handle succeeds without
/// error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_dial_udp` or zero, and
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_socket_close(
    socket: LatchetUdpSocket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_udp_socket_handle(socket);
        Ok(())
    })
}

/// Releases a UDP association.
///
/// A receive that is already waiting wakes up and reports the end of the
/// association. Releasing an invalid handle does nothing.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_dial_udp` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_socket_free(socket: LatchetUdpSocket) {
    release(|| close_udp_socket_handle(socket));
}

/// Sends one datagram over a UDP association.
///
/// A payload over `LATCHET_UDP_MAX_PAYLOAD` bytes is refused with
/// `frame_too_large`; a payload the path cannot carry is dropped without an
/// error, as UDP allows loss. Sending on a released association is reported.
///
/// # Safety
///
/// `data` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_send(
    socket: LatchetUdpSocket,
    data: *const u8,
    len: usize,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        // SAFETY: the pointer contract is documented above.
        let payload = unsafe { datagram_in(data, len, "data")? };
        let socket = udp_socket_of(socket)?;
        socket.send(&payload).map_err(FfiError::protocol)?;
        Ok(())
    })
}

/// Waits for the next datagram on a UDP association.
///
/// On success `buffer` receives the payload and `out_len` its length. When the
/// association ended, `out_len` is zero and `out_ended` (which may be null) is
/// set to one, so a caller can tell the end apart from an empty datagram. A
/// `timeout_ms` of zero waits up to the default deadline of 30 seconds.
///
/// # Safety
///
/// `buffer` must be writable for `capacity` bytes, `out_len` writable for one
/// integer and `out_ended` null or writable for one integer.
#[no_mangle]
pub unsafe extern "C" fn latchet_udp_recv(
    socket: LatchetUdpSocket,
    buffer: *mut u8,
    capacity: usize,
    timeout_ms: i32,
    out_len: *mut usize,
    out_ended: *mut i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_len, "out_len")?;
        let socket = udp_socket_of(socket)?;
        let datagram = block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Waiting for a datagram",
            async move { Ok(socket.recv().await) },
        )?;
        match datagram {
            Some(data) => {
                // SAFETY: the buffer contract is documented above.
                let written = unsafe { datagram_out(buffer, capacity, &data, "buffer")? };
                // SAFETY: the out parameters are checked against null by the helpers.
                unsafe { write_out(out_len, written, "out_len")? };
                if !out_ended.is_null() {
                    unsafe { write_out(out_ended, 0, "out_ended")? };
                }
            }
            None => {
                // SAFETY: as above; the end of the association is written to both
                // out parameters.
                unsafe { write_out(out_len, 0, "out_len")? };
                if !out_ended.is_null() {
                    unsafe { write_out(out_ended, 1, "out_ended")? };
                }
            }
        }
        Ok(())
    })
}

/// Finds out which member is behind a local address of an exposed connection.
///
/// `addr` is the peer address the local service saw, written as `IP:PORT`. It
/// may be followed by one space and the local address the service accepted the
/// connection on; with both addresses the answer is for exactly this
/// connection. The answer is only available while the connection is open.
/// Returns the same peer object as `latchet_accept`.
///
/// # Safety
///
/// `addr` must be NUL terminated UTF-8 and `out_peer_json` writable for one
/// string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_whois(
    node: LatchetNode,
    addr: *const c_char,
    out_peer_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_peer_json, "out_peer_json")?;
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let text = unsafe { string_in(addr, "addr")? };
        let parse = |text: &str| {
            text.parse::<SocketAddr>().map_err(|_| {
                FfiError::argument(
                    "addr is not an IP:PORT address.",
                    "Pass the source address the local service saw, for example 127.0.0.1:53122.",
                )
            })
        };
        let peer = match text.split_once(' ') {
            Some((source, local)) => node.whois_on(parse(source)?, parse(local)?),
            None => node.whois(parse(&text)?),
        }
        .map_err(FfiError::protocol)?;
        let text = json::peer_text(&peer);
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_peer_json, &text, "out_peer_json")? };
        Ok(())
    })
}

/// Returns a snapshot of the node as JSON.
///
/// The object carries the control connection state, the node identity, the
/// network, the map version and one entry per visible peer with its path and
/// round trip time. The `stats` object lists UDP drops since the node started.
/// The string is owned by the caller.
///
/// # Safety
///
/// `out_json` must be writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_status_json(
    node: LatchetNode,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_json, "out_json")?;
        let node = node_of(node)?;
        let text = json::status_text(&node);
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &text, "out_json")? };
        Ok(())
    })
}

/// Returns the routes this node may use as a JSON array.
///
/// Each element is an object with `name`, `via` (hex node id), `targets`,
/// `ports`, and `standby` (array of hex node ids). A node that no route admits
/// receives an empty array `[]`. The string is owned by the caller and must be
/// released with `latchet_string_free`.
///
/// # Safety
///
/// `out_json` must be writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_routes_json(
    node: LatchetNode,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_json, "out_json")?;
        let node = node_of(node)?;
        let text = json::routes_text(&node);
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &text, "out_json")? };
        Ok(())
    })
}

/// Subscribes to the node's bounded event stream.
///
/// Events are pulled with `latchet_events_next`. Release the handle with
/// `latchet_events_close` or `latchet_events_free`; doing so wakes any waiting
/// `latchet_events_next` call immediately.
///
/// # Safety
///
/// `out_stream` must be writable for one handle.
#[no_mangle]
pub unsafe extern "C" fn latchet_events_subscribe(
    node: LatchetNode,
    out_stream: *mut LatchetEventStream,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_stream, "out_stream")?;
        let node_raw = node.raw();
        let node = node_of(node)?;
        let state = Arc::new(EventStreamState::new(node_raw, node.events()));
        let identifier = registry().insert(Entry::EventStream(state));
        // SAFETY: the out parameter is checked against null by write_out.
        unsafe { write_out(out_stream, LatchetEventStream(identifier), "out_stream")? };
        Ok(())
    })
}

/// Waits for the next event on an event stream.
///
/// On success with an event, `out_event_json` receives a newly allocated
/// `kind`-tagged JSON string (release with `latchet_string_free`) and
/// `out_ended` (when non-null) is set to zero. When the stream ended or was
/// closed, `out_event_json` is set to null and `out_ended` (when non-null) is
/// set to one. When no event arrives before `timeout_ms` expires, returns
/// `LATCHET_TIMEOUT`. A `timeout_ms` of zero uses the default deadline of 30
/// seconds.
///
/// # Safety
///
/// `out_event_json` must be writable for one string pointer and `out_ended`
/// null or writable for one integer.
#[no_mangle]
pub unsafe extern "C" fn latchet_events_next(
    stream: LatchetEventStream,
    timeout_ms: i32,
    out_event_json: *mut *mut c_char,
    out_ended: *mut i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_event_json, "out_event_json")?;
        let state = event_stream_of(stream)?;
        let mut slot = None;
        {
            let mut work = std::pin::pin!(async {
                slot = state.next_json().await;
                Ok(())
            });
            block_on_pinned(
                timeout_ms,
                DEFAULT_TIMEOUT_MS,
                "Waiting for a node event",
                work.as_mut(),
            )?;
        }
        match slot {
            Some(text) => {
                // SAFETY: out_event_json was checked against null above.
                unsafe { write_string_out(out_event_json, &text, "out_event_json")? };
                if !out_ended.is_null() {
                    // SAFETY: caller guarantees non-null out_ended is writable.
                    unsafe { write_out(out_ended, 0, "out_ended")? };
                }
            }
            None => {
                // SAFETY: out_event_json was checked against null above.
                unsafe { write_out(out_event_json, std::ptr::null_mut(), "out_event_json")? };
                if !out_ended.is_null() {
                    // SAFETY: caller guarantees non-null out_ended is writable.
                    unsafe { write_out(out_ended, 1, "out_ended")? };
                }
            }
        }
        Ok(())
    })
}

fn close_event_stream_handle(stream: LatchetEventStream) {
    if let Some(state) = registry().take_event_stream(stream.raw()) {
        state.close();
    }
}

/// Closes and releases an event stream handle, reporting any internal failure
/// through `out_error`.
///
/// Any `latchet_events_next` call waiting on this handle wakes immediately and
/// reports stream end (`out_ended = 1`). Closing an invalid or already-closed
/// handle succeeds without error.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_events_subscribe` or zero,
/// and `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_events_close(
    stream: LatchetEventStream,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_event_stream_handle(stream);
        Ok(())
    })
}

/// Closes and releases an event stream handle.
///
/// Any `latchet_events_next` call waiting on this handle wakes immediately and
/// reports stream end (`out_ended = 1`). Releasing an invalid handle does
/// nothing.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_events_subscribe` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_events_free(stream: LatchetEventStream) {
    release(|| close_event_stream_handle(stream));
}

/// Tells the node whether the application is in the foreground, the background,
/// or silent mode.
///
/// `mode` is `LATCHET_POWER_FOREGROUND`, `LATCHET_POWER_BACKGROUND`, or
/// `LATCHET_POWER_SILENT`. Mobile hosts call this from their lifecycle
/// callbacks; a node that is never told keeps the desktop and server behaviour.
/// In `LATCHET_POWER_FOREGROUND` or `LATCHET_POWER_BACKGROUND` the node stops
/// probing peers it has no flow with and refreshes its relay session only as
/// often as the measured NAT mapping lifetime needs. In
/// `LATCHET_POWER_BACKGROUND` it also closes connections without a flow. In
/// `LATCHET_POWER_SILENT` it marks itself paused on the control plane, cleanly
/// disconnects control, relay and peer sessions, and stops all timers and probes.
/// Back in `LATCHET_POWER_FOREGROUND` or `LATCHET_POWER_BACKGROUND` it reconnects
/// at once. The call returns immediately.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_up` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_set_power_mode(
    node: LatchetNode,
    mode: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let mode = match mode {
            LATCHET_POWER_FOREGROUND => latchet::PowerMode::Foreground,
            LATCHET_POWER_BACKGROUND => latchet::PowerMode::Background,
            LATCHET_POWER_SILENT => latchet::PowerMode::Silent,
            _ => return Err(FfiError::argument(
                "mode is not a power mode.",
                "Pass LATCHET_POWER_FOREGROUND, LATCHET_POWER_BACKGROUND or LATCHET_POWER_SILENT.",
            )),
        };
        let node = node_of(node)?;
        node.set_power_mode(mode);
        Ok(())
    })
}

/// Tells the node that the host's network changed, for example from a mobile
/// operating system's connectivity callback.
///
/// The node connects to its relays again and probes its peers at once. Hosts
/// whose kernel reports network changes do not need this. The call returns
/// immediately.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_up` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_network_changed(
    node: LatchetNode,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        node_of(node)?.network_changed();
        Ok(())
    })
}

/// Round trips a small encrypted message to another member.
///
/// This opens the session to the peer if there is none, checking the path, the
/// peer identity and that the peer answers without requiring a published port.
/// `target` may be a member name, a suffixed name or a node id. A `timeout_ms`
/// of zero uses the default deadline of 30 seconds.
///
/// # Safety
///
/// `target` must be NUL terminated UTF-8, and `out_error` must be null or
/// writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_ping(
    node: LatchetNode,
    target: *const c_char,
    timeout_ms: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node = node_of(node)?;
        // SAFETY: the pointer contract is documented above.
        let target = unsafe { string_in(target, "target")? };
        if target.trim().is_empty() {
            return Err(FfiError::argument(
                "target must not be empty.",
                "Pass a member name, a suffixed name or a node id.",
            ));
        }
        block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Pinging the member",
            node.ping(Target::from(target.as_str())),
        )
    })
}

fn mint_child_key_inner(
    node: LatchetNode,
    tags_json: *const c_char,
    ttl_secs: u32,
    max_uses: u32,
    timeout_ms: i32,
) -> Result<latchet::ChildKey, FfiError> {
    timeout_of(timeout_ms, DEFAULT_TIMEOUT_MS)?;
    // SAFETY: the pointer contract is documented on the exported callers.
    let text = unsafe { string_in(tags_json, "tags_json")? };
    let tags: Vec<String> = serde_json::from_str(&text).map_err(|_| {
        FfiError::argument(
            "tags_json is not a JSON array of strings.",
            "Pass tags as \"[\\\"agent\\\",\\\"sandbox\\\"]\".",
        )
    })?;
    if tags.is_empty() {
        return Err(FfiError::argument(
            "tags_json must be a non-empty array of strings.",
            "Pass at least one tag the network lets this node delegate.",
        ));
    }
    if ttl_secs == 0 {
        return Err(FfiError::argument(
            "ttl_secs must be greater than zero.",
            "Pass the lifetime of the child node, in seconds.",
        ));
    }
    if max_uses == 0 {
        return Err(FfiError::argument(
            "max_uses must be greater than zero.",
            "Pass 1 unless the token should be shared.",
        ));
    }
    let node = node_of(node)?;
    block_on(
        timeout_ms,
        DEFAULT_TIMEOUT_MS,
        "minting a join key",
        async move {
            let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
            node.mint_child_key(&tags, Duration::from_secs(u64::from(ttl_secs)), max_uses)
                .await
        },
    )
}

#[derive(serde::Serialize)]
struct ChildKeyJson<'a> {
    token: &'a str,
    key_id: Option<&'a str>,
    expires_at: Option<u64>,
}

/// Mints a narrower, shorter lived join key for a child node and writes a
/// caller-owned JSON object (`{"token":...,"key_id":...,"expires_at":...}`) to
/// `out_json`.
///
/// The caller must release `out_json` with [`latchet_string_free`].
///
/// # Safety
///
/// `tags_json` must be NUL terminated UTF-8 and `out_json` writable for one
/// string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_mint_child_key(
    node: LatchetNode,
    tags_json: *const c_char,
    ttl_secs: u32,
    max_uses: u32,
    timeout_ms: i32,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_json, "out_json")?;
        let key = mint_child_key_inner(node, tags_json, ttl_secs, max_uses, timeout_ms)?;
        let payload = serde_json::to_string(&ChildKeyJson {
            token: &key.token,
            key_id: key.key_id.as_deref(),
            expires_at: key.expires_at,
        })
        .map_err(|_| FfiError::internal("could not encode minted child key"))?;
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &payload, "out_json")? };
        Ok(())
    })
}

/// Revokes an unused child join key previously minted by this node.
///
/// Revoking a key blocks further joins and immediately frees its unused
/// delegation slot; child nodes that already joined remain connected.
///
/// # Safety
///
/// `key_id` must be NUL terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn latchet_revoke_child_key(
    node: LatchetNode,
    key_id: *const c_char,
    timeout_ms: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        timeout_of(timeout_ms, DEFAULT_TIMEOUT_MS)?;
        // SAFETY: the pointer contract is documented above.
        let key_id = unsafe { string_in(key_id, "key_id")? };
        let node = node_of(node)?;
        block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "revoking a child join key",
            async move { node.revoke_child_key(&key_id).await },
        )
    })
}

/// Mints a narrower, shorter lived join key for a child node.
///
/// The call reaches the control plane, which checks the request against the
/// delegation scope a human set on this node's join key.
///
/// # Safety
///
/// `tags_json` must be NUL terminated UTF-8 and `out_token` writable for one
/// string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_mint_join_token(
    node: LatchetNode,
    tags_json: *const c_char,
    ttl_secs: u32,
    max_uses: u32,
    timeout_ms: i32,
    out_token: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(out_token, "out_token")?;
        let key = mint_child_key_inner(node, tags_json, ttl_secs, max_uses, timeout_ms)?;
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_token, &key.token, "out_token")? };
        Ok(())
    })
}

/// Waits until the peer has acknowledged everything written to a stream.
///
/// `stream` is the handle `latchet_dial`, `latchet_dial_via` or
/// `latchet_accept` returned next to the descriptor. Half-close the descriptor
/// first (`shutdown(fd, SHUT_WR)`): that queues the end of the data, and this
/// call waits for the peer's transport to confirm it received everything.
/// A failed acknowledgement returns an error even after the stream ends.
/// The handle stays valid after the descriptor is closed, until it is released.
///
/// # Safety
///
/// The handle must be a value this library returned or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_stream_wait_closed(
    stream: LatchetStream,
    timeout_ms: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = stream_of(stream)?;
        let Some(ack) = &state.ack else {
            return Ok(());
        };
        block_on(
            timeout_ms,
            WAIT_CLOSED_TIMEOUT_MS,
            "Waiting for the peer to acknowledge the stream",
            async move { ack.wait().await },
        )?;
        if state.copy_failed.load(Ordering::Acquire) {
            return Err(FfiError::protocol(
                latchet::Error::new(latchet::ErrorCode::IoError, "The local socket copy failed.")
                    .with_hint("Keep the descriptor open until the send is acknowledged."),
            ));
        }
        Ok(())
    })
}

/// Says how a stream ended, for a caller that just read end of file.
///
/// The descriptor is one end of a local socket pair, which cannot carry a reset:
/// a connection that broke off reads the same as one the peer finished. This
/// call tells them apart and never blocks. It succeeds when the peer ended the
/// stream in order, and otherwise returns an error with the code
/// `peer_unreachable`, or `policy_denied` when the permission was withdrawn.
/// `stream` is the handle `latchet_dial`, `latchet_dial_via` or
/// `latchet_accept` returned next to the descriptor.
///
/// # Safety
///
/// The handle must be a value this library returned or zero, and `out_error`
/// must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_stream_end(
    stream: LatchetStream,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = stream_of(stream)?;
        if !state.ending.broken.load(Ordering::Acquire) {
            return Ok(());
        }
        // The two codes a caller can act on. Whatever else the transport saw
        // means the same to it: the rest of the answer is not coming.
        let denied = state.ack.as_ref().and_then(latchet::SendAck::error_code)
            == Some(latchet::ErrorCode::PolicyDenied);
        let (code, message, hint) = if denied {
            (
                latchet::ErrorCode::PolicyDenied,
                "The permission for this connection was withdrawn.",
                "Ask an administrator to allow this access in the network policy.",
            )
        } else {
            (
                latchet::ErrorCode::PeerUnreachable,
                "The connection broke off before the peer finished sending.",
                "Treat what arrived as incomplete and connect again.",
            )
        };
        Err(FfiError::protocol(
            latchet::Error::new(code, message).with_hint(hint),
        ))
    })
}

fn close_stream_handle(stream: LatchetStream) {
    let taken = registry().take_stream(stream.raw());
    drop(taken);
}

/// Releases a stream handle, reporting any internal failure through
/// `out_error`.
///
/// This releases the handle only; the descriptor stays open until the caller
/// closes it. Closing an invalid or already-closed handle succeeds without
/// error.
///
/// # Safety
///
/// The handle must be a value this library returned or zero, and `out_error`
/// must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_stream_close(
    stream: LatchetStream,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        close_stream_handle(stream);
        Ok(())
    })
}

/// Releases a stream handle.
///
/// This releases the handle only. The descriptor is the caller's and stays
/// open until the caller closes it; closing the descriptor is what ends the
/// stream. Releasing an invalid handle does nothing.
///
/// # Safety
///
/// The handle must be a value this library returned or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_stream_free(stream: LatchetStream) {
    release(|| close_stream_handle(stream));
}

/// Stops a node but keeps its handle valid until it is released.
///
/// The node stops accepting new connections and streams, waits up to its
/// shutdown timeout for the peers to acknowledge the data already written,
/// logs out when it is ephemeral, and stops its background tasks. Operations
/// on a stopped node fail with the error the SDK reports.
///
/// The shutdown belongs to the node, not to this call. When `timeout_ms`
/// expires the call returns `LATCHET_TIMEOUT` and the shutdown carries on;
/// calling again waits for that same shutdown and reports success only once
/// it has finished.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_up` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_shutdown(
    node: LatchetNode,
    timeout_ms: i32,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_raw = node.raw();
        let node = node_of(node)?;
        block_on(
            timeout_ms,
            DEFAULT_TIMEOUT_MS,
            "Shutting the node down",
            node.shutdown(),
        )?;
        finish_event_streams_for(node_raw);
        Ok(())
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::fd::FromRawFd;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// The number of descriptors this process has open.
    fn open_descriptors() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .map(|entries| entries.count())
            .unwrap_or(0)
    }

    /// The bridge is created on the caller's thread, not on a runtime worker,
    /// and wrapping a descriptor in a Tokio stream needs the runtime context.
    /// This is the call the accept and dial paths make.
    #[test]
    fn a_bridge_starts_from_a_plain_thread_and_hands_over_its_descriptor() {
        let (stream_side, mut other) = tokio::io::duplex(64);
        let bridged = spawn_bridge(stream_side, None, true).expect("a bridge");
        assert!(bridged.descriptor >= 0);
        assert_ne!(bridged.handle, 0);
        // SAFETY: the descriptor was just created for this test, which owns it.
        let caller = unsafe { std::os::unix::net::UnixStream::from_raw_fd(bridged.descriptor) };
        let runtime = runtime().expect("the runtime starts");
        runtime.block_on(async {
            caller.set_nonblocking(true).expect("nonblocking");
            let mut caller = tokio::net::UnixStream::from_std(caller).expect("tokio stream");
            caller.write_all(b"ping").await.expect("write");
            let mut buffer = [0u8; 4];
            other.read_exact(&mut buffer).await.expect("read");
            assert_eq!(&buffer, b"ping");
        });
        // SAFETY: the handle was returned above and is released once.
        unsafe { latchet_stream_free(LatchetStream::from_raw(bridged.handle)) };
    }

    /// A stream handle outlives its descriptor and is never confused with
    /// another stream. The table used to be keyed by descriptor number, which
    /// the operating system reuses as soon as a descriptor is closed: a wait on
    /// the old number then addressed whichever stream got the number next.
    #[test]
    fn a_stream_handle_is_not_reused_when_the_descriptor_number_is() {
        let (first_side, _first_other) = tokio::io::duplex(64);
        let first = spawn_bridge(first_side, None, true).expect("a bridge");
        // SAFETY: the descriptor is owned by this test; closing it frees the
        // number for the next socket pair.
        drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(first.descriptor) });

        let (second_side, _second_other) = tokio::io::duplex(64);
        let second = spawn_bridge(second_side, None, true).expect("a bridge");
        assert_ne!(first.handle, second.handle);

        // SAFETY: the handles were returned above.
        unsafe {
            latchet_stream_free(LatchetStream::from_raw(second.handle));
            let mut error: *mut c_char = std::ptr::null_mut();
            // The released handle is refused...
            assert_eq!(
                latchet_stream_wait_closed(LatchetStream::from_raw(second.handle), 100, &mut error),
                crate::error::STATUS_INVALID_ARGUMENT
            );
            latchet_string_free(error);
            // ...and the first one still addresses the first stream, whose copy
            // has ended or is ending: the wait succeeds instead of reaching
            // the second stream through a reused number.
            assert_eq!(
                latchet_stream_wait_closed(
                    LatchetStream::from_raw(first.handle),
                    1000,
                    std::ptr::null_mut()
                ),
                STATUS_OK
            );
            latchet_stream_free(LatchetStream::from_raw(first.handle));
        }
        // SAFETY: the second descriptor is owned by this test.
        drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(second.descriptor) });
    }

    /// A dial whose `out_fd` is null used to connect, create the socket pair
    /// and only then fail on the null pointer, leaving the caller's end open
    /// with nobody owning it. The out parameters are now checked first, and a
    /// bridge that was created is always handed over.
    #[test]
    fn a_null_out_parameter_is_refused_before_any_descriptor_exists() {
        // Other tests of this binary open descriptors at the same time, so one
        // call cannot be judged by the count alone: many calls are made, and a
        // descriptor left behind by each would show as that many.
        const CALLS: usize = 300;
        let before = open_descriptors();
        for _ in 0..CALLS {
            let mut error: *mut c_char = std::ptr::null_mut();
            // SAFETY: the null out parameter is what is tested; the node handle
            // is not a live node and is never reached.
            let status = unsafe {
                latchet_dial(
                    LatchetNode::from_raw(0xffff_ffff_ffff_fff1),
                    c"db".as_ptr(),
                    5432,
                    100,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut error,
                )
            };
            assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
            // SAFETY: the error string was written by the call above.
            let text = unsafe { std::ffi::CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned();
            assert!(
                text.contains("out_fd"),
                "the error names the parameter: {text}"
            );
            // SAFETY: the string is released once.
            unsafe { latchet_string_free(error) };
        }
        assert!(
            open_descriptors() < before + CALLS / 2,
            "the refused calls left descriptors open"
        );

        // A stream that is not wanted as a handle registers nothing and still
        // hands its descriptor over.
        let (stream_side, _other) = tokio::io::duplex(64);
        let bridged = spawn_bridge(stream_side, None, false).expect("a bridge");
        assert_eq!(bridged.handle, 0);
        // SAFETY: the descriptor is owned by this test.
        drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(bridged.descriptor) });
    }

    /// A caller built against an older, shorter header passes fewer bytes; the
    /// fields it does not know read as zero.
    #[test]
    fn shorter_options_are_completed_with_zeroes() {
        let mut options = LatchetOptions::zeroed();
        options.flags = 0x1;
        options.timeout_ms = 1234;
        options.size = (std::mem::offset_of!(LatchetOptions, join_token)) as u32;
        // SAFETY: the structure is a live local value.
        let copy = unsafe { options_in(&options) }.expect("options");
        assert_eq!(copy.flags, 0x1);
        assert_eq!(copy.timeout_ms, 0, "a field past the caller's size is zero");
    }

    /// A caller built against a newer, longer header may pass more bytes, as
    /// long as it does not use what this library does not know.
    #[test]
    fn longer_options_are_accepted_only_when_the_extra_bytes_are_zero() {
        #[repr(C)]
        struct Newer {
            known: LatchetOptions,
            extra: u64,
        }
        let mut newer = Newer {
            known: LatchetOptions::zeroed(),
            extra: 0,
        };
        newer.known.size = std::mem::size_of::<Newer>() as u32;
        newer.known.flags = 0x2;
        // SAFETY: the pointer addresses the whole local structure, whose size
        // member says how long it is.
        let copy = unsafe { options_in((&newer as *const Newer).cast()) }.expect("options");
        assert_eq!(copy.flags, 0x2);

        newer.extra = 1;
        // SAFETY: as above.
        let refused = unsafe { options_in((&newer as *const Newer).cast()) }
            .expect_err("an unknown field that is set must be refused");
        assert_eq!(refused.status(), crate::error::STATUS_UNSUPPORTED);
    }

    /// A size that cannot be a structure is refused instead of being read.
    #[test]
    fn an_impossible_options_size_is_refused() {
        let mut options = LatchetOptions::zeroed();
        options.size = 0;
        // SAFETY: the structure is a live local value.
        assert!(unsafe { options_in(&options) }.is_err());
        options.size = (MAX_OPTIONS_SIZE + 1) as u32;
        // SAFETY: the size is rejected before any byte past the structure is
        // read.
        assert!(unsafe { options_in(&options) }.is_err());
        // Ten bytes end two bytes into the join key pointer.
        for size in [1, 10, std::mem::size_of::<LatchetOptions>() - 1] {
            options.size = size as u32;
            // SAFETY: as above.
            assert!(unsafe { options_in(&options) }.is_err(), "size {size}");
        }
        // SAFETY: a null pointer is rejected.
        assert!(unsafe { options_in(std::ptr::null()) }.is_err());
    }

    #[test]
    fn failed_shutdown_is_reported_to_the_caller() {
        let status = call(std::ptr::null_mut(), || {
            wait_for_shutdown(async {
                Err(latchet::Error::new(
                    latchet::ErrorCode::Internal,
                    "Shutdown failed.",
                ))
            })
        });
        assert_eq!(status, crate::error::STATUS_ERROR);
    }

    /// Releasing a node must not unwind into C whatever happens inside.
    #[test]
    fn a_panic_inside_a_release_does_not_unwind() {
        release(|| panic!("a defect inside a release function"));
    }

    /// A panic inside a fallible FFI operation (such as close) is never
    /// swallowed as success: it returns STATUS_ERROR with code "internal".
    #[test]
    fn a_panic_inside_call_returns_internal_error_instead_of_ok() {
        let mut error: *mut c_char = std::ptr::null_mut();
        let status = call(&mut error, || panic!("simulated panic in close"));
        assert_eq!(status, crate::error::STATUS_ERROR);
        assert!(!error.is_null(), "a caught panic must populate out_error");
        // SAFETY: error was allocated by call() above.
        let text = unsafe { std::ffi::CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains("\"code\":\"internal\""), "{text}");
        // SAFETY: released once.
        unsafe { latchet_string_free(error) };

        // SAFETY: Every close function below accepts a zero handle and a null out_error.
        unsafe {
            assert_eq!(
                latchet_listener_close(LatchetListener::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
            assert_eq!(
                latchet_service_close(LatchetService::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
            assert_eq!(
                latchet_udp_listener_close(LatchetUdpListener::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
            assert_eq!(
                latchet_udp_socket_close(LatchetUdpSocket::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
            assert_eq!(
                latchet_stream_close(LatchetStream::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
            assert_eq!(
                latchet_events_close(LatchetEventStream::from_raw(0), std::ptr::null_mut()),
                STATUS_OK
            );
        }
    }

    /// Event streams deliver queued JSON events, report timeout when idle,
    /// report lag when a slow consumer falls behind, and wake immediately when
    /// closed concurrently from another thread.
    #[test]
    fn event_stream_receive_timeout_lag_and_concurrent_close_wakeup() {
        let (tx, rx) = tokio::sync::broadcast::channel::<String>(2);
        let id = registry().insert(Entry::EventStream(Arc::new(
            EventStreamState::from_channel(rx),
        )));
        let handle = LatchetEventStream::from_raw(id);

        // 1. Timeout when idle.
        let mut json: *mut c_char = std::ptr::null_mut();
        let mut ended: i32 = -1;
        let mut error: *mut c_char = std::ptr::null_mut();
        // SAFETY: all out pointers reference live stack variables.
        let status = unsafe { latchet_events_next(handle, 40, &mut json, &mut ended, &mut error) };
        assert_eq!(status, crate::error::STATUS_TIMEOUT);
        assert!(json.is_null());
        assert!(!error.is_null());
        // SAFETY: error was allocated by latchet_events_next.
        unsafe { latchet_string_free(error) };

        // 2. Receive a single event.
        tx.send(r#"{"kind":"path","peer":"aa","path":"direct","rtt_ms":7}"#.to_owned())
            .expect("send");
        error = std::ptr::null_mut();
        // SAFETY: all out pointers reference live stack variables.
        let status = unsafe { latchet_events_next(handle, 500, &mut json, &mut ended, &mut error) };
        assert_eq!(status, STATUS_OK);
        assert_eq!(ended, 0);
        assert!(error.is_null());
        assert!(!json.is_null());
        // SAFETY: json was allocated by latchet_events_next.
        let text = unsafe { std::ffi::CStr::from_ptr(json) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: released once.
        unsafe { latchet_string_free(json) };
        assert!(text.contains(r#""kind":"path""#), "{text}");

        // 3. Overflow bounded channel (capacity 2) to trigger lag reporting.
        tx.send(r#"{"kind":"netmap","version":1}"#.to_owned())
            .expect("send 1");
        tx.send(r#"{"kind":"netmap","version":2}"#.to_owned())
            .expect("send 2");
        tx.send(r#"{"kind":"netmap","version":3}"#.to_owned())
            .expect("send 3");
        tx.send(r#"{"kind":"netmap","version":4}"#.to_owned())
            .expect("send 4");
        json = std::ptr::null_mut();
        ended = -1;
        // SAFETY: all out pointers reference live stack variables.
        let status = unsafe { latchet_events_next(handle, 500, &mut json, &mut ended, &mut error) };
        assert_eq!(status, STATUS_OK);
        assert_eq!(ended, 0);
        // SAFETY: json was allocated by latchet_events_next.
        let lagged = unsafe { std::ffi::CStr::from_ptr(json) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: released once.
        unsafe { latchet_string_free(json) };
        assert_eq!(lagged, r#"{"kind":"lagged","missed":2}"#);

        // Drain the two remaining queued events.
        for expected in [
            r#"{"kind":"netmap","version":3}"#,
            r#"{"kind":"netmap","version":4}"#,
        ] {
            json = std::ptr::null_mut();
            ended = -1;
            // SAFETY: all out pointers reference live stack variables.
            let status =
                unsafe { latchet_events_next(handle, 500, &mut json, &mut ended, &mut error) };
            assert_eq!(status, STATUS_OK);
            assert_eq!(ended, 0);
            // SAFETY: json was allocated by latchet_events_next.
            let got = unsafe { std::ffi::CStr::from_ptr(json) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: released once.
            unsafe { latchet_string_free(json) };
            assert_eq!(got, expected);
        }

        // 4. Concurrent close wakes a waiting latchet_events_next immediately.
        let waiter = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let mut out_json: *mut c_char = std::ptr::null_mut();
            let mut out_ended: i32 = 0;
            let mut out_err: *mut c_char = std::ptr::null_mut();
            // SAFETY: all out pointers reference live stack variables.
            let status = unsafe {
                latchet_events_next(handle, 10_000, &mut out_json, &mut out_ended, &mut out_err)
            };
            (
                status,
                out_json.is_null(),
                out_ended,
                out_err.is_null(),
                started.elapsed(),
            )
        });
        std::thread::sleep(Duration::from_millis(40));
        // SAFETY: handle is valid and closed once here.
        assert_eq!(
            unsafe { latchet_events_close(handle, std::ptr::null_mut()) },
            STATUS_OK
        );
        let (status, json_null, out_ended, err_null, elapsed) = waiter.join().expect("waiter");
        assert_eq!(status, STATUS_OK);
        assert!(json_null);
        assert_eq!(out_ended, 1);
        assert!(err_null);
        assert!(
            elapsed < Duration::from_secs(2),
            "close must wake waiting next immediately, took {elapsed:?}"
        );

        // 5. Closed handle is rejected on subsequent calls and safe to free again.
        // SAFETY: all out pointers reference live stack variables.
        let status = unsafe { latchet_events_next(handle, 100, &mut json, &mut ended, &mut error) };
        assert_eq!(status, crate::error::STATUS_INVALID_ARGUMENT);
        // SAFETY: error was allocated by latchet_events_next.
        unsafe { latchet_string_free(error) };
        // SAFETY: double-freeing an event stream handle is a no-op.
        unsafe { latchet_events_free(handle) };
        drop(tx);
    }

    #[test]
    fn event_and_route_json_shapes_match_schema() {
        let control = latchet::NodeEvent::Control(latchet::ConnectionState::Registered);
        assert_eq!(
            json::event_text(&control),
            r#"{"kind":"control","state":"registered"}"#
        );
        let failed = latchet::NodeEvent::Control(latchet::ConnectionState::Failed(
            latchet::Error::new(latchet::ErrorCode::Unauthorized, "bad key"),
        ));
        let failed_val: serde_json::Value =
            serde_json::from_str(&json::event_text(&failed)).expect("json");
        assert_eq!(failed_val["kind"], "control");
        assert_eq!(failed_val["state"], "failed");
        assert_eq!(failed_val["code"], "unauthorized");
        assert_eq!(failed_val["message"], "bad key");

        let rejected = latchet::NodeEvent::NetmapRejected(
            latchet::Error::new(latchet::ErrorCode::InvalidArgument, "bad map")
                .with_hint("retry later"),
        );
        let rejected_val: serde_json::Value =
            serde_json::from_str(&json::event_text(&rejected)).expect("json");
        assert_eq!(rejected_val["kind"], "netmap_rejected");
        assert_eq!(rejected_val["code"], "invalid_argument");
        assert_eq!(rejected_val["message"], "bad map");
        assert_eq!(rejected_val["hint"], "retry later");

        assert_eq!(json::routes_list_text(&[]), "[]");
    }

    #[test]
    fn validate_dial_args_checks_target_and_port() {
        let valid = std::ffi::CString::new("db").expect("cstr");
        // SAFETY: valid is a NUL terminated C string.
        assert_eq!(
            unsafe { validate_dial_args(valid.as_ptr(), 5432) }.expect("valid dial args"),
            "db"
        );

        // SAFETY: null pointer is explicitly handled by string_in.
        let err = unsafe { validate_dial_args(std::ptr::null(), 5432) }.expect_err("null target");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().code, latchet::ErrorCode::InvalidArgument);
        assert_eq!(err.object().message, "target must not be null.");

        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        // SAFETY: bad_utf8 is NUL terminated.
        let err = unsafe { validate_dial_args(bad_utf8.as_ptr().cast(), 5432) }
            .expect_err("invalid utf8");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().message, "target is not valid UTF-8.");
        assert_eq!(err.object().hint, "Pass text encoded as UTF-8.");

        for blank in ["", "   \t\n"] {
            let blank = std::ffi::CString::new(blank).expect("cstr");
            // SAFETY: blank is a NUL terminated C string.
            let err = unsafe { validate_dial_args(blank.as_ptr(), 0) }.expect_err("empty target");
            assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
            assert_eq!(err.object().message, "target must not be empty.");
            assert_eq!(
                err.object().hint,
                "Pass a member name, a suffixed name or a node id."
            );
        }

        // SAFETY: valid is a NUL terminated C string.
        let err = unsafe { validate_dial_args(valid.as_ptr(), 0) }.expect_err("port zero");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(
            err.object().message,
            "Port 0 is not a valid destination port."
        );
        assert_eq!(err.object().hint, "Pass a port between 1 and 65535.");
    }

    #[test]
    fn validate_routed_dial_args_checks_router_target_and_port() {
        let router = std::ffi::CString::new("gw").expect("cstr");
        let target = std::ffi::CString::new("db.example.test").expect("cstr");
        // SAFETY: router and target are NUL terminated C strings.
        assert_eq!(
            unsafe { validate_routed_dial_args(router.as_ptr(), target.as_ptr(), 5432) }
                .expect("valid routed dial args"),
            ("gw".to_owned(), "db.example.test".to_owned())
        );

        // SAFETY: null pointer is explicitly handled by string_in.
        let err = unsafe { validate_routed_dial_args(std::ptr::null(), target.as_ptr(), 5432) }
            .expect_err("null router");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().message, "router must not be null.");

        // Null or invalid UTF-8 target must still fail before empty-router checks.
        let empty = std::ffi::CString::new("  ").expect("cstr");
        // SAFETY: empty is a NUL terminated C string and null target is handled by string_in.
        let err = unsafe { validate_routed_dial_args(empty.as_ptr(), std::ptr::null(), 5432) }
            .expect_err("null target with blank router");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().message, "target must not be null.");

        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        // SAFETY: bad_utf8 and target are NUL terminated.
        let err =
            unsafe { validate_routed_dial_args(bad_utf8.as_ptr().cast(), target.as_ptr(), 5432) }
                .expect_err("invalid utf8 router");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().message, "router is not valid UTF-8.");
        assert_eq!(err.object().hint, "Pass text encoded as UTF-8.");

        // SAFETY: empty and bad_utf8 are NUL terminated.
        let err =
            unsafe { validate_routed_dial_args(empty.as_ptr(), bad_utf8.as_ptr().cast(), 5432) }
                .expect_err("invalid utf8 target with blank router");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(err.object().message, "target is not valid UTF-8.");
        assert_eq!(err.object().hint, "Pass text encoded as UTF-8.");

        for blank in ["", " \t\n "] {
            let blank = std::ffi::CString::new(blank).expect("cstr");
            // SAFETY: blank and target are NUL terminated C strings.
            let err = unsafe { validate_routed_dial_args(blank.as_ptr(), target.as_ptr(), 5432) }
                .expect_err("empty router");
            assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
            assert_eq!(err.object().message, "router must not be empty.");
            assert_eq!(
                err.object().hint,
                "Pass the name of the member that routes the connection."
            );

            // SAFETY: router and blank are NUL terminated C strings.
            let err = unsafe { validate_routed_dial_args(router.as_ptr(), blank.as_ptr(), 0) }
                .expect_err("empty target");
            assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
            assert_eq!(err.object().message, "target must not be empty.");
            assert_eq!(
                err.object().hint,
                "Pass an address or a host name outside the network."
            );
        }

        // SAFETY: router and target are NUL terminated C strings.
        let err = unsafe { validate_routed_dial_args(router.as_ptr(), target.as_ptr(), 0) }
            .expect_err("port zero");
        assert_eq!(err.status(), crate::error::STATUS_INVALID_ARGUMENT);
        assert_eq!(
            err.object().message,
            "Port 0 is not a valid destination port."
        );
        assert_eq!(err.object().hint, "Pass a port between 1 and 65535.");
    }
}
