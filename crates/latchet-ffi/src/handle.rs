//! The handle table.
//!
//! Handles are integers looked up in a table instead of pointers into the
//! caller's address space. A stale or made up handle therefore resolves to
//! "unknown handle" instead of dereferencing freed memory, which is what makes
//! the invalid-handle fuzz target meaningful rather than undefined behaviour.
//!
//! Identifiers are never reused: the counter only moves forward, so a handle
//! that was released earlier can never start addressing a different object.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use latchet::{ExposeHandle, ForwardHandle, Node, ProxyUrl, UdpListener, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

#[cfg(feature = "packet")]
use crate::packet::PacketState;

/// One accepted connection waiting for the caller to claim it.
pub(crate) struct Incoming {
    /// The network stream.
    pub stream: latchet::TcpStream,
    /// The peer identity, already encoded as JSON.
    pub peer_json: String,
}

/// State behind a listener handle: the accept loop and its queue.
pub(crate) struct ListenerState {
    /// Connections the accept loop took off the network and has not handed out.
    pub incoming: tokio::sync::Mutex<mpsc::Receiver<Incoming>>,
    /// The accept loop, stopped when the handle is released.
    pub task: Mutex<JoinHandle<()>>,
}

impl std::fmt::Debug for ListenerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerState").finish_non_exhaustive()
    }
}

/// State behind a stream handle.
///
/// A peer can acknowledge only the bytes the local copy passed to QUIC.
#[derive(Default)]
pub(crate) struct StreamState {
    pub(crate) copy_failed: std::sync::atomic::AtomicBool,
    /// Set by the library's end of the socket pair when the stream broke off.
    pub(crate) broken: Arc<AtomicBool>,
    /// Synthetic streams in bridge tests have no transport acknowledgement.
    pub(crate) ack: Option<latchet::SendAck>,
}

impl std::fmt::Debug for StreamState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamState").finish_non_exhaustive()
    }
}

/// The underlying source of events for an event stream handle.
pub(crate) enum EventSource {
    /// A live subscription on a running node.
    Live(latchet::EventStream),
    /// A bounded broadcast channel used by unit tests to exercise the FFI
    /// event stream without starting a network node.
    #[cfg(test)]
    Channel(tokio::sync::broadcast::Receiver<String>),
}

impl EventSource {
    pub(crate) async fn recv_json(&mut self) -> Option<String> {
        match self {
            Self::Live(stream) => stream
                .recv()
                .await
                .map(|event| crate::json::event_text(&event)),
            #[cfg(test)]
            Self::Channel(rx) => match rx.recv().await {
                Ok(text) => Some(text),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                    Some(format!("{{\"kind\":\"lagged\",\"missed\":{missed}}}"))
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
            },
        }
    }
}

/// State behind an event stream handle: the bounded receiver and close wake signal.
pub(crate) struct EventStreamState {
    node_handle: u64,
    pub(crate) source: tokio::sync::Mutex<EventSource>,
    closed: AtomicBool,
    node_stopped: AtomicBool,
    wake: Notify,
}

impl EventStreamState {
    pub(crate) fn new(node_handle: u64, stream: latchet::EventStream) -> Self {
        Self {
            node_handle,
            source: tokio::sync::Mutex::new(EventSource::Live(stream)),
            closed: AtomicBool::new(false),
            node_stopped: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_channel(rx: tokio::sync::broadcast::Receiver<String>) -> Self {
        Self {
            node_handle: 0,
            source: tokio::sync::Mutex::new(EventSource::Channel(rx)),
            closed: AtomicBool::new(false),
            node_stopped: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }

    pub(crate) fn node_handle(&self) -> u64 {
        self.node_handle
    }

    /// Marks the stream closed and wakes any blocked `latchet_events_next` call.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake.notify_waiters();
    }

    /// Marks the owning node as stopped/freed and wakes any waiting reader.
    pub(crate) fn finish(&self) {
        self.node_stopped.store(true, Ordering::Release);
        self.wake.notify_waiters();
    }

    /// Waits for the next event JSON, or returns `None` when the stream ends or is closed.
    pub(crate) async fn next_json(&self) -> Option<String> {
        let notified = self.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = tokio::select! {
            biased;
            _ = notified.as_mut() => {
                if self.closed.load(Ordering::Acquire) {
                    return None;
                }
                self.source.lock().await
            }
            guard = self.source.lock() => guard,
        };
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        if self.node_stopped.load(Ordering::Acquire) {
            // Drain any already-buffered event without blocking, then end.
            let mut recv = std::pin::pin!(guard.recv_json());
            return tokio::select! {
                biased;
                event = recv.as_mut() => event,
                _ = std::future::ready(()) => None,
            };
        }
        let notified = self.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        if self.node_stopped.load(Ordering::Acquire) {
            let mut recv = std::pin::pin!(guard.recv_json());
            return tokio::select! {
                biased;
                event = recv.as_mut() => event,
                _ = std::future::ready(()) => None,
            };
        }
        tokio::select! {
            biased;
            _ = notified.as_mut() => {
                if self.closed.load(Ordering::Acquire) {
                    return None;
                }
                let mut recv = std::pin::pin!(guard.recv_json());
                tokio::select! {
                    biased;
                    event = recv.as_mut() => event,
                    _ = std::future::ready(()) => None,
                }
            }
            event = guard.recv_json() => event,
        }
    }
}

impl std::fmt::Debug for EventStreamState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStreamState").finish_non_exhaustive()
    }
}

/// A local service handle: one of the three things a node can publish.
///
/// The SDK handles are held, never read: dropping one is what stops the
/// service, so the fields exist purely so their destructor runs when the
/// registry entry is removed.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum ServiceState {
    /// A published port forwarded to a local service.
    Expose(ExposeHandle),
    /// A local port forwarded into the network.
    Forward(ForwardHandle),
    /// The loopback proxy.
    Proxy(ProxyUrl),
}

/// What a handle addresses.
#[derive(Debug)]
pub(crate) enum Entry {
    /// A running node.
    Node(Arc<Node>),
    /// A published port and its accept loop.
    Listener(Arc<ListenerState>),
    /// A local service.
    Service(ServiceState),
    /// One attached packet interface.
    #[cfg(feature = "packet")]
    Packet(Arc<PacketState>),
    /// A published UDP port and the associations it carries.
    UdpListener(Arc<UdpListener>),
    /// One UDP association this node opened.
    UdpSocket(Arc<UdpSocket>),
    /// One TCP stream handed out as a descriptor.
    Stream(Arc<StreamState>),
    /// One event stream subscription on a running node.
    EventStream(Arc<EventStreamState>),
}

/// The handle table itself.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    next: u64,
    entries: HashMap<u64, Entry>,
}

impl Registry {
    /// Adds an entry and returns its handle.
    pub(crate) fn insert(&mut self, entry: Entry) -> u64 {
        self.next = self.next.saturating_add(1);
        let identifier = self.next;
        self.entries.insert(identifier, entry);
        identifier
    }

    fn shrink_if_sparse(&mut self) {
        let cap = self.entries.capacity();
        if self.entries.is_empty() && cap > 32 {
            self.entries.shrink_to_fit();
        } else if cap > 64 && self.entries.len().saturating_mul(4) <= cap {
            self.entries
                .shrink_to(self.entries.len().saturating_mul(2).max(16));
        }
    }

    fn take_matching<T>(
        &mut self,
        identifier: u64,
        matches: impl FnOnce(&Entry) -> bool,
        extract: impl FnOnce(Entry) -> Option<T>,
    ) -> Option<T> {
        if !self.entries.get(&identifier).is_some_and(matches) {
            return None;
        }
        let taken = self.entries.remove(&identifier).and_then(extract);
        if taken.is_some() {
            self.shrink_if_sparse();
        }
        taken
    }

    /// Looks up a node handle.
    pub(crate) fn node(&self, identifier: u64) -> Option<Arc<Node>> {
        match self.entries.get(&identifier) {
            Some(Entry::Node(node)) => Some(Arc::clone(node)),
            _ => None,
        }
    }

    /// Looks up a listener handle.
    pub(crate) fn listener(&self, identifier: u64) -> Option<Arc<ListenerState>> {
        match self.entries.get(&identifier) {
            Some(Entry::Listener(listener)) => Some(Arc::clone(listener)),
            _ => None,
        }
    }

    /// Removes a node handle, returning the node it addressed.
    pub(crate) fn take_node(&mut self, identifier: u64) -> Option<Arc<Node>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::Node(_)),
            |entry| match entry {
                Entry::Node(node) => Some(node),
                _ => None,
            },
        )
    }

    /// Removes a listener handle, returning its state.
    pub(crate) fn take_listener(&mut self, identifier: u64) -> Option<Arc<ListenerState>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::Listener(_)),
            |entry| match entry {
                Entry::Listener(listener) => Some(listener),
                _ => None,
            },
        )
    }

    /// The packet interface attached to a node, if there is one.
    #[cfg(feature = "packet")]
    pub(crate) fn packet_for(&self, node_handle: u64) -> Option<Arc<PacketState>> {
        self.entries.values().find_map(|entry| match entry {
            Entry::Packet(packet) if packet.carries(node_handle) => Some(Arc::clone(packet)),
            _ => None,
        })
    }

    /// Looks up a packet interface handle.
    #[cfg(feature = "packet")]
    pub(crate) fn packet(&self, identifier: u64) -> Option<Arc<PacketState>> {
        match self.entries.get(&identifier) {
            Some(Entry::Packet(packet)) => Some(Arc::clone(packet)),
            _ => None,
        }
    }

    /// Removes a packet interface handle, returning its state.
    #[cfg(feature = "packet")]
    pub(crate) fn take_packet(&mut self, identifier: u64) -> Option<Arc<PacketState>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::Packet(_)),
            |entry| match entry {
                Entry::Packet(packet) => Some(packet),
                _ => None,
            },
        )
    }

    /// Looks up a published UDP port.
    pub(crate) fn udp_listener(&self, identifier: u64) -> Option<Arc<UdpListener>> {
        match self.entries.get(&identifier) {
            Some(Entry::UdpListener(listener)) => Some(Arc::clone(listener)),
            _ => None,
        }
    }

    /// Removes a published UDP port handle.
    pub(crate) fn take_udp_listener(&mut self, identifier: u64) -> Option<Arc<UdpListener>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::UdpListener(_)),
            |entry| match entry {
                Entry::UdpListener(listener) => Some(listener),
                _ => None,
            },
        )
    }

    /// Looks up a UDP association.
    pub(crate) fn udp_socket(&self, identifier: u64) -> Option<Arc<UdpSocket>> {
        match self.entries.get(&identifier) {
            Some(Entry::UdpSocket(socket)) => Some(Arc::clone(socket)),
            _ => None,
        }
    }

    /// Removes a UDP association handle.
    pub(crate) fn take_udp_socket(&mut self, identifier: u64) -> Option<Arc<UdpSocket>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::UdpSocket(_)),
            |entry| match entry {
                Entry::UdpSocket(socket) => Some(socket),
                _ => None,
            },
        )
    }

    /// Looks up a stream handle.
    pub(crate) fn stream(&self, identifier: u64) -> Option<Arc<StreamState>> {
        match self.entries.get(&identifier) {
            Some(Entry::Stream(stream)) => Some(Arc::clone(stream)),
            _ => None,
        }
    }

    /// Removes a stream handle.
    pub(crate) fn take_stream(&mut self, identifier: u64) -> Option<Arc<StreamState>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::Stream(_)),
            |entry| match entry {
                Entry::Stream(stream) => Some(stream),
                _ => None,
            },
        )
    }

    /// Removes a service handle, returning the handle the SDK gave us.
    pub(crate) fn take_service(&mut self, identifier: u64) -> Option<ServiceState> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::Service(_)),
            |entry| match entry {
                Entry::Service(service) => Some(service),
                _ => None,
            },
        )
    }

    /// Looks up an event stream handle.
    pub(crate) fn event_stream(&self, identifier: u64) -> Option<Arc<EventStreamState>> {
        match self.entries.get(&identifier) {
            Some(Entry::EventStream(stream)) => Some(Arc::clone(stream)),
            _ => None,
        }
    }

    /// Removes an event stream handle.
    pub(crate) fn take_event_stream(&mut self, identifier: u64) -> Option<Arc<EventStreamState>> {
        self.take_matching(
            identifier,
            |entry| matches!(entry, Entry::EventStream(_)),
            |entry| match entry {
                Entry::EventStream(stream) => Some(stream),
                _ => None,
            },
        )
    }

    /// Returns all event streams subscribed to `node_handle`.
    pub(crate) fn event_streams_for(&self, node_handle: u64) -> Vec<Arc<EventStreamState>> {
        self.entries
            .values()
            .filter_map(|entry| match entry {
                Entry::EventStream(stream) if stream.node_handle() == node_handle => {
                    Some(Arc::clone(stream))
                }
                _ => None,
            })
            .collect()
    }
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

/// The process wide handle table.
pub(crate) fn registry() -> MutexGuard<'static, Registry> {
    // A panic while a handle was being changed leaves the table consistent
    // enough to keep serving: every operation is a single map change.
    REGISTRY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_shrinks_capacity_after_handles_drain() {
        let mut table = Registry::default();
        let mut ids = Vec::with_capacity(128);
        for _ in 0..128 {
            ids.push(table.insert(Entry::Stream(Arc::new(StreamState::default()))));
        }
        let peak_cap = table.entries.capacity();
        assert!(peak_cap >= 128);
        for id in ids {
            assert!(table.take_stream(id).is_some());
        }
        assert!(table.entries.is_empty());
        assert_eq!(table.entries.capacity(), 0);
    }
}
