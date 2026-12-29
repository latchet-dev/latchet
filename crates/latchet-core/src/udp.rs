//! UDP over the session layer.
//!
//! A UDP port is published like a TCP port: a peer may only send datagrams to a
//! port this node publishes, and the policy is checked on the receiving side.
//! Datagrams travel in QUIC DATAGRAM frames of the session that carries them, so
//! neither the control plane nor a relay can read them.
//!
//! Loss is the normal outcome for UDP: a datagram that does not fit, that
//! arrives for an unknown association or that cannot be queued is dropped without
//! an error, exactly as the protocol specifies.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::limits::MAX_UDP_PAYLOAD;
use latchet_proto::policy::Proto;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::node::UdpDropReason;
use crate::services::ServiceHost;
use crate::session::{self, PeerInfo};

/// Largest payload a datagram may carry, from the protocol limits.
pub const MAX_PAYLOAD: usize = MAX_UDP_PAYLOAD;
/// Depth of the queue between the associations and the listener.
const INCOMING_QUEUE: usize = 256;
/// Depth of the outbound queue of one association.
const SEND_QUEUE: usize = 64;
/// Most association tasks kept registered for cleaning up.
const MAX_TASKS: usize = 4096;

/// One datagram received on a published UDP port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// The payload, at most MAX_PAYLOAD bytes.
    pub data: Vec<u8>,
    /// The peer that sent it.
    pub peer: PeerInfo,
}

/// A UDP port published to the network.
///
/// Dropping the listener unpublishes the port and closes every association it
/// carries. Sending to a peer that has no open association is an error; sending
/// to one that has a full queue silently drops the datagram, because UDP allows
/// loss and a data path must never block on the application.
pub struct UdpListener {
    port: u16,
    // Behind a mutex so a receive can be awaited with only `&self`: a task may
    // keep waiting for a datagram while another one replies on the same port.
    incoming: tokio::sync::Mutex<mpsc::Receiver<(UdpDatagram, UdpReply)>>,
    senders: Arc<Mutex<HashMap<NodeId, UdpReply>>>,
    shutdown: watch::Sender<bool>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    host: Arc<dyn ServiceHost>,
}

/// A reply path back to the association that sent a datagram.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct UdpReply {
    id: u64,
    sender: mpsc::Sender<Vec<u8>>,
    peer: NodeId,
    port: u16,
    host: Arc<dyn ServiceHost>,
}

impl UdpReply {
    /// Identifies this association for the lifetime of its listener.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// A place for the local socket of this association, or none when the peers
    /// of the node have enough of them.
    pub fn local_socket(&self) -> Option<session::LocalSocket> {
        self.host.session().ok()?.local_socket()
    }

    /// Queues a reply to this association, dropping it if it cannot be queued.
    pub fn send(&self, data: &[u8]) {
        if data.len() > MAX_PAYLOAD || self.sender.try_send(data.to_vec()).is_err() {
            self.record_drop(UdpDropReason::SendDropped);
        }
    }

    /// Waits until the association can no longer accept a reply.
    pub async fn closed(&self) {
        self.sender.closed().await;
    }

    /// Reports a drop for this peer and published port.
    pub fn record_drop(&self, reason: UdpDropReason) {
        self.host
            .record_udp_drop(reason, Some(self.peer), Some(self.port));
    }
}

impl UdpListener {
    /// Takes over a registered session listener and starts accepting datagrams.
    ///
    /// The port must already be published with the session layer and the control
    /// plane; the listener withdraws it again when it is dropped.
    pub fn spawn(listener: session::UdpListener, port: u16, host: Arc<dyn ServiceHost>) -> Self {
        let (outgoing, incoming) = mpsc::channel(INCOMING_QUEUE);
        let senders = Arc::new(Mutex::new(HashMap::new()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(accept_loop(
            listener,
            outgoing,
            senders.clone(),
            tasks.clone(),
            shutdown_rx,
            port,
            host.clone(),
        ));
        lock(&tasks).push(task);
        Self {
            port,
            incoming: tokio::sync::Mutex::new(incoming),
            senders,
            shutdown,
            tasks,
            host,
        }
    }

    /// The published port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits for the next datagram from any peer.
    ///
    /// Takes `&self` so the same port can be used to reply while a receive is
    /// waiting; two concurrent receives share the queue and are served in turn.
    pub async fn recv_from(&self) -> Result<UdpDatagram, ErrorObject> {
        self.recv_with_reply().await.map(|(datagram, _)| datagram)
    }

    /// Waits for a datagram and returns a reply path bound to its association.
    #[doc(hidden)]
    pub async fn recv_with_reply(&self) -> Result<(UdpDatagram, UdpReply), ErrorObject> {
        let mut incoming = self.incoming.lock().await;
        incoming
            .recv()
            .await
            .ok_or_else(|| ErrorObject::new(ErrorCode::Cancelled, "The UDP listener was closed."))
    }

    /// Stops accepting datagrams and closes every association on this port.
    ///
    /// A receive that is already waiting returns `Cancelled`. The port stays
    /// published until the listener is dropped, so closing it explicitly and then
    /// dropping it unpublishes exactly as dropping alone does.
    pub fn close(&self) {
        self.shutdown.send_replace(true);
        for task in lock(&self.tasks).drain(..) {
            task.abort();
        }
    }

    /// Sends one datagram back to a peer that has an association with this port.
    ///
    /// A payload larger than MAX_PAYLOAD is dropped without an error, as the
    /// protocol prescribes; so is a datagram that does not fit the queue.
    pub fn send_to(&self, peer: NodeId, data: &[u8]) -> Result<(), ErrorObject> {
        if data.len() > MAX_PAYLOAD {
            self.host
                .record_udp_drop(UdpDropReason::SendDropped, Some(peer), Some(self.port));
            return Ok(());
        }
        let reply = lock(&self.senders).get(&peer).cloned();
        let Some(reply) = reply else {
            return Err(ErrorObject::new(
                ErrorCode::NotFound,
                format!("No UDP association from {} is open on this port.", peer.short()),
            )
            .with_hint(
                "Send to a peer that has already sent a datagram to this port, or open an association with dial_udp.",
            ));
        };
        reply.send(data);
        Ok(())
    }
}

impl fmt::Debug for UdpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpListener")
            .field("port", &self.port)
            .field("peers", &lock(&self.senders).len())
            .finish_non_exhaustive()
    }
}

impl Drop for UdpListener {
    fn drop(&mut self) {
        self.close();
        self.host.withdraw(Proto::Udp, self.port);
    }
}

async fn accept_loop(
    mut listener: session::UdpListener,
    incoming: mpsc::Sender<(UdpDatagram, UdpReply)>,
    senders: Arc<Mutex<HashMap<NodeId, UdpReply>>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    mut shutdown: watch::Receiver<bool>,
    port: u16,
    host: Arc<dyn ServiceHost>,
) {
    // Wire flow IDs can repeat after a reconnect.
    let mut next_id = 0;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let (association, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => return,
                };
                let mut handles = lock(&tasks);
                if *shutdown.borrow() {
                    return;
                }
                handles.retain(|handle| !handle.is_finished());
                if handles.len() >= MAX_TASKS {
                    continue;
                }
                let (sender, receiver) = mpsc::channel(SEND_QUEUE);
                let reply = UdpReply {
                    id: next_id,
                    sender,
                    peer: peer.key,
                    port,
                    host: host.clone(),
                };
                next_id += 1;
                // The peer-addressed API uses the latest association. The reply
                // path received with a datagram keeps using its own association.
                lock(&senders).insert(peer.key, reply.clone());
                handles.push(tokio::spawn(association_loop(
                    association,
                    peer,
                    incoming.clone(),
                    receiver,
                    senders.clone(),
                    reply,
                )));
            }
        }
    }
}

async fn association_loop(
    association: session::UdpAssociation,
    peer: PeerInfo,
    incoming: mpsc::Sender<(UdpDatagram, UdpReply)>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    senders: Arc<Mutex<HashMap<NodeId, UdpReply>>>,
    reply: UdpReply,
) {
    loop {
        tokio::select! {
            received = association.recv() => match received {
                Some(data) => {
                    let datagram = UdpDatagram {
                        data,
                        peer: peer.clone(),
                    };
                    if incoming.try_send((datagram, reply.clone())).is_err() {
                        reply.record_drop(UdpDropReason::ReceiveDropped);
                    }
                }
                None => break,
            },
            outgoing_item = outgoing.recv() => match outgoing_item {
                Some(data) => {
                    if let Err(error) = association.send(&data) {
                        reply.record_drop(UdpDropReason::SendDropped);
                        debug!(%error, "sending a datagram failed");
                    }
                }
                None => break,
            },
        }
    }
    let mut table = lock(&senders);
    if table.get(&peer.key).map(UdpReply::id) == Some(reply.id()) {
        table.remove(&peer.key);
    }
}

/// A UDP association this node opened to a peer port.
///
/// Dropping the socket releases the association. Datagrams are unreliable and
/// unordered; a payload that does not fit is dropped without an error.
pub struct UdpSocket {
    inner: Socket,
}
enum Socket {
    Direct(Box<session::UdpAssociation>),
    Service(Box<ServiceFlow>),
}

struct ServiceFlow {
    last: Arc<Mutex<(NodeId, u64)>>,
    node: crate::node::Node,
    port: u16,
    outgoing: watch::Sender<Option<mpsc::Sender<Vec<u8>>>>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl UdpSocket {
    /// Wraps an association the session layer opened.
    pub fn new(inner: session::UdpAssociation) -> Self {
        Self {
            inner: Socket::Direct(Box::new(inner)),
        }
    }

    // send() is synchronous in all bindings. Keep the async replacement and
    // datagram ordering in one task, bounded by the normal UDP queue size.
    pub(crate) fn follow(
        self,
        node: crate::node::Node,
        target: crate::node::Target,
        port: u16,
    ) -> Self {
        let (outgoing, mut out) = mpsc::channel::<Vec<u8>>(SEND_QUEUE);
        let (tx, incoming) = mpsc::channel(SEND_QUEUE);
        let last = Arc::new(Mutex::new((self.peer(), self.flow_id())));
        let updates = last.clone();
        let owner = node.clone();
        let initial = self.into_direct();
        tokio::spawn(async move {
            let run = async {
                let mut current: Option<Box<session::UdpAssociation>> = Some(initial);
                let eligible = |a: &session::UdpAssociation| {
                    node.replica_eligible(&target, Proto::Udp, port, a.peer())
                };
                loop {
                    tokio::select! {
                        packet=out.recv()=>{
                            let Some(packet)=packet else{break};
                            if !current.as_deref().is_some_and(eligible) {
                                current=None;
                                let Ok(next)=node.open_udp_replica(&target,port).await else{continue};
                                *lock(&updates)=(next.peer(),next.flow_id());
                                current=Some(next.into_direct());
                            }
                            if current.as_ref().unwrap().send(&packet).is_err(){current=None;}
                        }
                        data=async {current.as_ref().unwrap().recv().await},if current.is_some()=>match data {
                            Some(data) if current.as_deref().is_some_and(eligible) => {
                                if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(data) {
                                    node.record_udp_drop(UdpDropReason::ReceiveDropped, Some(lock(&updates).0), Some(port));
                                }
                            }
                            _=>current=None,
                        }
                    }
                }
            };
            tokio::select! { _ = node.stopped() => {}, _ = run => {} }
        });
        let service = Socket::Service(Box::new(ServiceFlow {
            last,
            node: owner,
            port,
            outgoing: watch::Sender::new(Some(outgoing)),
            incoming: tokio::sync::Mutex::new(incoming),
        }));
        Self { inner: service }
    }

    fn into_direct(self) -> Box<session::UdpAssociation> {
        let Socket::Direct(a) = self.inner else {
            unreachable!()
        };
        a
    }

    /// The peer behind this association.
    pub fn peer(&self) -> NodeId {
        match &self.inner {
            Socket::Direct(a) => a.peer(),
            Socket::Service(s) => lock(&s.last).0,
        }
    }

    /// The flow id the association uses on the wire.
    pub fn flow_id(&self) -> u64 {
        match &self.inner {
            Socket::Direct(a) => a.flow_id(),
            Socket::Service(s) => lock(&s.last).1,
        }
    }

    /// Sends a datagram. Oversize packets and packets beyond queue capacity are dropped.
    pub fn send(&self, data: &[u8]) -> Result<(), ErrorObject> {
        let s = match &self.inner {
            Socket::Direct(a) => return a.send(data).map_err(ErrorObject::from),
            Socket::Service(s) => s,
        };
        let outgoing = s.outgoing.borrow();
        let Some(tx) = outgoing.as_ref() else {
            return Err(ErrorObject::from_code(ErrorCode::Cancelled));
        };
        if s.node.is_closed() || s.node.is_closing() {
            return Err(ErrorObject::from_code(ErrorCode::Cancelled));
        }
        if data.len() <= MAX_PAYLOAD {
            match tx.try_send(data.to_vec()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(ErrorObject::from_code(ErrorCode::Cancelled));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    s.node.record_udp_drop(
                        UdpDropReason::SendDropped,
                        Some(self.peer()),
                        Some(s.port),
                    );
                }
            }
        }
        Ok(())
    }

    /// Waits for the next datagram, or none once the association ended.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        match &self.inner {
            Socket::Direct(a) => a.recv().await,
            Socket::Service(s) => {
                let mut rx = s.incoming.lock().await;
                let mut open = s.outgoing.subscribe();
                open.borrow().as_ref()?;
                tokio::select! {
                    biased;
                    _ = open.changed() => None,
                    data = rx.recv() => data,
                }
            }
        }
    }

    /// Releases the association now.
    pub fn close(&self) {
        match &self.inner {
            Socket::Direct(a) => a.close(),
            Socket::Service(s) => {
                // Wake receivers now. Dropping the last sender lets the worker
                // drain accepted packets before it releases the association.
                s.outgoing.send_replace(None);
            }
        }
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket")
            .field("peer", &self.peer().short())
            .field("flow_id", &self.flow_id())
            .finish_non_exhaustive()
    }
}

fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|error| error.into_inner())
}
