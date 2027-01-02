//! The running gateway: the device listener, the child nodes and the changes a
//! person makes on this host.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use latchet::{ConnectionState, ErrorCode, Node, NodeEvent};
use latchet_core::lan::{Interfaces, Sources};
use latchet_core::node::Target;
use latchet_core::services::{ExposeHandle, ExposeOptions};
use latchet_core::session;
use latchet_proto::identity::NodeName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::cert::{self, subject_public_key, LinkIdentity};
use crate::claims::{Claimed, Claims};
use crate::code;
use crate::guard::{HandshakeSlot, Handshakes, Sessions};
use crate::lan;
use crate::limits::*;
use crate::local::{
    Answer, ApprovedDevice, ClaimMode, Devices, Failure, ForwardError, PendingDevice,
};
use crate::outbound::{check_forwards, Forward};
use crate::relay::{relay, PeerStream};
use crate::request::{is_name, parse, Parsed, Request};
use crate::store::{device_id, lan_key, Record, Status, Store};
use crate::sys;
use crate::tls::{server_config, Admission, ALPN};

/// The file in the state directory that holds the device link key.
pub const LINK_KEY_FILE: &str = "link.key";
/// The gateway node's own state.
const PARENT_DIR: &str = "parent";
const MAX_KEY_FILE: usize = 512;
const MAX_TAGS: usize = 16;
/// Time to hand a closing TLS session its last bytes.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bytes of a device still read while a session closes.
const MAX_DRAIN: usize = 64 * 1024;
/// How often a published port that could not be published is tried again.
pub(crate) const PUBLISH_RETRY: Duration = Duration::from_secs(5);
/// How often the address of a local machine is compared with the interfaces of
/// this host, which can move to another network.
pub(crate) const LAN_CHECK: Duration = Duration::from_secs(10);

// Stream status bytes of the peer session protocol.
const STATUS_OK: u8 = 0x00;
const STATUS_POLICY_DENIED: u8 = 0x01;
const STATUS_NOT_PUBLISHED: u8 = 0x02;
const STATUS_UNREACHABLE: u8 = 0x03;
const STATUS_UNSUPPORTED: u8 = 0x04;
// Answers to a claim, which are not stream status bytes.
const CLAIM_APPROVED: u8 = 0x00;
const CLAIM_PENDING: u8 = 0x01;
const CLAIM_FULL: u8 = 0x03;

/// The device link key of this state directory, created on first use.
pub fn link_identity(state_dir: &Path, create: bool) -> io::Result<Option<LinkIdentity>> {
    let path = state_dir.join(LINK_KEY_FILE);
    let pkcs8 = match sys::read_bounded(&path, MAX_KEY_FILE)? {
        Some(bytes) => {
            sys::check_private(&path)?;
            zeroize::Zeroizing::new(bytes)
        }
        None if create => {
            let pkcs8 = cert::generate_key().map_err(io::Error::other)?;
            sys::write_private(&path, &pkcs8)?;
            pkcs8
        }
        None => return Ok(None),
    };
    LinkIdentity::from_pkcs8(&pkcs8)
        .map(Some)
        .map_err(io::Error::other)
}

/// A stream from a peer and its name, for the accept session that takes it.
type Inbound = (PeerStream<session::TcpStream>, String);

/// Hands a stream to the newest session that still waits for it. An older one
/// may be left from before a restart of the device, which nothing has noticed
/// yet.
fn hand_over<T>(waiters: &mut Vec<oneshot::Sender<T>>, mut inbound: T) {
    while let Some(waiter) = waiters.pop() {
        match waiter.send(inbound) {
            Ok(()) => return,
            Err(back) => inbound = back,
        }
    }
}

/// A node that is built again when it stops, and what is known about it.
#[derive(Default)]
pub(crate) struct Kept {
    pub(crate) node: Mutex<Option<Node>>,
    /// Why the node is not running.
    fault: Mutex<Option<ErrorCode>>,
    cancel: watch::Sender<bool>,
    runner: Mutex<Option<JoinHandle<()>>>,
}

impl Kept {
    pub(crate) async fn cancelled(&self) {
        let mut cancel = self.cancel.subscribe();
        let _ = cancel.wait_for(|cancelled| *cancelled).await;
    }
}

/// Which node a rebuild loop keeps.
enum Owner {
    Gateway { name: Option<String> },
    Device(Arc<Device>),
}

impl Owner {
    fn label(&self) -> String {
        match self {
            Self::Gateway { .. } => "gateway".to_owned(),
            Self::Device(device) => device.name(),
        }
    }
}

/// One approved device.
pub(crate) struct Device {
    id: String,
    spki: Vec<u8>,
    pub(crate) record: Mutex<Record>,
    /// Held by whatever writes or removes this device's files.
    files: Mutex<()>,
    pub(crate) kept: Kept,
    sessions: Sessions,
    waiters: Mutex<HashMap<u16, Vec<oneshot::Sender<Inbound>>>>,
    claimed_at: Mutex<Option<Instant>>,
    /// Told when the address, the ports or the forwards of a machine change.
    pub(crate) changed: watch::Sender<()>,
    /// The connections a machine may still open through its forwards.
    pub(crate) outgoing: Arc<Semaphore>,
    /// Why the last connection through each forward failed, keyed by listen port.
    forward_faults: Mutex<HashMap<u16, &'static str>>,
    /// Machine-level fault affecting all forwards (identity or state write error).
    machine_fault: Mutex<Option<&'static str>>,
    /// The address in the record on disk, and when this run wrote it.
    address_written: Mutex<(Option<IpAddr>, Option<Instant>)>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Device {
    fn new(spki: Vec<u8>, record: Record) -> Arc<Self> {
        Arc::new(Self {
            id: device_id(&spki),
            spki,
            address_written: Mutex::new((record.address, None)),
            record: Mutex::new(record),
            files: Mutex::default(),
            kept: Kept::default(),
            sessions: Sessions::default(),
            changed: watch::Sender::default(),
            outgoing: Arc::new(Semaphore::new(MACHINE_CONNECTIONS)),
            forward_faults: Mutex::default(),
            machine_fault: Mutex::default(),
            waiters: Mutex::default(),
            claimed_at: Mutex::new(None),
        })
    }

    pub(crate) fn name(&self) -> String {
        lock(&self.record).name.clone()
    }

    /// What tells this device from another: the fingerprint of its key, or the
    /// address of a machine that has none.
    fn identity(&self) -> String {
        match self.lan() {
            Some(address) => address.to_string(),
            None => code::fingerprint(&self.spki),
        }
    }

    fn lan(&self) -> Option<IpAddr> {
        lock(&self.record).lan
    }

    /// The forward of this device that leads on from `port`, when it is the
    /// machine at `source`.
    pub(crate) fn forward(&self, source: IpAddr, port: u16) -> Option<Forward> {
        let record = lock(&self.record);
        if record.lan != Some(source) || record.status != Status::Active {
            return None;
        }
        let mut forwards = record.forwards.iter();
        forwards.find(|forward| forward.listen == port).cloned()
    }

    /// Whether the machine is still the one with this hardware address.
    pub(crate) fn has_hardware(&self, address: &str) -> bool {
        lock(&self.record).hardware.as_deref() == Some(address)
    }

    /// Records a dial fault for one listen port. Returns whether it changed.
    pub(crate) fn set_forward_fault(&self, listen: u16, fault: &'static str) -> bool {
        let before = lock(&self.forward_faults).insert(listen, fault);
        before != Some(fault)
    }

    /// Clears the dial fault for one listen port without affecting sibling forwards.
    pub(crate) fn clear_forward_fault(&self, listen: u16) {
        lock(&self.forward_faults).remove(&listen);
    }

    /// Records a machine-level fault. Returns whether it changed.
    pub(crate) fn set_machine_fault(&self, fault: &'static str) -> bool {
        let before = lock(&self.machine_fault).replace(fault);
        before != Some(fault)
    }

    /// Clears any machine-level fault.
    pub(crate) fn clear_machine_fault(&self) {
        *lock(&self.machine_fault) = None;
    }

    /// Clears all per-forward and machine-level faults.
    pub(crate) fn clear_all_forward_faults(&self) {
        lock(&self.forward_faults).clear();
        *lock(&self.machine_fault) = None;
    }

    /// How the local commands show this device. `gateway` is the device link
    /// key, which is half of a claim code.
    fn shown(&self, gateway: &[u8], state: &str, error: Option<&str>) -> ApprovedDevice {
        let record = lock(&self.record).clone();
        let key = record.lan.is_none().then_some(self.spki.as_slice());
        ApprovedDevice {
            name: record.name,
            fingerprint: key.map(code::fingerprint),
            code: key.map(|key| code::claim_code(key, gateway)),
            address: record.lan,
            tags: record.tags,
            publish: record.ports,
            forward_address: None,
            forwards: record.forwards,
            forward_error: None,
            forward_errors: Vec::new(),
            state: state.to_owned(),
            error: error.map(str::to_owned),
        }
    }

    /// The answer to a claim of this approved device, or `None` when it came
    /// too soon after the last one.
    fn claim_answer(&self) -> Option<u8> {
        let mut claimed_at = lock(&self.claimed_at);
        let now = Instant::now();
        if claimed_at.is_some_and(|at| now.duration_since(at) < CLAIM_INTERVAL) {
            return None;
        }
        *claimed_at = Some(now);
        Some(match lock(&self.record).status {
            Status::Active => CLAIM_APPROVED,
            Status::Joining => CLAIM_PENDING,
        })
    }

    /// Hands a peer's stream to a waiting accept session, or resets it: the
    /// gateway buffers nothing.
    fn deliver(&self, port: u16, inbound: Inbound) {
        if let Some(waiters) = lock(&self.waiters).get_mut(&port) {
            hand_over(waiters, inbound);
        }
    }

    fn wait_on(&self, port: u16) -> oneshot::Receiver<Inbound> {
        let (sender, receiver) = oneshot::channel();
        let mut waiters = lock(&self.waiters);
        let queue = waiters.entry(port).or_default();
        queue.retain(|waiter| !waiter.is_closed());
        queue.push(sender);
        receiver
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    pub(crate) devices: HashMap<Vec<u8>, Arc<Device>>,
    claims: Claims,
    /// Devices whose directory is being deleted, by id. One whose deletion
    /// failed is kept here, not served, for `forget` to try again.
    removing: HashMap<String, Option<Arc<Device>>>,
}

impl Registry {
    /// Whether no other device has `address`: a machine is one node.
    fn is_free(&self, address: IpAddr, name: &str) -> Result<(), Failure> {
        let holds = |device: &&Arc<Device>| device.lan() == Some(address);
        match self
            .devices
            .values()
            .find(holds)
            .map(|device| device.name())
        {
            Some(known) if known != name => Err(Failure::new(
                "already_added",
                &format!("{address} is here already, as {known}."),
                "Run `devices` to see it.",
            )),
            _ => Ok(()),
        }
    }

    /// The key for a new machine called `name`. A machine that was renamed
    /// keeps the key of its old name, so that one may be taken.
    fn free_lan_key(&self, name: &str) -> Vec<u8> {
        let mut spki = lan_key(name);
        let mut next = 1;
        while self.devices.get(&spki).is_some_and(|d| d.name() != name)
            || self.removing.contains_key(&device_id(&spki))
        {
            next += 1;
            spki = lan_key(&format!("{name}#{next}"));
        }
        spki
    }

    /// Whether a device with this key and name can be added.
    fn has_room(&self, spki: &[u8], name: &str) -> Result<(), Failure> {
        if let Some(known) = self.devices.get(spki) {
            return Err(Failure::new(
                "already_approved",
                &format!("That device is here already, as {}.", known.name()),
                "Run `devices` to see it.",
            ));
        }
        let failed = self.removing.values().flatten();
        let mut known = self.devices.values().chain(failed);
        if known.any(|device| device.name() == name) {
            return Err(Failure::new(
                "name_taken",
                "Another device of this gateway has that name.",
                "Choose another name, or forget that device first.",
            ));
        }
        if self.devices.len() >= MAX_DEVICES {
            return Err(Failure::new(
                "limit_reached",
                "This gateway already serves as many devices as it can.",
                "Forget a device first.",
            ));
        }
        if self.removing.contains_key(&device_id(spki)) {
            return Err(Failure::new(
                "busy",
                "That device is still being removed.",
                "Try again in a moment. If `forget` failed, run it again.",
            ));
        }
        Ok(())
    }
}

struct Shared(Mutex<Registry>);

impl Admission for Shared {
    fn admits(&self, spki: &[u8]) -> bool {
        let registry = lock(&self.0);
        registry.devices.contains_key(spki) || registry.claims.remaining(Instant::now()).is_some()
    }
}

/// One gateway over one state directory.
pub struct Gateway {
    state_dir: PathBuf,
    store: Store,
    shared: Arc<Shared>,
    spki: Vec<u8>,
    acceptor: TlsAcceptor,
    handshakes: Handshakes,
    starts: Semaphore,
    /// The gateway's own node.
    parent: Kept,
    abandoned_keys: Mutex<Vec<String>>,
    /// False when no device can connect, only machines added by address.
    device_link: AtomicBool,
    /// The addresses machines with a forward connect to, and why one is not
    /// open.
    pub(crate) listening: Mutex<HashMap<SocketAddr, Option<&'static str>>>,
    pub(crate) forwards_changed: Notify,
    _state_lock: sys::StateLock,
}

impl Gateway {
    /// Takes the state directory, loads the link key and the approved devices
    /// and finishes what an earlier process left half done. No node starts and
    /// nothing listens yet.
    pub fn open(state_dir: &Path) -> io::Result<Arc<Self>> {
        sys::create_private_dir(state_dir)?;
        let state_lock = sys::lock_state(state_dir)?;
        let identity = link_identity(state_dir, true)?.ok_or_else(|| io::Error::other("no key"))?;
        let store = Store::open(state_dir)?;
        let found = store.recover()?;
        for id in &found.unreadable {
            warn!(device = %id, code = "state_corrupt", "a device record could not be read");
        }
        let mut registry = Registry::default();
        for record in found.devices {
            let spki = hex::decode(&record.key).map_err(io::Error::other)?;
            registry
                .devices
                .insert(spki.clone(), Device::new(spki, record));
        }
        let shared = Arc::new(Shared(Mutex::new(registry)));
        let config = server_config(&identity, shared.clone()).map_err(io::Error::other)?;
        Ok(Arc::new(Self {
            state_dir: state_dir.to_owned(),
            store,
            shared,
            spki: identity.spki,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            handshakes: Handshakes::default(),
            starts: Semaphore::new(CONCURRENT_STARTS),
            parent: Kept::default(),
            abandoned_keys: Mutex::new(found.abandoned_keys),
            device_link: AtomicBool::new(true),
            listening: Mutex::default(),
            forwards_changed: Notify::new(),
            _state_lock: state_lock,
        }))
    }

    /// Says that this run has no listener for devices, so claims are pointless.
    pub fn without_device_link(&self) {
        self.device_link.store(false, Ordering::Relaxed);
        let registry = self.registry();
        let mut devices = registry.devices.values();
        if devices.any(|device| device.lan().is_none()) {
            warn!("approved microcontrollers cannot connect: start with --listen to serve them");
        }
    }

    pub(crate) fn registry(&self) -> MutexGuard<'_, Registry> {
        lock(&self.shared.0)
    }

    /// Changes a device's files off the runtime. The device's lock is taken in
    /// the blocking closure, so a cancelled caller does not release it while
    /// the change goes on.
    async fn on_disk(
        &self,
        device: &Arc<Device>,
        change: impl FnOnce(&Store, &Device) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        let store = self.store.clone();
        let device = device.clone();
        tokio::task::spawn_blocking(move || {
            let _files = lock(&device.files);
            change(&store, &device)
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn save_record(&self, device: &Arc<Device>) -> io::Result<()> {
        self.on_disk(device, |store, device| {
            let record = lock(&device.record).clone();
            store.save(&device.id, &record)
        })
        .await
    }

    // ------------------------------------------------------------ nodes

    /// Starts the gateway's own node. The first start joins with the join key
    /// in the environment and fails if it cannot; later starts keep trying in
    /// the background, so devices do not wait for the control plane.
    pub async fn start_parent(
        self: &Arc<Self>,
        name: Option<String>,
    ) -> Result<(), latchet::Error> {
        let joined = self
            .state_dir
            .join(PARENT_DIR)
            .join(latchet_proto::naming::STATE_FILE)
            .is_file();
        let owner = Owner::Gateway { name };
        let node = if joined {
            None
        } else {
            let node = self.build(&owner).await?;
            // An approval can follow at once, before the task has run.
            *lock(&self.parent.node) = Some(node.clone());
            Some(node)
        };
        let runner = tokio::spawn(self.clone().keep_running(owner, node));
        *lock(&self.parent.runner) = Some(runner);
        Ok(())
    }

    /// Starts the child node of every approved device, a few at a time.
    pub fn start_children(self: &Arc<Self>) {
        let devices: Vec<_> = self.registry().devices.values().cloned().collect();
        for device in devices {
            self.run_child(device, None);
        }
    }

    fn run_child(self: &Arc<Self>, device: Arc<Device>, node: Option<Node>) {
        let owner = Owner::Device(device.clone());
        let runner = tokio::spawn(self.clone().keep_running(owner, node));
        *lock(&device.kept.runner) = Some(runner);
    }

    fn kept<'a>(&'a self, owner: &'a Owner) -> &'a Kept {
        match owner {
            Owner::Gateway { .. } => &self.parent,
            Owner::Device(device) => &device.kept,
        }
    }

    async fn build(&self, owner: &Owner) -> Result<Node, latchet::Error> {
        match owner {
            Owner::Gateway { name } => {
                let mut builder = Node::builder().state_dir(self.state_dir.join(PARENT_DIR));
                if let Some(name) = name {
                    builder = builder.name(name);
                }
                builder.join_from_env().build().await
            }
            Owner::Device(device) => {
                // Never closed, so there is always a permit to wait for.
                let _permit = self.starts.acquire().await.ok();
                Node::builder()
                    .state_dir(self.store.node_dir(&device.id))
                    .name(&device.name())
                    .build()
                    .await
            }
        }
    }

    /// Keeps one node running until it is cancelled. A node that stops for a
    /// reason that can pass is built again, later each time.
    async fn keep_running(self: Arc<Self>, owner: Owner, mut node: Option<Node>) {
        let kept = self.kept(&owner);
        let mut backoff = Duration::from_secs(1);
        loop {
            let built = match node.take() {
                Some(node) => Ok(node),
                // Dropping the start cancels it.
                None => tokio::select! {
                    biased;
                    () = kept.cancelled() => return,
                    built = self.build(&owner) => built,
                },
            };
            let (error, stopped) = match built {
                Ok(node) => {
                    let started = Instant::now();
                    let Some(error) = self.run_node(&owner, &node).await else {
                        lock(&kept.node).take();
                        let _ = node.shutdown().await;
                        return;
                    };
                    if started.elapsed() > MAX_START_BACKOFF {
                        backoff = Duration::from_secs(1);
                    }
                    (error, Some(node))
                }
                Err(error) => {
                    warn!(node = %owner.label(), code = error.code.as_str(), "a node did not start");
                    (error.code, None)
                }
            };
            if removed(error) {
                if let Owner::Device(device) = &owner {
                    return self.child_removed(device).await;
                }
            }
            *lock(&kept.fault) = Some(error);
            if let Some(node) = stopped {
                lock(&kept.node).take();
                let _ = node.shutdown().await;
            }
            // That does not pass by itself. Another server key can: something
            // else on the way may have answered for the server.
            if removed(error) {
                warn!(node = %owner.label(), code = error.as_str(), "the node is not started again");
                return kept.cancelled().await;
            }
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                () = kept.cancelled() => return,
            }
            backoff = (backoff * 2).min(MAX_START_BACKOFF);
        }
    }

    /// Serves a node, and a child's ports, until its membership or its control
    /// client ends, which returns why, or it is cancelled.
    async fn run_node(&self, owner: &Owner, node: &Node) -> Option<ErrorCode> {
        let kept = self.kept(owner);
        let mut events = node.events();
        *lock(&kept.node) = Some(node.clone());
        *lock(&kept.fault) = None;
        let mut unpublished = Vec::new();
        match owner {
            Owner::Gateway { .. } => {
                info!(
                    name = node.name().as_deref().unwrap_or(""),
                    "gateway node ready"
                );
                let abandoned = std::mem::take(&mut *lock(&self.abandoned_keys));
                for key_id in abandoned {
                    revoke(node, &key_id).await;
                }
            }
            Owner::Device(device) => {
                if let Some(assigned) = node.name() {
                    self.keep_name(device, assigned).await;
                }
                // A rename that arrived before `events` was there.
                self.follow_name(owner, node).await;
                info!(device = %device.name(), identity = %device.identity(), "device node ready");
                if device.lan().is_none() {
                    unpublished = lock(&device.record).ports.clone();
                }
            }
        }
        let failure = |state| match state {
            ConnectionState::Failed(error) => Some(error.code),
            _ => None,
        };
        let mut ended = failure(node.status().state);
        // A listener outlives its node, so its task ends with this function.
        let mut accepting = JoinSet::new();
        let machine = async {
            match owner {
                Owner::Device(device) if device.lan().is_some() => stand_in(device, node).await,
                _ => std::future::pending().await,
            }
        };
        tokio::pin!(machine);
        while ended.is_none() && !*kept.cancel.borrow() {
            let mut failed = Vec::new();
            for port in unpublished.drain(..) {
                let Owner::Device(device) = owner else {
                    break;
                };
                match node.runtime_unstable().listen_tcp(port).await {
                    Ok(mut listener) => {
                        let device = device.clone();
                        accepting.spawn(async move {
                            while let Ok((stream, peer)) = listener.accept().await {
                                let name = peer.name.as_str().to_owned();
                                device.deliver(port, (PeerStream::new(stream), name));
                            }
                        });
                    }
                    Err(error) => {
                        warn!(device = %device.name(), port, code = error.code.as_str(), "a port was not published");
                        failed.push(port);
                    }
                }
            }
            unpublished = failed;
            tokio::select! {
                event = events.recv() => match event {
                    Some(NodeEvent::Control(ConnectionState::Failed(error))) => {
                        warn!(node = %owner.label(), code = error.code.as_str(), "a node left the network");
                        ended = Some(error.code);
                    }
                    // The node keeps trying by itself, but the operator has to
                    // see that something else answers for the server.
                    Some(NodeEvent::Control(ConnectionState::Reconnecting {
                        code: Some(code @ ErrorCode::ServerKeyChanged),
                        ..
                    })) => *lock(&kept.fault) = Some(code),
                    Some(NodeEvent::Control(ConnectionState::Registered)) => {
                        *lock(&kept.fault) = None;
                    }
                    Some(NodeEvent::Lagged { .. }) => {
                        self.follow_name(owner, node).await;
                        let state = node.status().state;
                        if state.is_registered() {
                            *lock(&kept.fault) = None;
                        }
                        ended = failure(state);
                    }
                    Some(NodeEvent::NetmapApplied { .. }) => self.follow_name(owner, node).await,
                    Some(_) => {}
                    None => kept.cancelled().await,
                },
                () = tokio::time::sleep(PUBLISH_RETRY), if !unpublished.is_empty() => {}
                () = &mut machine => {}
                () = kept.cancelled() => {}
            }
        }
        ended
    }

    /// Changes a device's record and writes it when `change` says so. Nothing is
    /// written for a device that is being removed, whose files are going away.
    async fn update_record(&self, device: &Arc<Device>, change: impl FnOnce(&mut Record) -> bool) {
        if !change(&mut lock(&device.record)) {
            return;
        }
        if self.save_kept(device).await.is_err() {
            warn!(device = %device.name(), code = "io_error", "the device record was not updated");
        }
    }

    pub(crate) async fn save_kept(&self, device: &Arc<Device>) -> io::Result<()> {
        self.on_disk(device, |store, device| {
            // Read under the lock: a removal that came first leaves nothing
            // to write.
            if *device.kept.cancel.borrow() {
                return Ok(());
            }
            let record = lock(&device.record).clone();
            store.save(&device.id, &record)
        })
        .await
    }

    /// Records the name the server gave a child, which is the one its removal
    /// command needs. It differs from the approved one when that was taken.
    async fn keep_name(&self, device: &Arc<Device>, assigned: String) {
        self.update_record(device, |record| {
            let changed = record.name != assigned;
            record.name = assigned;
            changed
        })
        .await;
    }

    /// A child can be renamed on the server while it runs.
    async fn follow_name(&self, owner: &Owner, node: &Node) {
        let map = node.runtime_unstable().netmap();
        if let (Owner::Device(device), Some(map)) = (owner, map) {
            let name = map.self_node.name.as_str().to_owned();
            self.keep_name(device, name).await;
        }
    }

    /// Records where a device connected from. An approval that is not finished
    /// writes its record itself. A device that keeps moving does not make the
    /// gateway write each time.
    async fn keep_address(&self, device: &Arc<Device>, address: IpAddr) {
        self.update_record(device, |record| {
            record.address = Some(address);
            let mut written = lock(&device.address_written);
            let due = written
                .1
                .is_none_or(|at| at.elapsed() >= ADDRESS_WRITE_INTERVAL);
            let write = written.0 != Some(address) && due && record.status == Status::Active;
            if write {
                *written = (Some(address), Some(Instant::now()));
            }
            write
        })
        .await;
    }

    /// Unpins a device so that no new session of it can start, and ends the
    /// ones it has. Only one caller gets the device.
    fn take(&self, spki: &[u8]) -> Option<Arc<Device>> {
        let mut registry = self.registry();
        let device = registry.devices.remove(spki)?;
        registry.removing.insert(device.id.clone(), None);
        device.kept.cancel.send_replace(true);
        self.forwards_changed.notify_one();
        Some(device)
    }

    async fn delete(&self, device: &Arc<Device>) -> io::Result<()> {
        let result = self
            .on_disk(device, |store, device| store.remove(&device.id))
            .await;
        let mut registry = self.registry();
        if result.is_ok() {
            registry.removing.remove(&device.id);
        } else {
            let kept = Some(device.clone());
            registry.removing.insert(device.id.clone(), kept);
        }
        result
    }

    /// The administrator removed the child, so its keys are worth nothing.
    async fn child_removed(&self, device: &Arc<Device>) {
        let taken = self.take(&device.spki);
        let node = lock(&device.kept.node).take();
        if let Some(node) = node {
            let _ = node.shutdown().await;
        }
        if taken.is_none() {
            return;
        }
        match self.delete(device).await {
            Ok(()) => info!(
                device = %device.name(),
                identity = %device.identity(),
                "device removed by the administrator"
            ),
            Err(_) => {
                warn!(device = %device.name(), code = "io_error", "device files were not deleted")
            }
        }
    }

    /// Stops every node, so peers learn that the gateway is gone.
    pub async fn shutdown(&self) {
        let devices: Vec<_> = self.registry().devices.values().cloned().collect();
        let mut runners = Vec::new();
        for device in &devices {
            device.kept.cancel.send_replace(true);
            runners.extend(lock(&device.kept.runner).take());
        }
        let parent = lock(&self.parent.runner).take();
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
            for runner in runners {
                let _ = runner.await;
            }
            // Last, so that the children leave while the gateway is a member.
            self.parent.cancel.send_replace(true);
            if let Some(parent) = parent {
                let _ = parent.await;
            }
        })
        .await;
    }

    // ------------------------------------------------------------ changes

    pub(crate) fn claim_open(&self, duration: Duration) -> Result<Answer, Failure> {
        if !self.device_link.load(Ordering::Relaxed) {
            return Err(Failure::new(
                "not_listening",
                "This gateway does not listen for devices.",
                "Start it with --listen IP:PORT, the address the devices connect to.",
            ));
        }
        let opened = self.registry().claims.open(Instant::now(), duration);
        info!(seconds = opened.as_secs(), "claim mode opened");
        Ok(Answer::ClaimMode(ClaimMode {
            open: true,
            seconds_left: opened.as_secs(),
        }))
    }

    pub(crate) fn claim_close(&self) -> Answer {
        self.registry().claims.close();
        info!("claim mode closed");
        Answer::ClaimMode(ClaimMode {
            open: false,
            seconds_left: 0,
        })
    }

    fn listed(&self, device: &Device, interfaces: Option<&Interfaces>) -> ApprovedDevice {
        let status = lock(&device.record).status;
        let fault = *lock(&device.kept.fault);
        let running = lock(&device.kept.node).is_some();
        let refused = device
            .lan()
            .zip(interfaces)
            .and_then(|(address, found)| lan::check(address, found).err());
        let (state, error) = match (status, fault, running) {
            (Status::Joining, ..) => ("joining", fault.map(ErrorCode::as_str)),
            (Status::Active, Some(code), _) => ("failed", Some(code.as_str())),
            (Status::Active, None, _) if refused.is_some() => {
                ("failed", refused.map(lan::Refused::code))
            }
            (Status::Active, None, false) => ("starting", None),
            (Status::Active, None, true) => ("ready", None),
        };
        let mut shown = device.shown(&self.spki, state, error);
        self.show_forwards(device, &mut shown, interfaces);
        shown
    }

    /// Adds where the machine has to connect to, and what keeps it from there.
    fn show_forwards(
        &self,
        device: &Device,
        shown: &mut ApprovedDevice,
        interfaces: Option<&Interfaces>,
    ) {
        let (Some(machine), false) = (shown.address, shown.forwards.is_empty()) else {
            return;
        };
        shown.forward_address = interfaces.and_then(|found| found.address_facing(machine));
        let listening = lock(&self.listening);
        let dial_faults = lock(&device.forward_faults);
        let mut forward_errors = Vec::new();
        for forward in &shown.forwards {
            let bind_fault = shown
                .forward_address
                .and_then(|host| *listening.get(&SocketAddr::new(host, forward.listen))?);
            // Prefer an active bind fault over a prior dial fault because
            // traffic cannot reach the dial path while the port is closed.
            let code = bind_fault.or_else(|| dial_faults.get(&forward.listen).copied());
            if let Some(code) = code {
                forward_errors.push(ForwardError {
                    forward: forward.clone(),
                    code: code.to_owned(),
                });
            }
        }
        drop(dial_faults);
        drop(listening);
        let machine_fault = *lock(&device.machine_fault);
        shown.forward_error = machine_fault
            .map(str::to_owned)
            .or_else(|| forward_errors.first().map(|entry| entry.code.clone()));
        shown.forward_errors = forward_errors;
    }

    pub(crate) fn devices(&self) -> Answer {
        self.devices_with_interfaces(|| Interfaces::read().ok())
    }

    fn devices_with_interfaces(
        &self,
        read_interfaces: impl FnOnce() -> Option<Interfaces>,
    ) -> Answer {
        let now = Instant::now();
        let (remaining, pending, snapshot) = {
            let mut registry = self.registry();
            let remaining = registry.claims.remaining(now);
            let pending = registry
                .claims
                .pending(now)
                .iter()
                .map(|entry| PendingDevice {
                    code: code::claim_code(&entry.spki, &self.spki),
                    fingerprint: code::fingerprint(&entry.spki),
                    address: entry.address.to_string(),
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                })
                .collect();
            let snapshot: Vec<Arc<Device>> = registry.devices.values().cloned().collect();
            (remaining, pending, snapshot)
        };
        let interfaces = snapshot
            .iter()
            .any(|device| device.lan().is_some())
            .then(read_interfaces)
            .flatten();
        let mut approved: Vec<_> = snapshot
            .iter()
            .map(|device| self.listed(device, interfaces.as_ref()))
            .collect();
        approved.sort_by(|a, b| a.name.cmp(&b.name));
        Answer::Devices(Devices {
            claim_mode: self.device_link.load(Ordering::Relaxed).then(|| ClaimMode {
                open: remaining.is_some(),
                seconds_left: remaining.map_or(0, |left| left.as_secs()),
            }),
            gateway_error: lock(&self.parent.fault).map(|code| code.as_str().to_owned()),
            approved,
            pending,
        })
    }

    /// Records the approval of a pending claim; the join follows.
    async fn admit(
        &self,
        typed: &str,
        name: &str,
        tags: &[String],
        ports: &[u16],
    ) -> Result<Arc<Device>, Failure> {
        let typed = code::normalize(typed).ok_or_else(|| {
            Failure::invalid(
                "That is not a claim code.",
                "Copy the code that `devices` shows.",
            )
        })?;
        check_request(name, tags, ports)?;
        let (spki, device) = {
            let now = Instant::now();
            let mut registry = self.registry();
            let mut matches = registry
                .claims
                .pending(now)
                .iter()
                .filter(|entry| code::claim_code(&entry.spki, &self.spki) == typed)
                .map(|entry| entry.spki.clone())
                .collect::<Vec<_>>();
            if matches.len() > 1 {
                return Err(Failure::new(
                    "ambiguous",
                    "Two pending devices show that code.",
                    "Restart one of them with a new key and approve again.",
                ));
            }
            let spki = matches.pop().ok_or_else(|| {
                Failure::new(
                    "not_found",
                    "No pending device shows that code.",
                    "Run `devices`; a claim expires 10 minutes after the last request.",
                )
            })?;
            registry.has_room(&spki, name)?;
            let record = Record {
                key: hex::encode(&spki),
                name: name.to_owned(),
                tags: tags.to_vec(),
                ports: ports.to_vec(),
                status: Status::Joining,
                key_id: None,
                address: None,
                lan: None,
                forwards: Vec::new(),
                hardware: None,
            };
            let device = Device::new(spki.clone(), record);
            registry.devices.insert(spki.clone(), device.clone());
            (spki, device)
        };
        self.write_new(&device).await?;
        // Only now: after a failed write the claim is still there to approve.
        self.registry().claims.remove(&spki);
        Ok(device)
    }

    /// Writes the record of a device that was just entered, or takes the device
    /// out again.
    async fn write_new(&self, device: &Arc<Device>) -> Result<(), Failure> {
        // An unfinished attempt can have left a node here. For a machine without
        // a key only the name is the same, and that node may have other tags.
        let cleared = match device.lan() {
            Some(_) => {
                self.on_disk(device, |store, device| store.remove(&device.id))
                    .await
            }
            None => Ok(()),
        };
        let written = match cleared {
            Ok(()) => self.save_record(device).await,
            failed => failed,
        };
        if let Err(error) = written {
            device.kept.cancel.send_replace(true);
            let mut registry = self.registry();
            if registry
                .devices
                .get(&device.spki)
                .is_some_and(|current| Arc::ptr_eq(current, device))
            {
                registry.devices.remove(&device.spki);
            }
            return Err(Failure::io(error));
        }
        Ok(())
    }

    /// Takes back an approval whose child never joined.
    async fn undo(&self, device: &Arc<Device>) {
        let taken = self.take(&device.spki);
        let result = self
            .on_disk(device, |store, device| {
                if store.node_dir(&device.id).exists() {
                    // The server may know this identity although the join
                    // failed here; keeping it means a device with a key never
                    // gets a second child.
                    store.unapprove(&device.id)
                } else {
                    store.remove(&device.id)
                }
            })
            .await;
        self.registry().removing.remove(&device.id);
        if result.is_err() && taken.is_some() {
            warn!(device = %device.name(), code = "io_error", "an approval was not undone on disk");
        }
    }

    pub(crate) async fn approve(
        self: &Arc<Self>,
        typed: &str,
        name: &str,
        tags: &[String],
        ports: &[u16],
    ) -> Result<Answer, Failure> {
        let parent = self.parent_node()?;
        let device = self.admit(typed, name, tags, ports).await?;
        self.enrol(&parent, device).await
    }

    fn parent_node(&self) -> Result<Node, Failure> {
        lock(&self.parent.node).clone().ok_or_else(|| {
            Failure::new(
                "gateway_not_ready",
                "The gateway's own node is not connected yet.",
                "Check the gateway log and try again.",
            )
        })
    }

    /// Gives a machine of the local network that cannot run Latchet a node.
    /// Its address is all that identifies it, so there is nothing to claim.
    pub(crate) async fn add(
        self: &Arc<Self>,
        address: IpAddr,
        name: &str,
        tags: &[String],
        ports: &[u16],
        forwards: &[Forward],
    ) -> Result<Answer, Failure> {
        let parent = self.parent_node()?;
        check_request(name, tags, ports)?;
        if ports.is_empty() && forwards.is_empty() {
            return Err(Failure::invalid(
                "Say which port of the machine peers may reach, or where it may connect to.",
                "Pass --publish tcp:PORT or --forward tcp:PORT=NODE:PORT, once for each.",
            ));
        }
        check_address(address)?;
        check_forwards(address, forwards)?;
        self.check_listen(address, forwards)?;
        let device = {
            let mut registry = self.registry();
            let spki = registry.free_lan_key(name);
            registry.has_room(&spki, name)?;
            registry.is_free(address, name)?;
            let device = Device::new(
                spki.clone(),
                Record {
                    key: hex::encode(&spki),
                    name: name.to_owned(),
                    tags: tags.to_vec(),
                    ports: ports.to_vec(),
                    status: Status::Joining,
                    key_id: None,
                    address: None,
                    lan: Some(address),
                    forwards: forwards.to_vec(),
                    hardware: None,
                },
            );
            registry.devices.insert(spki, device.clone());
            device
        };
        self.write_new(&device).await?;
        self.enrol(&parent, device).await
    }

    /// Gives a machine another address, other ports or other forwards. Its node
    /// stays, and so do the access rules that name it.
    pub(crate) async fn change(
        &self,
        name: &str,
        address: Option<IpAddr>,
        ports: Option<&[u16]>,
        forwards: Option<&[Forward]>,
    ) -> Result<Answer, Failure> {
        if let Some(address) = address {
            check_address(address)?;
        }
        if let Some(ports) = ports {
            check_ports(ports)?;
        }
        let before;
        let device = {
            let registry = self.registry();
            if let Some(address) = address {
                registry.is_free(address, name)?;
            }
            let mut devices = registry.devices.values();
            let device = devices.find(|device| device.name() == name).cloned();
            let device = device.ok_or_else(unknown_name)?;
            let mut record = lock(&device.record);
            if record.lan.is_none() {
                return Err(Failure::invalid(
                    "That device has a key of its own, so it has no address to change.",
                    "To give it other ports, forget it and approve it again.",
                ));
            }
            if record.status == Status::Joining {
                return Err(busy());
            }
            let next_ports = ports.unwrap_or(&record.ports);
            let next_forwards = forwards.unwrap_or(&record.forwards);
            if next_ports.is_empty() && next_forwards.is_empty() {
                return Err(Failure::invalid(
                    "A machine needs at least one published port or forward.",
                    "Keep a port or forward, or run `latchet-gateway forget` to drop the machine.",
                ));
            }
            before = record.clone();
            let machine = address.or(record.lan);
            // A change of the published ports has nothing to do with them.
            if let (Some(machine), true) = (machine, address.is_some() || forwards.is_some()) {
                check_forwards(machine, next_forwards)?;
                self.check_listen(machine, next_forwards)?;
            }
            record.lan = machine;
            if address.is_some() {
                // Said again for the same address, the machine was replaced.
                record.hardware = None;
            }
            if let Some(forwards) = forwards {
                record.forwards = forwards.to_vec();
            }
            if let Some(ports) = ports {
                record.ports = ports.to_vec();
            }
            drop(record);
            device
        };
        if let Err(error) = self.save_kept(&device).await {
            let mut record = lock(&device.record);
            record.lan = before.lan;
            record.ports = before.ports;
            record.forwards = before.forwards;
            record.hardware = before.hardware;
            // The periodic check may have acted on the change meanwhile.
            device.changed.send_replace(());
            self.forwards_changed.notify_one();
            return Err(Failure::io(error));
        }
        device.clear_all_forward_faults();
        device.changed.send_replace(());
        self.forwards_changed.notify_one();
        info!(device = %name, identity = %device.identity(), "machine changed");
        let interfaces = device.lan().and_then(|_| Interfaces::read().ok());
        Ok(Answer::Changed {
            changed: self.listed(&device, interfaces.as_ref()),
        })
    }

    /// Joins the node of a device that was just entered and starts to serve it.
    async fn enrol(
        self: &Arc<Self>,
        parent: &Node,
        device: Arc<Device>,
    ) -> Result<Answer, Failure> {
        let node = match self.join(parent, &device).await {
            Ok(node) => node,
            Err(failure) => {
                warn!(device = %device.name(), code = %failure.code, "a device was not approved");
                return Err(failure);
            }
        };
        let state = if node.is_some() { "ready" } else { "starting" };
        // Until the record says active, `forget` waits, so it cannot run
        // between the join and the task that owns the node.
        let assigned = node.as_ref().and_then(Node::name);
        self.run_child(device.clone(), node);
        self.update_record(&device, |current| {
            current.status = Status::Active;
            current.key_id = None;
            if let Some(assigned) = assigned {
                current.name = assigned;
            }
            true
        })
        .await;
        self.forwards_changed.notify_one();
        info!(device = %device.name(), identity = %device.identity(), "device approved");
        let mut shown = device.shown(&self.spki, state, None);
        let interfaces = (shown.address.is_some() && !shown.forwards.is_empty())
            .then(|| Interfaces::read().ok())
            .flatten();
        self.show_forwards(&device, &mut shown, interfaces.as_ref());
        Ok(Answer::Approved(shown))
    }

    /// Gives an admitted device its child node. `None` means the child is a
    /// member already and its node starts in the background.
    async fn join(
        self: &Arc<Self>,
        parent: &Node,
        device: &Arc<Device>,
    ) -> Result<Option<Node>, Failure> {
        if self.store.joined(&device.id) {
            return Ok(None);
        }
        let (name, tags) = {
            let record = lock(&device.record);
            (record.name.clone(), record.tags.clone())
        };
        let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
        let key = match parent
            .runtime_unstable()
            .mint_persistent_child_key(&tags, CHILD_ADMISSION)
            .await
        {
            Ok(key) => key,
            Err(error) => {
                self.undo(device).await;
                return Err(Failure::new(
                    error.code.as_str(),
                    &error.message,
                    &error.hint,
                ));
            }
        };
        lock(&device.record).key_id.clone_from(&key.key_id);
        if let Err(error) = self.save_record(device).await {
            if let Some(key_id) = &key.key_id {
                revoke(parent, key_id).await;
            }
            self.undo(device).await;
            return Err(Failure::io(error));
        }
        let built = Node::builder()
            .state_dir(self.store.node_dir(&device.id))
            .name(&name)
            .join_token(key.token)
            .build()
            .await;
        match built {
            Ok(node) => Ok(Some(node)),
            Err(error) => {
                // Admitted, and only the first network map is missing.
                if !removed(error.code) && self.store.joined(&device.id) {
                    return Ok(None);
                }
                if let Some(key_id) = &key.key_id {
                    revoke(parent, key_id).await;
                }
                if removed(error.code) {
                    // An identity the administrator removed is never reused.
                    let _ = self
                        .on_disk(device, |store, device| store.remove(&device.id))
                        .await;
                }
                self.undo(device).await;
                Err(Failure::new(
                    error.code.as_str(),
                    &error.message,
                    &error.hint,
                ))
            }
        }
    }

    pub(crate) async fn forget(&self, name: &str) -> Result<Answer, Failure> {
        // Claimed by marking it in progress, so only one caller retries it.
        let retried = self
            .registry()
            .removing
            .values_mut()
            .find(|kept| kept.as_ref().is_some_and(|device| device.name() == name))
            .and_then(Option::take);
        let device = match retried {
            Some(device) => device,
            None => {
                let found = self
                    .registry()
                    .devices
                    .values()
                    .find(|device| device.name() == name)
                    .map(|device| (device.spki.clone(), lock(&device.record).status));
                let (spki, status) = found.ok_or_else(unknown_name)?;
                if status == Status::Joining {
                    return Err(busy());
                }
                self.take(&spki).ok_or_else(busy)?
            }
        };
        let runner = lock(&device.kept.runner).take();
        if let Some(runner) = runner {
            let _ = runner.await;
        }
        // A node that has not come up in this run may be recorded under the
        // name that was asked for.
        let (assigned, node_key) = self.store.registered(&device.id).unzip();
        self.delete(&device).await.map_err(|error| Failure {
            hint: "Fix the state directory, then run `forget` again.".to_owned(),
            ..Failure::io(error)
        })?;
        info!(device = %name, identity = %device.identity(), "device forgotten");
        Ok(Answer::Forgotten {
            forgotten: name.to_owned(),
            remove_node_command: format!(
                "latchet-server admin node remove {}",
                assigned.as_deref().unwrap_or(name)
            ),
            node_key,
        })
    }

    // ------------------------------------------------------------ device link

    /// Serves devices on `listener` until the task is dropped.
    pub async fn serve_devices(self: Arc<Self>, listener: TcpListener, sources: Arc<Sources>) {
        loop {
            let (stream, address) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(_) => {
                    // Out of file descriptors, for one; do not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // Before a handshake slot, which a refused source must not take.
            if !sources.allows(address.ip()) {
                continue;
            }
            let slot = self
                .handshakes
                .enter(address.ip(), || self.approved_addresses());
            tokio::spawn(self.clone().session(stream, address, slot));
        }
    }

    fn approved_addresses(&self) -> HashSet<IpAddr> {
        let registry = self.registry();
        let devices = registry.devices.values();
        devices
            .filter_map(|device| lock(&device.record).address)
            .collect()
    }

    async fn session(
        self: Arc<Self>,
        stream: TcpStream,
        address: SocketAddr,
        mut slot: HandshakeSlot,
    ) {
        let admitted = tokio::select! {
            _ = &mut slot.ended => return,
            admitted = self.authenticate(stream, address) => admitted,
        };
        let Some((device, mut newer, tls, socket)) = admitted else {
            return;
        };
        drop(slot);
        tokio::select! {
            biased;
            () = device.kept.cancelled() => {}
            _ = &mut newer => {
                debug!(device = %device.name(), code = "session_limit", "an older session was ended");
            }
            () = self.serve(&device, tls, socket, address) => {}
        }
    }

    /// Everything of a session that runs under its handshake slot. Returns a
    /// session of an approved device; any other one is over when this returns.
    async fn authenticate(
        &self,
        stream: TcpStream,
        address: SocketAddr,
    ) -> Option<(
        Arc<Device>,
        oneshot::Receiver<()>,
        TlsStream<TcpStream>,
        socket2::Socket,
    )> {
        sys::keepalive(&stream).ok()?;
        sys::user_timeout(&stream).ok()?;
        // A small message must not wait for the device's delayed ACK.
        stream.set_nodelay(true).ok()?;
        let socket = sys::watch_socket(&stream).ok()?;
        let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            match self.acceptor.accept(stream).into_fallible().await {
                Ok(tls) => Some(tls),
                // Closed like any refused session, so the alert arrives.
                Err((_, mut stream)) => {
                    let _ = stream.shutdown().await;
                    drain(&mut stream).await;
                    None
                }
            }
        })
        .await;
        let Ok(Some(mut tls)) = accepted else {
            debug!(address = %address, code = "handshake_failed", "a handshake failed");
            return None;
        };
        let spki = (tls.get_ref().1.alpn_protocol() == Some(ALPN))
            .then(|| tls.get_ref().1.peer_certificates())
            .flatten()
            .and_then(|chain| chain.first())
            .and_then(|certificate| subject_public_key(certificate).ok())
            .map(<[u8]>::to_vec);
        let Some(spki) = spki else {
            close(tls).await;
            return None;
        };
        let device = self.registry().devices.get(&spki).cloned();
        let Some(device) = device else {
            // A key nobody approved gets one claim, and counts as a handshake
            // until it has sent it.
            if let Some(Request::Claim) = read_request(&mut tls).await {
                self.claim(&mut tls, &spki, address.ip()).await;
            }
            close(tls).await;
            return None;
        };
        self.keep_address(&device, address.ip().to_canonical())
            .await;
        let newer = device.sessions.enter();
        Some((device, newer, tls, socket))
    }

    async fn claim(&self, tls: &mut TlsStream<TcpStream>, spki: &[u8], address: IpAddr) {
        let answer = {
            let mut registry = self.registry();
            match registry.devices.get(spki) {
                // Approved while this session was open.
                Some(device) => device.claim_answer(),
                None => match registry.claims.claim(Instant::now(), spki, address) {
                    Claimed::Pending => Some(CLAIM_PENDING),
                    Claimed::Full => Some(CLAIM_FULL),
                    Claimed::Silent => None,
                },
            }
        };
        let Some(answer) = answer else {
            return;
        };
        debug!(fingerprint = %code::fingerprint(spki), address = %address, answer, "claim");
        let _ = tls.write_all(&[answer]).await;
    }

    async fn serve(
        &self,
        device: &Arc<Device>,
        mut tls: TlsStream<TcpStream>,
        socket: socket2::Socket,
        address: SocketAddr,
    ) {
        let Some(request) = read_request(&mut tls).await else {
            return close(tls).await;
        };
        match request {
            Request::Claim => {
                if let Some(answer) = device.claim_answer() {
                    let _ = tls.write_all(&[answer]).await;
                }
                close(tls).await;
            }
            Request::Dial { port, target } => {
                let node = lock(&device.kept.node).clone();
                let dialled = match node {
                    // The node refuses what its own allow list does not admit
                    // before anything is sent.
                    Some(node) => match tokio::time::timeout(
                        DIAL_TIMEOUT,
                        node.runtime_unstable()
                            .dial_tcp_target(&Target::from(target.as_str()), port),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => Ok(stream),
                        Ok(Err(error)) => {
                            debug!(device = %device.name(), address = %address, code = error.code.as_str(), "a dial failed");
                            Err(dial_status(error.code))
                        }
                        Err(_) => Err(STATUS_UNREACHABLE),
                    },
                    None => Err(STATUS_UNREACHABLE),
                };
                match dialled {
                    Ok(stream) => {
                        let stream = PeerStream::new(stream);
                        if tls.write_all(&[STATUS_OK]).await.is_ok() {
                            relay(tls, stream, &socket).await;
                        }
                    }
                    Err(status) => {
                        let _ = tls.write_all(&[status]).await;
                        close(tls).await;
                    }
                }
            }
            Request::Accept { port } => {
                if !lock(&device.record).ports.contains(&port) {
                    let _ = tls.write_all(&[STATUS_NOT_PUBLISHED]).await;
                    return close(tls).await;
                }
                let waiting = device.wait_on(port);
                let mut unexpected = [0u8; 1];
                let inbound = tokio::select! {
                    inbound = waiting => inbound.ok(),
                    // A waiting device has nothing to say; data or the end of
                    // its stream ends the wait.
                    _ = tls.read(&mut unexpected) => None,
                };
                let Some((stream, peer)) = inbound else {
                    return close(tls).await;
                };
                let Some(length) = u8::try_from(peer.len())
                    .ok()
                    .filter(|_| is_name(peer.as_bytes()))
                else {
                    return close(tls).await;
                };
                let mut header = vec![STATUS_OK, length];
                header.extend_from_slice(peer.as_bytes());
                if tls.write_all(&header).await.is_ok() && tls.flush().await.is_ok() {
                    relay(tls, stream, &socket).await;
                }
            }
        }
    }
}

/// What an approval says about the new node, checked before anything is asked
/// of the server.
fn check_request(name: &str, tags: &[String], ports: &[u16]) -> Result<(), Failure> {
    NodeName::parse(name).map_err(|_| {
        Failure::invalid(
            "That is not a valid node name.",
            "Use lowercase letters, digits and hyphens.",
        )
    })?;
    if tags.is_empty() || tags.len() > MAX_TAGS {
        return Err(Failure::invalid(
            "A device needs 1 to 16 tags.",
            "Pass --tag with tags the gateway's join key may delegate.",
        ));
    }
    check_ports(ports)
}

fn check_ports(ports: &[u16]) -> Result<(), Failure> {
    let distinct: HashSet<_> = ports.iter().collect();
    if ports.len() > MAX_PUBLISHED_PORTS || distinct.len() != ports.len() || ports.contains(&0) {
        return Err(Failure::invalid(
            "A device publishes at most 4 different ports.",
            "Pass --publish tcp:PORT once for each.",
        ));
    }
    Ok(())
}

/// Whether the gateway can stand in for the machine at `address`.
fn check_address(address: IpAddr) -> Result<(), Failure> {
    let interfaces = Interfaces::read().map_err(|error| {
        Failure::new(
            "io_error",
            &format!("The network interfaces could not be listed: {error}."),
            "Check the host network configuration and try again.",
        )
    })?;
    lan::check(address, &interfaces).map_err(|refused| {
        let (message, hint) = refused.explain(address);
        Failure::new(refused.code(), &message, hint)
    })
}

fn unknown_name() -> Failure {
    Failure::new(
        "not_found",
        "This gateway has no device of that name.",
        "Run `devices` to see the names.",
    )
}

fn busy() -> Failure {
    Failure::new(
        "busy",
        "That device is being approved or removed.",
        "Try again in a moment.",
    )
}

/// Publishes the ports of a machine that has no key on its node, and connects
/// the peers that dial them to the machine, until it is dropped.
async fn stand_in(device: &Device, node: &Node) {
    let options = ExposeOptions {
        on_demand: true,
        cut_on_close: true,
        ..ExposeOptions::default()
    };
    let mut changed = device.changed.subscribe();
    let mut served = None;
    // Closing or dropping one withdraws its port and ends its connections.
    let mut exposed: Vec<ExposeHandle> = Vec::new();
    loop {
        let (address, ports) = {
            let record = lock(&device.record);
            (record.lan, record.ports.clone())
        };
        let Some(address) = address else {
            return std::future::pending().await;
        };
        let refused = refused_now(address);
        if let (Some(refused), false) = (refused, exposed.is_empty()) {
            warn!(device = %device.name(), %address, code = refused.code(), "a machine is not served from here now");
        }
        if refused.is_some() || served != Some(address) {
            for handle in exposed.drain(..) {
                handle.closed().await;
            }
        }
        exposed.retain(|handle| ports.contains(&handle.port()));
        served = Some(address);
        if refused.is_none() {
            for port in &ports {
                if exposed.iter().any(|handle| handle.port() == *port) {
                    continue;
                }
                let target = SocketAddr::new(address, *port).to_string();
                let node = node.runtime_unstable();
                match node.expose_tcp_with_options(*port, target, options).await {
                    Ok(handle) => exposed.push(handle),
                    Err(error) => {
                        warn!(device = %device.name(), port, code = error.code.as_str(), "a port was not published");
                    }
                }
            }
        }
        let wait = if exposed.len() < ports.len() {
            PUBLISH_RETRY
        } else {
            LAN_CHECK
        };
        tokio::select! {
            _ = changed.changed() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// Why this host cannot stand in for the machine at `address` now. Interfaces
/// that cannot be listed say nothing about it.
fn refused_now(address: IpAddr) -> Option<lan::Refused> {
    lan::check(address, &Interfaces::read().ok()?).err()
}

fn removed(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
}

async fn revoke(parent: &Node, key_id: &str) {
    if let Err(error) = parent.revoke_child_key(key_id).await {
        warn!(
            code = error.code.as_str(),
            "an unused child key was not revoked"
        );
    }
}

fn dial_status(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::PolicyDenied => STATUS_POLICY_DENIED,
        ErrorCode::PortNotPublished => STATUS_NOT_PUBLISHED,
        ErrorCode::Unsupported => STATUS_UNSUPPORTED,
        _ => STATUS_UNREACHABLE,
    }
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<Request> {
    let read = async {
        let mut buffer = [0u8; MAX_REQUEST_LEN];
        let mut have = 0;
        loop {
            match parse(&buffer[..have]).ok()? {
                Parsed::Done(request) => return Some(request),
                Parsed::Need(total) => {
                    stream.read_exact(buffer.get_mut(have..total)?).await.ok()?;
                    have = total;
                }
            }
        }
    };
    tokio::time::timeout(REQUEST_TIMEOUT, read).await.ok()?
}

/// Ends a session so that the device receives everything sent to it:
/// `close_notify`, then FIN, and whatever the device still sends is read so
/// that closing the socket does not reset the connection.
async fn close(mut tls: TlsStream<TcpStream>) {
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        let _ = tls.shutdown().await;
        drain(tls.get_mut().0).await;
    })
    .await;
}

async fn drain(stream: &mut TcpStream) {
    let mut sink = [0u8; 1024];
    let mut left = MAX_DRAIN;
    while left > 0 {
        match stream.read(&mut sink).await {
            Ok(0) | Err(_) => break,
            Ok(read) => left = left.saturating_sub(read),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn refused(gateway: &Gateway, code: &str, name: &str, ports: &[u16]) -> String {
        match gateway
            .admit(code, name, &["device".to_owned()], ports)
            .await
        {
            Ok(device) => panic!("approved {}", device.name()),
            Err(failure) => failure.code,
        }
    }

    #[test]
    fn the_name_of_a_renamed_machine_can_be_used_again() {
        let dir = std::env::temp_dir().join(format!("mcu-rekey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();
        let spki = lan_key("cam");
        let record = Record {
            key: hex::encode(&spki),
            name: "front".to_owned(),
            tags: Vec::new(),
            ports: Vec::new(),
            status: Status::Active,
            key_id: None,
            address: None,
            lan: Some(IpAddr::from([192, 0, 2, 1])),
            forwards: Vec::new(),
            hardware: None,
        };
        let mut registry = gateway.registry();
        registry
            .devices
            .insert(spki.clone(), Device::new(spki.clone(), record));
        let fresh = registry.free_lan_key("cam");
        assert_ne!(fresh, spki);
        assert!(registry.has_room(&fresh, "cam").is_ok());
        assert_eq!(registry.free_lan_key("yard"), lan_key("yard"));
        drop(registry);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_newest_waiting_session_is_served_first() {
        let mut waiters = Vec::new();
        let (sender, mut older) = oneshot::channel();
        waiters.push(sender);
        let (sender, mut newer) = oneshot::channel();
        waiters.push(sender);
        hand_over(&mut waiters, 1);
        assert_eq!(newer.try_recv(), Ok(1));
        assert!(older.try_recv().is_err());
        hand_over(&mut waiters, 2);
        assert_eq!(older.try_recv(), Ok(2));
    }

    #[tokio::test]
    async fn a_device_that_keeps_moving_is_written_once() {
        let dir = std::env::temp_dir().join(format!("mcu-moving-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();
        let spki = b"moving".to_vec();
        let record = Record {
            key: hex::encode(&spki),
            name: "sensor".to_owned(),
            tags: Vec::new(),
            ports: Vec::new(),
            status: Status::Active,
            key_id: None,
            address: None,
            lan: None,
            forwards: Vec::new(),
            hardware: None,
        };
        let device = Device::new(spki, record);
        let file = dir.join("devices").join(&device.id).join("device.json");
        let [first, second] = [1, 2].map(|last| IpAddr::from([192, 0, 2, last]));

        gateway.keep_address(&device, first).await;
        let written = std::fs::read_to_string(&file).unwrap();
        gateway.keep_address(&device, second).await;
        assert_eq!(lock(&device.record).address, Some(second));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), written);

        lock(&device.address_written).1 = None;
        gateway.keep_address(&device, second).await;
        assert_ne!(std::fs::read_to_string(&file).unwrap(), written);
        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_approval_stays_inside_the_port_and_device_limits() {
        let dir = std::env::temp_dir().join(format!("mcu-admit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();
        let address = IpAddr::from([192, 0, 2, 1]);
        {
            let mut registry = gateway.registry();
            registry.claims.open(Instant::now(), MAX_CLAIM_MODE);
            registry.claims.claim(Instant::now(), b"waiting", address);
        }
        let code = code::claim_code(b"waiting", &gateway.spki);
        let too_many: Vec<u16> = (1..=MAX_PUBLISHED_PORTS as u16 + 1).collect();
        for ports in [&too_many[..], &[80, 80], &[0]] {
            assert_eq!(
                refused(&gateway, &code, "new", ports).await,
                "invalid_argument"
            );
        }
        assert_eq!(
            refused(&gateway, "AAAA-AAAA-AAAA-AAAA", "new", &[80]).await,
            "not_found"
        );
        for index in 0..MAX_DEVICES {
            let spki = format!("device {index}").into_bytes();
            let record = Record {
                key: hex::encode(&spki),
                name: format!("sensor-{index}"),
                tags: Vec::new(),
                ports: Vec::new(),
                status: Status::Active,
                key_id: None,
                address: None,
                lan: None,
                forwards: Vec::new(),
                hardware: None,
            };
            let device = Device::new(spki.clone(), record);
            gateway.registry().devices.insert(spki, device);
        }
        assert_eq!(
            refused(&gateway, &code, "sensor-0", &[80]).await,
            "name_taken"
        );
        assert_eq!(
            refused(&gateway, &code, "new", &[80]).await,
            "limit_reached"
        );
        gateway.registry().devices.remove(&b"device 0"[..]);
        let ports = &too_many[..MAX_PUBLISHED_PORTS];
        assert!(gateway
            .admit(&code, "new", &["device".to_owned()], ports)
            .await
            .is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_store_io_does_not_block_admission_or_listing() {
        let dir = std::env::temp_dir().join(format!("mcu-nonblock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut gateway = Gateway::open(&dir).unwrap();

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        Arc::get_mut(&mut gateway)
            .unwrap()
            .store
            .set_io_hook(Some(Arc::new(move || {
                let _ = entered_tx.send(());
                let _ = lock(&release_rx).recv();
            })));

        let spki = b"slow-device".to_vec();
        let address = IpAddr::from([192, 0, 2, 10]);
        {
            let mut registry = gateway.registry();
            registry.claims.open(Instant::now(), MAX_CLAIM_MODE);
            registry.claims.claim(Instant::now(), &spki, address);
        }
        let claim_code = code::claim_code(&spki, &gateway.spki);

        // 1. Pause Store::save during Gateway::admit.
        let gw = gateway.clone();
        let admit_task = tokio::spawn(async move {
            gw.admit(&claim_code, "sensor", &["device".to_owned()], &[80])
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
            .await
            .expect("admit entered blocking store save")
            .expect("hook channel open");

        // Shared::admits and Gateway::devices must not block on Registry or device.record.
        assert!(gateway.shared.admits(&spki));
        let Answer::Devices(listed) = gateway.devices() else {
            panic!("expected Devices answer");
        };
        assert_eq!(listed.approved.len(), 1);
        assert_eq!(listed.approved[0].name, "sensor");
        assert_eq!(listed.approved[0].state, "joining");

        release_tx.send(()).unwrap();
        let device = admit_task.await.unwrap().expect("admit succeeded");

        // Mark active so keep_address persists to disk.
        lock(&device.record).status = Status::Active;

        // 2. Pause Store::save during Gateway::keep_address.
        let gw = gateway.clone();
        let dev = device.clone();
        let addr_task = tokio::spawn(async move {
            gw.keep_address(&dev, IpAddr::from([192, 0, 2, 20])).await;
        });
        tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
            .await
            .expect("keep_address entered blocking store save")
            .expect("hook channel open");

        assert!(gateway.shared.admits(&spki));
        let Answer::Devices(listed) = gateway.devices() else {
            panic!("expected Devices answer");
        };
        assert_eq!(listed.approved.len(), 1);

        release_tx.send(()).unwrap();
        addr_task.await.unwrap();

        // 3. Pause Store::remove during Gateway::delete.
        let taken = gateway.take(&spki).expect("device taken");
        let gw = gateway.clone();
        let del_task = tokio::spawn(async move { gw.delete(&taken).await });
        tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
            .await
            .expect("delete entered blocking store remove")
            .expect("hook channel open");

        assert!(gateway.shared.admits(b"other"));
        let Answer::Devices(listed) = gateway.devices() else {
            panic!("expected Devices answer");
        };
        assert!(listed.approved.is_empty());

        release_tx.send(()).unwrap();
        del_task.await.unwrap().expect("delete succeeded");
        assert!(!gateway.registry().removing.contains_key(&device.id));

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admit_io_failure_rolls_back_registry() {
        let dir = std::env::temp_dir().join(format!("mcu-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();
        let spki = b"rollback-device".to_vec();
        let address = IpAddr::from([192, 0, 2, 30]);
        {
            let mut registry = gateway.registry();
            registry.claims.open(Instant::now(), MAX_CLAIM_MODE);
            registry.claims.claim(Instant::now(), &spki, address);
        }
        let claim_code = code::claim_code(&spki, &gateway.spki);

        // Block Store::save by placing a regular file where the device directory must be created.
        let blocking_path = dir.join("devices").join(device_id(&spki));
        std::fs::write(&blocking_path, b"not a directory").unwrap();

        let err = gateway
            .admit(&claim_code, "sensor", &["device".to_owned()], &[80])
            .await
            .err()
            .expect("admit should fail on disk error");
        assert_eq!(err.code, "io_error");
        assert!(!gateway.registry().devices.contains_key(&spki));

        // The claim, the name and the slot are free for a retry.
        std::fs::remove_file(&blocking_path).unwrap();
        let device = gateway
            .admit(&claim_code, "sensor", &["device".to_owned()], &[80])
            .await
            .expect("retry succeeds after rollback");
        assert_eq!(device.name(), "sensor");

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_cancelled_write_cannot_undo_a_later_removal() {
        let dir = std::env::temp_dir().join(format!("mcu-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut gateway = Gateway::open(&dir).unwrap();

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        Arc::get_mut(&mut gateway)
            .unwrap()
            .store
            .set_io_hook(Some(Arc::new(move || {
                let _ = entered_tx.send(());
                let _ = lock(&release_rx).recv();
            })));

        let spki = b"leaving".to_vec();
        let record = Record {
            key: hex::encode(&spki),
            name: "sensor".to_owned(),
            tags: Vec::new(),
            ports: Vec::new(),
            status: Status::Active,
            key_id: None,
            address: None,
            lan: None,
            forwards: Vec::new(),
            hardware: None,
        };
        let device = Device::new(spki.clone(), record);
        gateway
            .registry()
            .devices
            .insert(spki.clone(), device.clone());

        let (gw, dev) = (gateway.clone(), device.clone());
        let write = tokio::spawn(async move {
            gw.keep_address(&dev, IpAddr::from([192, 0, 2, 40])).await;
        });
        entered_rx.recv().await.unwrap();
        write.abort();
        assert!(write.await.unwrap_err().is_cancelled());

        let taken = gateway.take(&spki).unwrap();
        let gw = gateway.clone();
        let delete = tokio::spawn(async move { gw.delete(&taken).await });
        let early = tokio::time::timeout(Duration::from_millis(200), entered_rx.recv()).await;
        assert!(early.is_err(), "the removal did not wait for the write");

        release_tx.send(()).unwrap();
        entered_rx.recv().await.unwrap();
        release_tx.send(()).unwrap();
        delete.await.unwrap().unwrap();
        assert!(!dir.join("devices").join(&device.id).exists());

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_one_forward_fault_preserves_sibling_faults() {
        let dir = std::env::temp_dir().join(format!("mcu-fwd-faults-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();
        let f1: Forward = "tcp:15432=db:5432".parse().unwrap();
        let f2: Forward = "tcp:15433=db:5433".parse().unwrap();
        let spki = b"recorder".to_vec();
        let record = Record {
            key: hex::encode(&spki),
            name: "recorder".to_owned(),
            tags: vec!["device".to_owned()],
            ports: Vec::new(),
            status: Status::Active,
            key_id: None,
            address: None,
            lan: Some(IpAddr::from([127, 0, 0, 1])),
            forwards: vec![f1.clone(), f2.clone()],
            hardware: None,
        };
        let device = Device::new(spki, record);

        assert!(device.set_forward_fault(15432, "not_found"));
        assert!(!device.set_forward_fault(15432, "not_found"));
        assert!(device.set_forward_fault(15433, "policy_denied"));

        let mut shown = device.shown(&gateway.spki, "ready", None);
        gateway.show_forwards(&device, &mut shown, Interfaces::read().ok().as_ref());
        assert_eq!(
            shown.forward_errors,
            vec![
                ForwardError {
                    forward: f1.clone(),
                    code: "not_found".to_owned(),
                },
                ForwardError {
                    forward: f2.clone(),
                    code: "policy_denied".to_owned(),
                },
            ]
        );
        assert_eq!(shown.forward_error.as_deref(), Some("not_found"));

        // Clearing port 15432 keeps port 15433's fault intact.
        device.clear_forward_fault(15432);
        let mut shown = device.shown(&gateway.spki, "ready", None);
        gateway.show_forwards(&device, &mut shown, Interfaces::read().ok().as_ref());
        assert_eq!(
            shown.forward_errors,
            vec![ForwardError {
                forward: f2.clone(),
                code: "policy_denied".to_owned(),
            }]
        );
        assert_eq!(shown.forward_error.as_deref(), Some("policy_denied"));

        // A bind fault on the same listen port takes precedence over a dial fault.
        if let Some(host) = shown.forward_address {
            lock(&gateway.listening).insert(
                SocketAddr::new(host, 15433),
                Some(crate::outbound::PORT_IN_USE),
            );
            let mut shown = device.shown(&gateway.spki, "ready", None);
            gateway.show_forwards(&device, &mut shown, Interfaces::read().ok().as_ref());
            assert_eq!(
                shown.forward_errors,
                vec![ForwardError {
                    forward: f2.clone(),
                    code: crate::outbound::PORT_IN_USE.to_owned(),
                }]
            );
            assert_eq!(
                shown.forward_error.as_deref(),
                Some(crate::outbound::PORT_IN_USE)
            );
            lock(&gateway.listening).clear();
        }

        // Machine fault populates forward_error without losing per-forward errors.
        assert!(device.set_machine_fault(crate::outbound::MACHINE_CHANGED));
        assert!(!device.set_machine_fault(crate::outbound::MACHINE_CHANGED));
        let mut shown = device.shown(&gateway.spki, "ready", None);
        gateway.show_forwards(&device, &mut shown, Interfaces::read().ok().as_ref());
        assert_eq!(
            shown.forward_error.as_deref(),
            Some(crate::outbound::MACHINE_CHANGED)
        );
        assert_eq!(shown.forward_errors.len(), 1);

        // Clearing all faults resets both per-forward and machine faults.
        device.clear_all_forward_faults();
        let mut shown = device.shown(&gateway.spki, "ready", None);
        gateway.show_forwards(&device, &mut shown, Interfaces::read().ok().as_ref());
        assert!(shown.forward_errors.is_empty());
        assert_eq!(shown.forward_error, None);

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn devices_reads_interfaces_once_outside_registry_lock() {
        let dir = std::env::temp_dir().join(format!("mcu-devices-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();

        let make_record =
            |spki: &[u8], name: &str, lan: Option<IpAddr>, forwards: Vec<Forward>| Record {
                key: hex::encode(spki),
                name: name.to_owned(),
                tags: vec!["device".to_owned()],
                ports: vec![80],
                status: Status::Active,
                key_id: None,
                address: None,
                lan,
                forwards,
                hardware: None,
            };

        // Without any LAN devices, listing must not query host interfaces.
        let mcu_spki = b"mcu-beta".to_vec();
        let mcu = Device::new(
            mcu_spki.clone(),
            make_record(&mcu_spki, "beta", None, Vec::new()),
        );
        gateway
            .registry()
            .devices
            .insert(mcu_spki.clone(), mcu.clone());

        let mut calls = 0usize;
        let Answer::Devices(only_mcu) = gateway.devices_with_interfaces(|| {
            calls += 1;
            Interfaces::read().ok()
        }) else {
            panic!("expected Devices answer");
        };
        assert_eq!(calls, 0);
        assert_eq!(only_mcu.approved.len(), 1);
        assert_eq!(only_mcu.approved[0].name, "beta");

        // Add multiple LAN devices with forwards; interfaces must be read once
        // and only after the registry mutex has been released.
        let forward = Forward {
            listen: 5432,
            target: "db".to_owned(),
            port: 5432,
        };
        let lan_entries = [
            (
                b"lan-zebra".as_slice(),
                "zebra",
                IpAddr::from([192, 0, 2, 11]),
            ),
            (
                b"lan-alpha".as_slice(),
                "alpha",
                IpAddr::from([192, 0, 2, 12]),
            ),
            (
                b"lan-middle".as_slice(),
                "middle",
                IpAddr::from([192, 0, 2, 13]),
            ),
        ];
        for (spki, name, addr) in lan_entries {
            let device = Device::new(
                spki.to_vec(),
                make_record(spki, name, Some(addr), vec![forward.clone()]),
            );
            if name == "alpha" {
                device.set_forward_fault(5432, "unreachable");
            }
            gateway.registry().devices.insert(spki.to_vec(), device);
        }

        let mut calls = 0usize;
        let Answer::Devices(listed) = gateway.devices_with_interfaces(|| {
            calls += 1;
            assert!(
                gateway.shared.0.try_lock().is_ok(),
                "registry mutex must not be held while reading interfaces"
            );
            assert!(!gateway.shared.admits(b"probe"));
            Interfaces::read().ok()
        }) else {
            panic!("expected Devices answer");
        };
        assert_eq!(calls, 1);

        let names: Vec<&str> = listed.approved.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta", "middle", "zebra"]);

        let Answer::Devices(direct) = gateway.devices() else {
            panic!("expected Devices answer");
        };
        assert_eq!(listed.approved, direct.approved);

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
