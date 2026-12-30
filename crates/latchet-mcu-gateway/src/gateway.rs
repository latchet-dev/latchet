//! The running gateway: the device listener, the child nodes and the changes a
//! person makes on this host.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use latchet::{ConnectionState, ErrorCode, Node, NodeEvent};
use latchet_core::lan::Sources;
use latchet_core::node::Target;
use latchet_core::session;
use latchet_proto::identity::NodeName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::cert::{self, subject_public_key, LinkIdentity};
use crate::claims::{Claimed, Claims};
use crate::code;
use crate::guard::{HandshakeSlot, Handshakes, Sessions};
use crate::limits::*;
use crate::local::{Answer, ApprovedDevice, ClaimMode, Devices, Failure, PendingDevice};
use crate::relay::{relay, PeerStream};
use crate::request::{is_name, parse, Parsed, Request};
use crate::store::{device_id, Record, Status, Store};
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
const PUBLISH_RETRY: Duration = Duration::from_secs(5);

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
struct Kept {
    node: Mutex<Option<Node>>,
    /// Why the node is not running.
    fault: Mutex<Option<ErrorCode>>,
    cancel: watch::Sender<bool>,
    runner: Mutex<Option<JoinHandle<()>>>,
}

impl Kept {
    async fn cancelled(&self) {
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
struct Device {
    id: String,
    spki: Vec<u8>,
    record: Mutex<Record>,
    /// Held by whatever writes or removes this device's files.
    files: Mutex<()>,
    kept: Kept,
    sessions: Sessions,
    waiters: Mutex<HashMap<u16, Vec<oneshot::Sender<Inbound>>>>,
    claimed_at: Mutex<Option<Instant>>,
    /// The address in the record on disk, and when this run wrote it.
    address_written: Mutex<(Option<IpAddr>, Option<Instant>)>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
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
            waiters: Mutex::default(),
            claimed_at: Mutex::new(None),
        })
    }

    fn name(&self) -> String {
        lock(&self.record).name.clone()
    }

    fn fingerprint(&self) -> String {
        code::fingerprint(&self.spki)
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
struct Registry {
    devices: HashMap<Vec<u8>, Arc<Device>>,
    claims: Claims,
    /// Devices whose directory is being deleted, by id. One whose deletion
    /// failed is kept here, not served, for `forget` to try again.
    removing: HashMap<String, Option<Arc<Device>>>,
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
            _state_lock: state_lock,
        }))
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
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
                info!(device = %device.name(), fingerprint = %device.fingerprint(), "device node ready");
                unpublished = lock(&device.record).ports.clone();
            }
        }
        let failure = |state| match state {
            ConnectionState::Failed(error) => Some(error.code),
            _ => None,
        };
        let mut ended = failure(node.status().state);
        // A listener outlives its node, so its task ends with this function.
        let mut accepting = JoinSet::new();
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
                    Some(NodeEvent::Lagged { .. }) => ended = failure(node.status().state),
                    Some(_) => {}
                    None => kept.cancelled().await,
                },
                () = tokio::time::sleep(PUBLISH_RETRY), if !unpublished.is_empty() => {}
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
        let written = self.on_disk(device, |store, device| {
            // Read under the lock: a removal that came first leaves nothing
            // to write.
            if *device.kept.cancel.borrow() {
                return Ok(());
            }
            let record = lock(&device.record).clone();
            store.save(&device.id, &record)
        });
        if written.await.is_err() {
            warn!(device = %device.name(), code = "io_error", "the device record was not updated");
        }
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
                fingerprint = %device.fingerprint(),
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

    pub(crate) fn claim_open(&self, duration: Duration) -> Answer {
        let opened = self.registry().claims.open(Instant::now(), duration);
        info!(seconds = opened.as_secs(), "claim mode opened");
        Answer::ClaimMode(ClaimMode {
            open: true,
            seconds_left: opened.as_secs(),
        })
    }

    pub(crate) fn claim_close(&self) -> Answer {
        self.registry().claims.close();
        info!("claim mode closed");
        Answer::ClaimMode(ClaimMode {
            open: false,
            seconds_left: 0,
        })
    }

    pub(crate) fn devices(&self) -> Answer {
        let now = Instant::now();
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
        let mut approved: Vec<_> = registry
            .devices
            .values()
            .map(|device| {
                let record = lock(&device.record);
                let fault = *lock(&device.kept.fault);
                let running = lock(&device.kept.node).is_some();
                let state = match (record.status, fault, running) {
                    (Status::Joining, ..) => "joining",
                    (Status::Active, Some(_), _) => "failed",
                    (Status::Active, None, false) => "starting",
                    (Status::Active, None, true) => "ready",
                };
                ApprovedDevice {
                    name: record.name.clone(),
                    fingerprint: device.fingerprint(),
                    code: code::claim_code(&device.spki, &self.spki),
                    tags: record.tags.clone(),
                    publish: record.ports.clone(),
                    state: state.to_owned(),
                    error: fault.map(|code| code.as_str().to_owned()),
                }
            })
            .collect();
        approved.sort_by(|a, b| a.name.cmp(&b.name));
        Answer::Devices(Devices {
            claim_mode: ClaimMode {
                open: remaining.is_some(),
                seconds_left: remaining.map_or(0, |left| left.as_secs()),
            },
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
        let distinct: HashSet<_> = ports.iter().collect();
        if ports.len() > MAX_PUBLISHED_PORTS || distinct.len() != ports.len() || ports.contains(&0)
        {
            return Err(Failure::invalid(
                "A device publishes at most 4 different ports.",
                "Pass --publish tcp:PORT once for each.",
            ));
        }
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
            if registry.devices.contains_key(&spki) {
                return Err(Failure::new(
                    "already_approved",
                    "That device is approved already.",
                    "Run `devices` to see it.",
                ));
            }
            let failed = registry.removing.values().flatten();
            if registry
                .devices
                .values()
                .chain(failed)
                .any(|device| device.name() == name)
            {
                return Err(Failure::new(
                    "name_taken",
                    "Another device of this gateway has that name.",
                    "Choose another name, or forget that device first.",
                ));
            }
            if registry.devices.len() >= MAX_DEVICES {
                return Err(Failure::new(
                    "limit_reached",
                    "This gateway already serves as many devices as it can.",
                    "Forget a device first.",
                ));
            }
            if registry.removing.contains_key(&device_id(&spki)) {
                return Err(Failure::new(
                    "busy",
                    "That device is still being removed.",
                    "Try again in a moment. If `forget` failed, run it again.",
                ));
            }
            let record = Record {
                key: hex::encode(&spki),
                name: name.to_owned(),
                tags: tags.to_vec(),
                ports: ports.to_vec(),
                status: Status::Joining,
                key_id: None,
                address: None,
            };
            let device = Device::new(spki.clone(), record);
            registry.devices.insert(spki.clone(), device.clone());
            (spki, device)
        };
        if let Err(error) = self.save_record(&device).await {
            device.kept.cancel.send_replace(true);
            let mut registry = self.registry();
            if registry
                .devices
                .get(&spki)
                .is_some_and(|current| Arc::ptr_eq(current, &device))
            {
                registry.devices.remove(&spki);
            }
            return Err(Failure::io(error));
        }
        // Only now: after a failed write the claim is still there to approve.
        self.registry().claims.remove(&spki);
        Ok(device)
    }

    /// Takes back an approval whose child never joined.
    async fn undo(&self, device: &Arc<Device>) {
        let taken = self.take(&device.spki);
        let result = self
            .on_disk(device, |store, device| {
                if store.node_dir(&device.id).exists() {
                    // The server may know this identity although the join
                    // failed here; keeping it means a second child is never
                    // made.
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
        let parent = lock(&self.parent.node).clone().ok_or_else(|| {
            Failure::new(
                "gateway_not_ready",
                "The gateway's own node is not connected yet.",
                "Check the gateway log and try again.",
            )
        })?;
        let device = self.admit(typed, name, tags, ports).await?;
        let node = match self.join(&parent, &device).await {
            Ok(node) => node,
            Err(failure) => {
                warn!(device = %name, code = %failure.code, "a device was not approved");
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
        let record = lock(&device.record).clone();
        info!(device = %record.name, fingerprint = %device.fingerprint(), "device approved");
        Ok(Answer::Approved(ApprovedDevice {
            name: record.name,
            fingerprint: device.fingerprint(),
            code: code::claim_code(&device.spki, &self.spki),
            tags: record.tags,
            publish: record.ports,
            state: state.to_owned(),
            error: None,
        }))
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
        let busy = || {
            Failure::new(
                "busy",
                "That device is being approved or removed.",
                "Try again in a moment.",
            )
        };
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
                let (spki, status) = found.ok_or_else(|| {
                    Failure::new(
                        "not_found",
                        "This gateway has no device of that name.",
                        "Run `devices` to see the names.",
                    )
                })?;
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
        info!(device = %name, fingerprint = %device.fingerprint(), "device forgotten");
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
}
