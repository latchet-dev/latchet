//! Connections of local machines into the network.
//!
//! A machine that cannot run Latchet connects to a port of this host. The
//! gateway tells by the source address which machine it is and dials the target
//! from that machine's node, so the access rules of that node decide and the
//! target sees that node. Everyone else is refused before anything is dialled.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latchet_core::lan::Interfaces;
use latchet_core::node::Target;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::gateway::{lock, Device, Gateway, LAN_CHECK, PUBLISH_RETRY};
use crate::lan;
use crate::limits::{ARP_SNAPSHOT_TTL, DIAL_TIMEOUT, MAX_FORWARDS};
use crate::local::Failure;
use crate::relay::{relay, PeerStream};
use crate::request::is_name;
use crate::store::Status;
use crate::sys;

/// Another machine has the address now.
pub const MACHINE_CHANGED: &str = "machine_changed";
/// The machine's hardware address is not known, so it cannot be told from
/// another one.
pub const MACHINE_UNKNOWN: &str = "machine_unknown";
/// The hardware address of the machine could not be saved.
pub const IO_ERROR: &str = "io_error";
/// Something else on this host has the port.
pub const PORT_IN_USE: &str = "port_in_use";
/// This host does not let the gateway listen on the port.
pub const LISTEN_FAILED: &str = "listen_failed";

/// A port of this host that leads one machine to a port of a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Forward {
    /// The port the machine connects to.
    pub listen: u16,
    pub target: String,
    pub port: u16,
}

impl FromStr for Forward {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const FORM: &str = "write it as tcp:PORT=NODE:PORT, for example tcp:5432=db:5432";
        let port = |text: &str| text.parse().ok().filter(|port| *port != 0).ok_or(FORM);
        let (listen, to) = text
            .strip_prefix("tcp:")
            .and_then(|rest| rest.split_once('='))
            .ok_or(FORM)?;
        let (target, to_port) = to.rsplit_once(':').ok_or(FORM)?;
        // An address would be one of the node's own network, which changes.
        if !is_name(target.as_bytes())
            || target.contains([':', '=', '/', '['])
            || target.parse::<IpAddr>().is_ok()
        {
            return Err(FORM);
        }
        Ok(Self {
            listen: port(listen)?,
            target: target.to_owned(),
            port: port(to_port)?,
        })
    }
}

impl TryFrom<String> for Forward {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Forward> for String {
    fn from(forward: Forward) -> Self {
        forward.to_string()
    }
}

impl fmt::Display for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tcp:{}={}:{}", self.listen, self.target, self.port)
    }
}

/// Whether a machine at `address` can have these forwards.
pub(crate) fn check_forwards(address: IpAddr, forwards: &[Forward]) -> Result<(), Failure> {
    let distinct: HashSet<_> = forwards.iter().map(|forward| forward.listen).collect();
    if forwards.len() > MAX_FORWARDS || distinct.len() != forwards.len() {
        return Err(Failure::invalid(
            "A machine has at most 4 forwards, each on a port of its own.",
            "Pass --forward tcp:PORT=NODE:PORT once for each.",
        ));
    }
    if !forwards.is_empty() && !address.is_ipv4() {
        return Err(Failure::invalid(
            "A machine with an IPv6 address cannot have a forward.",
            "Add it with its IPv4 address.",
        ));
    }
    Ok(())
}

fn listen_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::AddrInUse => PORT_IN_USE,
        _ => LISTEN_FAILED,
    }
}

/// What is wrong with a forward and what to do about it, for a code that is not
/// one of a node.
pub fn explain(code: &str, name: &str, address: IpAddr) -> Option<String> {
    match code {
        MACHINE_CHANGED => Some(format!(
            "Another machine answers at {address} now, so it gets no access. If you replaced {name}, run `latchet-gateway change {name} --address {address}`."
        )),
        MACHINE_UNKNOWN => Some(format!(
            "The gateway could not find out the network card of {name}, so it gets no access. It has to be on the same local network, not behind a router."
        )),
        IO_ERROR => Some(
            "The gateway could not write its state. Check that the disk is not full and that the gateway may write to its state directory."
                .to_owned(),
        ),
        "not_found" | "policy_denied" => Some(format!(
            "No access rule lets {name} reach the target, or no node has that name. Check the name, and allow the access for {name}."
        )),
        PORT_IN_USE => Some(
            "Another program on this host uses the port. Stop it, or give the forward another port."
                .to_owned(),
        ),
        LISTEN_FAILED => Some(
            "The gateway may not listen on the port. Ports below 1024 need root; choose a higher one."
                .to_owned(),
        ),
        _ => None,
    }
}

struct Snapshot<T> {
    value: Arc<T>,
    fetched_at: Instant,
    generation: u64,
}

impl<T> Clone for Snapshot<T> {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            fetched_at: self.fetched_at,
            generation: self.generation,
        }
    }
}

type RefreshResult<T> = Result<Snapshot<T>, Arc<io::Error>>;

struct CacheState<T> {
    current: Option<Snapshot<T>>,
    in_flight: Option<watch::Receiver<Option<RefreshResult<T>>>>,
    next_generation: u64,
}

impl<T> Default for CacheState<T> {
    fn default() -> Self {
        Self {
            current: None,
            in_flight: None,
            next_generation: 0,
        }
    }
}

/// Clears `in_flight` if a blocking refresh panics before writing its result.
struct ClearInFlight<T>(Option<Arc<Mutex<CacheState<T>>>>);

impl<T> Drop for ClearInFlight<T> {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            lock(&shared).in_flight = None;
        }
    }
}

enum RefreshPolicy {
    IfStale,
    After(u64),
    Latest,
}

/// Caches one host snapshot with a freshness window and coalesces concurrent
/// refreshes onto a single `spawn_blocking` task.
struct SingleFlightCache<T> {
    state: Arc<Mutex<CacheState<T>>>,
    loader: Arc<dyn Fn() -> io::Result<T> + Send + Sync>,
    ttl: Duration,
}

impl<T: Send + Sync + 'static> SingleFlightCache<T> {
    fn new(loader: Arc<dyn Fn() -> io::Result<T> + Send + Sync>, ttl: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState::default())),
            loader,
            ttl,
        }
    }

    fn get_fresh(&self) -> Option<Snapshot<T>> {
        let state = lock(&self.state);
        state
            .current
            .as_ref()
            .filter(|snapshot| snapshot.fetched_at.elapsed() < self.ttl)
            .cloned()
    }

    async fn refresh_if_stale(&self) -> RefreshResult<T> {
        self.refresh_inner(RefreshPolicy::IfStale).await
    }

    async fn refresh_after(&self, seen_generation: u64) -> RefreshResult<T> {
        self.refresh_inner(RefreshPolicy::After(seen_generation))
            .await
    }

    async fn refresh_latest(&self) -> RefreshResult<T> {
        self.refresh_inner(RefreshPolicy::Latest).await
    }

    async fn refresh_inner(&self, policy: RefreshPolicy) -> RefreshResult<T> {
        let mut rx = {
            let mut state = lock(&self.state);
            match policy {
                RefreshPolicy::IfStale => {
                    if let Some(snapshot) = state
                        .current
                        .as_ref()
                        .filter(|snapshot| snapshot.fetched_at.elapsed() < self.ttl)
                    {
                        return Ok(snapshot.clone());
                    }
                }
                RefreshPolicy::After(seen) => {
                    if let Some(snapshot) = state
                        .current
                        .as_ref()
                        .filter(|snapshot| snapshot.generation > seen)
                    {
                        return Ok(snapshot.clone());
                    }
                }
                RefreshPolicy::Latest => {}
            }
            if let Some(rx) = state.in_flight.clone() {
                rx
            } else {
                let (tx, rx) = watch::channel(None);
                state.in_flight = Some(rx.clone());
                let shared = Arc::clone(&self.state);
                let loader = Arc::clone(&self.loader);
                // The blocking task updates state itself so cancelling one
                // waiter does not stall other coalesced waiters.
                tokio::task::spawn_blocking(move || {
                    let mut guard = ClearInFlight(Some(Arc::clone(&shared)));
                    let loaded = loader();
                    let result = {
                        let mut state = lock(&shared);
                        state.in_flight = None;
                        guard.0 = None;
                        match loaded {
                            Ok(value) => {
                                state.next_generation += 1;
                                let snapshot = Snapshot {
                                    value: Arc::new(value),
                                    fetched_at: Instant::now(),
                                    generation: state.next_generation,
                                };
                                state.current = Some(snapshot.clone());
                                Ok(snapshot)
                            }
                            Err(error) => Err(Arc::new(error)),
                        }
                    };
                    let _ = tx.send(Some(result));
                });
                rx
            }
        };
        let result = match rx.wait_for(Option::is_some).await {
            Ok(guard) => guard
                .as_ref()
                .expect("wait_for only returns when Some")
                .clone(),
            Err(_) => Err(Arc::new(io::Error::other("snapshot refresh failed"))),
        };
        result
    }
}

/// Shared host interface and ARP table snapshots with single-flight refresh.
pub(crate) struct LanCache {
    interfaces: SingleFlightCache<Interfaces>,
    arp: SingleFlightCache<sys::ArpTable>,
}

impl LanCache {
    pub(crate) fn new() -> Self {
        Self::with_loaders(
            Arc::new(Interfaces::read),
            Arc::new(sys::arp_table),
            LAN_CHECK,
            ARP_SNAPSHOT_TTL,
        )
    }

    fn with_loaders(
        interfaces_loader: Arc<dyn Fn() -> io::Result<Interfaces> + Send + Sync>,
        arp_loader: Arc<dyn Fn() -> io::Result<sys::ArpTable> + Send + Sync>,
        interfaces_ttl: Duration,
        arp_ttl: Duration,
    ) -> Self {
        Self {
            interfaces: SingleFlightCache::new(interfaces_loader, interfaces_ttl),
            arp: SingleFlightCache::new(arp_loader, arp_ttl),
        }
    }

    /// Refreshes the shared `Interfaces` snapshot off the async runtime.
    pub(crate) async fn refresh_interfaces(&self) -> io::Result<Arc<Interfaces>> {
        self.interfaces
            .refresh_latest()
            .await
            .map(|snapshot| snapshot.value)
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }

    /// Resolves `source`'s hardware address from fresh in-memory snapshots when
    /// it matches `expected`, or triggers a coalesced offloaded refresh.
    pub(crate) async fn hardware_address(
        &self,
        source: IpAddr,
        expected: Option<&str>,
    ) -> io::Result<String> {
        let cached_ifaces = self.interfaces.get_fresh();
        let cached_arp = self.arp.get_fresh();

        let mut need_ifaces_refresh = cached_ifaces.is_none();
        if let (Some(ifaces), Some(arp)) = (&cached_ifaces, &cached_arp) {
            let facing = ifaces.value.names_facing(source);
            if facing.is_empty() {
                need_ifaces_refresh = true;
            } else if let Ok(seen) = arp.value.lookup(source, &facing) {
                if expected == Some(seen.as_str()) {
                    return Ok(seen);
                }
                need_ifaces_refresh = true;
            } else {
                need_ifaces_refresh = true;
            }
        } else if let Some(ifaces) = &cached_ifaces {
            if ifaces.value.names_facing(source).is_empty() {
                need_ifaces_refresh = true;
            }
        }

        let ifaces_fut = async {
            if !need_ifaces_refresh {
                if let Some(ifaces) = cached_ifaces {
                    return Ok(ifaces);
                }
            }
            match cached_ifaces {
                Some(ifaces) => self.interfaces.refresh_after(ifaces.generation).await,
                None => self.interfaces.refresh_if_stale().await,
            }
        };

        let arp_fut = async {
            match cached_arp {
                Some(arp) => self.arp.refresh_after(arp.generation).await,
                None => self.arp.refresh_if_stale().await,
            }
        };

        let (ifaces, arp) = tokio::try_join!(ifaces_fut, arp_fut)
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
        let facing = ifaces.value.names_facing(source);
        arp.value.lookup(source, &facing)
    }
}

/// A second handle on the socket of a machine. Unless the connection finished,
/// dropping it ends the connection with an error, so the machine does not take
/// it for a finished one.
struct Connection {
    socket: socket2::Socket,
    finished: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.socket.set_linger(Some(Duration::ZERO));
        }
    }
}

impl Gateway {
    /// Refuses forwards whose port this gateway could not open, so that the
    /// person who asks is told at once.
    pub(crate) fn check_listen(
        &self,
        address: IpAddr,
        forwards: &[Forward],
    ) -> Result<(), Failure> {
        let Some(host) = Interfaces::read()
            .ok()
            .and_then(|interfaces| interfaces.address_facing(address))
        else {
            return Ok(());
        };
        for forward in forwards {
            let listen = SocketAddr::new(host, forward.listen);
            if matches!(lock(&self.listening).get(&listen), Some(None)) {
                continue;
            }
            if let Err(error) = std::net::TcpListener::bind(listen) {
                let code = listen_code(&error);
                let (message, hint) = if code == PORT_IN_USE {
                    (
                        format!("Another program on this host uses {listen}."),
                        "Stop it, or give the forward another port.",
                    )
                } else {
                    (
                        format!("The gateway could not listen on {listen}: {error}."),
                        "Ports below 1024 need root; choose a higher one.",
                    )
                };
                return Err(Failure::new(code, &message, hint));
            }
            // What was wrong with the port before is over.
            lock(&self.listening).remove(&listen);
        }
        Ok(())
    }

    /// The addresses of this host that machines with a forward connect to, or
    /// `None` when the interfaces cannot be listed.
    async fn wanted(&self) -> Option<HashSet<SocketAddr>> {
        let interfaces = self.lan_cache.refresh_interfaces().await.ok()?;
        let registry = self.registry();
        let mut wanted = HashSet::new();
        for device in registry.devices.values() {
            let record = lock(&device.record);
            let (Some(machine), Status::Active) = (record.lan, record.status) else {
                continue;
            };
            if record.forwards.is_empty() || lan::check(machine, &interfaces).is_err() {
                continue;
            }
            if let Some(host) = interfaces.address_facing(machine) {
                let ports = record.forwards.iter().map(|forward| forward.listen);
                wanted.extend(ports.map(|port| SocketAddr::new(host, port)));
            }
        }
        Some(wanted)
    }

    /// Serves the forwards of all machines until the task is dropped. Without
    /// a forward nothing listens.
    pub async fn serve_machines(self: Arc<Self>) {
        // Dropping one closes its port and ends its connections.
        let mut serving: HashMap<SocketAddr, JoinSet<()>> = HashMap::new();
        loop {
            let mut failed = false;
            if let Some(wanted) = self.wanted().await {
                let gone: Vec<_> = serving
                    .keys()
                    .filter(|address| !wanted.contains(address))
                    .copied()
                    .collect();
                for address in gone {
                    if let Some(mut tasks) = serving.remove(&address) {
                        tasks.shutdown().await;
                    }
                }
                lock(&self.listening).retain(|address, _| wanted.contains(address));
                for address in wanted {
                    if serving.contains_key(&address) {
                        continue;
                    }
                    let fault = match TcpListener::bind(address).await {
                        Ok(listener) => {
                            info!(%address, "listening for machines with a forward");
                            let mut tasks = JoinSet::new();
                            tasks.spawn(self.clone().accept_machines(listener, address.port()));
                            serving.insert(address, tasks);
                            None
                        }
                        Err(error) => {
                            failed = true;
                            Some(listen_code(&error))
                        }
                    };
                    let before = lock(&self.listening).insert(address, fault);
                    if let (Some(code), true) = (fault, before != Some(fault)) {
                        warn!(%address, code, "a port for forwards could not be opened");
                    }
                }
            }
            let wait = if failed { PUBLISH_RETRY } else { LAN_CHECK };
            tokio::select! {
                () = self.forwards_changed.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    async fn accept_machines(self: Arc<Self>, listener: TcpListener, port: u16) {
        // Dropped with this task, and the connections with it.
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, source)) => {
                        let source = source.ip().to_canonical();
                        let Ok(socket) = sys::watch_socket(&stream) else {
                            continue;
                        };
                        let connection = Connection { socket, finished: false };
                        let Some((device, forward)) = self.machine_at(source, port) else {
                            debug!(%source, port, "a connection of an unknown machine was refused");
                            continue;
                        };
                        let Ok(place) = device.outgoing.clone().try_acquire_owned() else {
                            debug!(device = %device.name(), port, "too many connections of a machine");
                            continue;
                        };
                        let gateway = self.clone();
                        connections.spawn(async move {
                            let _place = place;
                            gateway.carry(&device, source, &forward, stream, connection).await;
                        });
                    }
                    // Out of file descriptors, for one; do not spin.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Some(_) = connections.join_next() => {}
            }
        }
    }

    fn machine_at(&self, source: IpAddr, port: u16) -> Option<(Arc<Device>, Forward)> {
        let registry = self.registry();
        let mut devices = registry.devices.values();
        devices.find_map(|device| {
            let forward = device.forward(source, port)?;
            Some((device.clone(), forward))
        })
    }

    /// Carries one connection for as long as the machine has the forward.
    async fn carry(
        &self,
        device: &Arc<Device>,
        source: IpAddr,
        forward: &Forward,
        stream: TcpStream,
        mut connection: Connection,
    ) {
        let mut changed = device.changed.subscribe();
        let hardware = match self.known_machine(device, source).await {
            Ok(hardware) => hardware,
            Err(code) => {
                device.set_forward_fault(Some(code));
                return;
            }
        };
        let withdrawn = async {
            while device.forward(source, forward.listen).as_ref() == Some(forward)
                && device.has_hardware(&hardware)
            {
                if changed.changed().await.is_err() {
                    break;
                }
            }
        };
        connection.finished = tokio::select! {
            biased;
            () = device.kept.cancelled() => false,
            () = withdrawn => false,
            finished = self.connect(device, forward, stream, &connection.socket) => finished,
        };
    }

    /// Returns whether both sides ended the connection in order.
    async fn connect(
        &self,
        device: &Arc<Device>,
        forward: &Forward,
        stream: TcpStream,
        socket: &socket2::Socket,
    ) -> bool {
        // No limit on how long a machine may stop reading, as nobody would tell
        // it why the connection ended.
        if sys::keepalive(&stream).is_err() || stream.set_nodelay(true).is_err() {
            return false;
        }
        let Some(node) = lock(&device.kept.node).clone() else {
            device.set_forward_fault(Some("peer_unreachable"));
            return false;
        };
        let target = Target::from(forward.target.as_str());
        let dial = node
            .runtime_unstable()
            .dial_tcp_target(&target, forward.port);
        let code = match tokio::time::timeout(DIAL_TIMEOUT, dial).await {
            Ok(Ok(peer)) => {
                device.set_forward_fault(None);
                return relay(stream, PeerStream::new(peer), socket).await;
            }
            Ok(Err(error)) => error.code.as_str(),
            Err(_) => "peer_unreachable",
        };
        if device.set_forward_fault(Some(code)) {
            info!(device = %device.name(), %forward, code, "a machine could not reach its target");
        }
        false
    }

    /// The first machine that uses a forward is remembered by its hardware
    /// address, so another one that is given the address later gets nothing.
    /// Someone who copies both addresses is not told apart.
    async fn known_machine(
        &self,
        device: &Arc<Device>,
        source: IpAddr,
    ) -> Result<String, &'static str> {
        let expected = lock(&device.record).hardware.clone();
        let seen = self
            .lan_cache
            .hardware_address(source, expected.as_deref())
            .await
            .map_err(|_| MACHINE_UNKNOWN)?;
        {
            let mut record = lock(&device.record);
            // The address may have been given to another machine meanwhile.
            if record.lan != Some(source) {
                return Err(MACHINE_CHANGED);
            }
            match &record.hardware {
                Some(known) if *known == seen => return Ok(seen),
                Some(known) => {
                    if device.set_forward_fault(Some(MACHINE_CHANGED)) {
                        warn!(device = %record.name, %source, %known, %seen, code = MACHINE_CHANGED, "another machine has the address, so it gets no access");
                    }
                    return Err(MACHINE_CHANGED);
                }
                None => record.hardware = Some(seen.clone()),
            }
        }
        if self.save_kept(device).await.is_err() {
            // After a restart the next machine would be taken for the first.
            let mut record = lock(&device.record);
            if record.hardware.as_ref() == Some(&seen) {
                record.hardware = None;
            }
            drop(record);
            device.changed.send_replace(());
            warn!(device = %device.name(), code = IO_ERROR, "the device record was not updated, so the machine gets no access");
            return Err(IO_ERROR);
        }
        info!(device = %device.name(), %source, hardware = %seen, "a machine used its forward for the first time");
        Ok(seen)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::store::{lan_key, Record};

    fn loopback_interface_name() -> (IpAddr, String) {
        let source: IpAddr = "127.0.0.1".parse().unwrap();
        let interfaces = Interfaces::read().unwrap();
        let name = interfaces
            .names_facing(source)
            .into_iter()
            .next()
            .expect("loopback interface must exist")
            .to_owned();
        (source, name)
    }

    fn arp_table_for(ip: IpAddr, mac: &str, device: &str) -> sys::ArpTable {
        let raw = format!(
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             {ip}        0x1         0x2         {mac}     *        {device}\n"
        );
        sys::ArpTable::parse(&raw)
    }

    fn test_gateway(name: &str, lan_cache: LanCache) -> (std::path::PathBuf, Arc<Gateway>) {
        let dir = std::env::temp_dir().join(format!(
            "latchet-outbound-{name}-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut gateway = Gateway::open(&dir).unwrap();
        Arc::get_mut(&mut gateway).unwrap().lan_cache = lan_cache;
        (dir, gateway)
    }

    fn test_machine_device(source: IpAddr, hardware: Option<&str>) -> Arc<Device> {
        let spki = lan_key("sensor");
        let record = Record {
            key: hex::encode(&spki),
            name: "sensor".to_owned(),
            tags: Vec::new(),
            ports: Vec::new(),
            lan: Some(source),
            hardware: hardware.map(str::to_owned),
            forwards: vec!["tcp:5432=db:5432".parse().unwrap()],
            status: Status::Active,
            key_id: None,
            address: None,
        };
        Device::new(spki, record)
    }

    #[test]
    fn a_forward_is_written_and_read_the_same_way() {
        let forward: Forward = "tcp:5432=db:15432".parse().unwrap();
        assert_eq!(
            (forward.listen, forward.target.as_str(), forward.port),
            (5432, "db", 15432)
        );
        let json = serde_json::to_string(&forward).unwrap();
        assert_eq!(json, "\"tcp:5432=db:15432\"");
        assert_eq!(serde_json::from_str::<Forward>(&json).unwrap(), forward);
        for bad in [
            "",
            "5432=db:5432",
            "udp:53=dns:53",
            "tcp:0=db:5432",
            "tcp:5432=db:0",
            "tcp:5432=db",
            "tcp:5432=:5432",
            "tcp:5432=d b:5432",
            "tcp:5432=fd00::1:5432",
            "tcp:5432=10.0.0.5:5432",
            "tcp:5432=[fd00::1]:5432",
            "tcp:70000=db:5432",
        ] {
            assert!(bad.parse::<Forward>().is_err(), "{bad}");
        }
    }

    #[test]
    fn forwards_have_ports_of_their_own_and_an_ipv4_machine() {
        let forwards = |ports: &[u16]| -> Vec<Forward> {
            let texts = ports.iter().map(|port| format!("tcp:{port}=db:5432"));
            texts.map(|text| text.parse().unwrap()).collect()
        };
        let machine = "10.0.1.23".parse().unwrap();
        check_forwards(machine, &forwards(&[1, 2, 3, 4])).unwrap();
        assert!(check_forwards(machine, &forwards(&[1, 2, 3, 4, 5])).is_err());
        assert!(check_forwards(machine, &forwards(&[1, 1])).is_err());
        let ipv6 = "2001:db8::7".parse().unwrap();
        check_forwards(ipv6, &[]).unwrap();
        assert!(check_forwards(ipv6, &forwards(&[1])).is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refresh_runs_off_the_tokio_worker_thread_and_coalesces_bursts() {
        let (source, iface) = loopback_interface_name();
        let worker_thread = std::thread::current().id();
        let iface_calls = Arc::new(AtomicUsize::new(0));
        let arp_calls = Arc::new(AtomicUsize::new(0));
        let mac = "02:42:ac:11:00:02";

        let iface_calls_loader = Arc::clone(&iface_calls);
        let arp_calls_loader = Arc::clone(&arp_calls);
        let iface_for_arp = iface.clone();
        let cache = Arc::new(LanCache::with_loaders(
            Arc::new(move || {
                assert_ne!(
                    std::thread::current().id(),
                    worker_thread,
                    "Interfaces::read must run on a blocking thread"
                );
                iface_calls_loader.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(25));
                Interfaces::read()
            }),
            Arc::new(move || {
                assert_ne!(
                    std::thread::current().id(),
                    worker_thread,
                    "ARP read must run on a blocking thread"
                );
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(25));
                Ok(arp_table_for(source, mac, &iface_for_arp))
            }),
            Duration::from_secs(10),
            Duration::from_millis(80),
        ));

        // Cold burst of 64 concurrent lookups coalesces into one OS refresh of each.
        let mut tasks = JoinSet::new();
        for _ in 0..64 {
            let cache = Arc::clone(&cache);
            tasks.spawn(async move { cache.hardware_address(source, Some(mac)).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap().unwrap(), mac);
        }
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);

        // Fresh burst hits in-memory cache with zero blocking refreshes.
        let mut cached_tasks = JoinSet::new();
        for _ in 0..64 {
            let cache = Arc::clone(&cache);
            cached_tasks.spawn(async move { cache.hardware_address(source, Some(mac)).await });
        }
        while let Some(result) = cached_tasks.join_next().await {
            assert_eq!(result.unwrap().unwrap(), mac);
        }
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);

        // After ARP TTL expires (while Interfaces stays fresh), only one ARP refresh runs.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut expired_tasks = JoinSet::new();
        for _ in 0..64 {
            let cache = Arc::clone(&cache);
            expired_tasks.spawn(async move { cache.hardware_address(source, Some(mac)).await });
        }
        while let Some(result) = expired_tasks.join_next().await {
            assert_eq!(result.unwrap().unwrap(), mac);
        }
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stale_cached_mac_triggers_fresh_read_for_swap_and_revert() {
        let (source, iface) = loopback_interface_name();
        let expected_mac = "02:42:ac:11:00:10";
        let swapped_mac = "02:42:ac:11:00:99";

        let arp_calls = Arc::new(AtomicUsize::new(0));
        let current_mac = Arc::new(Mutex::new(swapped_mac.to_owned()));

        let arp_calls_loader = Arc::clone(&arp_calls);
        let current_mac_loader = Arc::clone(&current_mac);
        let iface_for_arp = iface.clone();
        let cache = LanCache::with_loaders(
            Arc::new(Interfaces::read),
            Arc::new(move || {
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                let mac = lock(&current_mac_loader).clone();
                Ok(arp_table_for(source, &mac, &iface_for_arp))
            }),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );

        let (dir, gateway) = test_gateway("mismatch", cache);
        let device = test_machine_device(source, Some(expected_mac));

        // Seed cache with the swapped MAC so it is warm and disagrees with `device`.
        assert_eq!(
            gateway
                .lan_cache
                .hardware_address(source, Some(swapped_mac))
                .await
                .unwrap(),
            swapped_mac
        );
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);

        // Case 1: ARP table still has the swapped MAC -> triggers a fresh read and returns MACHINE_CHANGED.
        let err = gateway.known_machine(&device, source).await.unwrap_err();
        assert_eq!(err, MACHINE_CHANGED);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 2);
        // `MACHINE_CHANGED` fault was already recorded on the device.
        assert!(!device.set_forward_fault(Some(MACHINE_CHANGED)));

        // Case 2: Cache still holds the swapped MAC, but the kernel ARP table reverted to `expected_mac`.
        // `known_machine` must trigger a fresh offloaded read and accept the reverted entry.
        *lock(&current_mac) = expected_mac.to_owned();
        let accepted = gateway.known_machine(&device, source).await.unwrap();
        assert_eq!(accepted, expected_mac);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 3);

        // Subsequent check hits the now-matching fresh cache without another ARP read.
        assert_eq!(
            gateway.known_machine(&device, source).await.unwrap(),
            expected_mac
        );
        assert_eq!(arp_calls.load(Ordering::SeqCst), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wanted_refreshes_interfaces_off_worker_and_warms_shared_cache() {
        let (source, iface) = loopback_interface_name();
        let worker_thread = std::thread::current().id();
        let iface_calls = Arc::new(AtomicUsize::new(0));
        let arp_calls = Arc::new(AtomicUsize::new(0));
        let mac = "02:42:ac:11:00:22";

        let iface_calls_loader = Arc::clone(&iface_calls);
        let arp_calls_loader = Arc::clone(&arp_calls);
        let iface_for_arp = iface.clone();
        let cache = LanCache::with_loaders(
            Arc::new(move || {
                assert_ne!(
                    std::thread::current().id(),
                    worker_thread,
                    "wanted() must refresh Interfaces off the Tokio worker thread"
                );
                iface_calls_loader.fetch_add(1, Ordering::SeqCst);
                Interfaces::read()
            }),
            Arc::new(move || {
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                Ok(arp_table_for(source, mac, &iface_for_arp))
            }),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );

        let (dir, gateway) = test_gateway("wanted", cache);
        let device = test_machine_device(source, Some(mac));

        assert!(gateway.wanted().await.is_some());
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 0);

        // `known_machine` reuses the fresh Interfaces snapshot warmed by `wanted()`.
        assert_eq!(gateway.known_machine(&device, source).await.unwrap(), mac);
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unsupported_arp_lookup_maps_to_machine_unknown() {
        let (source, _) = loopback_interface_name();
        let cache = LanCache::with_loaders(
            Arc::new(Interfaces::read),
            Arc::new(|| Err(io::ErrorKind::Unsupported.into())),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );
        let (dir, gateway) = test_gateway("unsupported", cache);
        let device = test_machine_device(source, Some("02:42:ac:11:00:33"));

        assert_eq!(
            gateway.known_machine(&device, source).await.unwrap_err(),
            MACHINE_UNKNOWN
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_waiter_does_not_stall_other_coalesced_waiters() {
        let (source, iface) = loopback_interface_name();
        let mac = "02:42:ac:11:00:44";
        let arp_calls = Arc::new(AtomicUsize::new(0));
        let arp_calls_loader = Arc::clone(&arp_calls);
        let iface_for_arp = iface.clone();
        let cache = Arc::new(LanCache::with_loaders(
            Arc::new(Interfaces::read),
            Arc::new(move || {
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(40));
                Ok(arp_table_for(source, mac, &iface_for_arp))
            }),
            Duration::from_secs(10),
            Duration::from_secs(10),
        ));

        let cache_first = Arc::clone(&cache);
        let first =
            tokio::spawn(async move { cache_first.hardware_address(source, Some(mac)).await });
        let cache_second = Arc::clone(&cache);
        let second =
            tokio::spawn(async move { cache_second.hardware_address(source, Some(mac)).await });

        // Let both tasks enter the single-flight refresh, then cancel the initiator.
        tokio::time::sleep(Duration::from_millis(10)).await;
        first.abort();

        let result = tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("coalesced waiter must not hang")
            .unwrap()
            .unwrap();
        assert_eq!(result, mac);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn burst_does_not_starve_unrelated_tokio_tasks() {
        let (source, iface) = loopback_interface_name();
        let mac = "02:42:ac:11:00:55";
        let iface_calls = Arc::new(AtomicUsize::new(0));
        let arp_calls = Arc::new(AtomicUsize::new(0));
        let iface_calls_loader = Arc::clone(&iface_calls);
        let arp_calls_loader = Arc::clone(&arp_calls);
        let iface_for_arp = iface.clone();
        let cache = LanCache::with_loaders(
            Arc::new(move || {
                iface_calls_loader.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                Interfaces::read()
            }),
            Arc::new(move || {
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                Ok(arp_table_for(source, mac, &iface_for_arp))
            }),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );

        let (dir, gateway) = test_gateway("burst", cache);
        let device = test_machine_device(source, Some(mac));

        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_task = Arc::clone(&ticks);
        let heartbeat = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(5));
            for _ in 0..5 {
                interval.tick().await;
                ticks_task.fetch_add(1, Ordering::SeqCst);
            }
        });

        let mut tasks = JoinSet::new();
        for _ in 0..256 {
            let gateway = Arc::clone(&gateway);
            let device = Arc::clone(&device);
            tasks.spawn(async move { gateway.known_machine(&device, source).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap().unwrap(), mac);
        }
        heartbeat.await.unwrap();

        // All 256 concurrent lookups coalesced into 1 blocking refresh of each,
        // and the unrelated heartbeat task kept ticking on the worker thread.
        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ticks.load(Ordering::SeqCst), 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cached_burst_reduces_os_lookups_and_latency() {
        const BURST: usize = 512;
        let (source, iface) = loopback_interface_name();
        let mac = "02:42:ac:11:00:66";

        // Baseline: synchronous `Interfaces::read` + `/proc/self/net/arp` read per lookup.
        let sync_start = Instant::now();
        let mut sync_latencies = Vec::with_capacity(BURST);
        for _ in 0..BURST {
            let t0 = Instant::now();
            let interfaces = Interfaces::read().unwrap();
            let _ = interfaces.names_facing(source);
            let _ = sys::arp_table();
            sync_latencies.push(t0.elapsed());
        }
        let sync_total = sync_start.elapsed();
        sync_latencies.sort_unstable();
        let sync_p95 = sync_latencies[(BURST * 95) / 100];

        // Cached single-flight burst using real `Interfaces::read` + real `/proc/self/net/arp` read.
        let iface_calls = Arc::new(AtomicUsize::new(0));
        let arp_calls = Arc::new(AtomicUsize::new(0));
        let iface_calls_loader = Arc::clone(&iface_calls);
        let arp_calls_loader = Arc::clone(&arp_calls);
        let iface_for_arp = iface.clone();
        let cache = Arc::new(LanCache::with_loaders(
            Arc::new(move || {
                iface_calls_loader.fetch_add(1, Ordering::SeqCst);
                Interfaces::read()
            }),
            Arc::new(move || {
                arp_calls_loader.fetch_add(1, Ordering::SeqCst);
                let _ = sys::arp_table();
                Ok(arp_table_for(source, mac, &iface_for_arp))
            }),
            LAN_CHECK,
            ARP_SNAPSHOT_TTL,
        ));

        let cached_start = Instant::now();
        let mut tasks = JoinSet::new();
        for _ in 0..BURST {
            let cache = Arc::clone(&cache);
            tasks.spawn(async move {
                let t0 = Instant::now();
                let seen = cache.hardware_address(source, Some(mac)).await.unwrap();
                assert_eq!(seen, mac);
                t0.elapsed()
            });
        }
        let mut cached_latencies = Vec::with_capacity(BURST);
        while let Some(elapsed) = tasks.join_next().await {
            cached_latencies.push(elapsed.unwrap());
        }
        let cached_total = cached_start.elapsed();
        cached_latencies.sort_unstable();
        let cached_p95 = cached_latencies[(BURST * 95) / 100];

        eprintln!(
            "burst={BURST}: sync total={sync_total:?} p95={sync_p95:?} os_reads={BURST}; \
             cached total={cached_total:?} p95={cached_p95:?} iface_reads={} arp_reads={}",
            iface_calls.load(Ordering::SeqCst),
            arp_calls.load(Ordering::SeqCst),
        );

        assert_eq!(iface_calls.load(Ordering::SeqCst), 1);
        assert_eq!(arp_calls.load(Ordering::SeqCst), 1);
    }
}
