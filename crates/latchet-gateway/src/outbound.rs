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
use std::sync::Arc;
use std::time::Duration;

use latchet_core::lan::Interfaces;
use latchet_core::node::Target;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::gateway::{lock, Device, Gateway, LAN_CHECK, PUBLISH_RETRY};
use crate::lan;
use crate::limits::{DIAL_TIMEOUT, MAX_FORWARDS};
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
    fn wanted(&self) -> Option<HashSet<SocketAddr>> {
        let interfaces = Interfaces::read().ok()?;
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
            if let Some(wanted) = self.wanted() {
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
        let mut updates = self.forward_routes.subscribe();
        let mut routes = updates.borrow_and_update().clone();
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, source)) => {
                        let source = source.ip().to_canonical();
                        let Ok(socket) = sys::watch_socket(&stream) else {
                            continue;
                        };
                        let connection = Connection { socket, finished: false };
                        if updates.has_changed().unwrap_or(false) {
                            routes = updates.borrow_and_update().clone();
                        }
                        let Some((device, forward)) = routes.get(&(source, port)).cloned() else {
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
                changed = updates.changed() => match changed {
                    Ok(()) => routes = updates.borrow_and_update().clone(),
                    Err(_) => break,
                },
                Some(_) = connections.join_next() => {}
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn machine_at(&self, source: IpAddr, port: u16) -> Option<(Arc<Device>, Forward)> {
        self.forward_routes.borrow().get(&(source, port)).cloned()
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
        let interfaces = Interfaces::read().map_err(|_| MACHINE_UNKNOWN)?;
        let seen = sys::hardware_address(source, &interfaces.names_facing(source))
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
    use super::*;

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

    #[tokio::test]
    async fn forward_routes_snapshot_tracks_open_change_rollback_and_take() {
        use crate::store::{device_id, lan_key, Record, Store};

        let dir = std::env::temp_dir().join(format!("mcu-routes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        sys::create_private_dir(&dir).unwrap();

        let ip1: IpAddr = "192.0.2.10".parse().unwrap();
        let ip2: IpAddr = "192.0.2.20".parse().unwrap();
        let unknown_ip: IpAddr = "192.0.2.99".parse().unwrap();
        let initial: Forward = "tcp:15432=db:5432".parse().unwrap();
        let updated: Forward = "tcp:15433=db2:5433".parse().unwrap();
        let rolled_back: Forward = "tcp:15434=db3:5434".parse().unwrap();
        let joining_forward: Forward = "tcp:16379=cache:6379".parse().unwrap();

        // Populate an active LAN machine on disk so Gateway::open builds the initial snapshot.
        let spki1 = lan_key("printer");
        let id1 = device_id(&spki1);
        let store = Store::open(&dir).unwrap();
        store
            .save(
                &id1,
                &Record {
                    key: hex::encode(&spki1),
                    name: "printer".to_owned(),
                    tags: vec!["lan".to_owned()],
                    ports: Vec::new(),
                    status: Status::Active,
                    key_id: None,
                    address: None,
                    lan: Some(ip1),
                    forwards: vec![initial.clone()],
                    hardware: None,
                },
            )
            .unwrap();
        sys::create_private_dir(&store.node_dir(&id1)).unwrap();
        std::fs::write(
            store.node_dir(&id1).join(latchet_proto::naming::STATE_FILE),
            "{}",
        )
        .unwrap();

        let gateway = Gateway::open(&dir).unwrap();
        let (device1, found) = gateway
            .machine_at(ip1, initial.listen)
            .expect("initial snapshot populated on open");
        assert_eq!(found, initial);
        assert!(gateway.machine_at(ip1, updated.listen).is_none());
        assert!(gateway.machine_at(unknown_ip, initial.listen).is_none());

        // machine_at must never acquire Mutex<Registry> or Device::record.
        {
            let _registry = gateway.registry();
            let _record = lock(&device1.record);
            let (locked_dev, locked_fwd) = gateway
                .machine_at(ip1, initial.listen)
                .expect("lookup works while Registry and Device::record are locked");
            assert!(Arc::ptr_eq(&locked_dev, &device1));
            assert_eq!(locked_fwd, initial);
            assert!(gateway.machine_at(unknown_ip, initial.listen).is_none());
        }

        // Joining devices are excluded until they become Active and publish.
        let spki2 = lan_key("scanner");
        let device2 = Device::new(
            spki2.clone(),
            Record {
                key: hex::encode(&spki2),
                name: "scanner".to_owned(),
                tags: vec!["lan".to_owned()],
                ports: Vec::new(),
                status: Status::Joining,
                key_id: None,
                address: None,
                lan: Some(ip2),
                forwards: vec![joining_forward.clone()],
                hardware: None,
            },
        );
        gateway
            .registry()
            .devices
            .insert(spki2.clone(), device2.clone());
        gateway.publish_forward_routes();
        assert!(gateway.machine_at(ip2, joining_forward.listen).is_none());

        lock(&device2.record).status = Status::Active;
        gateway.publish_forward_routes();
        let (active_dev, active_fwd) = gateway
            .machine_at(ip2, joining_forward.listen)
            .expect("active device appears immediately after publish");
        assert!(Arc::ptr_eq(&active_dev, &device2));
        assert_eq!(active_fwd, joining_forward);

        // Gateway::change updates the snapshot immediately.
        gateway
            .change("printer", None, &[], Some(std::slice::from_ref(&updated)))
            .await
            .expect("change succeeds");
        assert!(gateway.machine_at(ip1, initial.listen).is_none());
        let (_, changed_fwd) = gateway
            .machine_at(ip1, updated.listen)
            .expect("changed forward is active immediately");
        assert_eq!(changed_fwd, updated);
        // Device::forward remains intact for Gateway::carry withdrawal checks.
        assert_eq!(device1.forward(ip1, updated.listen), Some(updated.clone()));

        // Gateway::change error rollback restores the previous snapshot immediately.
        let device_dir = dir.join("devices").join(&id1);
        std::fs::remove_dir_all(&device_dir).unwrap();
        std::fs::write(&device_dir, b"not a directory").unwrap();
        let err = gateway
            .change(
                "printer",
                None,
                &[],
                Some(std::slice::from_ref(&rolled_back)),
            )
            .await
            .expect_err("change fails when disk save fails");
        assert_eq!(err.code, "io_error");
        assert!(gateway.machine_at(ip1, rolled_back.listen).is_none());
        let (_, restored_fwd) = gateway
            .machine_at(ip1, updated.listen)
            .expect("rollback restores previous forward immediately");
        assert_eq!(restored_fwd, updated);

        // Gateway::take removes the device's forwards from the snapshot immediately.
        assert!(gateway.take(&spki1).is_some());
        assert!(gateway.machine_at(ip1, updated.listen).is_none());
        assert!(gateway.machine_at(ip2, joining_forward.listen).is_some());
        assert!(gateway.take(&spki2).is_some());
        assert!(gateway.machine_at(ip2, joining_forward.listen).is_none());

        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn accept_machines_refuses_without_registry_lock_and_refreshes_snapshot() {
        use tokio::io::AsyncReadExt;

        use crate::store::{lan_key, Record};

        let dir = std::env::temp_dir().join(format!("mcu-accept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let gateway = Gateway::open(&dir).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let port = listen_addr.port();
        let accept_task = tokio::spawn(gateway.clone().accept_machines(listener, port));

        let hold_registry = |gateway: &Arc<Gateway>| {
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let gw = gateway.clone();
            let thread = std::thread::spawn(move || {
                let _registry = gw.registry();
                let _ = locked_tx.send(());
                let _ = release_rx.recv();
            });
            locked_rx.recv().unwrap();
            (release_tx, thread)
        };

        // 1. Unknown source is refused immediately even while Mutex<Registry> is held.
        let (release, thread) = hold_registry(&gateway);
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("accept_machines must not block on Mutex<Registry>");
        assert!(matches!(res, Ok(0) | Err(_)));
        release.send(()).unwrap();
        thread.join().unwrap();

        // 2. Publishing a new active forward updates accept_machines immediately.
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let spki = lan_key("loopback-machine");
        let forward = Forward {
            listen: port,
            target: "db".to_owned(),
            port: 5432,
        };
        let device = Device::new(
            spki.clone(),
            Record {
                key: hex::encode(&spki),
                name: "loopback-machine".to_owned(),
                tags: vec!["lan".to_owned()],
                ports: Vec::new(),
                status: Status::Active,
                key_id: None,
                address: None,
                lan: Some(loopback),
                forwards: vec![forward],
                hardware: None,
            },
        );
        // Exhaust outgoing permits so accept_machines hits the per-device limit
        // after matching the refreshed snapshot without spawning carry.
        let permits = device
            .outgoing
            .clone()
            .try_acquire_many_owned(crate::limits::MACHINE_CONNECTIONS as u32)
            .unwrap();
        gateway
            .registry()
            .devices
            .insert(spki.clone(), device.clone());
        gateway.publish_forward_routes();

        let (release, thread) = hold_registry(&gateway);
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("accept_machines enforces permit cap without Mutex<Registry>");
        assert!(matches!(res, Ok(0) | Err(_)));
        release.send(()).unwrap();
        thread.join().unwrap();
        assert_eq!(device.forward_fault(), None);

        // Release permits and connect; carry runs and records MACHINE_UNKNOWN on loopback.
        drop(permits);
        let (release, thread) = hold_registry(&gateway);
        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        let mut buf = [0u8; 1];
        let res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("accept_machines handles known machine without Mutex<Registry>");
        assert!(matches!(res, Ok(0) | Err(_)));
        release.send(()).unwrap();
        thread.join().unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while device.forward_fault().is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "carry did not run after snapshot refresh"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(device.forward_fault(), Some(MACHINE_UNKNOWN));

        // Removing the device drops it from the snapshot immediately.
        assert!(gateway.take(&spki).is_some());
        assert!(gateway.machine_at(loopback, port).is_none());

        accept_task.abort();
        drop(gateway);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
