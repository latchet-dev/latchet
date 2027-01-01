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

/// Whether `code` is a local listener bind fault rather than a dial fault.
pub fn is_bind_fault(code: &str) -> bool {
    matches!(code, PORT_IN_USE | LISTEN_FAILED)
}

/// Whether `code` applies to the machine as a whole rather than one forward.
pub fn is_machine_fault(code: &str) -> bool {
    matches!(code, MACHINE_CHANGED | MACHINE_UNKNOWN | IO_ERROR)
}

/// What is wrong with a forward and what to do about it, for a code that is not
/// one of a node.
pub fn explain(
    code: &str,
    name: &str,
    address: IpAddr,
    forward: Option<&Forward>,
) -> Option<String> {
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
        "not_found" | "policy_denied" => Some(match forward {
            Some(forward) => format!(
                "No access rule lets {name} reach {}:{}, or no node is named {}. Check the name, and allow the access for {name}.",
                forward.target, forward.port, forward.target
            ),
            None => format!(
                "No access rule lets {name} reach the target, or no node has that name. Check the name, and allow the access for {name}."
            ),
        }),
        PORT_IN_USE => Some(match forward {
            Some(forward) => format!(
                "Another program on this host uses port {}. Stop it, or give the forward another port.",
                forward.listen
            ),
            None => "Another program on this host uses the port. Stop it, or give the forward another port."
                .to_owned(),
        }),
        LISTEN_FAILED => Some(match forward {
            Some(forward) => format!(
                "The gateway may not listen on port {}. Ports below 1024 need root; choose a higher one.",
                forward.listen
            ),
            None => "The gateway may not listen on the port. Ports below 1024 need root; choose a higher one."
                .to_owned(),
        }),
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
            Ok(hardware) => {
                device.clear_machine_fault();
                hardware
            }
            Err(code) => {
                device.set_machine_fault(code);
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
            device.set_forward_fault(forward.listen, "peer_unreachable");
            return false;
        };
        let target = Target::from(forward.target.as_str());
        let dial = node
            .runtime_unstable()
            .dial_tcp_target(&target, forward.port);
        let code = match tokio::time::timeout(DIAL_TIMEOUT, dial).await {
            Ok(Ok(peer)) => {
                device.clear_forward_fault(forward.listen);
                return relay(stream, PeerStream::new(peer), socket).await;
            }
            Ok(Err(error)) => error.code.as_str(),
            Err(_) => "peer_unreachable",
        };
        if device.set_forward_fault(forward.listen, code) {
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
                    if device.set_machine_fault(MACHINE_CHANGED) {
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
}
