//! The local service helpers one daemon keeps running.
//!
//! A helper lives until the daemon stops or the handle is dropped, so the
//! daemon keeps the handles here and renders their state for the services
//! command. Everything a helper does is an ordinary session stream, so the
//! network policy and the published-port check still apply to it.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use latchet_core::lan::{IpNet, Sources};
use latchet_core::node::Node;
use latchet_core::own_ports::OwnPort;

use latchet_core::services::{
    ExposeAllHandle, ExposeHandle, ForwardHandle, LocalTarget, ProxyUrl, UnixForwardHandle,
};
use latchet_core::udp::{UdpDatagram, UdpListener};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::policy::Proto;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tracing::debug;

use crate::config::{DeclarativeExpose, DeclarativeForward};
use crate::daemon::saved::SavedPublications;
use crate::daemon::view::{ExposeView, ForwardView, ProxyView, ServiceView};

/// Most expose helpers one daemon accepts.
pub const MAX_EXPOSE: usize = 64;
/// Most forward helpers one daemon accepts.
pub const MAX_FORWARD: usize = 64;
/// Most local application endpoints one UDP port forwards to at once.
pub const MAX_UDP_ASSOCIATIONS: usize = 128;
/// Most of them one address of the local network holds.
const UDP_PER_SOURCE: usize = MAX_UDP_ASSOCIATIONS / 4;
/// How long one UDP forwarding association is kept without traffic.
pub const UDP_IDLE: Duration = Duration::from_secs(60);
/// Datagrams queued for one association before new ones are dropped.
const UDP_QUEUE: usize = 16;

/// One running expose helper.
pub struct Exposed {
    overlay_port: u16,
    local: LocalTarget,
    proxy_protocol: bool,
    declarative: Option<DeclarativeExpose>,
    _handle: ExposeHandle,
}

/// One running forward helper.
///
/// One handle field is set for the transport the application listens on.
pub struct Forwarded {
    listener: Option<Listener>,
    local: String,
    node: String,
    port: u16,
    via: Option<String>,
    target: Option<String>,
    unix: bool,
    declarative: Option<DeclarativeForward>,
    _tcp: Option<ForwardHandle>,
    _unix: Option<UnixForwardHandle>,
    udp: Option<JoinHandle<()>>,
}

/// Where a TCP or UDP forward listens, and who may use it.
#[derive(Clone)]
pub struct Listener {
    /// The address to bind.
    pub local: SocketAddr,
    /// The address the command named, when it named one.
    pub address: Option<IpAddr>,
    /// The ranges given with `--from`.
    pub from: Vec<IpNet>,
    /// Set when other machines reach the listener.
    pub sources: Option<Arc<Sources>>,
}

/// A forward with an address that is not running, and why.
struct Down {
    view: ForwardView,
    declarative: Option<DeclarativeForward>,
}

impl Drop for Forwarded {
    fn drop(&mut self) {
        // Removed or given up: what other machines have open through it ends.
        let listener = self.listener.as_ref();
        if let Some(sources) = listener.and_then(|l| l.sources.as_ref()) {
            sources.set(Vec::new());
        }
        if let Some(task) = &self.udp {
            task.abort();
        }
    }
}

/// One running UDP expose helper: a published port and the task that carries
/// its datagrams to the local service.
pub struct UdpExposed {
    overlay_port: u16,
    local: SocketAddr,
    declarative: Option<DeclarativeExpose>,
    task: JoinHandle<()>,
}

impl Drop for UdpExposed {
    fn drop(&mut self) {
        // The listener lives in the task; stopping the task unpublishes the port.
        self.task.abort();
    }
}

impl Exposed {
    /// A TCP expose helper that is not yet in the table.
    pub fn new(handle: ExposeHandle, overlay_port: u16, local: LocalTarget) -> Self {
        Self {
            overlay_port,
            local,
            proxy_protocol: handle.options().proxy_protocol,
            declarative: None,
            _handle: handle,
        }
    }

    /// A declarative TCP expose helper managed by config reconciliation.
    pub fn declarative(
        handle: ExposeHandle,
        overlay_port: u16,
        local: LocalTarget,
        spec: DeclarativeExpose,
    ) -> Self {
        Self {
            overlay_port,
            local,
            proxy_protocol: handle.options().proxy_protocol,
            declarative: Some(spec),
            _handle: handle,
        }
    }
}

impl UdpExposed {
    /// A UDP expose helper that is not yet in the table. Dropping it stops the task.
    pub fn new(overlay_port: u16, local: SocketAddr, task: JoinHandle<()>) -> Self {
        Self {
            overlay_port,
            local,
            declarative: None,
            task,
        }
    }

    /// A declarative UDP expose helper managed by config reconciliation.
    pub fn declarative(
        overlay_port: u16,
        local: SocketAddr,
        task: JoinHandle<()>,
        spec: DeclarativeExpose,
    ) -> Self {
        Self {
            overlay_port,
            local,
            declarative: Some(spec),
            task,
        }
    }
}

/// One published port that is bound but not yet recorded in the table.
///
/// Dropping it unpublishes the port, so a batch that fails half way undoes the
/// ports it already bound by simply dropping them.
pub enum StagedExpose {
    /// A TCP port.
    Tcp(Exposed),
    /// A UDP port.
    Udp(UdpExposed),
}

impl StagedExpose {
    /// The helper as `latchet expose` reports it.
    pub fn view(&self) -> ExposeView {
        match self {
            StagedExpose::Tcp(exposed) => ExposeView {
                proto: Proto::Tcp.as_str().to_owned(),
                overlay_port: exposed.overlay_port,
                local: exposed.local.to_string(),
                proxy_protocol: exposed.proxy_protocol,
            },
            StagedExpose::Udp(exposed) => ExposeView {
                proto: Proto::Udp.as_str().to_owned(),
                overlay_port: exposed.overlay_port,
                local: exposed.local.to_string(),
                proxy_protocol: false,
            },
        }
    }
}

impl Forwarded {
    /// A loopback TCP forward that is not yet in the table.
    pub fn tcp(handle: ForwardHandle, local: SocketAddr, node: String, port: u16) -> Self {
        Self {
            listener: None,
            local: local.to_string(),
            node,
            port,
            via: None,
            target: None,
            unix: false,
            declarative: None,
            _tcp: Some(handle),
            _unix: None,
            udp: None,
        }
    }

    /// A UDP forward that is not yet in the table. Dropping it stops the task
    /// and closes the socket.
    pub fn udp(
        socket: UdpForwardSocket,
        node: Node,
        peer: NodeId,
        listener: &Listener,
        name: String,
        port: u16,
    ) -> Self {
        Self {
            listener: None,
            local: listener.local.to_string(),
            node: name.clone(),
            port,
            via: None,
            target: None,
            unix: false,
            declarative: None,
            _tcp: None,
            _unix: None,
            udp: Some(tokio::spawn(run_udp_forward(
                socket,
                node,
                peer,
                port,
                name.into(),
                listener.sources.clone(),
            ))),
        }
    }

    /// A Unix socket forward that is not yet in the table.
    pub fn unix(handle: UnixForwardHandle, path: String, node: String, port: u16) -> Self {
        Self {
            listener: None,
            local: path,
            node,
            port,
            via: None,
            target: None,
            unix: true,
            declarative: None,
            _tcp: None,
            _unix: Some(handle),
            udp: None,
        }
    }

    /// A routed TCP forward that is not yet in the table.
    pub fn via(
        handle: ForwardHandle,
        local: SocketAddr,
        router: String,
        target: String,
        port: u16,
    ) -> Self {
        Self {
            listener: None,
            local: local.to_string(),
            node: router.clone(),
            port,
            via: Some(router),
            target: Some(target),
            unix: false,
            declarative: None,
            _tcp: Some(handle),
            _unix: None,
            udp: None,
        }
    }

    /// Records the address and ranges the forward was asked with.
    pub fn with_listener(mut self, listener: Listener) -> Self {
        self.listener = Some(listener);
        self
    }

    /// Tags this forward as owned by declarative reconciliation.
    pub fn with_declarative(mut self, spec: DeclarativeForward) -> Self {
        self.declarative = Some(spec);
        self
    }

    /// The helper as `latchet forward` reports it.
    pub fn view(&self) -> ForwardView {
        ForwardView {
            local: self.local.clone(),
            node: self.node.clone(),
            port: self.port,
            via: self.via.clone(),
            target: self.target.clone(),
            unix: self.unix,
            udp: self.udp.is_some(),
            address: self.listener.as_ref().and_then(|l| l.address),
            from: self
                .listener
                .iter()
                .flat_map(|l| l.from.iter().map(IpNet::to_string))
                .collect(),
            sources: self
                .listener
                .iter()
                .filter_map(|l| l.sources.as_ref())
                .flat_map(|sources| sources.allowed())
                .map(|net| net.to_string())
                .collect(),
            not_running: None,
        }
    }
}

/// The service helpers of one daemon.
#[derive(Default)]
pub struct Publications {
    exposed: Vec<Exposed>,
    udp: Vec<UdpExposed>,
    all_tcp: Option<ExposeAllHandle>,
    forwarded: Vec<Forwarded>,
    down: Vec<Down>,
    /// An egress pod must listen on every configured port before it gets traffic.
    pub(super) required_forwards: usize,
    proxy: Option<ProxyUrl>,
    saved: SavedPublications,
    /// Set on a node without saved state, which lists nothing as saved.
    pub(super) unsaved: bool,
}

impl Publications {
    /// What the next start of this node restores.
    pub(super) fn saved_listed(&self) -> SavedPublications {
        match self.unsaved {
            true => SavedPublications::default(),
            false => self.saved.clone(),
        }
    }

    pub(super) fn forwards_ready(&self) -> bool {
        let declared = self.forwarded.iter().filter(|f| f.declarative.is_some());
        self.required_forwards == 0 || declared.count() == self.required_forwards
    }

    /// The helper that publishes every TCP port, while it runs.
    pub fn all_tcp(&self) -> Option<&ExposeAllHandle> {
        self.all_tcp.as_ref()
    }

    /// Starts or stops publishing every TCP port.
    pub fn set_all_tcp(&mut self, handle: Option<ExposeAllHandle>) {
        self.all_tcp = handle;
    }

    /// What the commands added and the next start restores.
    pub fn saved(&self) -> &SavedPublications {
        &self.saved
    }

    /// The saved set, for the daemon to change and write back.
    pub fn saved_mut(&mut self) -> &mut SavedPublications {
        &mut self.saved
    }

    /// Returns the existing local target and whether it is declarative when
    /// this node already publishes `(proto, overlay_port)`.
    pub fn existing_expose(&self, proto: Proto, overlay_port: u16) -> Option<(String, bool)> {
        match proto {
            Proto::Tcp => self
                .exposed
                .iter()
                .find(|entry| entry.overlay_port == overlay_port)
                .map(|entry| (entry.local.to_string(), entry.declarative.is_some())),
            Proto::Udp => self
                .udp
                .iter()
                .find(|entry| entry.overlay_port == overlay_port)
                .map(|entry| (entry.local.to_string(), entry.declarative.is_some())),
        }
    }

    /// Whether a command added exactly this publication before. A declared one
    /// does not count: it is changed where it is declared.
    pub fn has_same_expose(&self, view: &ExposeView) -> bool {
        match proto_of_view(view) {
            Proto::Tcp => self.exposed.iter().any(|entry| {
                entry.declarative.is_none()
                    && entry.overlay_port == view.overlay_port
                    && entry.local.to_string() == view.local
                    && entry.proxy_protocol == view.proxy_protocol
            }),
            Proto::Udp => self.udp.iter().any(|entry| {
                entry.declarative.is_none()
                    && entry.overlay_port == view.overlay_port
                    && entry.local.to_string() == view.local
            }),
        }
    }

    /// The running forward a command added exactly like this before.
    pub fn same_forward(&self, view: &ForwardView) -> Option<ForwardView> {
        self.forwarded
            .iter()
            .filter(|entry| entry.declarative.is_none())
            .map(Forwarded::view)
            .find(|running| {
                ForwardView {
                    sources: Vec::new(),
                    ..running.clone()
                } == *view
            })
    }

    /// Returns a human description of the existing target and whether it is
    /// declarative when this node already forwards `local`.
    pub fn existing_forward(&self, local: &str, udp: bool, unix: bool) -> Option<(String, bool)> {
        self.forwarded
            .iter()
            .find(|entry| entry.local == local && entry.udp.is_some() == udp && entry.unix == unix)
            .map(|entry| {
                let target = match (&entry.via, &entry.target) {
                    (Some(via), Some(host)) => format!("{via} -> {host}:{}", entry.port),
                    _ => format!("{}:{}", entry.node, entry.port),
                };
                (target, entry.declarative.is_some())
            })
    }

    /// Checks that a command can stop publishing this port: it exists and is
    /// not declared with a flag or a config file, which bring it back at every
    /// start and so have to be edited instead.
    pub fn check_expose_removable(
        &self,
        proto: Proto,
        overlay_port: u16,
    ) -> Result<(), ErrorObject> {
        let declared = match proto {
            Proto::Tcp => self
                .exposed
                .iter()
                .find(|entry| entry.overlay_port == overlay_port)
                .map(|entry| entry.declarative.is_some()),
            Proto::Udp => self
                .udp
                .iter()
                .find(|entry| entry.overlay_port == overlay_port)
                .map(|entry| entry.declarative.is_some()),
        };
        match declared {
            None => Err(ErrorObject::new(
                ErrorCode::PortNotPublished,
                format!(
                    "Port {overlay_port}/{} is not published on this node.",
                    proto.as_str()
                ),
            )
            .with_hint("Run latchet services to see what this node publishes.")),
            Some(true) => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Port {overlay_port}/{} is declared with --expose or a config file, so it comes back at every start.",
                    proto.as_str()
                ),
            )
            .with_hint("Remove it from the declaration instead.")),
            Some(false) => Ok(()),
        }
    }

    /// Stops publishing a port that a command published.
    pub fn remove_expose(&mut self, proto: Proto, overlay_port: u16) -> Result<(), ErrorObject> {
        self.check_expose_removable(proto, overlay_port)?;
        match proto {
            Proto::Tcp => self
                .exposed
                .retain(|entry| entry.overlay_port != overlay_port),
            Proto::Udp => self.udp.retain(|entry| entry.overlay_port != overlay_port),
        }
        Ok(())
    }

    /// Checks that a command can stop this forward, like
    /// [`Publications::check_expose_removable`]. `local` is the endpoint as the
    /// forward view prints it.
    pub fn check_forward_removable(
        &self,
        local: &str,
        udp: bool,
        unix: bool,
    ) -> Result<(), ErrorObject> {
        let declared = self
            .forwarded
            .iter()
            .find(|entry| entry.local == local && entry.udp.is_some() == udp && entry.unix == unix)
            .map(|entry| entry.declarative.is_some())
            .or_else(|| {
                let down = self
                    .down
                    .iter()
                    .find(|down| down.view.local == local && down.view.udp == udp && !unix);
                down.filter(|down| down.declarative.is_some()).map(|_| true)
            });
        match declared {
            None => Err(ErrorObject::new(
                ErrorCode::NotFound,
                format!("No forward from {local} runs on this node."),
            )
            .with_hint("Run latchet forward list to see what this node forwards.")),
            Some(true) => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The forward from {local} is declared with --forward or a config file, so it comes back at every start."),
            )
            .with_hint("Remove it from the declaration instead.")),
            Some(false) => Ok(()),
        }
    }

    /// Stops a forward that a command started.
    pub fn remove_forward(
        &mut self,
        local: &str,
        udp: bool,
        unix: bool,
    ) -> Result<(), ErrorObject> {
        self.check_forward_removable(local, udp, unix)?;
        self.forwarded.retain(|entry| {
            !(entry.local == local && entry.udp.is_some() == udp && entry.unix == unix)
        });
        if !unix {
            self.clear_down(local, udp);
        }
        Ok(())
    }

    /// Records why a forward with an address does not run. True when that is
    /// news, so that a retry every second logs it once.
    pub fn note_down(
        &mut self,
        mut view: ForwardView,
        declarative: Option<DeclarativeForward>,
        why: &str,
    ) -> bool {
        view.sources.clear();
        view.not_running = Some(why.to_owned());
        let known = self.down.iter().any(|down| down.view == view);
        if !known {
            self.clear_down(&view.local, view.udp);
            if self.down.len() < MAX_FORWARD {
                self.down.push(Down { view, declarative });
            }
        }
        !known
    }

    /// Forgets why the forward at `local` does not run.
    pub fn clear_down(&mut self, local: &str, udp: bool) {
        self.down
            .retain(|down| !(down.view.local == local && down.view.udp == udp));
    }

    /// Whether the forward at `local` is noted as not running.
    pub fn is_down(&self, local: &str, udp: bool) -> bool {
        self.down
            .iter()
            .any(|down| down.view.local == local && down.view.udp == udp)
    }

    /// Whether a forward matching `local`, `udp`, and `unix` is currently running.
    pub fn is_forward_running(&self, local: &str, udp: bool, unix: bool) -> bool {
        self.forwarded
            .iter()
            .any(|entry| entry.local == local && entry.udp.is_some() == udp && entry.unix == unix)
    }

    /// Whether any saved forward is not currently running.
    pub fn has_waiting_saved_forwards(&self) -> bool {
        self.saved
            .forward
            .iter()
            .any(|view| !self.is_forward_running(&view.local, view.udp, view.unix))
    }

    /// Whether other machines reach any running forward.
    pub fn has_lan_forwards(&self) -> bool {
        self.forwarded
            .iter()
            .any(|entry| entry.listener.as_ref().is_some_and(|l| l.sources.is_some()))
    }

    /// Whether any running or saved forward listens on a named host address.
    pub fn tracks_lan_forwards(&self) -> bool {
        self.has_lan_forwards() || self.saved.forward.iter().any(|v| v.address.is_some())
    }

    /// Follows the addresses of the machine: stops the forwards whose address
    /// `subnets_of` no longer finds, and moves the default range of the others.
    /// None means the addresses could not be read, which changes nothing.
    pub fn follow_addresses(
        &mut self,
        subnets_of: Option<impl Fn(IpAddr) -> Result<Vec<IpNet>, ErrorObject>>,
    ) {
        let Some(subnets_of) = subnets_of else {
            return;
        };
        let mut gone = Vec::new();
        self.forwarded.retain(|entry| {
            let Some(Listener {
                local,
                from,
                sources: Some(sources),
                ..
            }) = &entry.listener
            else {
                return true;
            };
            match subnets_of(local.ip()) {
                Ok(subnets) => {
                    if from.is_empty() {
                        sources.set(subnets);
                    }
                    true
                }
                Err(error) => {
                    gone.push((entry.view(), entry.declarative.clone(), error.message));
                    false
                }
            }
        });
        for (view, declarative, why) in gone {
            tracing::warn!(local = view.local, error = %why, "a forward stopped");
            self.note_down(view, declarative, &why);
        }
    }

    /// Adds an expose helper. The handle is kept alive by this table.
    pub fn add_expose(
        &mut self,
        handle: ExposeHandle,
        overlay_port: u16,
        local: LocalTarget,
    ) -> Result<(), ErrorObject> {
        if self.exposed.len() + self.udp.len() >= MAX_EXPOSE {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon already publishes {MAX_EXPOSE} ports."),
            )
            .with_hint("Stop one of the published ports first, then publish this one."));
        }
        self.exposed.push(Exposed::new(handle, overlay_port, local));
        Ok(())
    }

    /// Adds a UDP expose helper. Dropping the table stops the forwarder.
    pub fn add_udp_expose(
        &mut self,
        overlay_port: u16,
        local: SocketAddr,
        task: JoinHandle<()>,
    ) -> Result<(), ErrorObject> {
        if self.exposed.len() + self.udp.len() >= MAX_EXPOSE {
            task.abort();
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon already publishes {MAX_EXPOSE} ports."),
            )
            .with_hint("Stop one of the published ports first, then publish this one."));
        }
        self.udp.push(UdpExposed::new(overlay_port, local, task));
        Ok(())
    }

    /// Records a whole batch of bound ports, or none of them.
    ///
    /// The room check covers the batch as a whole and happens under the same
    /// lock as the insert, so a concurrent call cannot slip in between. On
    /// refusal the batch is dropped, which unpublishes every port in it.
    pub fn add_staged_exposes(&mut self, staged: Vec<StagedExpose>) -> Result<(), ErrorObject> {
        if self.exposed.len() + self.udp.len() + staged.len() > MAX_EXPOSE {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon can publish at most {MAX_EXPOSE} ports, and this command would go over that."),
            )
            .with_hint("Stop some of the published ports first, or publish fewer ports at once."));
        }
        for item in staged {
            match item {
                StagedExpose::Tcp(exposed) => self.exposed.push(exposed),
                StagedExpose::Udp(exposed) => self.udp.push(exposed),
            }
        }
        Ok(())
    }

    /// Records a whole batch of forwards, or none of them; see
    /// [`Publications::add_staged_exposes`].
    pub fn add_forwards(&mut self, forwards: Vec<Forwarded>) -> Result<(), ErrorObject> {
        if self.forwarded.len() + forwards.len() > MAX_FORWARD {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon can forward at most {MAX_FORWARD} local ports, and this command would go over that."),
            )
            .with_hint("Stop some of the forwards first, or forward fewer ports at once."));
        }
        for forward in &forwards {
            self.clear_down(&forward.local, forward.udp.is_some());
        }
        self.forwarded.extend(forwards);
        Ok(())
    }

    /// Adds a forward helper. The table keeps it alive until it is removed.
    pub fn add_forward(&mut self, forward: Forwarded) -> Result<(), ErrorObject> {
        if self.forwarded.len() >= MAX_FORWARD {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon already forwards {MAX_FORWARD} local ports."),
            )
            .with_hint("Stop one of the forwards first, then add this one."));
        }
        self.clear_down(&forward.local, forward.udp.is_some());
        self.forwarded.push(forward);
        Ok(())
    }

    /// True when the exact declarative expose spec is already active.
    pub fn has_declarative_expose(&self, spec: &DeclarativeExpose) -> bool {
        match spec.proto {
            Proto::Tcp => self
                .exposed
                .iter()
                .any(|entry| entry.declarative.as_ref() == Some(spec)),
            Proto::Udp => self
                .udp
                .iter()
                .any(|entry| entry.declarative.as_ref() == Some(spec)),
        }
    }

    /// Drops declarative expose helpers that are no longer in `desired`.
    ///
    /// Ad-hoc CLI entries have `declarative == None` and are left untouched.
    pub fn remove_stale_declarative_exposes(&mut self, desired: &[DeclarativeExpose]) -> usize {
        let before = self.exposed.len() + self.udp.len();
        self.exposed.retain(|entry| match &entry.declarative {
            None => true,
            Some(spec) => desired.contains(spec),
        });
        self.udp.retain(|entry| match &entry.declarative {
            None => true,
            Some(spec) => desired.contains(spec),
        });
        before - (self.exposed.len() + self.udp.len())
    }

    /// Adds one declarative TCP expose helper.
    pub fn add_declarative_tcp_expose(
        &mut self,
        handle: ExposeHandle,
        overlay_port: u16,
        local: LocalTarget,
        spec: DeclarativeExpose,
    ) -> Result<(), ErrorObject> {
        if self.exposed.len() + self.udp.len() >= MAX_EXPOSE {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon already publishes {MAX_EXPOSE} ports."),
            )
            .with_hint("Reduce the number of exposed ports."));
        }
        self.exposed
            .push(Exposed::declarative(handle, overlay_port, local, spec));
        Ok(())
    }

    /// Adds one declarative UDP expose helper.
    pub fn add_declarative_udp_expose(
        &mut self,
        overlay_port: u16,
        local: SocketAddr,
        task: JoinHandle<()>,
        spec: DeclarativeExpose,
    ) -> Result<(), ErrorObject> {
        if self.exposed.len() + self.udp.len() >= MAX_EXPOSE {
            task.abort();
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This daemon already publishes {MAX_EXPOSE} ports."),
            )
            .with_hint("Reduce the number of exposed ports."));
        }
        self.udp
            .push(UdpExposed::declarative(overlay_port, local, task, spec));
        Ok(())
    }

    /// True when the exact declarative forward spec is already active.
    pub fn has_declarative_forward(&self, spec: &DeclarativeForward) -> bool {
        self.forwarded
            .iter()
            .any(|entry| entry.declarative.as_ref() == Some(spec))
    }

    /// Drops declarative forwards that are no longer in `desired`.
    ///
    /// Ad-hoc CLI entries have `declarative == None` and are left untouched.
    pub fn remove_stale_declarative_forwards(&mut self, desired: &[DeclarativeForward]) -> usize {
        let before = self.forwarded.len();
        self.forwarded.retain(|entry| match &entry.declarative {
            None => true,
            Some(spec) => desired.contains(spec),
        });
        let stopped = before - self.forwarded.len();
        self.down.retain(|down| {
            down.declarative
                .as_ref()
                .is_none_or(|spec| desired.contains(spec))
        });
        stopped
    }

    /// Keeps the loopback proxy. Calling it twice returns the running one.
    pub fn set_proxy(&mut self, proxy: ProxyUrl) -> ProxyView {
        let view = proxy_view(&proxy);
        self.proxy = Some(proxy);
        view
    }

    /// Takes the running proxy out, which stops it.
    pub fn take_proxy(&mut self) -> Option<ProxyUrl> {
        self.proxy.take()
    }

    /// The proxy, when it runs.
    pub fn proxy_view(&self) -> Option<ProxyView> {
        self.proxy.as_ref().map(proxy_view)
    }

    /// Ports this daemon publishes to the network.
    pub fn published_ports(&self) -> Vec<ServiceView> {
        let mut ports: Vec<ServiceView> = self
            .exposed
            .iter()
            .map(|exposed| ServiceView::new(Proto::Tcp, exposed.overlay_port))
            .collect();
        ports.extend(
            self.udp
                .iter()
                .map(|exposed| ServiceView::new(Proto::Udp, exposed.overlay_port)),
        );
        ports
    }

    /// Expose helpers for output.
    pub fn expose_views(&self) -> Vec<ExposeView> {
        let mut views: Vec<ExposeView> = self
            .exposed
            .iter()
            .map(|exposed| ExposeView {
                proto: Proto::Tcp.as_str().to_owned(),
                overlay_port: exposed.overlay_port,
                local: exposed.local.to_string(),
                proxy_protocol: exposed.proxy_protocol,
            })
            .collect();
        views.extend(self.udp.iter().map(|exposed| ExposeView {
            proto: Proto::Udp.as_str().to_owned(),
            overlay_port: exposed.overlay_port,
            local: exposed.local.to_string(),
            proxy_protocol: false,
        }));
        views
    }

    /// Forward helpers for output.
    pub fn forward_views(&self) -> Vec<ForwardView> {
        self.forwarded.iter().map(Forwarded::view).collect()
    }

    /// The running forwards, then the ones with an address that wait.
    pub fn forward_views_with_down(&self) -> Vec<ForwardView> {
        let mut views = self.forward_views();
        views.extend(self.down.iter().map(|down| down.view.clone()));
        views
    }
}

fn proto_of_view(view: &ExposeView) -> Proto {
    if view.proto == Proto::Udp.as_str() {
        Proto::Udp
    } else {
        Proto::Tcp
    }
}

fn proxy_view(proxy: &ProxyUrl) -> ProxyView {
    ProxyView {
        http_url: proxy.http_url().to_owned(),
        socks5_url: proxy.socks5_url().to_owned(),
        port: proxy.port(),
    }
}

/// The local socket of a UDP forward, marked as this process's own.
pub struct UdpForwardSocket {
    socket: UdpSocket,
    _own: OwnPort,
}

impl UdpForwardSocket {
    /// Listens on the address the user named.
    pub async fn bind(local: SocketAddr) -> Result<Self, ErrorObject> {
        let own = OwnPort::claim(Proto::Udp, local);
        let socket = UdpSocket::bind(local).await.map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not listen for UDP on {local}: {error}."),
            )
            .with_hint("Choose a free local UDP port.")
        })?;
        Ok(Self { socket, _own: own })
    }
}

/// Each local source gets its own overlay association so replies have a socket
/// address to return to, and dialing one association cannot block other sources.
async fn run_udp_forward(
    listener: UdpForwardSocket,
    node: Node,
    peer: NodeId,
    port: u16,
    target: latchet_core::node::Target,
    sources: Option<Arc<Sources>>,
) {
    use latchet_core::node::UdpDropReason;

    let UdpForwardSocket { socket, _own } = listener;
    let socket = Arc::new(socket);
    let mut buffer = vec![0; latchet_core::udp::MAX_PAYLOAD + 1];
    let mut associations: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(Ok(source)) = tasks.join_next() => {
                associations.remove(&source);
            }
            received = crate::sys::local_dns::receive(&socket, &mut buffer) => {
                let Some((len, source)) = received else {
                    debug!("the UDP forward stopped: its socket failed");
                    return;
                };
                // Refused before anything is sent into the network.
                if sources.as_ref().is_some_and(|sources| !sources.allows(source.ip())) {
                    continue;
                }
                if len > latchet_core::udp::MAX_PAYLOAD {
                    node.record_udp_drop(UdpDropReason::SendDropped, Some(peer), Some(port));
                    continue;
                }
                let sender = if let Some(sender) = associations.get(&source) {
                    sender
                } else {
                    let over_share = sources.is_some()
                        && associations.keys().filter(|held| held.ip() == source.ip()).count()
                            >= UDP_PER_SOURCE;
                    if over_share || associations.len() >= MAX_UDP_ASSOCIATIONS {
                        node.record_udp_drop(UdpDropReason::SendDropped, Some(peer), Some(port));
                        continue;
                    }
                    let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                    let socket = socket.clone();
                    let node = node.clone();
                    let target = target.clone();
                    let sources = sources.clone();
                    tasks.spawn(async move {
                        let carry = run_udp_forward_association(
                            socket, node, target, port, source, receiver,
                        );
                        let ended = match &sources {
                            // No datagram passes either way once the source
                            // loses the right.
                            Some(sources) => tokio::select! {
                                biased;
                                () = sources.revoked(source.ip()) => Ok(()),
                                ended = carry => ended,
                            },
                            None => carry.await,
                        };
                        if let Err(error) = ended {
                            debug!(%error, "a UDP forward association closed");
                        }
                        source
                    });
                    associations.entry(source).or_insert(sender)
                };
                if sender.try_send(buffer[..len].to_vec()).is_err() {
                    node.record_udp_drop(UdpDropReason::SendDropped, Some(peer), Some(port));
                }
            }
        }
    }
}

async fn run_udp_forward_association(
    socket: Arc<UdpSocket>,
    node: Node,
    target: latchet_core::node::Target,
    port: u16,
    source: SocketAddr,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ErrorObject> {
    let association = tokio::time::timeout(UDP_IDLE, node.dial_udp_target(&target, port))
        .await
        .map_err(|_| ErrorObject::from_code(ErrorCode::Timeout))??;
    loop {
        tokio::select! {
            payload = outgoing.recv() => match payload {
                Some(payload) => association.send(&payload)?,
                None => return Ok(()),
            },
            payload = association.recv() => match payload {
                Some(payload) => {
                    if let Err(error) = socket.send_to(&payload, source).await {
                        node.record_udp_drop(latchet_core::node::UdpDropReason::ReceiveDropped, Some(association.peer()), Some(port));
                        debug!(%error, "a UDP forward reply could not be sent");
                    }
                }
                None => return Ok(()),
            },
            _ = tokio::time::sleep(UDP_IDLE) => return Ok(()),
        }
    }
}

/// Carries datagrams between each overlay flow and its local service socket.
pub fn spawn_udp_forwarder(listener: UdpListener, local: SocketAddr) -> JoinHandle<()> {
    use latchet_core::node::UdpDropReason;

    tokio::spawn(async move {
        let mut associations: HashMap<u64, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(Ok(id)) = tasks.join_next() => {
                    associations.remove(&id);
                }
                datagram = listener.recv_with_reply() => {
                    let (UdpDatagram { data, .. }, reply) = match datagram {
                        Ok(datagram) => datagram,
                        Err(error) => {
                            debug!(%error, "the UDP listener stopped");
                            return;
                        }
                    };
                    let id = reply.id();
                    let sender = if let Some(sender) = associations.get(&id) {
                        sender
                    } else {
                        if associations.len() >= MAX_UDP_ASSOCIATIONS {
                            reply.record_drop(UdpDropReason::ReceiveDropped);
                            continue;
                        }
                        let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                        let reply = reply.clone();
                        tasks.spawn(async move {
                            run_udp_expose_association(local, receiver, reply).await;
                            id
                        });
                        associations.entry(id).or_insert(sender)
                    };
                    if sender.try_send(data).is_err() {
                        reply.record_drop(UdpDropReason::ReceiveDropped);
                    }
                }
            }
        }
    })
}

async fn run_udp_expose_association(
    local: SocketAddr,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    reply: latchet_core::udp::UdpReply,
) {
    use latchet_core::node::UdpDropReason;

    let Some(_place) = reply.local_socket() else {
        reply.record_drop(UdpDropReason::ReceiveDropped);
        return;
    };
    let bind = if local.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = latchet_core::egress::bind_udp(bind).await else {
        reply.record_drop(UdpDropReason::ReceiveDropped);
        return;
    };
    if socket.connect(local).await.is_err() {
        reply.record_drop(UdpDropReason::ReceiveDropped);
        return;
    }
    // A local IPv6 datagram can exceed the overlay limit. Leave enough room to
    // detect an oversized reply without forwarding a truncated prefix.
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut checked = None;
    loop {
        tokio::select! {
            _ = reply.closed() => return,
            payload = inbound.recv() => match payload {
                Some(payload) => {
                    // Looked at again when a route appears while it is open.
                    let routes = latchet_core::routes::own_routes_version();
                    let inside = checked != Some(routes)
                        && latchet_core::routes::enters_own_tunnel(local);
                    checked = Some(routes);
                    if inside || socket.send(&payload).await.is_err() {
                        reply.record_drop(UdpDropReason::ReceiveDropped);
                        return;
                    }
                }
                None => return,
            },
            received = socket.recv(&mut buffer) => match received {
                Ok(length) => reply.send(&buffer[..length]),
                Err(_) => {
                    reply.record_drop(UdpDropReason::SendDropped);
                    return;
                }
            },
            _ = tokio::time::sleep(UDP_IDLE) => return,
        }
    }
}

#[cfg(test)]
mod lan_tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn lan_forward(port: u16, from: Vec<IpNet>) -> (Forwarded, Arc<Sources>) {
        let local: SocketAddr = format!("10.0.1.10:{port}").parse().unwrap();
        let allowed = if from.is_empty() {
            vec![net("10.0.1.0/24")]
        } else {
            from.clone()
        };
        let sources = Sources::new(local, allowed);
        let forward = Forwarded {
            listener: Some(Listener {
                local,
                address: Some(local.ip()),
                from,
                sources: Some(Arc::clone(&sources)),
            }),
            local: local.to_string(),
            node: String::from("db"),
            port: 5432,
            via: None,
            target: None,
            unix: false,
            declarative: None,
            _tcp: None,
            _unix: None,
            udp: None,
        };
        (forward, sources)
    }

    #[test]
    fn a_removed_forward_takes_back_what_it_allowed() {
        let mut table = Publications::default();
        let (forward, sources) = lan_forward(1, Vec::new());
        table.add_forward(forward).unwrap();
        table.remove_forward("10.0.1.10:1", false, false).unwrap();
        assert!(sources.allowed().is_empty());
    }

    #[test]
    fn a_node_without_saved_state_lists_nothing_as_saved() {
        let mut table = Publications::default();
        table
            .saved_mut()
            .forward
            .push(lan_forward(1, Vec::new()).0.view());
        assert!(!table.saved_listed().is_empty());
        table.unsaved = true;
        assert!(table.saved_listed().is_empty());
        assert_eq!(table.saved().forward.len(), 1);
    }

    #[test]
    fn a_forward_follows_its_address_away_and_back() {
        let mut table = Publications::default();
        let (by_default, default_sources) = lan_forward(1, Vec::new());
        let (named, named_sources) = lan_forward(2, vec![net("10.0.0.0/8")]);
        table.add_forward(by_default).unwrap();
        table.add_forward(named).unwrap();
        assert!(table.has_lan_forwards());

        // Another network with the same address: only the default range moves.
        table.follow_addresses(Some(|_| Ok(vec![net("10.0.0.0/16")])));
        assert_eq!(default_sources.allowed(), vec![net("10.0.0.0/16")]);
        assert_eq!(named_sources.allowed(), vec![net("10.0.0.0/8")]);
        assert_eq!(table.forward_views()[0].sources, ["10.0.0.0/16"]);

        table.follow_addresses(None::<fn(IpAddr) -> Result<Vec<IpNet>, ErrorObject>>);
        assert_eq!(table.forward_views().len(), 2);
        assert_eq!(default_sources.allowed(), vec![net("10.0.0.0/16")]);

        table.follow_addresses(Some(|_| {
            Err(ErrorObject::new(ErrorCode::InvalidArgument, "gone"))
        }));
        assert!(table.forward_views().is_empty());
        // Stopped forwards leave nothing to use.
        assert!(default_sources.allowed().is_empty());
        assert!(named_sources.allowed().is_empty());
        let waiting = table.forward_views_with_down();
        assert_eq!(waiting.len(), 2);
        assert_eq!(waiting[0].not_running.as_deref(), Some("gone"));
        assert!(waiting[0].sources.is_empty());

        let (back, _) = lan_forward(1, Vec::new());
        table.add_forward(back).unwrap();
        let views = table.forward_views_with_down();
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].not_running, None);
    }

    #[test]
    fn waiting_and_lan_helpers_track_saved_and_running_forwards() {
        let mut table = Publications::default();
        assert!(!table.has_waiting_saved_forwards());
        assert!(!table.tracks_lan_forwards());

        let (forward, _) = lan_forward(1, Vec::new());
        let saved_view = forward.view();
        table.saved_mut().forward.push(saved_view.clone());
        assert!(table.has_waiting_saved_forwards());
        assert!(table.tracks_lan_forwards());
        assert!(!table.is_forward_running(&saved_view.local, false, false));

        table.add_forward(forward).unwrap();
        assert!(table.is_forward_running(&saved_view.local, false, false));
        assert!(!table.is_forward_running(&saved_view.local, true, false));
        assert!(!table.is_forward_running(&saved_view.local, false, true));
        assert!(!table.has_waiting_saved_forwards());
        assert!(table.tracks_lan_forwards());

        table
            .remove_forward(&saved_view.local, false, false)
            .unwrap();
        assert!(table.has_waiting_saved_forwards());
        assert!(table.tracks_lan_forwards());

        table.saved_mut().forward.clear();
        assert!(!table.has_waiting_saved_forwards());
        assert!(!table.tracks_lan_forwards());
    }
}
