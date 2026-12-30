//! The node handle, the listener and the local service handles.
//!
//! Every method forwards to the Rust SDK; the only work done here is argument
//! checking and keeping the handles alive for as long as Python holds them.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::*;

use crate::py_future;

use latchet::Target;

use crate::conn::Conn;
use crate::error::{from_error, local_error};
use crate::events::EventStream;
use crate::types::{NodeStats, PeerInfo, Status};
use crate::udp::{UdpListener, UdpSocket};

/// Starts a node and joins the network.
///
/// The join key is read from the environment variable the protocol defines when
/// `join` is omitted. A node has to be told where its key lives: `state_dir`
/// keeps it across runs, `ephemeral=True` keeps it in memory and gives the node
/// a new identity on every run. Passing neither is an error.
#[pyfunction]
#[pyo3(signature = (join=None, name=None, ephemeral=None, state_dir=None, shutdown_timeout=None, router=None))]
pub fn up(
    py: Python<'_>,
    join: Option<String>,
    name: Option<String>,
    ephemeral: Option<bool>,
    state_dir: Option<PathBuf>,
    shutdown_timeout: Option<f64>,
    router: Option<bool>,
) -> PyResult<Bound<'_, PyAny>> {
    validate_location(ephemeral, &state_dir)?;
    let shutdown_duration = match shutdown_timeout {
        Some(timeout) => {
            if !timeout.is_finite() || timeout <= 0.0 {
                return Err(local_error(
                    "invalid_argument",
                    "shutdown_timeout must be a positive number of seconds",
                    "Pass the seconds to wait for the peer to acknowledge in-flight data, for example 2.0.",
                ));
            }
            let duration = std::time::Duration::try_from_secs_f64(timeout).map_err(|_| {
                local_error(
                    "invalid_argument",
                    "shutdown_timeout is out of range",
                    "Pass a reasonable number of seconds, for example 2.0.",
                )
            })?;
            Some(duration)
        }
        None => None,
    };
    py_future(py, async move {
        let mut builder = latchet::Node::builder();
        builder = match join {
            Some(token) => builder.join_token(token),
            None => builder.join_from_env(),
        };
        if let Some(name) = name {
            builder = builder.name(&name);
        }
        builder = match state_dir {
            Some(directory) => builder.state_dir(directory),
            None => builder.ephemeral(),
        };
        if let Some(duration) = shutdown_duration {
            builder = builder.shutdown_timeout(duration);
        }
        if router == Some(true) {
            builder = builder.router(true);
        }
        let node = builder.build().await.map_err(from_error)?;
        Ok(Node::new(node))
    })
}

fn validate_location(ephemeral: Option<bool>, state_dir: &Option<PathBuf>) -> PyResult<()> {
    match (ephemeral, state_dir) {
        (Some(true), Some(_)) => Err(local_error(
            "invalid_argument",
            "a node is either ephemeral or keeps a state directory, not both",
            "Pass state_dir=... or ephemeral=True, but not both.",
        )),
        (Some(false) | None, None) => Err(local_error(
            "invalid_argument",
            "the node has no state directory and was not made ephemeral",
            "Pass a state directory, or choose ephemeral explicitly.",
        )),
        _ => Ok(()),
    }
}

/// One local service started through the node: an exposed port or a forward.
/// Emptying the slot stops it.
type ServiceSlot = Arc<std::sync::Mutex<Option<Box<dyn Send + Sync>>>>;

/// The local services of one node.
///
/// Python collects a handle as soon as nothing refers to it, so a program that
/// ignores the return value of `expose` would unpublish its port on the same
/// line. The node owns the services instead: `close()` or `shutdown()` ends them.
type Services = Arc<std::sync::Mutex<Vec<ServiceSlot>>>;

fn keep_service(services: &Services, service: Box<dyn Send + Sync>) -> ServiceSlot {
    let slot: ServiceSlot = Arc::new(std::sync::Mutex::new(Some(service)));
    let mut kept = lock(services);
    kept.retain(|slot| lock(slot).is_some());
    kept.push(slot.clone());
    slot
}

fn stop_service(slot: &ServiceSlot) {
    let service = lock(slot).take();
    drop(service);
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A running node: the handle every SDK call goes through.
///
/// The node keeps running until `shutdown()` is awaited, even after the Python
/// object is gone, because its background tasks are owned by the runtime.
#[pyclass(module = "latchet._latchet")]
pub struct Node {
    inner: latchet::Node,
    pending: bool,
    proxy: Arc<tokio::sync::Mutex<Option<latchet::ProxyUrl>>>,
    services: Services,
}

impl Node {
    /// Wraps a started SDK node.
    pub fn new(inner: latchet::Node) -> Self {
        Self {
            inner,
            pending: true,
            proxy: Arc::new(tokio::sync::Mutex::new(None)),
            services: Services::default(),
        }
    }
}

// Cancellation can discard the Python future's result after registration.
impl Drop for Node {
    fn drop(&mut self) {
        if self.pending {
            let node = self.inner.clone();
            pyo3_async_runtimes::tokio::get_runtime().spawn(async move {
                let _ = node.shutdown().await;
            });
        } else {
            // The node outlives this object, and so must what it serves.
            // After shutdown() both are already empty.
            std::mem::forget(self.services.clone());
            std::mem::forget(self.proxy.clone());
        }
    }
}

#[pymethods]
impl Node {
    fn _claim(&mut self) {
        self.pending = false;
    }

    /// This node's NodeId as 64 lowercase hexadecimal characters.
    #[getter]
    pub fn node_id(&self) -> String {
        self.inner.node_id().to_hex()
    }

    /// The name the network assigned, once the node is registered.
    #[getter]
    pub fn name(&self) -> Option<String> {
        self.inner.name().map(|name| name.as_str().to_owned())
    }

    /// The network this node joined, or None before the first network map.
    #[getter]
    pub fn network<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Option<Bound<'py, pyo3::types::PyDict>>> {
        let Some(network) = self.inner.network() else {
            return Ok(None);
        };
        let dict = pyo3::types::PyDict::new(py);
        dict.set_item("id", &network.id)?;
        dict.set_item("suffix", network.suffix.clone())?;
        Ok(Some(dict))
    }

    /// Publish a TCP port and accept network connections on it.
    pub fn listen<'py>(&self, py: Python<'py>, port: u16) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let listener = node.listen(port).await.map_err(from_error)?;
            Ok(Listener::new(listener, port))
        })
    }

    /// Open a connection to `port` on another node.
    ///
    /// The target may be a node name, a name with the network suffix or a NodeId.
    pub fn dial<'py>(
        &self,
        py: Python<'py>,
        target: String,
        port: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let stream = node
                .dial(Target::from(target), port)
                .await
                .map_err(from_error)?;
            let key = stream.peer();
            let peer = node
                .peers()
                .into_iter()
                .find(|candidate| candidate.key == key)
                .map(|candidate| PeerInfo::from_peer(&candidate));
            Ok(Conn::new(stream, peer, port))
        })
    }

    /// Publish an overlay port and forward every connection to a local service.
    pub fn expose<'py>(
        &self,
        py: Python<'py>,
        port: u16,
        local: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        let services = self.services.clone();
        py_future(py, async move {
            let handle = node.expose(port, local).await.map_err(from_error)?;
            Ok(ExposeHandle::new(handle, &services))
        })
    }

    /// Listen on a local address and forward every connection into the network.
    ///
    /// `local` is a port number or an "IP:PORT" string.
    #[pyo3(signature = (local, target, target_port))]
    pub fn forward<'py>(
        &self,
        py: Python<'py>,
        local: &Bound<'py, PyAny>,
        target: String,
        target_port: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let listen = parse_listen(local)?;
        let node = self.inner.clone();
        let services = self.services.clone();
        py_future(py, async move {
            let handle = node
                .forward(listen, Target::from(target), target_port)
                .await
                .map_err(from_error)?;
            Ok(ForwardHandle::new(handle, &services))
        })
    }

    /// The HTTP CONNECT proxy URL, including its token.
    ///
    /// The proxy stays alive while the node runs. It is the form most clients take
    /// as their proxy setting; for plain HTTP targets use `socks5_proxy()`.
    pub fn proxy<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        proxy_url(py, self.inner.clone(), self.proxy.clone(), true)
    }

    /// The SOCKS5 proxy URL, including its token.
    pub fn socks5_proxy<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        proxy_url(py, self.inner.clone(), self.proxy.clone(), false)
    }

    /// Publish a UDP port and receive datagrams on it.
    ///
    /// A UDP port that is not published cannot be reached from the network, and
    /// the policy is checked by the receiving side. Dropping or closing the
    /// listener unpublishes the port.
    pub fn bind_udp<'py>(&self, py: Python<'py>, port: u16) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let listener = node.bind_udp(port).await.map_err(from_error)?;
            Ok(UdpListener::new(listener))
        })
    }

    /// Open a UDP association to a published port on another node.
    ///
    /// The target may be a node name, a name with the network suffix or a NodeId.
    /// Datagrams are unreliable: one that is lost on the path
    /// is not reported as an error.
    pub fn dial_udp<'py>(
        &self,
        py: Python<'py>,
        target: String,
        port: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let socket = node
                .dial_udp(Target::from(target), port)
                .await
                .map_err(from_error)?;
            Ok(UdpSocket::new(socket, node))
        })
    }

    /// Dial an external target through a router node.
    ///
    /// `router` is a node name or NodeId; `target` is an IPv4 literal or a host
    /// name that the router resolves once. The call fails locally, before any
    /// stream is opened, when this node's routes do not cover the target and port
    /// or when the router does not serve routed connections.
    pub fn dial_via<'py>(
        &self,
        py: Python<'py>,
        router: String,
        target: String,
        port: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let stream = node
                .dial_via(Target::from(router), &target, port)
                .await
                .map_err(from_error)?;
            let key = stream.peer();
            let peer = node
                .peers()
                .into_iter()
                .find(|candidate| candidate.key == key)
                .map(|candidate| PeerInfo::from_peer(&candidate));
            Ok(Conn::new(stream, peer, port))
        })
    }

    /// Open a UDP association to an external target through a router node.
    ///
    /// The same local checks as `dial_via` apply; datagrams stay unreliable.
    pub fn dial_udp_via<'py>(
        &self,
        py: Python<'py>,
        router: String,
        target: String,
        port: u16,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let socket = node
                .dial_udp_via(Target::from(router), &target, port)
                .await
                .map_err(from_error)?;
            Ok(UdpSocket::new(socket, node))
        })
    }

    /// The routes this node may use, as the network map compiled them.
    ///
    /// A node that no route names sees an empty list. Each entry is a dictionary
    /// with `name`, `via` (the router's name, or its NodeId when the router is
    /// not a visible peer), `targets` and `ports` as text forms.
    pub fn routes(&self, py: Python<'_>) -> PyResult<Py<pyo3::types::PyList>> {
        let peers = self.inner.peers();
        let list = pyo3::types::PyList::empty(py);
        for route in self.inner.routes() {
            let dict = pyo3::types::PyDict::new(py);
            dict.set_item("name", &route.name)?;
            let via = peers
                .iter()
                .find(|candidate| candidate.key == route.via)
                .map(|candidate| candidate.name.as_str().to_owned())
                .unwrap_or_else(|| route.via.to_hex());
            dict.set_item("via", via)?;
            dict.set_item(
                "targets",
                route
                    .targets
                    .iter()
                    .map(|target| target.to_string())
                    .collect::<Vec<String>>(),
            )?;
            dict.set_item(
                "ports",
                route
                    .ports
                    .as_slice()
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<String>>(),
            )?;
            list.append(dict)?;
        }
        Ok(list.unbind())
    }

    /// True when this node currently has the router role enabled.
    pub fn is_router(&self) -> bool {
        self.inner.is_router()
    }

    /// Switches the router role on or off while the node runs.
    ///
    /// This is this node's own opt-in; an administrator-approved route through
    /// this node is still required before any traffic is forwarded.
    pub fn set_router(&self, enabled: bool) -> PyResult<()> {
        self.inner.set_router(enabled).map_err(from_error)
    }

    /// Mint a narrower, shorter lived join key for a child node and return its
    /// token, optional `key_id`, and optional `expires_at`.
    ///
    /// Store `key_id` (a non-secret identifier such as "k42") to revoke an
    /// unused child key with `revoke_child_key` if the child fails to boot or
    /// is cancelled. The `token` is a credential: pass it to the child in an
    /// environment variable or through a secret store, never through a log.
    #[pyo3(signature = (tags, ttl, max_uses=1))]
    pub fn mint_child_key<'py>(
        &self,
        py: Python<'py>,
        tags: Vec<String>,
        ttl: u64,
        max_uses: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
            node.mint_child_key(&tags, std::time::Duration::from_secs(ttl), max_uses)
                .await
                .map(crate::types::ChildKey::from_child_key)
                .map_err(from_error)
        })
    }

    /// Mint a narrower, shorter lived join key for a child node and return
    /// only the token string.
    ///
    /// Prefer `mint_child_key` when you need `key_id` for revocation or
    /// `expires_at` for lifecycle tracking.
    #[pyo3(signature = (tags, ttl, max_uses=1))]
    pub fn mint_join_token<'py>(
        &self,
        py: Python<'py>,
        tags: Vec<String>,
        ttl: u64,
        max_uses: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
            node.mint_child_key(&tags, std::time::Duration::from_secs(ttl), max_uses)
                .await
                .map(|key| key.token)
                .map_err(from_error)
        })
    }

    /// Revoke an unused child join key previously minted by this node.
    ///
    /// Revoking a key blocks further joins with that key and frees its unused
    /// delegation slot immediately. Child nodes that already joined remain
    /// connected. Calling this twice for the same `key_id` succeeds idempotently.
    pub fn revoke_child_key<'py>(
        &self,
        py: Python<'py>,
        key_id: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        py_future(py, async move {
            node.revoke_child_key(&key_id).await.map_err(from_error)
        })
    }

    /// Find out which peer is behind a local address of an exposed connection.
    ///
    /// `address` is the source address the local service saw, either as an
    /// (ip, port) tuple or as "IP:PORT". `local`, in the same form, is the
    /// address the service accepted the connection on; with both addresses the
    /// answer is for exactly this connection.
    #[pyo3(signature = (address, local=None))]
    pub fn whois(
        &self,
        address: &Bound<'_, PyAny>,
        local: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<PeerInfo> {
        let address = parse_address(address)?;
        let peer = match local {
            Some(local) => self.inner.whois_on(address, parse_address(local)?),
            None => self.inner.whois(address),
        }
        .map_err(from_error)?;
        Ok(PeerInfo::from_peer(&peer))
    }

    /// The peers this node can see, in network map order.
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.inner.peers().iter().map(PeerInfo::from_peer).collect()
    }

    /// A snapshot of the node, including the path and round trip time per peer.
    pub fn status(&self) -> Status {
        Status::from_status(&self.inner.status())
    }

    /// Round trip a small encrypted message to another member.
    ///
    /// Opens the session to the peer if there is none, checking the path, the
    /// peer identity, and that the peer answers without requiring a published
    /// port. `target` may be a member name, a suffixed name, or a NodeId.
    pub fn ping<'py>(&self, py: Python<'py>, target: String) -> PyResult<Bound<'py, PyAny>> {
        if target.trim().is_empty() {
            return Err(local_error(
                "invalid_argument",
                "target must not be empty.",
                "Pass a member name, a suffixed name or a node id.",
            ));
        }
        let node = self.inner.clone();
        py_future(py, async move {
            node.ping(Target::from(target)).await.map_err(from_error)
        })
    }

    /// A snapshot of UDP drops since the node started.
    pub fn stats(&self) -> NodeStats {
        self.inner.stats().into()
    }

    /// Subscribe to the node's event stream.
    ///
    /// The stream is bounded: a receiver that falls behind loses the oldest events
    /// instead of making the node grow without bound.
    pub fn events(&self) -> EventStream {
        EventStream::new(self.inner.events())
    }

    /// Leave the network and stop the node.
    pub fn shutdown<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let node = self.inner.clone();
        let proxy = self.proxy.clone();
        let services = self.services.clone();
        py_future(py, async move {
            let started = proxy.lock().await.take();
            drop(started);
            for slot in std::mem::take(&mut *lock(&services)) {
                stop_service(&slot);
            }
            node.shutdown().await.map_err(from_error)?;
            Ok(())
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "Node(name={}, node_id={:?})",
            crate::types::optional(&self.inner.name().map(|name| name.as_str().to_owned())),
            self.inner.node_id().short()
        )
    }
}

fn proxy_url<'py>(
    py: Python<'py>,
    node: latchet::Node,
    cache: Arc<tokio::sync::Mutex<Option<latchet::ProxyUrl>>>,
    http: bool,
) -> PyResult<Bound<'py, PyAny>> {
    py_future(py, async move {
        let mut started = cache.lock().await;
        if started.is_none() {
            *started = Some(node.proxy().await.map_err(from_error)?);
        }
        let url = match started.as_ref() {
            Some(proxy) if http => proxy.http_url().to_owned(),
            Some(proxy) => proxy.socks5_url().to_owned(),
            None => unreachable!("the proxy was just started"),
        };
        Ok(url)
    })
}

fn parse_listen(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(port) = value.extract::<u16>() {
        return Ok(format!("127.0.0.1:{port}"));
    }
    if let Ok(text) = value.extract::<String>() {
        return Ok(text);
    }
    Err(local_error(
        "invalid_argument",
        "the local listen address must be a port number or an \"IP:PORT\" string",
        "Pass 15432 or \"127.0.0.1:15432\".",
    ))
}

fn parse_address(value: &Bound<'_, PyAny>) -> PyResult<SocketAddr> {
    if let Ok(text) = value.extract::<String>() {
        return text.parse::<SocketAddr>().map_err(|_| invalid_address());
    }
    if let Ok((host, port)) = value.extract::<(String, u16)>() {
        let ip: IpAddr = host.parse().map_err(|_| invalid_address())?;
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok((ip, port)) = value.extract::<(IpAddr, u16)>() {
        return Ok(SocketAddr::new(ip, port));
    }
    Err(invalid_address())
}

fn invalid_address() -> PyErr {
    local_error(
        "invalid_argument",
        "the address must be a (\"IP\", port) tuple or an \"IP:PORT\" string",
        "Pass the source address the local service saw, for example (\"127.0.0.1\", 53122).",
    )
}

/// A TCP port published to the network.
#[pyclass(module = "latchet._latchet")]
pub struct Listener {
    inner: Arc<tokio::sync::Mutex<Option<latchet::TcpListener>>>,
    cancel: Arc<tokio::sync::Notify>,
    port: u16,
}

impl Listener {
    fn new(listener: latchet::TcpListener, port: u16) -> Self {
        Self {
            inner: Arc::new(tokio::sync::Mutex::new(Some(listener))),
            cancel: Arc::new(tokio::sync::Notify::new()),
            port,
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // A pending accept holds the only other reference to the listener. Waking
        // it lets the last reference go, which withdraws the published port.
        self.cancel.notify_waiters();
        self.cancel.notify_one();
    }
}

#[pymethods]
impl Listener {
    /// The published port.
    #[getter]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the next connection from the network.
    pub fn accept<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let cancel = self.cancel.clone();
        let port = self.port;
        py_future(py, async move {
            let (stream, peer) = {
                let mut guard = inner.lock().await;
                let Some(listener) = guard.as_mut() else {
                    return Err(listener_closed());
                };
                tokio::select! {
                    accepted = listener.accept() => accepted.map_err(from_error)?,
                    _ = cancel.notified() => return Err(listener_closed()),
                }
            };
            let info = PeerInfo::from_peer(&peer);
            Ok((Conn::new(stream, Some(info.clone()), port), info))
        })
    }

    /// Stop listening and unpublish the port.
    pub fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        let cancel = self.cancel.clone();
        py_future(py, async move {
            // Wake every accept that is already pending, and leave one permit for
            // an accept that starts after the listener has been taken away.
            cancel.notify_waiters();
            cancel.notify_one();
            let mut guard = inner.lock().await;
            guard.take();
            Ok(())
        })
    }

    fn __repr__(&self) -> String {
        format!("Listener(port={})", self.port)
    }
}

fn listener_closed() -> PyErr {
    // Closing a listener cancels the pending accept; `cancelled` is the protocol
    // code for an operation that did not happen because it was stopped.
    local_error(
        "cancelled",
        "the listener was closed before a connection arrived",
        "Create a new listener with await node.listen(port).",
    )
}

/// An overlay port forwarded to a local service.
///
/// The port stays published until `close()` or the node's `shutdown()`.
#[pyclass(module = "latchet._latchet")]
pub struct ExposeHandle {
    slot: ServiceSlot,
    port: u16,
    local: String,
}

impl ExposeHandle {
    fn new(handle: latchet::ExposeHandle, services: &Services) -> Self {
        let port = handle.port();
        let local = handle.local().to_string();
        Self {
            slot: keep_service(services, Box::new(handle)),
            port,
            local,
        }
    }
}

#[pymethods]
impl ExposeHandle {
    /// The published overlay port.
    #[getter]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The local service every connection is forwarded to.
    #[getter]
    pub fn local(&self) -> String {
        self.local.clone()
    }

    /// Stop forwarding and unpublish the port.
    pub fn close(&self) {
        stop_service(&self.slot);
    }

    fn __repr__(&self) -> String {
        format!("ExposeHandle(port={}, local={:?})", self.port, self.local)
    }
}

/// A local port forwarded into the network.
///
/// The port stays open until `close()` or the node's `shutdown()`.
#[pyclass(module = "latchet._latchet")]
pub struct ForwardHandle {
    slot: ServiceSlot,
    local: String,
}

impl ForwardHandle {
    fn new(handle: latchet::ForwardHandle, services: &Services) -> Self {
        let local = handle.local_addr().to_string();
        Self {
            slot: keep_service(services, Box::new(handle)),
            local,
        }
    }
}

#[pymethods]
impl ForwardHandle {
    /// The local address the forward listener bound.
    #[getter]
    pub fn local_addr(&self) -> String {
        self.local.clone()
    }

    /// Stop accepting new connections on the local port.
    pub fn close(&self) {
        stop_service(&self.slot);
    }

    fn __repr__(&self) -> String {
        format!("ForwardHandle(local={:?})", self.local)
    }
}
