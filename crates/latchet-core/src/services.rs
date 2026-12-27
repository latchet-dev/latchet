//! Local services on top of the session layer.
//!
//! Three things live here: exposing a local TCP service to the network,
//! forwarding a local port into the network, and the loopback proxy that lets a
//! local tool reach network services. The module also keeps the whois table that
//! maps the local source address of an exposed connection back to the network
//! peer behind it.
//!
//! None of this is part of the protocol. Every forwarded connection is an
//! ordinary session stream, so access control, publication and path selection
//! are exactly the ones the session layer already enforces.

use std::collections::HashMap;
use std::fmt;
#[cfg(feature = "daemon")]
use std::net::Ipv6Addr;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(feature = "daemon")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::netmap::Netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{
    decide_outside_route, is_default_route, FlowKind, HostPattern, RouteOut, RouteTarget, ViaTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::node::{Target, UdpDropReason};
use crate::own_ports::OwnPort;
use crate::session::{self, PeerInfo, SessionLayer};

/// Largest proxy handshake this proxy reads before answering.
pub const PROXY_HEADER_LIMIT: usize = 8 * 1024;
/// How long a proxy client has to finish its handshake and its dial. It is
/// longer than the dial deadline, so a dial that fails is answered with its own
/// reason in the protocol the client speaks.
pub const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const PROXY_CLOSE_DRAIN_LIMIT: u64 = 64 * 1024;
const PROXY_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Longest endpoint text accepted for a listen or local address.
const MAX_ENDPOINT_TEXT: usize = 128;
/// Most connections one forward listener carries at the same time.
pub(crate) const FORWARD_CONNECTIONS: usize = 256;
/// Most tunnel connections one proxy carries at the same time.
const PROXY_TUNNELS: usize = 64;
/// Most entries kept in the whois table.
const WHOIS_ENTRIES: usize = 4096;
/// Random bytes behind the proxy token.
const TOKEN_BYTES: usize = 16;
/// SOCKS5 protocol version.
pub(crate) const SOCKS5_VERSION: u8 = 5;
/// SOCKS5 user name and password method.
const SOCKS5_USERPASS: u8 = 2;

/// The 12 byte signature every PROXY protocol version 2 message starts with.
///
/// The bytes spell a line that version 1 parsers cannot mistake for a header,
/// which is what lets a local service tell a proxy header from application data.
#[cfg(feature = "daemon")]
pub const PROXY_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];
/// Version 2 with the PROXY command: a connection that was forwarded.
#[cfg(feature = "daemon")]
pub const PROXY_COMMAND: u8 = 0x21;
/// Address family TCP over IPv6 with a stream transport.
#[cfg(feature = "daemon")]
pub const PROXY_TCP_IPV6: u8 = 0x21;
/// TLV type that carries the name of the peer node, as UTF-8.
#[cfg(feature = "daemon")]
pub const PROXY_TLV_NODE_NAME: u8 = 0xe0;
/// TLV type that carries one tag of the peer node, as UTF-8.
#[cfg(feature = "daemon")]
pub const PROXY_TLV_TAG: u8 = 0xe1;
/// TLV type that marks a peer node of another network, with the value `0x01`.
#[cfg(feature = "daemon")]
pub const PROXY_TLV_SHARED: u8 = 0xe2;
/// Fixed part of a PROXY v2 header: signature, version and command, family,
/// length, and the IPv6 address and port quadruple.
#[cfg(feature = "daemon")]
const PROXY_FIXED: usize = 16 + 36;
/// Longest value one TLV can carry.
#[cfg(feature = "daemon")]
const PROXY_TLV_VALUE_MAX: usize = 255;

/// What the local service helpers need from the node they belong to.
///
/// Keeping the dependency this small lets the helpers be tested against a
/// session layer pair, without a control plane, and keeps a node from being kept
/// alive by a stray handle through a reference cycle.
pub trait ServiceHost: fmt::Debug + Send + Sync {
    /// Running node for symbolic forwarding.
    fn node_handle(&self) -> Option<crate::node::Node> {
        None
    }
    /// The node's stream layer.
    fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject>;
    /// Resolves a dial target against the network map in force.
    fn resolve(&self, target: &Target) -> Result<NodeId, ErrorObject>;
    /// Announces a published port to the network.
    fn publish(&self, proto: Proto, port: u16);
    /// Stops announcing a published port.
    fn withdraw(&self, proto: Proto, port: u16);
    /// This node's overlay IPv6 address.
    ///
    /// A PROXY header names this node as the destination the peer dialled. A
    /// host that has no address yet (not registered, or between registrations)
    /// reports none and the header carries the unspecified address instead, so
    /// the source address the local service needs is still exact.
    #[cfg(feature = "daemon")]
    fn overlay_ip6(&self) -> Option<Ipv6Addr> {
        None
    }

    /// Reports whether the local service behind a published port is reachable.
    ///
    /// The host publishes the change to the network so a peer can refuse a dial
    /// before opening a stream. It is called only when the answer changes.
    fn report_service_health(&self, proto: Proto, port: u16, available: bool);

    /// Reports an application-facing UDP drop to the node.
    fn record_udp_drop(&self, _reason: UdpDropReason, _peer: Option<NodeId>, _port: Option<u16>) {}

    /// True while the node is paused in silent mode and must avoid even
    /// loopback probe traffic.
    fn is_paused(&self) -> bool {
        false
    }

    /// Optional watch channel notifying when the node enters or leaves silent
    /// mode, so probe loops park without periodic timer wakeups.
    fn pause_watch(&self) -> Option<watch::Receiver<bool>> {
        None
    }

    /// Explicitly pinned exit router for default-route traffic, when set.
    fn pinned_exit(&self) -> Option<NodeId> {
        None
    }
}

/// How often one exposed local service is probed for reachability.
pub const SERVICE_PROBE_INTERVAL: Duration = Duration::from_secs(10);
/// Deadline for one probe connection attempt.
const SERVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Options for one expose helper.
///
/// The default is the behaviour every version so far had: the local service
/// receives only the application bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExposeOptions {
    /// Write a PROXY protocol version 2 header before the forwarded bytes.
    ///
    /// Only a local service that understands the header can accept the
    /// connection: the header is not application data and a service that treats
    /// it as such fails. It is never on by default.
    pub proxy_protocol: bool,
}

/// The local service helpers of one node.
///
/// One instance exists per running node. Calling an operation twice is allowed
/// as long as the session layer accepts it: for example a port cannot be exposed
/// twice because its listener already exists.
#[derive(Debug)]
pub struct Services {
    host: Arc<dyn ServiceHost>,
    whois: RwLock<HashMap<SocketAddr, PeerInfo>>,
}

impl Services {
    /// Builds the helper set for a host node.
    pub fn new(host: Arc<dyn ServiceHost>) -> Self {
        Self {
            host,
            whois: RwLock::new(HashMap::new()),
        }
    }

    /// The node these helpers belong to.
    pub fn host(&self) -> Arc<dyn ServiceHost> {
        self.host.clone()
    }

    /// Maps the local source address of an exposed connection back to the peer.
    ///
    /// The address is the one the local service sees as its peer: this node
    /// connects out to the local service, so the application can pass the address
    /// it read from its own listener to find out who is on the other end.
    pub fn whois(&self, addr: SocketAddr) -> Result<PeerInfo, ErrorObject> {
        read(&self.whois).get(&addr).cloned().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::NotFound,
                format!("No network peer is using the local address {addr}."),
            )
            .with_hint(
                "Pass the local peer address accepted by your service; whois only tracks connections forwarded through an exposed TCP service.",
            )
        })
    }

    fn remember(&self, addr: SocketAddr, peer: PeerInfo) {
        let mut table = write(&self.whois);
        if table.len() >= WHOIS_ENTRIES {
            // A stale entry is far less harmful than an unbounded table; the
            // oldest entries belong to connections that are most likely gone.
            if let Some(oldest) = table.keys().next().copied() {
                table.remove(&oldest);
            }
        }
        table.insert(addr, peer);
    }

    fn forget(&self, addr: SocketAddr) {
        write(&self.whois).remove(&addr);
    }

    /// Publishes an already registered listener by forwarding to a local service.
    ///
    /// The caller must have published the port with the session layer and the
    /// control plane first; the session layer is the publication check, so a
    /// listener that does not exist can never be reached.
    pub fn expose_tcp(
        self: &Arc<Self>,
        listener: session::TcpListener,
        port: u16,
        local: impl Into<LocalTarget>,
    ) -> ExposeHandle {
        self.expose_tcp_options(listener, port, local, ExposeOptions::default())
    }

    /// Publishes a listener with explicit options.
    ///
    /// Same contract as [Services::expose_tcp]; the options only change what the
    /// helper writes to the local service before the forwarded bytes.
    pub fn expose_tcp_options(
        self: &Arc<Self>,
        listener: session::TcpListener,
        port: u16,
        local: impl Into<LocalTarget>,
        options: ExposeOptions,
    ) -> ExposeHandle {
        let local = local.into();
        listener.set_backend(local.clone());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let services = self.clone();
        let task = tokio::spawn(expose_loop(
            services,
            listener,
            options,
            shutdown_rx.clone(),
        ));
        // A service that is unreachable when it is published is reported at
        // once; afterwards one probe every interval keeps the map current.
        let probe = tokio::spawn(probe_loop(
            self.host.clone(),
            Proto::Tcp,
            port,
            local.clone(),
            SERVICE_PROBE_INTERVAL,
            shutdown_rx,
        ));
        ExposeHandle {
            port,
            local,
            options,
            shutdown,
            task,
            probe: Some(probe),
            services: self.clone(),
        }
    }

    /// Forwards every port without a listener of its own to the same port of the
    /// loopback interface, for a listener from [`SessionLayer::listen_any_tcp`].
    #[cfg(feature = "daemon")]
    pub(crate) fn expose_all_tcp(
        self: &Arc<Self>,
        listener: session::TcpListener,
    ) -> ExposeAllHandle {
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(expose_loop(
            self.clone(),
            listener,
            ExposeOptions::default(),
            shutdown_rx,
        ));
        ExposeAllHandle { shutdown, task }
    }

    /// Listens on a local address and forwards every connection into the network.
    ///
    /// The returned handle stops new connections when it is dropped; connections
    /// that are already established keep flowing until either side closes them.
    pub async fn forward_tcp(
        self: &Arc<Self>,
        listen: SocketAddr,
        target: impl Into<Target>,
        port: u16,
    ) -> Result<ForwardHandle, ErrorObject> {
        if port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Port 0 is not a valid destination.",
            ));
        }
        let named = OwnPort::claim(Proto::Tcp, listen);
        let listener = bind_forward(listen).await?;
        let local = local_forward_addr(&listener)?;
        let own = (named, OwnPort::claim(Proto::Tcp, local));
        self.host.session()?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let accepting = forward_loop(
            self.host.clone(),
            listener,
            target.into(),
            port,
            shutdown_rx,
        );
        let task = tokio::spawn(async move {
            let _own = own;
            accepting.await;
        });
        Ok(ForwardHandle {
            local,
            shutdown,
            task,
        })
    }

    /// Listens on a local address and forwards every connection through a router
    /// node to an external target.
    ///
    /// The router applies its own route checks; this side only refuses locally
    /// what it already knows is outside its route list.
    #[cfg(feature = "daemon")]
    pub async fn forward_tcp_via(
        self: &Arc<Self>,
        listen: SocketAddr,
        router: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<ForwardHandle, ErrorObject> {
        if port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Port 0 is not a valid destination.",
            ));
        }
        let named = OwnPort::claim(Proto::Tcp, listen);
        let listener = bind_forward(listen).await?;
        let local = local_forward_addr(&listener)?;
        let own = (named, OwnPort::claim(Proto::Tcp, local));
        let session = self.host.session()?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let accepting = forward_loop_via(session, listener, router, target, port, shutdown_rx);
        let task = tokio::spawn(async move {
            let _own = own;
            accepting.await;
        });
        Ok(ForwardHandle {
            local,
            shutdown,
            task,
        })
    }

    /// Listens on a local Unix stream socket and forwards into the network.
    ///
    /// The socket is created with mode 0600, so only the user that runs the node
    /// can connect to it. Where the platform has no Unix sockets the call fails
    /// with the unsupported error and nothing is created.
    #[cfg(feature = "daemon")]
    pub async fn forward_unix(
        &self,
        path: PathBuf,
        peer: impl Into<Target>,
        port: u16,
    ) -> Result<UnixForwardHandle, ErrorObject> {
        if port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Port 0 is not a valid destination.",
            ));
        }
        self.host.session()?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = crate::sys::forward::forward_unix(
            self.host.clone(),
            path.clone(),
            peer.into(),
            port,
            shutdown_rx,
        )
        .await?;
        Ok(UnixForwardHandle {
            path,
            shutdown,
            task,
        })
    }

    /// Starts the loopback proxy and returns its URL.
    ///
    /// The proxy listens on a random port of the loopback interface only and
    /// requires the random token carried by the returned URL, so another local
    /// process cannot use it by accident. Dropping the returned value stops it.
    pub async fn proxy(self: &Arc<Self>) -> Result<ProxyUrl, ErrorObject> {
        self.proxy_with(0, None).await
    }

    /// Starts the loopback proxy on a chosen port and token, so a host that
    /// keeps them can bring the same address back after a restart.
    ///
    /// Port `0` picks a free one. A named port that is taken is an error: the
    /// address must not move without the caller knowing. A missing token is
    /// generated; a given one must come from [`new_proxy_token`].
    pub async fn proxy_with(
        self: &Arc<Self>,
        port: u16,
        token: Option<String>,
    ) -> Result<ProxyUrl, ErrorObject> {
        if token.as_deref().is_some_and(|token| !is_proxy_token(token)) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The proxy token is not one this node generated.",
            ));
        }
        let named = OwnPort::claim(Proto::Tcp, (Ipv4Addr::LOCALHOST, port).into());
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|error| {
                let mut error = local_io_error("bind the loopback proxy", error);
                if port != 0 {
                    error = error.with_hint(format!(
                        "Port {port} is the proxy's saved address and something else is using it. Stop that program, or delete proxy.json from the state directory to get a new address."
                    ));
                }
                error
            })?;
        let port = listener
            .local_addr()
            .map_err(|error| local_io_error("read the loopback proxy address", error))?
            .port();
        let own = (
            named,
            OwnPort::claim(Proto::Tcp, (Ipv4Addr::LOCALHOST, port).into()),
        );
        let token = Arc::new(match token {
            Some(token) => token,
            None => random_token()?,
        });
        let (shutdown, shutdown_rx) = watch::channel(false);
        let services = self.clone();
        let access = Arc::new(ProxyAccess::Token(token.clone()));
        let accepting = proxy_loop(services, listener, access, PROXY_TUNNELS, shutdown_rx);
        let task = tokio::spawn(async move {
            let _own = own;
            accepting.await;
        });
        // The token appears as both the user name and the password because that
        // is the form every HTTP and SOCKS5 client forwards as credentials. A
        // token in the path would never reach the proxy: clients drop it.
        let http = format!("http://{token}:{token}@{}:{port}", Ipv4Addr::LOCALHOST);
        let socks5 = format!("socks5h://{token}:{token}@{}:{port}", Ipv4Addr::LOCALHOST);
        Ok(ProxyUrl {
            http,
            socks5,
            port,
            token,
            shutdown,
            task,
        })
    }
}

/// Parses the local endpoint of an exposed service, for example 127.0.0.1:8000.
///
/// Only a literal address is accepted: resolving a name here would make the call
/// block and would let a name change redirect the exposed service.
pub fn parse_endpoint(text: &str, what: &str) -> Result<SocketAddr, ErrorObject> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENDPOINT_TEXT {
        return Err(bad_endpoint(what));
    }
    trimmed
        .parse::<SocketAddr>()
        .map_err(|_| bad_endpoint(what))
}

fn bad_endpoint(what: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("{what} is not a usable address."),
    )
    .with_hint(
        "Write the address as IP:PORT with a literal IPv4 address, for example 127.0.0.1:8000.",
    )
}

/// How long one name lookup for a local service may take.
const LOCAL_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest host name accepted for a local service (RFC 1035).
const MAX_HOST_NAME: usize = 253;
/// Longest label of a host name (RFC 1035).
const MAX_HOST_LABEL: usize = 63;

/// Where an exposed service listens on this machine.
///
/// A name is resolved by the system resolver every time a connection is made,
/// so a service whose address changes keeps working; nothing is cached here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalTarget {
    /// A literal IP address and port.
    Addr(SocketAddr),
    /// A DNS name and port.
    Name(String, u16),
}

impl From<SocketAddr> for LocalTarget {
    fn from(addr: SocketAddr) -> Self {
        Self::Addr(addr)
    }
}

impl fmt::Display for LocalTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addr(addr) => addr.fmt(f),
            Self::Name(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl LocalTarget {
    /// Opens a TCP connection to the target.
    ///
    /// A name is looked up now, with a short limit, and its addresses are
    /// tried with Happy Eyeballs v2 (RFC 8305). The caller bounds the whole
    /// attempt.
    pub async fn connect(&self) -> std::io::Result<tokio::net::TcpStream> {
        let (host, port) = match self {
            Self::Addr(addr) => return crate::egress::connect_tcp(addr).await,
            Self::Name(host, port) => (host.as_str(), *port),
        };
        let addresses: Vec<std::net::SocketAddr> =
            tokio::time::timeout(LOCAL_RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "the name lookup timed out")
                })??
                .collect();
        if addresses.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the name has no address",
            ));
        }
        crate::egress::connect_tcp_addrs(addresses).await
    }
}

/// Parses the local service of an exposed port: `IP:PORT`, `[IPV6]:PORT` or
/// `NAME:PORT`.
///
/// A name is only checked for shape here; it is looked up on every connection.
pub fn parse_target(text: &str, what: &str) -> Result<LocalTarget, ErrorObject> {
    if let Ok(addr) = parse_endpoint(text, what) {
        return Ok(LocalTarget::Addr(addr));
    }
    let trimmed = text.trim();
    let name = trimmed.rsplit_once(':').and_then(|(host, port)| {
        let port: u16 = port.parse().ok()?;
        (port != 0 && valid_host_name(host)).then(|| LocalTarget::Name(host.to_owned(), port))
    });
    name.ok_or_else(|| bad_target(what))
}

fn valid_host_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > MAX_HOST_NAME {
        return false;
    }
    // Digits and dots alone are a mistyped address, not a name.
    if name
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_HOST_LABEL
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

fn bad_target(what: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("{what} is not a usable address."),
    )
    .with_hint(
        "Write the address as HOST:PORT, with an IP address or a DNS name, for example 127.0.0.1:8000 or web.shop.svc:80.",
    )
}

/// A TCP port published to the network and forwarded to a local service.
///
/// Dropping the handle closes the listener, unpublishes the port and leaves the
/// local service alone. Connections that are already open end when the peer or
/// the local service closes them; the session layer enforces the withdrawn
/// publication, so they stop rather than stay reachable.
pub struct ExposeHandle {
    port: u16,
    local: LocalTarget,
    options: ExposeOptions,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    probe: Option<JoinHandle<()>>,
    services: Arc<Services>,
}

impl ExposeHandle {
    /// The overlay port this handle publishes.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The local service every connection is forwarded to.
    pub fn local(&self) -> LocalTarget {
        self.local.clone()
    }

    /// The options this helper was started with.
    pub fn options(&self) -> ExposeOptions {
        self.options
    }

    /// Stops the listener and unpublishes the port.
    pub fn close(self) {}
}

impl fmt::Debug for ExposeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposeHandle")
            .field("port", &self.port)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl Drop for ExposeHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
        if let Some(probe) = self.probe.take() {
            probe.abort();
        }
        self.services.host.withdraw(Proto::Tcp, self.port);
    }
}

/// Every local TCP port of this node, published to the peers its policy allows.
///
/// Dropping the handle stops new connections; established ones continue until
/// either side closes them.
#[cfg(feature = "daemon")]
#[derive(Debug)]
pub struct ExposeAllHandle {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[cfg(feature = "daemon")]
impl ExposeAllHandle {
    /// Whether peers may reach this port through the handle: not the ports this
    /// node's own forwards and proxies listen on.
    pub fn covers(&self, port: u16) -> bool {
        !crate::own_ports::is_own(Proto::Tcp, port)
    }
}

#[cfg(feature = "daemon")]
impl Drop for ExposeAllHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

/// A local TCP port that forwards into the network.
///
/// Dropping the handle stops new connections; established ones continue until
/// either side closes them.
pub struct ForwardHandle {
    local: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ForwardHandle {
    /// The local address the forward listener bound.
    ///
    /// With port zero in the requested address this is the port that was picked.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Stops the listener.
    pub fn close(self) {}
}

impl fmt::Debug for ForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardHandle")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl Drop for ForwardHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

/// A local Unix stream socket that forwards into the network.
///
/// Only the user that created the socket can connect to it, because the socket
/// file has mode 0600. Dropping the handle stops the listener and removes the
/// socket file; connections that are already open continue until either side
/// closes them.
#[cfg(feature = "daemon")]
pub struct UnixForwardHandle {
    path: PathBuf,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[cfg(feature = "daemon")]
impl UnixForwardHandle {
    /// The local socket every connection arrives on.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stops the listener and removes the socket file.
    pub fn close(self) {}
}

#[cfg(feature = "daemon")]
impl fmt::Debug for UnixForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixForwardHandle")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "daemon")]
impl Drop for UnixForwardHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
        crate::sys::forward::remove_socket(&self.path);
    }
}

/// The URL of the loopback proxy, and the handle that stops it.
///
/// The value displays as the HTTP proxy URL, which is the form most clients and
/// libraries take directly. ProxyUrl::socks5_url returns the same proxy expressed
/// for SOCKS5 clients, which is the form to use for plain HTTP targets: an HTTP
/// proxy is asked for plain requests in absolute form and this proxy only
/// implements the CONNECT method.
///
/// Dropping the value stops the proxy and closes every tunnel it carries.
pub struct ProxyUrl {
    http: String,
    socks5: String,
    port: u16,
    token: Arc<String>,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ProxyUrl {
    /// The token the proxy requires. It is a bearer credential: keep it as
    /// private as the URLs.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The HTTP CONNECT proxy URL, including the token.
    pub fn http_url(&self) -> &str {
        &self.http
    }

    /// The SOCKS5 proxy URL, including the token.
    pub fn socks5_url(&self) -> &str {
        &self.socks5
    }

    /// The loopback port the proxy listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stops the proxy.
    pub fn close(self) {}
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.http)
    }
}

impl fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The token is a bearer credential; it must not show up in logs.
        f.debug_struct("ProxyUrl")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Drop for ProxyUrl {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

// -------------------------------------------------------- proxy protocol

/// Builds the PROXY protocol version 2 header one exposed connection sends.
///
/// The header names the peer as the source and this node as the destination.
/// The source port is zero: a session stream is not a TCP connection, so the
/// peer has no source port to report. The destination port is the overlay port
/// the peer dialled. The node name and every tag follow as TLVs, and a mark
/// when the peer is a node of another network.
#[cfg(feature = "daemon")]
pub fn proxy_v2_header(peer: &PeerInfo, local_ip: Ipv6Addr, local_port: u16) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(8 + 2 * peer.name.as_str().len());
    push_tlv(
        &mut tlvs,
        PROXY_TLV_NODE_NAME,
        peer.name.as_str().as_bytes(),
    );
    for tag in &peer.tags {
        push_tlv(&mut tlvs, PROXY_TLV_TAG, tag.as_str().as_bytes());
    }
    if peer.shared {
        push_tlv(&mut tlvs, PROXY_TLV_SHARED, &[1]);
    }
    let address_length = 36 + tlvs.len();
    // The length field is 16 bits and the TLV set is bounded by the node name
    // and tag limits, so this cannot overflow; the cast documents that bound.
    let mut header = Vec::with_capacity(PROXY_FIXED + tlvs.len());
    header.extend_from_slice(&PROXY_SIGNATURE);
    header.push(PROXY_COMMAND);
    header.push(PROXY_TCP_IPV6);
    header.extend_from_slice(&(address_length as u16).to_be_bytes());
    header.extend_from_slice(&peer.ip6.octets());
    header.extend_from_slice(&local_ip.octets());
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&local_port.to_be_bytes());
    header.extend_from_slice(&tlvs);
    header
}

/// Appends one type-length-value record.
///
/// A value longer than 255 bytes would need a different length encoding that
/// the PROXY protocol does not define, so the builder keeps the first 255 bytes
/// instead of emitting a record a reader would parse wrongly. The node name and
/// tag limits of the protocol are far below it.
#[cfg(feature = "daemon")]
fn push_tlv(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    let value = &value[..value.len().min(PROXY_TLV_VALUE_MAX)];
    out.push(kind);
    // PROXY protocol version 2 gives every TLV a two-octet big-endian length.
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

// ---------------------------------------------------------- service health

/// True when a TCP connection to the local service succeeds.
///
/// The probe connects and drops the connection without writing anything: it
/// reports reachability, not the health of the application behind the port.
async fn local_service_reachable(local: &LocalTarget) -> bool {
    matches!(
        tokio::time::timeout(SERVICE_PROBE_TIMEOUT, local.connect()).await,
        Ok(Ok(_))
    )
}

/// Keeps one published service's reachability current.
///
/// The first probe runs before the first wait, so a service that is already dead
/// when it is published is reported at once. Afterwards the host is told only
/// when the answer changes, so a steady service costs one connection per interval
/// and no control traffic.
async fn probe_loop(
    host: Arc<dyn ServiceHost>,
    proto: Proto,
    port: u16,
    local: LocalTarget,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut reported: Option<bool> = None;
    let mut pause_watch = host.pause_watch();
    loop {
        if host.is_paused() {
            match pause_watch.as_mut() {
                Some(watch) => {
                    if *watch.borrow_and_update() {
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            changed = watch.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                            }
                        }
                        continue;
                    }
                }
                None => {
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(interval) => continue,
                    }
                }
            }
        }
        let available = local_service_reachable(&local).await;
        if reported != Some(available) {
            reported = Some(available);
            host.report_service_health(proto, port, available);
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = async {
                if let Some(watch) = pause_watch.as_mut() {
                    let _ = watch.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if pause_watch.is_some() => {}
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

// ---------------------------------------------------------------- expose

async fn expose_loop(
    services: Arc<Services>,
    mut listener: session::TcpListener,
    options: ExposeOptions,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept_backend() => {
                let (stream, peer, port, (backend, permit)) = match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => return,
                };
                let services = services.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    forward_to_local(services, stream, peer, port, backend, options).await;
                });
            }
        }
    }
}

async fn forward_to_local(
    services: Arc<Services>,
    mut stream: session::TcpStream,
    peer: PeerInfo,
    port: u16,
    mut local_stream: tokio::net::TcpStream,
    options: ExposeOptions,
) {
    // The local service sees this address as its peer; it is the key whois uses.
    let source = match local_stream.local_addr() {
        Ok(address) => address,
        Err(error) => {
            debug!(%error, "expose: the local source address is unknown");
            return;
        }
    };
    // The header goes out before any forwarded byte, and only after the local
    // connection exists: a service that is not listening never sees one. A
    // service that does not parse the header reads it as application data,
    // which is why the option is off unless the operator asks for it.
    #[cfg(feature = "daemon")]
    let header = options.proxy_protocol.then(|| {
        let destination = services.host.overlay_ip6().unwrap_or(Ipv6Addr::UNSPECIFIED);
        proxy_v2_header(&peer, destination, port)
    });
    #[cfg(not(feature = "daemon"))]
    let _ = (&options, port);
    services.remember(source, peer);
    #[cfg(feature = "daemon")]
    if let Some(header) = header {
        if let Err(error) = local_stream.write_all(&header).await {
            debug!(%error, "expose: the proxy header could not be delivered");
            services.forget(source);
            return;
        }
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut local_stream).await;
    services.forget(source);
}

// --------------------------------------------------------------- forward

pub(crate) async fn open_target(
    host: &dyn ServiceHost,
    target: &Target,
    port: u16,
) -> Result<session::TcpStream, ErrorObject> {
    if let Some(node) = host.node_handle() {
        return node.dial_tcp_target(target, port).await;
    }
    let peer = match target {
        Target::Key(key) => *key,
        _ => host.resolve(target)?,
    };
    host.session()?
        .dial_tcp(peer, port)
        .await
        .map_err(ErrorObject::from)
}

/// Waits a little after a listener failed to accept. Being out of file
/// descriptors is temporary, so the listener must outlive it, and it fails at
/// once every time, so trying again right away would only burn the processor.
pub(crate) async fn accept_failed(error: std::io::Error) {
    debug!(%error, "a local listener could not accept a connection");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

async fn forward_loop(
    host: Arc<dyn ServiceHost>,
    listener: tokio::net::TcpListener,
    target: Target,
    port: u16,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(FORWARD_CONNECTIONS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let (local, _addr) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => { accept_failed(error).await; continue }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    debug!(%target, "forward connection limit reached");
                    continue;
                };
                let host=host.clone(); let target=target.clone();
                // The connection is not owned by the listener handle: dropping
                // the handle only stops new ones.
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut local = local;
                    let mut remote = match open_target(host.as_ref(),&target,port).await {
                        Ok(stream) => stream,
                        Err(error) => {
                            debug!(%error, %target, "forward: the dial failed");
                            return;
                        }
                    };
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                });
            }
        }
    }
}

/// One local forwarding loop that reaches its target through a router node.
#[cfg(feature = "daemon")]
async fn forward_loop_via(
    session: Arc<SessionLayer>,
    listener: tokio::net::TcpListener,
    router: NodeId,
    target: ViaTarget,
    port: u16,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(FORWARD_CONNECTIONS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let (local, _addr) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => { accept_failed(error).await; continue }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    debug!(router = %router.short(), "forward via connection limit reached");
                    continue;
                };
                let session = session.clone();
                let target = target.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut local = local;
                    let mut remote = match session.dial_tcp_via(router, target, port).await {
                        Ok(stream) => stream,
                        Err(error) => {
                            debug!(%error, router = %router.short(), "forward via: the dial failed");
                            return;
                        }
                    };
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                });
            }
        }
    }
}

async fn bind_forward(listen: SocketAddr) -> Result<tokio::net::TcpListener, ErrorObject> {
    tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Local port {} is already in use.", listen.port()),
                )
                .with_hint("Pick another local port, or stop the program already listening on it.")
            } else {
                local_io_error("bind the local forward address", error)
            }
        })
}

fn local_forward_addr(listener: &tokio::net::TcpListener) -> Result<SocketAddr, ErrorObject> {
    listener
        .local_addr()
        .map_err(|error| local_io_error("read the local forward address", error))
}

// ----------------------------------------------------------------- proxy

/// Who may use a proxy listener, and for what.
pub(crate) enum ProxyAccess {
    /// The token protected proxy of the library: any destination the node can
    /// dial.
    Token(Arc<String>),
    /// The no-credential proxy of the loopback listener: private destinations
    /// only, plus the loopback endpoints.
    #[cfg(feature = "daemon")]
    Local(crate::local_proxy::LocalAccess),
}

pub(crate) async fn proxy_loop(
    services: Arc<Services>,
    listener: tokio::net::TcpListener,
    access: Arc<ProxyAccess>,
    tunnels: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(tunnels));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                let (client, _addr) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => { accept_failed(error).await; continue }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    debug!("proxy connection limit reached");
                    continue;
                };
                let services = services.clone();
                let access = access.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_proxy_client(services, client, access).await;
                });
            }
        }
    }
}

/// The far end of a tunnel: a session stream to a peer, or a direct connection.
#[cfg(feature = "daemon")]
trait TunnelStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
#[cfg(feature = "daemon")]
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> TunnelStream for T {}

/// One tunnelled connection, ready to be spliced.
struct Tunnel {
    #[cfg(feature = "daemon")]
    remote: Box<dyn TunnelStream>,
    #[cfg(not(feature = "daemon"))]
    remote: session::TcpStream,
    /// Bytes the client sent after its HTTP head; they belong to the tunnel.
    leftover: Vec<u8>,
}

async fn serve_proxy_client(
    services: Arc<Services>,
    mut client: tokio::net::TcpStream,
    access: Arc<ProxyAccess>,
) {
    let prepared = tokio::time::timeout(
        PROXY_HANDSHAKE_TIMEOUT,
        prepare_tunnel(&services, &mut client, &access),
    )
    .await;
    let mut tunnel = match prepared {
        Ok(Ok(tunnel)) => tunnel,
        Ok(Err(None)) => return,
        Ok(Err(Some(reject))) => {
            let _ = reply_and_close(client, &reject).await;
            return;
        }
        Err(_) => {
            let _ = reply_and_close(client, &http_reject(504, "Gateway Timeout")).await;
            return;
        }
    };
    if !tunnel.leftover.is_empty() && tunnel.remote.write_all(&tunnel.leftover).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut tunnel.remote).await;
}

/// Reads the first byte, decides which proxy protocol the client speaks and
/// answers the handshake up to the point where bytes can be spliced.
async fn prepare_tunnel(
    services: &Arc<Services>,
    client: &mut tokio::net::TcpStream,
    access: &ProxyAccess,
) -> Result<Tunnel, Option<ProxyReject>> {
    let mut first = [0u8; 1];
    client.read_exact(&mut first).await.map_err(|_| None)?;
    match first[0] {
        version @ SOCKS5_VERSION => socks5_tunnel(services, client, access, version).await,
        byte if byte.is_ascii_alphabetic() => http_tunnel(services, client, access, byte).await,
        _ => Err(None),
    }
}

/// The target a proxy client asked to reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTarget {
    /// Host exactly as the client wrote it: a node name or a NodeId.
    pub host: String,
    /// Destination port.
    pub port: u16,
}

/// A refused proxy handshake, with the reply to send before closing.
///
/// The reply is produced by the parser, not by the connection code, so the
/// answer a client sees is decided by the same function the fuzz target drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyReject {
    reply: Vec<u8>,
}

impl ProxyReject {
    pub(crate) fn new(reply: Vec<u8>) -> Self {
        Self { reply }
    }

    /// The bytes to write to the client before closing the connection.
    pub fn reply(&self) -> &[u8] {
        &self.reply
    }
}

/// Parses the head of an HTTP CONNECT request.
///
/// The argument is the request up to and including the empty line. The parser
/// reads only from the slice, accepts at most [PROXY_HEADER_LIMIT] bytes and
/// allocates nothing proportional to a length it has not validated, so it is
/// safe to run on bytes a local process chose. A missing or wrong token is
/// refused with a 407; a request that is not a CONNECT is refused with 405.
pub fn parse_http_connect(head: &[u8], token: &str) -> Result<ProxyTarget, ProxyReject> {
    if head.len() > PROXY_HEADER_LIMIT {
        return Err(http_reject(431, "Request Header Fields Too Large"));
    }
    let Ok(text) = std::str::from_utf8(head) else {
        return Err(http_reject(400, "Bad Request"));
    };
    let mut lines = text.split("\r\n");
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split(' ');
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(http_reject(400, "Bad Request"));
    }
    if method != "CONNECT" {
        return Err(http_reject(405, "Method Not Allowed"));
    }
    let Some((host, port)) = split_authority(authority) else {
        return Err(http_reject(400, "Bad Request"));
    };
    let mut authorized = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("proxy-authorization")
            && basic_token_matches(value.trim(), token)
        {
            authorized = true;
        }
    }
    if !authorized {
        return Err(http_auth_required());
    }
    Ok(ProxyTarget { host, port })
}

pub(crate) fn http_reject(status: u16, reason: &str) -> ProxyReject {
    ProxyReject::new(
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .into_bytes(),
    )
}

/// The answer to a request whose target could not be reached.
///
/// The body says why in words: a browser shows it as the page, where a bare
/// status would leave the person looking at a blank one.
fn http_target_error(target: &ProxyTarget, error: &ErrorObject) -> ProxyReject {
    let (status, reason) = http_status_for(error);
    // The usual advice names a command, which comes with the daemon and not
    // with an application that embeds the library.
    let hint = if !cfg!(feature = "daemon") && error.hint == ErrorCode::PolicyDenied.hint() {
        "Ask an administrator to allow this access in the policy."
    } else {
        error.hint.as_str()
    };
    let body = format!(
        "Latchet could not open {}:{}.\n{}\n{hint}\n",
        target.host, target.port, error.message
    );
    ProxyReject::new(
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

fn http_auth_required() -> ProxyReject {
    ProxyReject::new(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"latchet\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    )
}

/// Parses the SOCKS5 greeting and returns the method to select.
///
/// The argument is the whole greeting, version byte included. A greeting with
/// no user name and password method is refused with 0xff, which is what the
/// protocol uses to say that no offered method is acceptable.
pub fn parse_socks5_greeting(bytes: &[u8]) -> Result<u8, ProxyReject> {
    // The method selection reply is two bytes, unlike the request replies.
    let no_method = || ProxyReject::new(vec![SOCKS5_VERSION, 0xff]);
    if bytes.len() < 2 || bytes[0] != SOCKS5_VERSION {
        return Err(no_method());
    }
    let count = bytes[1] as usize;
    if bytes.len() < 2 + count {
        return Err(no_method());
    }
    if bytes[2..2 + count].contains(&SOCKS5_USERPASS) {
        Ok(SOCKS5_USERPASS)
    } else {
        Err(no_method())
    }
}

/// Parses the SOCKS5 user name and password sub-negotiation.
pub fn parse_socks5_auth(bytes: &[u8], token: &str) -> Result<(), ProxyReject> {
    if bytes.len() < 2 || bytes[0] != 1 {
        return Err(socks5_auth_reject());
    }
    let username_length = bytes[1] as usize;
    let username_start = 2;
    let password_length_at = username_start + username_length;
    if bytes.len() < password_length_at + 1 {
        return Err(socks5_auth_reject());
    }
    let username = &bytes[username_start..password_length_at];
    let password_length = bytes[password_length_at] as usize;
    let password_start = password_length_at + 1;
    if bytes.len() < password_start + password_length {
        return Err(socks5_auth_reject());
    }
    let password = &bytes[password_start..password_start + password_length];
    if socks5_secret_matches(username, password, token) {
        Ok(())
    } else {
        Err(socks5_auth_reject())
    }
}

fn socks5_auth_reject() -> ProxyReject {
    ProxyReject::new(vec![1, 1])
}

pub(crate) fn socks5_reject(status: u8) -> ProxyReject {
    ProxyReject::new(vec![SOCKS5_VERSION, status, 0, 1, 0, 0, 0, 0, 0, 0])
}

/// Parses a SOCKS5 CONNECT request.
///
/// Only IPv4 and domain names are accepted: the overlay network of this
/// protocol version has no IPv6, so an IPv6 request is refused with 0x08 the
/// same way an unknown address type is.
pub fn parse_socks5_request(bytes: &[u8]) -> Result<ProxyTarget, ProxyReject> {
    if bytes.len() < 4 || bytes[0] != SOCKS5_VERSION {
        return Err(socks5_reject(0x01));
    }
    if bytes[1] != 0x01 {
        return Err(socks5_reject(0x07));
    }
    let (host, port_at) = match bytes[3] {
        0x01 => {
            if bytes.len() < 10 {
                return Err(socks5_reject(0x01));
            }
            let host = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]).to_string();
            (host, 8)
        }
        0x03 => {
            if bytes.len() < 5 {
                return Err(socks5_reject(0x01));
            }
            let length = bytes[4] as usize;
            let name_start = 5;
            if length == 0 || bytes.len() < name_start + length + 2 {
                return Err(socks5_reject(0x01));
            }
            let Ok(name) = std::str::from_utf8(&bytes[name_start..name_start + length]) else {
                return Err(socks5_reject(0x08));
            };
            (name.to_owned(), name_start + length)
        }
        // IPv6 has no meaning in the overlay network of this protocol version.
        _ => return Err(socks5_reject(0x08)),
    };
    let port = u16::from_be_bytes([bytes[port_at], bytes[port_at + 1]]);
    Ok(ProxyTarget { host, port })
}

async fn http_tunnel(
    services: &Arc<Services>,
    client: &mut tokio::net::TcpStream,
    access: &ProxyAccess,
    first: u8,
) -> Result<Tunnel, Option<ProxyReject>> {
    let (head, leftover) = match read_http_head(client, first).await {
        Ok(value) => value,
        Err(HeadError::TooLarge) => {
            return Err(Some(http_reject(431, "Request Header Fields Too Large")));
        }
        Err(HeadError::Malformed) => {
            return Err(Some(http_reject(400, "Bad Request")));
        }
        Err(HeadError::Io) => return Err(None),
    };
    // What goes to the remote first, and whether the client is told the tunnel
    // is open: a CONNECT is answered, a plain request is forwarded as it is.
    let (target, forwarded, answer) = match access {
        ProxyAccess::Token(token) => (parse_http_connect(&head, token)?, leftover, true),
        #[cfg(feature = "daemon")]
        ProxyAccess::Local(local) => match local.parse_http(&head)? {
            crate::local_proxy::LocalRequest::Connect(target) => (target, leftover, true),
            crate::local_proxy::LocalRequest::Forward { target, head } => {
                let mut bytes = head;
                bytes.extend_from_slice(&leftover);
                (target, bytes, false)
            }
            crate::local_proxy::LocalRequest::Endpoint { path } => {
                return Err(Some(local.endpoint_reply(&path)));
            }
        },
    };
    let remote = match open_remote(services, access, &target).await {
        Ok(remote) => remote,
        Err(error) => {
            debug!(%error, "the proxy could not open a connection");
            return Err(Some(http_target_error(&target, &error)));
        }
    };
    if answer
        && client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
    {
        return Err(None);
    }
    Ok(Tunnel {
        remote,
        leftover: forwarded,
    })
}

async fn socks5_tunnel(
    services: &Arc<Services>,
    client: &mut tokio::net::TcpStream,
    access: &ProxyAccess,
    version: u8,
) -> Result<Tunnel, Option<ProxyReject>> {
    if version != SOCKS5_VERSION {
        return Err(None);
    }
    // The version byte was already read to tell SOCKS5 from HTTP; the rest of
    // the greeting is read here and handed to the parser as one buffer.
    let mut count = [0u8; 1];
    client.read_exact(&mut count).await.map_err(|_| None)?;
    let mut methods = vec![0u8; count[0] as usize];
    client.read_exact(&mut methods).await.map_err(|_| None)?;
    let mut greeting = vec![SOCKS5_VERSION, count[0]];
    greeting.extend_from_slice(&methods);
    let greeting_result = match access {
        ProxyAccess::Token(_) => parse_socks5_greeting(&greeting),
        #[cfg(feature = "daemon")]
        ProxyAccess::Local(_) => crate::local_proxy::parse_socks5_greeting_open(&greeting),
    };
    let method = match greeting_result {
        Ok(method) => method,
        Err(reject) => {
            return Err(Some(reject));
        }
    };
    client
        .write_all(&[SOCKS5_VERSION, method])
        .await
        .map_err(|_| None)?;

    match access {
        ProxyAccess::Token(token) => socks5_authenticate(client, token).await?,
        #[cfg(feature = "daemon")]
        ProxyAccess::Local(_) => {}
    }

    let mut prefix = [0u8; 4];
    client.read_exact(&mut prefix).await.map_err(|_| None)?;
    let mut request = prefix.to_vec();
    match prefix[3] {
        0x01 => {
            let mut address = [0u8; 4];
            client.read_exact(&mut address).await.map_err(|_| None)?;
            request.extend_from_slice(&address);
        }
        0x03 => {
            let mut length = [0u8; 1];
            client.read_exact(&mut length).await.map_err(|_| None)?;
            request.push(length[0]);
            let mut name = vec![0u8; length[0] as usize];
            client.read_exact(&mut name).await.map_err(|_| None)?;
            request.extend_from_slice(&name);
        }
        // The parser rejects other address types; there is nothing more to read.
        _ => {}
    }
    if prefix[3] == 0x01 || prefix[3] == 0x03 {
        let mut port = [0u8; 2];
        client.read_exact(&mut port).await.map_err(|_| None)?;
        request.extend_from_slice(&port);
    }
    let target = match parse_socks5_request(&request) {
        Ok(target) => target,
        Err(reject) => {
            return Err(Some(reject));
        }
    };
    let remote = match open_remote(services, access, &target).await {
        Ok(remote) => remote,
        Err(error) => {
            debug!(%error, "the proxy could not open a connection");
            return Err(Some(socks5_reject(socks5_status_for(&error))));
        }
    };
    client
        .write_all(&[SOCKS5_VERSION, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|_| None)?;
    Ok(Tunnel {
        remote,
        leftover: Vec::new(),
    })
}

/// Reads and checks the user name and password sub-negotiation of SOCKS5.
async fn socks5_authenticate(
    client: &mut tokio::net::TcpStream,
    token: &str,
) -> Result<(), Option<ProxyReject>> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await.map_err(|_| None)?;
    if head[0] != 1 {
        return Err(Some(socks5_auth_reject()));
    }
    let mut username = vec![0u8; head[1] as usize];
    client.read_exact(&mut username).await.map_err(|_| None)?;
    let mut length = [0u8; 1];
    client.read_exact(&mut length).await.map_err(|_| None)?;
    let mut password = vec![0u8; length[0] as usize];
    client.read_exact(&mut password).await.map_err(|_| None)?;
    let mut auth = vec![head[0], head[1]];
    auth.extend_from_slice(&username);
    auth.push(length[0]);
    auth.extend_from_slice(&password);
    if let Err(reject) = parse_socks5_auth(&auth, token) {
        return Err(Some(reject));
    }
    client.write_all(&[1, 0]).await.map_err(|_| None)?;
    Ok(())
}

/// Opens the far end for a target. The local proxy sends private destinations
/// through the network and connects every other one directly, the way the client
/// would have without a proxy.
#[cfg(feature = "daemon")]
async fn open_remote(
    services: &Arc<Services>,
    access: &ProxyAccess,
    target: &ProxyTarget,
) -> Result<Box<dyn TunnelStream>, ErrorObject> {
    match access {
        ProxyAccess::Local(local) if !local.is_private(&target.host) => {
            connect_direct(&target.host, target.port, |address| {
                local.is_own_listener(address)
            })
            .await
        }
        _ => Ok(Box::new(
            connect_target(services, &target.host, target.port).await?,
        )),
    }
}

/// Opens the far end for a token-protected proxy target.
#[cfg(not(feature = "daemon"))]
async fn open_remote(
    services: &Arc<Services>,
    _access: &ProxyAccess,
    target: &ProxyTarget,
) -> Result<session::TcpStream, ErrorObject> {
    connect_target(services, &target.host, target.port).await
}

/// Connects to a public destination with the system resolver.
#[cfg(feature = "daemon")]
async fn connect_direct(
    host: &str,
    port: u16,
    refused_address: impl Fn(std::net::SocketAddr) -> bool,
) -> Result<Box<dyn TunnelStream>, ErrorObject> {
    if port == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Port 0 is not a valid destination.",
        ));
    }
    let not_found = || {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("{host} did not resolve to an address this proxy connects to."),
        )
        .with_hint("Check the name, or connect without the proxy.")
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| not_found())?
        .filter(|address| !refused_address(*address))
        .collect();
    if addresses.is_empty() {
        return Err(not_found());
    }
    // Local proxy direct connections carry user traffic to public destinations,
    // not daemon control traffic: use unmarked Happy Eyeballs so `--exit-node`
    // and full-tunnel policy routing still govern them instead of being
    // bypassed by the daemon's socket mark.
    let stream = crate::egress::connect_tcp_addrs_unmarked(addresses)
        .await
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::PeerUnreachable,
                format!("The connection to {host}:{port} failed: {error}."),
            )
            .with_hint("Check that the address is reachable from this machine.")
        })?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream))
}

/// Picks routers for a hostname proxy target when an exit router is pinned.
///
/// A narrower hostname route keeps its own routers. Otherwise, default-route
/// (`0.0.0.0/0`) traffic uses only `pinned` (failing closed if offline, paused,
/// or not permitted for `port`).
fn decide_proxy_host_routers(
    map: Option<&Netmap>,
    routes: &[RouteOut],
    host: &HostPattern,
    port: u16,
    pinned: NodeId,
) -> Option<Vec<NodeId>> {
    for route in routes {
        if !route.admits(Proto::Tcp, port) {
            continue;
        }
        let matches_host = route.targets.iter().any(|target| match target {
            RouteTarget::Host(pattern) => pattern.matches(host.as_str()),
            RouteTarget::Ip(_) | RouteTarget::Cidr(_) => false,
        });
        if matches_host {
            return Some(route.routers().collect());
        }
    }
    let online = map
        .and_then(|map| map.peers.iter().find(|peer| peer.key == pinned))
        .is_some_and(|peer| peer.online && !peer.paused);
    if !online {
        return None;
    }
    let permitted = routes.iter().any(|route| {
        is_default_route(route)
            && route.admits(Proto::Tcp, port)
            && route.routers().any(|router| router == pinned)
    });
    permitted.then(|| vec![pinned])
}

fn pinned_exit_unavailable(host: &str, port: u16) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::PeerUnreachable,
        format!("The chosen exit router cannot reach {host}:{port}."),
    )
    .with_hint(
        "Check latchet status or latchet exit-node list, or switch with latchet set exit-node auto.",
    )
}

/// Resolves a proxy target and opens a session stream to it.
///
/// An IP address must identify exactly one overlay peer or router. A visible
/// node name or key is an in-network dial. Other names require a route.
async fn connect_target(
    services: &Arc<Services>,
    host: &str,
    port: u16,
) -> Result<session::TcpStream, ErrorObject> {
    if port == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Port 0 is not a valid destination.",
        ));
    }
    let session = services.host.session()?;
    let pinned = services.host.pinned_exit();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        if let Some(key) = pinned {
            let (map, routes) = services
                .host
                .node_handle()
                .map(|node| (node.netmap(), node.routes()))
                .unwrap_or_default();
            let outside =
                decide_outside_route(map.as_deref(), &routes, ip, FlowKind::Tcp(port), Some(key))
                    .ok_or_else(|| pinned_exit_unavailable(host, port))?;
            return session
                .dial_tcp_via_routers(outside.routers(), ViaTarget::Ip(ip), port)
                .await
                .map_err(ErrorObject::from);
        }
        return session
            .dial_tcp_to(ip, port)
            .await
            .map_err(ErrorObject::from);
    }
    let target = Target::from(host.to_owned());
    if services.host.resolve(&target).is_ok() {
        return open_target(services.host.as_ref(), &target, port).await;
    }
    let via_target = ViaTarget::parse_text(host).map_err(|_| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("{host} is not a node in this network and not a routable target."),
        )
        .with_hint("Publish the service on a node, or ask an administrator to add a route for this target.")
    })?;
    if let Some(key) = pinned {
        let (map, routes) = services
            .host
            .node_handle()
            .map(|node| (node.netmap(), node.routes()))
            .unwrap_or_default();
        let routers = match &via_target {
            ViaTarget::Host(pattern) => {
                decide_proxy_host_routers(map.as_deref(), &routes, pattern, port, key)
            }
            ViaTarget::Ip(ip) => {
                decide_outside_route(map.as_deref(), &routes, *ip, FlowKind::Tcp(port), Some(key))
                    .map(|route| route.routers().to_vec())
            }
        }
        .ok_or_else(|| pinned_exit_unavailable(host, port))?;
        return session
            .dial_tcp_via_routers(&routers, via_target, port)
            .await
            .map_err(ErrorObject::from);
    }
    session
        .dial_tcp_via_any(via_target, port)
        .await
        .map_err(ErrorObject::from)
}

fn http_status_for(error: &ErrorObject) -> (u16, &'static str) {
    match error.code {
        ErrorCode::PolicyDenied => (403, "Forbidden"),
        ErrorCode::PeerUnreachable => (502, "Peer Unreachable"),
        ErrorCode::PortNotPublished => (502, "Port Not Published"),
        ErrorCode::Timeout => (504, "Gateway Timeout"),
        ErrorCode::NotFound => (404, "Not Found"),
        ErrorCode::InvalidName | ErrorCode::InvalidArgument => (400, "Bad Request"),
        _ => (502, "Bad Gateway"),
    }
}

fn socks5_status_for(error: &ErrorObject) -> u8 {
    match error.code {
        ErrorCode::PolicyDenied => 0x02,
        ErrorCode::Timeout => 0x06,
        ErrorCode::PeerUnreachable => 0x04,
        ErrorCode::PortNotPublished => 0x05,
        _ => 0x01,
    }
}

async fn reply_and_close(
    mut client: tokio::net::TcpStream,
    reject: &ProxyReject,
) -> std::io::Result<()> {
    client.write_all(reject.reply()).await?;
    client.flush().await?;
    client.shutdown().await?;

    // Closing with unread input can reset the connection and discard the reply.
    let mut input = client.take(PROXY_CLOSE_DRAIN_LIMIT);
    let mut discard = tokio::io::sink();
    let _ = tokio::time::timeout(
        PROXY_CLOSE_DRAIN_TIMEOUT,
        tokio::io::copy(&mut input, &mut discard),
    )
    .await;
    Ok(())
}

// ---------------------------------------------------------- proxy parsing

enum HeadError {
    TooLarge,
    Malformed,
    Io,
}

/// Reads an HTTP head, returning the bytes before the empty line and whatever
/// followed it on the wire.
async fn read_http_head(
    client: &mut tokio::net::TcpStream,
    first: u8,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let mut buffer = Vec::with_capacity(256);
    buffer.push(first);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end) = find_head_end(&buffer) {
            if end > PROXY_HEADER_LIMIT {
                return Err(HeadError::TooLarge);
            }
            let head = buffer[..end].to_vec();
            let leftover = buffer[end..].to_vec();
            return Ok((head, leftover));
        }
        if buffer.len() >= PROXY_HEADER_LIMIT {
            return Err(HeadError::TooLarge);
        }
        let read = client.read(&mut chunk).await.map_err(|_| HeadError::Io)?;
        if read == 0 {
            return Err(HeadError::Malformed);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Position just past the empty line, or none before the end of the buffer.
pub(crate) fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Splits host:port, rejecting forms the overlay network cannot address.
pub(crate) fn split_authority(authority: &str) -> Option<(String, u16)> {
    if authority.len() > 255 {
        return None;
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || host.len() > 253 || host.starts_with('[') {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_owned(), port))
}

fn basic_token_matches(header: &str, token: &str) -> bool {
    let mut parts = header.splitn(2, ' ');
    let scheme = parts.next().unwrap_or_default();
    let encoded = parts.next().unwrap_or_default().trim();
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    match BASE64.decode(encoded) {
        Ok(decoded) => secret_matches(&decoded, token),
        Err(_) => false,
    }
}

fn socks5_secret_matches(user: &[u8], password: &[u8], token: &str) -> bool {
    let token = token.as_bytes();
    secret_eq(user, token) && (password.is_empty() || secret_eq(password, token))
}

/// Accepts the token on its own, or as user:password credentials.
fn secret_matches(decoded: &[u8], token: &str) -> bool {
    if secret_eq(decoded, token.as_bytes()) {
        return true;
    }
    match decoded.iter().position(|byte| *byte == b':') {
        Some(index) => {
            let (user, password) = (&decoded[..index], &decoded[index + 1..]);
            secret_eq(user, token.as_bytes())
                && (password.is_empty() || secret_eq(password, token.as_bytes()))
        }
        None => false,
    }
}

/// Compares two secrets without an early exit, so the comparison is not a
/// useful timing oracle.
fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b) {
        difference |= left ^ right;
    }
    difference == 0
}

/// A fresh proxy token.
pub fn new_proxy_token() -> Result<String, ErrorObject> {
    random_token()
}

/// True when `text` has the shape of a token [`new_proxy_token`] returns.
pub fn is_proxy_token(text: &str) -> bool {
    text.len() == TOKEN_BYTES * 2 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn random_token() -> Result<String, ErrorObject> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("The proxy token could not be generated: {error}."),
        )
    })?;
    Ok(hex::encode(bytes))
}

fn local_io_error(action: &str, error: std::io::Error) -> ErrorObject {
    ErrorObject::new(ErrorCode::IoError, format!("Could not {action}: {error}."))
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|error| error.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64;
    #[cfg(feature = "daemon")]
    use latchet_proto::identity::{NodeName, Tag};
    use std::sync::Mutex;

    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
    }

    #[test]
    fn an_authority_needs_a_host_and_a_usable_port() {
        assert_eq!(split_authority("api:80"), Some(("api".to_owned(), 80)));
        assert_eq!(
            split_authority("100.64.0.7:5432"),
            Some(("100.64.0.7".to_owned(), 5432))
        );
        for bad in ["", "api", "api:", ":80", "api:0", "api:70000", "[::1]:80"] {
            assert!(split_authority(bad).is_none(), "{bad}");
        }
        let long = format!("{}:80", "a".repeat(254));
        assert!(split_authority(&long).is_none());
    }

    #[test]
    fn the_head_ends_after_the_first_empty_line() {
        assert_eq!(find_head_end(b"a\r\n\r\nb"), Some(5));
        assert_eq!(find_head_end(b"a\r\nb"), None);
        assert_eq!(find_head_end(b"\r\n\r\n"), Some(4));
    }

    #[test]
    fn the_token_is_accepted_alone_or_as_credentials() {
        let test_token = hex::encode([0x4c; 16]);
        let token = test_token.as_str();
        assert!(secret_matches(token.as_bytes(), token));
        assert!(secret_matches(format!("{token}:").as_bytes(), token));
        assert!(secret_matches(format!("{token}:{token}").as_bytes(), token));
        assert!(!secret_matches(b"wrong", token));
        assert!(!secret_matches(format!("wrong:{token}").as_bytes(), token));
        assert!(!secret_matches(format!("{token}:wrong").as_bytes(), token));
        assert!(!secret_matches(token.as_bytes(), "a-different-token"));
    }

    #[test]
    fn basic_authorization_carries_the_token() {
        let test_token = hex::encode([0x4c; 16]);
        let token = test_token.as_str();
        assert!(basic_token_matches(&basic(token, token), token));
        assert!(basic_token_matches(&basic(token, ""), token));
        assert!(!basic_token_matches(&basic("other", "other"), token));
        assert!(!basic_token_matches("Bearer abc", token));
        assert!(!basic_token_matches("Basic not-base64!", token));
    }

    #[test]
    fn the_denied_page_names_a_command_only_where_there_is_one() {
        let target = ProxyTarget {
            host: "api".to_owned(),
            port: 80,
        };
        let error = ErrorObject::from_code(ErrorCode::PolicyDenied);
        let reject = http_target_error(&target, &error);
        let page = std::str::from_utf8(reject.reply()).expect("text");
        assert_eq!(page.contains("latchet request"), cfg!(feature = "daemon"));
        assert!(page.contains("administrator"));
    }

    #[test]
    fn proxy_failures_map_to_the_protocol_status() {
        let denied = ErrorObject::new(ErrorCode::PolicyDenied, "denied");
        assert_eq!(http_status_for(&denied), (403, "Forbidden"));
        assert_eq!(socks5_status_for(&denied), 0x02);
        let missing = ErrorObject::new(ErrorCode::PortNotPublished, "missing");
        assert_eq!(http_status_for(&missing), (502, "Port Not Published"));
        assert_eq!(socks5_status_for(&missing), 0x05);
        // Clients see only the status, so an offline peer and a closed port
        // must not look alike.
        let offline = ErrorObject::new(ErrorCode::PeerUnreachable, "offline");
        assert_eq!(socks5_status_for(&offline), 0x04);
        assert_eq!(http_status_for(&offline), (502, "Peer Unreachable"));
        let timeout_error = ErrorObject::new(ErrorCode::Timeout, "slow");
        assert_eq!(http_status_for(&timeout_error), (504, "Gateway Timeout"));
        assert_eq!(socks5_status_for(&timeout_error), 0x06);
    }

    #[test]
    fn a_proxy_failure_says_why_in_the_body() {
        let target = ProxyTarget {
            host: "api".to_owned(),
            port: 8000,
        };
        let error = ErrorObject::new(ErrorCode::PortNotPublished, "The port is not published.");
        let reject = http_target_error(&target, &error);
        let reply = std::str::from_utf8(reject.reply()).expect("text");
        let (head, body) = reply.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.1 502 Port Not Published\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(body.starts_with("Latchet could not open api:8000.\nThe port is not published.\n"));
        assert!(body.contains(&error.hint));
    }

    fn http_head(request: &str) -> Vec<u8> {
        format!("{request}\r\n\r\n").into_bytes()
    }

    #[test]
    fn a_connect_head_is_parsed_with_the_token() {
        let test_token = hex::encode([0x4c; 16]);
        let token = test_token.as_str();
        let credentials = BASE64.encode(format!("{token}:{token}"));
        let head = http_head(&format!(
            "CONNECT api:8000 HTTP/1.1\r\nHost: api:8000\r\nProxy-Authorization: Basic {credentials}"
        ));
        let target = parse_http_connect(&head, token).expect("connect");
        assert_eq!(target.host, "api");
        assert_eq!(target.port, 8000);
    }

    #[test]
    fn a_connect_head_without_the_token_needs_authentication() {
        let head = http_head("CONNECT api:8000 HTTP/1.1\r\nHost: api:8000");
        let reject = parse_http_connect(&head, "0123456789abcdef").expect_err("refused");
        assert!(reject.reply().starts_with(b"HTTP/1.1 407"));
        assert!(reject.reply().ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn a_connect_head_that_is_not_a_request_is_refused() {
        let test_token = hex::encode([0x4c; 16]);
        let token = test_token.as_str();
        assert!(parse_http_connect(&http_head("GET / HTTP/1.1"), token).is_err());
        assert!(parse_http_connect(&http_head("CONNECT api HTTP/1.1"), token).is_err());
        assert!(parse_http_connect(b"", token).is_err());
        assert!(parse_http_connect(&http_head("CONNECT api:0 HTTP/1.1"), token).is_err());
    }

    #[test]
    fn a_connect_head_longer_than_the_limit_is_refused() {
        let mut head = b"CONNECT ".to_vec();
        head.extend(std::iter::repeat_n(b'a', PROXY_HEADER_LIMIT));
        let reject = parse_http_connect(&head, "token").expect_err("too large");
        assert!(reject.reply().starts_with(b"HTTP/1.1 431"));
    }

    #[test]
    fn a_socks5_greeting_offers_user_pass_authentication() {
        assert_eq!(parse_socks5_greeting(&[5, 1, 2]).expect("method"), 2);
        assert_eq!(parse_socks5_greeting(&[5, 2, 0, 2]).expect("method"), 2);
        let refused = parse_socks5_greeting(&[5, 1, 0]).expect_err("no method");
        assert_eq!(refused.reply(), &[5, 0xff]);
        assert!(parse_socks5_greeting(&[5]).is_err());
        assert!(parse_socks5_greeting(&[]).is_err());
        assert!(parse_socks5_greeting(&[4, 1, 2]).is_err());
    }

    #[test]
    fn a_socks5_auth_requires_the_token() {
        let test_token = hex::encode([0x4c; 16]);
        let token = test_token.as_str();
        let mut accepted = vec![1, token.len() as u8];
        accepted.extend_from_slice(token.as_bytes());
        accepted.push(token.len() as u8);
        accepted.extend_from_slice(token.as_bytes());
        parse_socks5_auth(&accepted, token).expect("accepted");

        let mut wrong = vec![1, token.len() as u8];
        wrong.extend_from_slice(token.as_bytes());
        wrong.push(token.len() as u8);
        wrong.extend_from_slice(b"wrong");
        let refused = parse_socks5_auth(&wrong, token).expect_err("wrong password");
        assert_eq!(refused.reply(), &[1, 1]);
        assert!(parse_socks5_auth(&[1, 200], token).is_err());
        assert!(parse_socks5_auth(&[2, 0, 0], token).is_err());
        assert!(parse_socks5_auth(&[], token).is_err());
    }

    #[test]
    fn a_socks5_connect_request_accepts_ipv4_and_names() {
        let ipv4 = [5u8, 1, 0, 1, 100, 64, 0, 7, 0x1f, 0x90];
        let target = parse_socks5_request(&ipv4).expect("ipv4");
        assert_eq!(target.host, "100.64.0.7");
        assert_eq!(target.port, 8080);

        let mut domain = vec![5u8, 1, 0, 3, 3];
        domain.extend_from_slice(b"api");
        domain.extend_from_slice(&8000u16.to_be_bytes());
        let target = parse_socks5_request(&domain).expect("domain");
        assert_eq!(target.host, "api");
        assert_eq!(target.port, 8000);

        // IPv6, other commands and truncated requests are refused.
        assert_eq!(
            parse_socks5_request(&[5, 1, 0, 4, 0, 1])
                .expect_err("ipv6")
                .reply()[1],
            0x08
        );
        assert_eq!(
            parse_socks5_request(&[5, 2, 0, 1])
                .expect_err("bind")
                .reply()[1],
            0x07
        );
        assert!(parse_socks5_request(&[5, 1, 0, 1, 1]).is_err());
        assert!(parse_socks5_request(&[]).is_err());
        // A zero length domain is malformed, never an empty host.
        assert!(parse_socks5_request(&[5, 1, 0, 3, 0, 0, 80]).is_err());
        // The whole request is refused when the name is not UTF-8.
        let mut bad = vec![5u8, 1, 0, 3, 1, 0xff];
        bad.extend_from_slice(&8000u16.to_be_bytes());
        assert!(parse_socks5_request(&bad).is_err());
    }

    #[cfg(feature = "daemon")]
    fn peer(name: &str, tags: &[&str], ip6: Ipv6Addr) -> PeerInfo {
        PeerInfo {
            key: NodeId::from_bytes([7u8; 32]),
            name: NodeName::parse(name).expect("name"),
            tags: tags
                .iter()
                .map(|tag| Tag::parse(tag).expect("tag"))
                .collect(),
            ip6,
            shared: false,
        }
    }

    /// What a minimal PROXY v2 reader finds in a header.
    #[cfg(feature = "daemon")]
    struct ParsedProxy {
        family: u8,
        source: Ipv6Addr,
        destination: Ipv6Addr,
        source_port: u16,
        destination_port: u16,
        tlvs: Vec<(u8, Vec<u8>)>,
    }

    /// An independent reader written from the PROXY protocol text, not from
    /// the builder: it checks the signature, the version and command, the
    /// length field against the buffer, and walks the TLVs to the end.
    #[cfg(feature = "daemon")]
    fn parse_proxy_v2(header: &[u8]) -> ParsedProxy {
        assert_eq!(&header[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(header[12], 0x21, "version 2, PROXY command");
        let family = header[13];
        let length = usize::from(u16::from_be_bytes([header[14], header[15]]));
        assert_eq!(header.len(), 16 + length, "the length covers the rest");
        assert!(length >= 36);
        let body = &header[16..];
        let address = |at: usize| {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&body[at..at + 16]);
            Ipv6Addr::from(bytes)
        };
        let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
        let mut tlvs = Vec::new();
        let mut rest = &body[36..];
        while !rest.is_empty() {
            let size = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
            tlvs.push((rest[0], rest[3..3 + size].to_vec()));
            rest = &rest[3 + size..];
        }
        ParsedProxy {
            family,
            source: address(0),
            destination: address(16),
            source_port: port(32),
            destination_port: port(34),
            tlvs,
        }
    }

    #[cfg(feature = "daemon")]
    fn v6(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfdaa, 0xb2e9, 0x7684, 0x358e, 0, 0, 0, last)
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn the_proxy_header_carries_both_ip6_addresses() {
        let peer = peer("api", &["db", "prod"], v6(7));
        let header = proxy_v2_header(&peer, v6(5), 8000);
        let parsed = parse_proxy_v2(&header);
        assert_eq!(parsed.family, 0x21, "TCP over IPv6");
        assert_eq!(parsed.source, v6(7));
        assert_eq!(parsed.destination, v6(5));
        assert_eq!(parsed.source_port, 0);
        assert_eq!(parsed.destination_port, 8000);
        assert_eq!(
            parsed.tlvs,
            vec![
                (0xe0, b"api".to_vec()),
                (0xe1, b"db".to_vec()),
                (0xe1, b"prod".to_vec()),
            ]
        );
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_peer_without_tags_carries_only_its_name() {
        let peer = peer("edge", &[], v6(9));
        let header = proxy_v2_header(&peer, v6(5), 443);
        assert_eq!(
            &header[header.len() - 7..],
            &[0xe0, 0, 4, b'e', b'd', b'g', b'e']
        );
        assert_eq!(parse_proxy_v2(&header).tlvs.len(), 1);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_peer_of_another_network_is_marked() {
        let mut peer = peer("app-lab", &[], v6(9));
        peer.shared = true;
        assert_eq!(
            parse_proxy_v2(&proxy_v2_header(&peer, v6(5), 443)).tlvs,
            vec![(0xe0, b"app-lab".to_vec()), (0xe2, vec![1])]
        );
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn an_unregistered_node_is_written_as_the_unspecified_destination() {
        let peer = peer("api", &[], v6(7));
        let parsed = parse_proxy_v2(&proxy_v2_header(&peer, Ipv6Addr::UNSPECIFIED, 80));
        assert_eq!(parsed.destination, Ipv6Addr::UNSPECIFIED);
        assert_eq!(parsed.source, v6(7));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_tlv_value_never_reports_a_length_it_does_not_have() {
        let mut out = Vec::new();
        push_tlv(&mut out, PROXY_TLV_TAG, &[b'x'; PROXY_TLV_VALUE_MAX + 10]);
        assert_eq!(out[0], PROXY_TLV_TAG);
        assert_eq!(
            u16::from_be_bytes([out[1], out[2]]) as usize,
            PROXY_TLV_VALUE_MAX
        );
        assert_eq!(out.len(), PROXY_TLV_VALUE_MAX + 3);
    }

    #[test]
    fn a_bad_endpoint_is_an_invalid_argument() {
        let error = parse_endpoint("staging:80", "The local service address").expect_err("bad");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.hint.is_empty());
    }
    /// A host that records the reachability reports a probe produces.
    #[derive(Debug, Default)]
    struct ProbeHost {
        reports: Mutex<Vec<(Proto, u16, bool)>>,
    }

    impl ServiceHost for ProbeHost {
        fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
            Err(ErrorObject::new(
                ErrorCode::Internal,
                "the probe host has no session layer",
            ))
        }

        fn resolve(&self, _target: &Target) -> Result<NodeId, ErrorObject> {
            Err(ErrorObject::new(
                ErrorCode::Internal,
                "the probe host resolves nothing",
            ))
        }

        fn publish(&self, _proto: Proto, _port: u16) {}

        fn withdraw(&self, _proto: Proto, _port: u16) {}

        fn report_service_health(&self, proto: Proto, port: u16, available: bool) {
            self.reports
                .lock()
                .expect("reports")
                .push((proto, port, available));
        }
    }

    async fn wait_for_reports(host: &ProbeHost, wanted: usize) -> Vec<(Proto, u16, bool)> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let reports = host.reports.lock().expect("reports").clone();
            if reports.len() >= wanted {
                return reports;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the probe produced {} of {wanted} reports",
                reports.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_probe_reports_reachability_only_when_it_changes() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the local service");
        let local = listener.local_addr().expect("address");
        let host = Arc::new(ProbeHost::default());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let probe = tokio::spawn(probe_loop(
            host.clone(),
            Proto::Tcp,
            8000,
            local.into(),
            Duration::from_millis(20),
            shutdown_rx,
        ));

        let reports = wait_for_reports(&host, 1).await;
        assert_eq!(reports, vec![(Proto::Tcp, 8000, true)]);
        // A steady service is not reported again on every interval.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(host.reports.lock().expect("reports").len(), 1);

        // The service disappears: the next probe reports it once.
        drop(listener);
        let reports = wait_for_reports(&host, 2).await;
        assert_eq!(
            reports,
            vec![(Proto::Tcp, 8000, true), (Proto::Tcp, 8000, false)]
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(host.reports.lock().expect("reports").len(), 2);

        shutdown.send_replace(true);
        probe.abort();
    }

    #[test]
    fn decide_proxy_host_routers_honors_pinned_exit_and_narrower_routes() {
        use latchet_proto::identity::{NetworkId, NodeName};
        use latchet_proto::netmap::{Network, Offers, Peer, RelayTicket, SelfNode};
        use latchet_proto::policy::{AllowList, PortSpec};
        use std::net::Ipv6Addr;

        let gw_a = NodeId::from_bytes([0x11; 32]);
        let gw_b = NodeId::from_bytes([0x22; 32]);
        let corp_gw = NodeId::from_bytes([0x33; 32]);

        let make_peer = |key: NodeId, name: &str, online: bool| Peer {
            key,
            name: NodeName::parse(name).unwrap(),
            ip6: Ipv6Addr::LOCALHOST,
            tags: Vec::new(),
            shared: false,
            endpoints: Vec::new(),
            home_relay: None,
            online,
            paused: false,
            offers: Offers::with_router(true),
            allow_in: AllowList::default(),
            allow_out: AllowList::default(),
            services: Vec::new(),
            lock: None,
        };

        let map = Netmap {
            version: 1,
            network: Network {
                id: NetworkId::from_bytes([0x01; 16]),
                suffix: String::from("example.internal"),
            },
            self_node: SelfNode {
                key: NodeId::from_bytes([0x01; 32]),
                name: NodeName::parse("client").unwrap(),
                ip6: Ipv6Addr::LOCALHOST,
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![
                make_peer(gw_a, "us-gw", true),
                make_peer(gw_b, "eu-gw", true),
                make_peer(corp_gw, "corp-gw", true),
            ],
            relays: Vec::new(),
            relay_ticket: RelayTicket {
                payload: String::from("e30"),
                sig: String::from("AA"),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };

        let routes = vec![
            RouteOut {
                name: String::from("exit-a"),
                via: gw_a,
                standby: vec![],
                targets: vec![RouteTarget::parse("0.0.0.0/0").unwrap()],
                ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
            },
            RouteOut {
                name: String::from("exit-b"),
                via: gw_b,
                standby: vec![],
                targets: vec![RouteTarget::parse("0.0.0.0/0").unwrap()],
                ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
            },
            RouteOut {
                name: String::from("corp"),
                via: corp_gw,
                standby: vec![],
                targets: vec![RouteTarget::parse("*.corp.internal").unwrap()],
                ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
            },
        ];

        let public_host = HostPattern::parse("example.com").unwrap();
        let corp_host = HostPattern::parse("api.corp.internal").unwrap();

        // Pinning gw_b routes public hostnames ONLY through gw_b, not the first route (gw_a).
        assert_eq!(
            decide_proxy_host_routers(Some(&map), &routes, &public_host, 443, gw_b),
            Some(vec![gw_b])
        );
        // Narrower hostname route still goes through corp_gw even when gw_b is pinned.
        assert_eq!(
            decide_proxy_host_routers(Some(&map), &routes, &corp_host, 443, gw_b),
            Some(vec![corp_gw])
        );
        // When pinned gw_b goes offline, public hostnames fail closed (no failover to gw_a).
        let mut offline_map = map.clone();
        offline_map.peers[1].online = false;
        assert_eq!(
            decide_proxy_host_routers(Some(&offline_map), &routes, &public_host, 443, gw_b),
            None
        );
    }
}
