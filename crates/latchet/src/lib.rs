//! Rust SDK for Latchet.
//!
//! A process joins a private network by importing this crate and starting a
//! node. The node holds one encrypted connection to every peer it talks to and
//! only the ports the application listens on are reachable from the network;
//! there is no virtual network device to install and no public port to open.
//!
//! # Getting started
//!
//! ```no_run
//! use latchet::Node;
//!
//! # async fn example() -> Result<(), latchet::Error> {
//! // Joins the network from the LATCHET_JOIN environment variable. The state
//! // directory keeps the node key so the node keeps its identity across runs.
//! let node = Node::builder()
//!     .join_from_env()
//!     .state_dir("./latchet-state")
//!     .name("api")
//!     .build()
//!     .await?;
//!
//! // Publish a TCP port to the network. Nothing else on this host is reachable.
//! let mut listener = node.listen(8000).await?;
//! let (mut stream, peer) = listener.accept().await?;
//! println!("{} connected", peer.name);
//!
//! // Reach a service another node published.
//! let mut db = node.dial("db", 5432).await?;
//!
//! node.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Local services
//!
//! The node can also stand in for the application's ports instead of handling
//! every connection itself: expose a local TCP service to the network, forward a
//! local port to a service another node published, or start a loopback proxy that
//! existing tools can use unchanged.
//!
//! ```no_run
//! use latchet::Node;
//!
//! # async fn example() -> Result<(), latchet::Error> {
//! let node = Node::builder().join_from_env().state_dir("./state").build().await?;
//!
//! // Publish port 80 in the network and forward it to the local web server.
//! let exposed = node.expose(80, "127.0.0.1:8000").await?;
//!
//! // Reach the database another node published as if it were local.
//! let forwarded = node.forward("127.0.0.1:15432", "db", 5432).await?;
//!
//! // A proxy URL for clients that only know about proxies.
//! let proxy = node.proxy().await?;
//! println!("{}", proxy);
//!
//! drop(exposed);
//! drop(forwarded);
//! drop(proxy);
//! # Ok(())
//! # }
//! ```
//!
//! # Errors
//!
//! Every call reports failures as [`Error`]: a stable machine readable code, a
//! sentence describing what happened and a sentence describing what to do about
//! it. The codes are the ones in the protocol reference, so a program can branch
//! on [`ErrorCode`] without parsing text.
//!
//! # Stability
//!
//! Everything this crate exports and documents is the stable Rust interface.
//! Its structs and enums are `#[non_exhaustive]`: a later version can add a
//! field or a variant, so match with a wildcard arm and do not build these
//! values by hand. The other `latchet-*` crates are how the SDK is built; they
//! are not a supported interface and change without notice. The project's
//! stability page says what "stable" promises.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod io;
mod types;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use latchet_core::node::NodeConfig;
use latchet_core::state::StateLocation;
use latchet_proto::discovery::JoinCredential;
use latchet_proto::identity::NodeName;

pub use io::{
    ExposeHandle, ForwardHandle, ProxyUrl, SendAck, TcpListener, TcpStream, UdpDatagram,
    UdpListener, UdpSocket,
};
pub use types::{
    ChildKey, ConnectionEvent, ConnectionState, Error, ErrorCode, EventResult, FallbackReason,
    IngressConnection, IngressResult, NetworkInfo, NodeEvent, NodeId, NodeStats, PathInfo,
    PathKind, PeerInfo, PeerService, PeerStatus, PowerMode, Protocol, RouteInfo, Status, Target,
    UdpDropReason,
};

/// The environment variable a node reads its join key from.
pub const JOIN_TOKEN_ENV: &str = latchet_proto::naming::JOIN_TOKEN_ENV;

/// Largest payload one UDP datagram may carry, in bytes.
pub const MAX_UDP_PAYLOAD: usize = latchet_proto::limits::MAX_UDP_PAYLOAD;

/// Returns the product version of the Latchet SDK.
pub const fn version() -> &'static str {
    latchet_proto::naming::PRODUCT_VERSION
}

/// Returns the short git commit identifier of this build, or `"unknown"` when
/// built outside a checkout without build metadata.
pub const fn commit() -> &'static str {
    latchet_proto::naming::BUILD_COMMIT
}

/// A running node: the handle every SDK call goes through.
///
/// The handle is cheap to clone and safe to share between tasks. A node keeps
/// running until [`Node::shutdown`] is called, even if the last handle is dropped.
#[derive(Clone)]
pub struct Node {
    inner: latchet_core::node::Node,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("node_id", &self.inner.node_id().short())
            .field(
                "name",
                &self.inner.name().map(|name| name.as_str().to_owned()),
            )
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Starts building a node.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// This node's NodeId.
    ///
    /// The NodeId is the public half of the node key and is what other nodes and
    /// the network map call this node.
    pub fn node_id(&self) -> NodeId {
        NodeId::from_core(self.inner.node_id())
    }

    /// The name the network assigned to this node, once it is registered.
    pub fn name(&self) -> Option<String> {
        self.inner.name().map(|name| name.as_str().to_owned())
    }

    /// The network this node joined, once it is registered.
    pub fn network(&self) -> Option<NetworkInfo> {
        let name = self.inner.network_name();
        self.inner
            .network()
            .map(|network| NetworkInfo::from_core(network, name))
    }

    /// Publish a TCP port to the network and accept connections on it.
    ///
    /// A port that is not published here cannot be reached from the network, and
    /// a published port is still subject to the network policy.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let mut listener = node.listen(8000).await?;
    /// let (mut stream, peer) = listener.accept().await?;
    /// println!("{} connected", peer.name);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn listen(&self, port: u16) -> Result<TcpListener, Error> {
        let listener = self
            .inner
            .listen_tcp(port)
            .await
            .map_err(Error::from_core)?;
        Ok(TcpListener::from_core(listener, self.inner.clone(), port))
    }

    /// Open a TCP connection to `port` on another node.
    ///
    /// The target may be a node name (`db`), a name with the network suffix
    /// (`db.latchet.internal`), a NodeId, or a custom name an
    /// administrator gave to this network (`api.example.com`). A custom name can
    /// point at several nodes; the node that is online and on the best path is
    /// chosen each time a connection is opened. The connection is encrypted end
    /// to end; neither the control plane nor a relay can read it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let mut db = node.dial("db", 5432).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dial(&self, target: impl Into<Target>, port: u16) -> Result<TcpStream, Error> {
        self.dial_target(target.into(), port).await
    }

    #[inline(never)]
    async fn dial_target(&self, target: Target, port: u16) -> Result<TcpStream, Error> {
        self.inner
            .dial_tcp_target(&target.0, port)
            .await
            .map(TcpStream::from_core)
            .map_err(Error::from_core)
    }

    /// Publish an overlay port and forward every connection to a local service.
    ///
    /// The local service is an ordinary TCP server on this host, so an existing
    /// application becomes reachable from the network without being changed. The
    /// overlay port is published before the call returns; dropping the handle
    /// closes the listener and unpublishes the port again.
    ///
    /// The local address must be a literal `IP:PORT`; a name is not resolved.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let handle = node.expose(80, "127.0.0.1:8000").await?;
    /// println!("port {} forwards to {}", handle.port(), handle.local());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn expose(
        &self,
        overlay_port: u16,
        local: impl Into<String>,
    ) -> Result<ExposeHandle, Error> {
        self.expose_inner(overlay_port, local.into()).await
    }

    #[inline(never)]
    async fn expose_inner(&self, overlay_port: u16, local: String) -> Result<ExposeHandle, Error> {
        self.inner
            .expose_tcp(overlay_port, local)
            .await
            .map(ExposeHandle::from_core)
            .map_err(Error::from_core)
    }

    /// Listen on a local address and forward every connection into the network.
    ///
    /// This is the other direction of [`Node::expose`]: a local client that
    /// cannot speak Latchet connects to `127.0.0.1:15432` and reaches
    /// `target:target_port` in the network. The target is resolved once, so a
    /// wrong name fails here instead of on the first connection.
    ///
    /// Dropping the handle stops new connections; connections that are already
    /// established keep flowing.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// // psql -h 127.0.0.1 -p 15432 now reaches db:5432 inside the network.
    /// let handle = node.forward("127.0.0.1:15432", "db", 5432).await?;
    /// println!("listening on {}", handle.local_addr());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn forward(
        &self,
        listen: impl Into<String>,
        target: impl Into<Target>,
        target_port: u16,
    ) -> Result<ForwardHandle, Error> {
        self.forward_inner(listen.into(), target.into(), target_port)
            .await
    }

    #[inline(never)]
    async fn forward_inner(
        &self,
        listen: String,
        target: Target,
        target_port: u16,
    ) -> Result<ForwardHandle, Error> {
        self.inner
            .forward_tcp(listen, target.0, target_port)
            .await
            .map(ForwardHandle::from_core)
            .map_err(Error::from_core)
    }

    /// Start a loopback proxy for network services and return its URL.
    ///
    /// The proxy listens on `127.0.0.1` on a random port and speaks HTTP CONNECT
    /// and SOCKS5. Its URL contains a random token that a client must present, so
    /// another local process cannot end up using it by accident. Pass the
    /// displayed URL to a client's proxy setting; for plain HTTP targets use
    /// [`ProxyUrl::socks5_url`], because an HTTP proxy is asked for plain
    /// requests in a form this proxy does not rewrite.
    ///
    /// Dropping the returned value (or [`ProxyUrl::close`]) stops the proxy.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let proxy = node.proxy().await?;
    /// println!("HTTP proxy: {}", proxy);
    /// println!("SOCKS5 proxy: {}", proxy.socks5_url());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn proxy(&self) -> Result<ProxyUrl, Error> {
        self.inner
            .proxy()
            .await
            .map(ProxyUrl::from_core)
            .map_err(Error::from_core)
    }

    /// Find out which peer is behind a local address of an exposed connection.
    ///
    /// The address is the one the local service saw as its peer: a connection
    /// that arrived through an exposed port is forwarded by connecting out
    /// from this node, so the local server can read the source address and ask
    /// here who it belongs to. The answer is only available while the connection
    /// is open.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::net::SocketAddr;
    /// # use latchet::Node;
    /// # async fn handle(node: &Node, source: SocketAddr) -> Result<(), latchet::Error> {
    /// let peer = node.whois(source)?;
    /// println!("{} ({})", peer.name, peer.key.short());
    /// # Ok(())
    /// # }
    /// ```
    pub fn whois(&self, peer_addr: SocketAddr) -> Result<PeerInfo, Error> {
        self.inner
            .whois(peer_addr)
            .map(PeerInfo::from_core)
            .map_err(Error::from_core)
    }

    /// Like [`Node::whois`], with the local address the service accepted the
    /// connection on as well. With both addresses the answer is for exactly
    /// this connection.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn handle(node: &Node, stream: &tokio::net::TcpStream) -> Result<(), Box<dyn std::error::Error>> {
    /// let peer = node.whois_on(stream.peer_addr()?, stream.local_addr()?)?;
    /// println!("{} ({})", peer.name, peer.key.short());
    /// # Ok(())
    /// # }
    /// ```
    pub fn whois_on(&self, peer_addr: SocketAddr, local: SocketAddr) -> Result<PeerInfo, Error> {
        self.inner
            .whois_on(peer_addr, local)
            .map(PeerInfo::from_core)
            .map_err(Error::from_core)
    }

    /// Publish a UDP port and accept datagrams on it.
    ///
    /// Like a TCP port, a UDP port that is not published cannot be reached, and
    /// the policy is checked by the receiving side. Dropping the listener
    /// unpublishes the port.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let listener = node.bind_udp(5353).await?;
    /// let datagram = listener.recv_from().await?;
    /// listener.send_to(datagram.peer.key, &datagram.data)?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn bind_udp(&self, port: u16) -> Result<UdpListener, Error> {
        self.inner
            .bind_udp(port)
            .await
            .map(UdpListener::from_core)
            .map_err(Error::from_core)
    }

    /// Open a UDP association to a published port on another node.
    ///
    /// The target may be a node name, a name with the network suffix, a NodeId or
    /// a custom name. Datagrams are unreliable: a payload that does not fit
    /// or that is lost on the way is not reported as an error.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// let socket = node.dial_udp("db", 5353).await?;
    /// socket.send(b"ping")?;
    /// let reply = socket.recv().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dial_udp(&self, target: impl Into<Target>, port: u16) -> Result<UdpSocket, Error> {
        self.dial_udp_target(target.into(), port).await
    }

    #[inline(never)]
    async fn dial_udp_target(&self, target: Target, port: u16) -> Result<UdpSocket, Error> {
        self.inner
            .dial_udp_target(&target.0, port)
            .await
            .map(UdpSocket::from_core)
            .map_err(Error::from_core)
    }

    /// Open a TCP connection to an external target through a router node.
    ///
    /// A route names the external targets a source may reach through a router
    /// node, and both the policy and the router's own role have to allow the
    /// request. The target may be an address or a host name; a name is resolved
    /// by the router exactly once and the connection uses the address it got, so
    /// a name cannot be re-bound between the check and the connection.
    ///
    /// The call fails locally, before any stream is opened, when this node's
    /// route list does not cover the target.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example() -> Result<(), latchet::Error> {
    /// let node = Node::builder().join_from_env().state_dir("./state").build().await?;
    /// // The connector node routes this to the customer's database.
    /// let db = node.dial_via("connector1", "10.20.0.5", 5432).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn dial_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        port: u16,
    ) -> Result<TcpStream, Error> {
        self.dial_via_target(router.into(), target, port).await
    }

    #[inline(never)]
    async fn dial_via_target(
        &self,
        router: Target,
        target: &str,
        port: u16,
    ) -> Result<TcpStream, Error> {
        self.inner
            .dial_tcp_via(router.0, target, port)
            .await
            .map(TcpStream::from_core)
            .map_err(Error::from_core)
    }

    /// Open a UDP association to an external target through a router node.
    ///
    /// The router applies the same route checks as for TCP and filters the
    /// addresses a host name resolves to. Datagrams are unreliable: a payload
    /// that does not fit is dropped without an error, as for any UDP association.
    pub async fn dial_udp_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        port: u16,
    ) -> Result<UdpSocket, Error> {
        self.dial_udp_via_target(router.into(), target, port).await
    }

    #[inline(never)]
    async fn dial_udp_via_target(
        &self,
        router: Target,
        target: &str,
        port: u16,
    ) -> Result<UdpSocket, Error> {
        self.inner
            .dial_udp_via(router.0, target, port)
            .await
            .map(UdpSocket::from_core)
            .map_err(Error::from_core)
    }

    /// Dial a routed IPv4 address using TCP.
    ///
    /// Returns `ambiguous_route` if the address matches multiple destinations.
    /// Use [Self::dial_via] to select a router explicitly.
    pub async fn dial_to(&self, target: std::net::Ipv4Addr, port: u16) -> Result<TcpStream, Error> {
        self.inner
            .dial_tcp_to(target, port)
            .await
            .map(TcpStream::from_core)
            .map_err(Error::from_core)
    }

    /// Dial a routed IPv4 address using UDP.
    ///
    /// Returns `ambiguous_route` if the address matches multiple destinations.
    /// Use [Self::dial_udp_via] to select a router explicitly.
    pub async fn dial_udp_to(
        &self,
        target: std::net::Ipv4Addr,
        port: u16,
    ) -> Result<UdpSocket, Error> {
        self.inner
            .dial_udp_to(target, port)
            .await
            .map(UdpSocket::from_core)
            .map_err(Error::from_core)
    }

    /// The routes this node may use, as the network map compiled them.
    ///
    /// A node that no route names sees an empty list: a route is visible only to
    /// the sources it admits and to the router it names.
    pub fn routes(&self) -> Vec<RouteInfo> {
        self.inner
            .routes()
            .into_iter()
            .map(RouteInfo::from_core)
            .collect()
    }

    /// True when this node serves routed requests.
    pub fn is_router(&self) -> bool {
        self.inner.is_router()
    }

    /// Switches the router role on or off while the node runs.
    ///
    /// The node answers or refuses routed requests from the next one on, the
    /// choice is saved in the state directory, and the control plane is told.
    /// It is this node's consent only: a route the administrator approved for
    /// this node still has to exist before anything is forwarded.
    pub fn set_router(&self, enabled: bool) -> Result<(), Error> {
        #[cfg(feature = "router")]
        {
            self.inner.set_router(enabled).map_err(Error::from_core)
        }
        #[cfg(not(feature = "router"))]
        {
            let _ = enabled;
            Err(Error::new(
                ErrorCode::Unsupported,
                "The router role is not enabled in this build.",
            ))
        }
    }

    /// Tells the node whether the application is in the foreground, in the
    /// background, or silently suspended. Call it from the host's lifecycle
    /// callbacks on a phone.
    ///
    /// A node that is never told keeps the desktop and server behaviour. In
    /// `Foreground` and `Background` the node stops probing peers it has no
    /// open stream or recent datagram with, and refreshes its relay session
    /// only as often as the NAT needs: it measures how long the NAT keeps an
    /// idle mapping and sends a keepalive at half that time, between 15 and
    /// 120 seconds (25 seconds until measured), and never less often than half
    /// the time the relay keeps an idle session (120 seconds on current
    /// relays). In `Background` it also closes connections that carry nothing.
    /// In `Silent` it notifies the control plane to mark this node paused
    /// (keeping its identity and membership), closes its control, relay and
    /// peer connections cleanly, and stops all timers so no packets are sent
    /// until `Foreground` or `Background` is set again. Leaving `Silent`
    /// reconnects at once without backoff.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::{Node, PowerMode};
    /// # fn example(node: Node) {
    /// node.set_power_mode(PowerMode::Background);
    /// // ...the application is silently suspended by the OS...
    /// node.set_power_mode(PowerMode::Silent);
    /// // ...the application returns to the foreground...
    /// node.set_power_mode(PowerMode::Foreground);
    /// # }
    /// ```
    pub fn set_power_mode(&self, mode: PowerMode) {
        self.inner.set_power_mode(mode.to_core());
    }

    /// Tell the node that the host's network changed, for example from a mobile
    /// operating system's connectivity callback.
    ///
    /// The node connects to its relays again and probes its peers at once.
    /// Desktop and server hosts do not need this: the node watches the system
    /// itself.
    pub fn network_changed(&self) {
        self.inner.network_changed();
    }

    /// Round trip a small message to another node.
    ///
    /// This opens the session to the peer if there is none, so it checks the
    /// path, the peer identity and that the peer answers in one call. It is the
    /// cheap liveness check behind a command like `latchet ping db`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::Node;
    /// # async fn example(node: Node) -> Result<(), latchet::Error> {
    /// node.ping("db").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn ping(&self, target: impl Into<Target>) -> Result<(), Error> {
        self.ping_target(target.into()).await
    }

    #[inline(never)]
    async fn ping_target(&self, target: Target) -> Result<(), Error> {
        let peer = self.resolve_target(&target)?;
        self.inner.ping(peer).await.map_err(Error::from_core)
    }

    /// Mint a narrower, shorter lived join key for a child node.
    ///
    /// This is how an orchestrator gives each sandbox or sub-agent its own,
    /// limited identity without asking an administrator for one token per child.
    /// It works only when an administrator created this node's join key with a
    /// delegation scope: a set of allowed tags, a longest lifetime and a limit on
    /// live children. The server rejects a request outside that scope, and a
    /// child node can never delegate further.
    ///
    /// The returned token is a credential: hand it to the child through an
    /// environment variable or a secret store, never through a log or a commit.
    /// The child node, and the token, disappear when the parent is removed or
    /// expires.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # use latchet::Node;
    /// # async fn example(node: &Node) -> Result<(), latchet::Error> {
    /// // The orchestrator's key allows the agent and sandbox tags for ten minutes.
    /// let key = node
    ///     .mint_child_key(&["agent"], Duration::from_secs(600), 1)
    ///     .await?;
    /// if let Some(key_id) = key.key_id.as_deref() {
    ///     // If the child fails to boot, revoke the unused key to reclaim the slot.
    ///     node.revoke_child_key(key_id).await?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn mint_child_key(
        &self,
        tags: &[&str],
        ttl: Duration,
        max_uses: u32,
    ) -> Result<ChildKey, Error> {
        self.inner
            .mint_child_key(tags, ttl, max_uses)
            .await
            .map(ChildKey::from_core)
            .map_err(Error::from_core)
    }

    /// Mints a narrower, shorter lived join key for a child node and returns
    /// only the token string.
    ///
    /// Prefer [`Node::mint_child_key`] when you need `key_id` for revocation or
    /// `expires_at` for lifecycle tracking.
    pub async fn mint_join_token(
        &self,
        tags: &[&str],
        ttl: Duration,
        max_uses: u32,
    ) -> Result<String, Error> {
        self.mint_child_key(tags, ttl, max_uses)
            .await
            .map(|key| key.token)
    }

    /// Revokes an unused child join key previously minted by this node.
    ///
    /// Revoking a key blocks further joins with that key and immediately frees
    /// its unused delegation slot under `max_children`. Child nodes that
    /// already joined remain connected. Repeating the call for an already
    /// revoked key succeeds idempotently.
    pub async fn revoke_child_key(&self, key_id: &str) -> Result<(), Error> {
        self.inner
            .revoke_child_key(key_id)
            .await
            .map_err(Error::from_core)
    }

    /// The peers this node can see, in network map order.
    ///
    /// A peer appears only when the policy relates the two nodes in at least one
    /// direction, so the list is also a description of what this node may reach.
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.inner
            .peers()
            .into_iter()
            .map(PeerInfo::from_core)
            .collect()
    }

    /// A snapshot of the node, including the path and round trip time to each
    /// peer when one is established.
    pub fn status(&self) -> Status {
        Status::from_core(self.inner.status())
    }

    /// A snapshot of UDP drops since the node started.
    pub fn stats(&self) -> NodeStats {
        NodeStats::from_core(self.inner.stats())
    }

    /// The runtime node behind this handle.
    ///
    /// Not a supported interface: it exists for the parts of this project that
    /// are built on the runtime directly (packet mode, the lab tools), and it
    /// changes without notice.
    #[doc(hidden)]
    pub fn runtime_unstable(&self) -> &latchet_core::node::Node {
        &self.inner
    }

    /// Subscribe to the node's event stream.
    ///
    /// The stream carries the network map version, the control connection state,
    /// path changes and connection events: which peer reached which port and
    /// whether the access check allowed it, refused it or found nothing to
    /// deliver to. The same connection events are reported to the control plane
    /// in batches, where an administrator can turn them into a policy proposal.
    ///
    /// The stream is bounded: a receiver that falls behind loses the oldest
    /// events instead of making the node grow without bound, and is told so
    /// with [`NodeEvent::Lagged`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use latchet::{Node, NodeEvent};
    /// # async fn example(node: Node) {
    /// let mut events = node.events();
    /// while let Some(event) = events.recv().await {
    ///     match event {
    ///         NodeEvent::Connection(connection) => println!(
    ///             "{} reached port {}: {:?}",
    ///             connection.peer.short(),
    ///             connection.port,
    ///             connection.result
    ///         ),
    ///         other => println!("{other:?}"),
    ///     }
    /// }
    /// # }
    /// ```
    pub fn events(&self) -> EventStream {
        EventStream {
            inner: self.inner.events(),
        }
    }

    /// Disconnect and stop the node.
    ///
    /// The node stops accepting new connections and streams, waits up to the
    /// shutdown timeout (two seconds by default) for the peers to acknowledge
    /// the data already written to them, then closes the connections.
    /// Memory-only nodes also log out. A node that never carried data returns
    /// immediately. Writing a reply and shutting down at once therefore does
    /// not lose the reply; to know a single stream's data arrived, await
    /// [TcpStream::wait_closed] after closing its write side.
    ///
    /// The node runs the shutdown itself. Dropping this future, or wrapping it
    /// in a timeout, only stops the wait: the shutdown carries on, and calling
    /// `shutdown` again waits for that same shutdown to finish.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.inner.shutdown().await.map_err(Error::from_core)
    }

    /// Log out of the control plane and stop the node.
    pub async fn logout(&self) -> Result<(), Error> {
        self.inner.logout().await.map_err(Error::from_core)
    }

    /// True while a shutdown is running and has not finished.
    pub fn is_closing(&self) -> bool {
        self.inner.is_closing()
    }

    /// True once the node has finished shutting down.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    #[inline(never)]
    fn resolve_target(&self, target: &Target) -> Result<latchet_proto::identity::NodeId, Error> {
        self.inner.resolve(&target.0).map_err(Error::from_core)
    }
}

/// A bounded stream of [`NodeEvent`]s.
///
/// A receiver that falls behind loses the oldest events and receives
/// [`NodeEvent::Lagged`] in their place.
#[derive(Debug)]
pub struct EventStream {
    inner: latchet_core::node::EventStream,
}

impl EventStream {
    /// Waits for the next event. Returns `None` once the node is gone.
    pub async fn recv(&mut self) -> Option<NodeEvent> {
        loop {
            match self.inner.recv_or_lag().await? {
                Ok(event) => {
                    if let Some(event) = NodeEvent::from_core(event) {
                        return Some(event);
                    }
                }
                Err(missed) => return Some(lagged(missed)),
            }
        }
    }
}

fn lagged(missed: u64) -> NodeEvent {
    NodeEvent::Lagged { missed }
}

/// The environment variable that enables the dedicated data plane thread.
const ENV_DATA_PLANE_THREAD: &str = "LATCHET_DATA_PLANE_THREAD";

/// True when the environment asks for the dedicated data plane thread.
fn data_plane_thread_from_env() -> bool {
    std::env::var(ENV_DATA_PLANE_THREAD).ok().as_deref() == Some("1")
}

type GatewayStarter =
    fn(&latchet_core::node::Node) -> Result<(), latchet_proto::errors::ErrorObject>;

/// Builds a [`Node`].
///
/// A node needs a join key the first time it runs and a place to keep its key;
/// once it has a state directory neither the token nor the name is needed again.
#[derive(Default)]
pub struct Builder {
    token: Option<String>,
    join_from_env: bool,
    state_dir: Option<PathBuf>,
    ephemeral: bool,
    name: Option<String>,
    gateway: bool,
    gateway_starter: Option<GatewayStarter>,
    router: bool,
    #[cfg(feature = "router")]
    router_enabler: Option<fn(&latchet_core::session::SessionLayer)>,
    shutdown_timeout: Option<Duration>,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder")
            .field("join_from_env", &self.join_from_env)
            .field("state_dir", &self.state_dir)
            .field("ephemeral", &self.ephemeral)
            .field("name", &self.name)
            .field("gateway", &self.gateway)
            .field("router", &self.router)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish_non_exhaustive()
    }
}

impl Builder {
    /// Uses this join key.
    ///
    /// Either form works: the full token or a short join key, whose connection
    /// details the node downloads from the key's discovery domain at start.
    /// The token is a credential: keep it in an environment variable or a secret
    /// store, never in source code. It is only needed the first time a key joins
    /// the network.
    pub fn join_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Reads the join key from the environment variable the protocol defines.
    pub fn join_from_env(mut self) -> Self {
        self.join_from_env = true;
        self
    }

    /// Keeps the node key and the assigned identity in this directory.
    ///
    /// The directory holds one secret, the node key, which is created with
    /// permissions that only the current user can read.
    pub fn state_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(path.into());
        #[cfg(feature = "router")]
        {
            self.router_enabler = Some(latchet_core::node::enable_router_on_session);
        }
        self
    }

    /// Keeps the node key in memory and writes nothing to disk.
    ///
    /// A node has to be told where its key lives: either this or
    /// [`Builder::state_dir`]. Building without either is an error, so a
    /// long lived service cannot lose its identity on every restart by
    /// accident.
    ///
    /// An ephemeral node has a new identity on every run, so use it for short
    /// lived processes: a sandbox, a test, a CI job. This only says where the
    /// state lives: a node whose membership itself is temporary has to join with
    /// an ephemeral join key, because the network decides ephemerality from the
    /// key when the node registers, and removes such a node shortly after its
    /// control connection goes away.
    pub fn ephemeral(mut self) -> Self {
        self.ephemeral = true;
        self
    }

    /// Asks the network for this node name at the first registration.
    ///
    /// The name is fixed once the node registered; a later run keeps the assigned
    /// name even if a different one is requested.
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    /// Serves the public ingress entries the network map assigns to this node.
    ///
    /// A node receives public ingress only when it joined with a join key that
    /// carries the `gateway` tag; every other node ignores this option because
    /// its map lists no entry. The listeners are opened and closed from the map
    /// alone, so this option grants no new reachability by itself.
    pub fn gateway(mut self, gateway: bool) -> Self {
        self.gateway = gateway;
        self.gateway_starter = gateway.then_some(latchet_core::node::Node::start_gateway);
        self
    }

    /// Serves routed requests to external targets.
    ///
    /// This is the node's own consent, saved in the state directory like
    /// [Node::set_router]: an approved route through this node is still needed.
    /// With a state directory, `router(true)` stays on across restarts even if
    /// a later start omits it or passes `router(false)`; call
    /// `node.set_router(false)` to turn it off. Without consent every routed
    /// request is answered with status 2, so a node the policy routes through
    /// grants nothing by itself.
    pub fn router(mut self, router: bool) -> Self {
        self.router = router;
        #[cfg(feature = "router")]
        if router {
            self.router_enabler = Some(latchet_core::node::enable_router_on_session);
        }
        self
    }

    /// Bounds how long [Node::shutdown] waits for in-flight data, default 2 s.
    ///
    /// The shutdown stops accepting new connections and streams, waits for the
    /// peers to acknowledge the data already written to them, and only then
    /// closes the connections. Without that wait a reply that was written just
    /// before the shutdown can be lost. A node that never carried data does not
    /// pay the deadline.
    pub fn shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = Some(timeout);
        self
    }

    /// Starts the node and waits until it is registered and has a network map.
    pub async fn build(self) -> Result<Node, Error> {
        #[cfg(not(feature = "router"))]
        if self.router {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "The router role is not enabled in this build.",
            ));
        }
        let location = self.location()?;
        let token = self.token()?;
        let name = match self.name.as_deref() {
            Some(text) => Some(NodeName::parse(text).map_err(|_| invalid_name(text))?),
            None => None,
        };
        let (token, short_key) = match token {
            Some(JoinCredential::Token(token)) => (Some(*token), None),
            Some(JoinCredential::Short(key)) => (None, Some(key)),
            None => (None, None),
        };
        let config = NodeConfig {
            token,
            short_key,
            name,
            gateway: self.gateway,
            gateway_starter: self.gateway_starter,
            router: self.router,
            #[cfg(feature = "router")]
            router_enabler: self.router_enabler,
            shutdown_timeout: self
                .shutdown_timeout
                .unwrap_or(latchet_core::node::DEFAULT_SHUTDOWN_TIMEOUT),
            data_plane_thread: data_plane_thread_from_env(),
            ..NodeConfig::new(location)
        };
        let inner = latchet_core::node::Node::start(config)
            .await
            .map_err(Error::from_core)?;
        Ok(Node { inner })
    }

    fn location(&self) -> Result<StateLocation, Error> {
        match (self.ephemeral, &self.state_dir) {
            (true, Some(_)) => Err(Error::new(
                ErrorCode::InvalidArgument,
                "A node is either ephemeral or keeps a state directory, not both.",
            )
            .with_hint("Remove state_dir(...) or ephemeral().")),
            (true, None) => Ok(StateLocation::memory()),
            (false, Some(path)) => Ok(StateLocation::directory(path.clone())),
            (false, None) => Err(missing_state_location()),
        }
    }

    fn token(&self) -> Result<Option<JoinCredential>, Error> {
        let text = match (&self.token, self.join_from_env) {
            (Some(text), _) => Some(text.clone()),
            (None, true) => std::env::var(JOIN_TOKEN_ENV).ok(),
            (None, false) => None,
        };
        match text {
            Some(text) if !text.trim().is_empty() => JoinCredential::parse(&text)
                .map(Some)
                .map_err(|_| invalid_token()),
            _ => Ok(None),
        }
    }
}

/// The error every SDK reports when a node is started without saying where its
/// key lives.
fn missing_state_location() -> Error {
    Error::new(
        ErrorCode::InvalidArgument,
        "The node has no state directory and was not made ephemeral.",
    )
    .with_hint("Pass a state directory, or choose ephemeral explicitly.")
}

fn invalid_token() -> Error {
    Error::new(
        ErrorCode::InvalidJoinToken,
        "The join key could not be read.",
    )
}

fn invalid_name(text: &str) -> Error {
    Error::new(
        ErrorCode::InvalidName,
        format!("{text} is not a valid node name."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_debug_omits_join_token() {
        let builder = Node::builder().join_token("example-credential");
        assert!(!format!("{builder:?}").contains("example-credential"));
    }

    /// The node handle is passed between tasks and stored in shared state, so it
    /// has to be cheap to clone and safe to share.
    #[test]
    fn the_node_handle_is_send_sync_and_clone() {
        fn assert_traits<T: Send + Sync + Clone + 'static>() {}
        assert_traits::<Node>();
    }

    /// A node that was given neither a state directory nor the ephemeral
    /// choice used to start with a key in memory, so a service that forgot the
    /// directory got a new identity on every restart without being told.
    #[test]
    fn a_node_without_a_state_location_is_refused() {
        let error = Builder::default()
            .location()
            .expect_err("a missing state location must be an error");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert_eq!(
            error.hint,
            "Pass a state directory, or choose ephemeral explicitly."
        );
    }

    /// A receiver that fell behind is told how many events it lost.
    #[test]
    fn a_lagging_receiver_gets_the_lagged_event() {
        match lagged(3) {
            NodeEvent::Lagged { missed } => assert_eq!(missed, 3),
            other => panic!("unexpected event {other:?}"),
        }
    }

    #[test]
    fn ephemeral_mode_writes_nothing_to_disk() {
        let location = Builder::default().ephemeral().location().expect("location");
        assert!(location.is_memory());
    }

    /// The dedicated packet thread is an operator setting read from the
    /// environment; the builder has no call for it.
    #[test]
    fn the_environment_enables_the_data_plane_thread() {
        let guard = data_plane_env_lock();
        let _env = guard.lock().expect("env lock");

        let saved = std::env::var(ENV_DATA_PLANE_THREAD).ok();
        std::env::set_var(ENV_DATA_PLANE_THREAD, "1");
        let enabled = data_plane_thread_from_env();
        std::env::remove_var(ENV_DATA_PLANE_THREAD);
        let unset = data_plane_thread_from_env();
        if let Some(value) = saved {
            std::env::set_var(ENV_DATA_PLANE_THREAD, value);
        }

        assert!(enabled, "LATCHET_DATA_PLANE_THREAD=1 must enable the plane");
        assert!(!unset, "any other value must leave the plane off");
    }

    /// Environment variables are process global, so the test that touches one
    /// takes this lock against the other tests in this binary.
    fn data_plane_env_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::LazyLock<std::sync::Mutex<()>> =
            std::sync::LazyLock::new(std::sync::Mutex::default);
        &LOCK
    }

    #[test]
    fn an_explicit_state_directory_is_used_as_given() {
        let location = Builder::default()
            .state_dir("/tmp/latchet-sdk-test")
            .location()
            .expect("location");
        assert_eq!(
            location.path(),
            Some(std::path::Path::new("/tmp/latchet-sdk-test"))
        );
    }

    #[test]
    fn a_bad_token_is_reported_as_an_invalid_join_token() {
        let error = Builder::default()
            .join_token("not-a-token")
            .token()
            .expect_err("a bad token must be rejected");
        assert_eq!(error.code, ErrorCode::InvalidJoinToken);
    }

    #[test]
    fn a_bad_name_is_reported_as_an_invalid_name() {
        let error = invalid_name("Not A Name");
        assert_eq!(error.code, ErrorCode::InvalidName);
    }

    #[test]
    fn version_and_commit_queries_return_non_empty_build_metadata() {
        assert_eq!(crate::version(), env!("CARGO_PKG_VERSION"));
        assert!(!crate::commit().is_empty());
    }

    #[cfg(not(feature = "router"))]
    #[tokio::test]
    async fn builder_router_without_router_feature_returns_unsupported_without_writing_state() {
        let dir =
            std::env::temp_dir().join(format!("latchet-no-router-builder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let error = Builder::default()
            .state_dir(&dir)
            .router(true)
            .build()
            .await
            .expect_err("router(true) must be refused when the router feature is disabled");
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(
            !dir.exists(),
            "state_dir must not be created when router(true) is unsupported"
        );
    }
}
