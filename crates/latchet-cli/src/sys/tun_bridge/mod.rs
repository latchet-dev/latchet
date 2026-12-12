//! The optional TUN bridge, attached to a running node.
//!
//! The packet stack and the device layer are platform code; this module is the
//! small surface the daemon uses, so the rest of the crate neither creates a
//! device nor knows how TUN mode differs between platforms.
//!
//! Two termination modes share this surface: the userspace packet stack and the
//! system-stack rewrite, where the local kernel terminates TCP. Both are started
//! through [start]; the daemon only ever holds the returned [Bridge]. A platform
//! without the system-stack mode runs the userspace stack for both.

pub mod exit;
mod system;
mod userspace;

pub use system::SystemBridge;
pub use userspace::Bridge as UserspaceBridge;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::daemon::view::TunView;
use crate::tun_guard::{BlockMove, TunGuard};
use crate::tun_names::LocalNames;
use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_tun::{Blocked, LocalBlock, Responder};

/// A running TUN bridge of either termination mode.
pub enum Bridge {
    /// The userspace packet stack terminates every connection.
    Userspace(Box<UserspaceBridge>),
    /// The local kernel terminates TCP; this process only rewrites addresses.
    System(Box<SystemBridge>),
}

impl Bridge {
    /// What the status output shows about the bridge.
    pub fn view(&self) -> &TunView {
        match self {
            Bridge::Userspace(bridge) => bridge.view(),
            Bridge::System(bridge) => bridge.view(),
        }
    }

    /// The conflict checks status and doctor read.
    pub fn checks(&self) -> crate::tun_guard::SharedChecks {
        match self {
            Bridge::Userspace(bridge) => bridge.checks(),
            Bridge::System(bridge) => bridge.checks(),
        }
    }

    fn attachment(&self) -> &Attachment {
        match self {
            Bridge::Userspace(bridge) => bridge.attachment(),
            Bridge::System(bridge) => bridge.attachment(),
        }
    }

    /// The local address block the bridge runs on.
    pub fn block(&self) -> LocalBlock {
        self.attachment().guard.block()
    }

    /// The block this start gave up for the one it runs on, if it had to.
    pub fn moved(&self) -> Option<BlockMove> {
        self.attachment().guard.moved().cloned()
    }

    /// Becomes `Some(reason)` when something on the host took the block.
    pub fn lost(&self) -> watch::Receiver<Option<String>> {
        self.attachment().guard.lost()
    }

    /// The peer names and their local addresses.
    pub fn names(&self) -> Arc<LocalNames> {
        Arc::clone(&self.attachment().names)
    }

    /// Stops the bridge and waits for its cleanup.
    pub async fn shutdown(self) {
        match self {
            Bridge::Userspace(bridge) => bridge.shutdown().await,
            Bridge::System(bridge) => bridge.shutdown().await,
        }
    }
}

/// What a running bridge of either mode shares with its owner.
pub struct Attachment {
    guard: Arc<TunGuard>,
    names: Arc<LocalNames>,
}

impl Attachment {
    fn new(guard: &Arc<TunGuard>, names: &Arc<LocalNames>) -> Self {
        Self {
            guard: Arc::clone(guard),
            names: Arc::clone(names),
        }
    }
}

/// The socket mark the daemon uses with --exit-node when no --bypass-mark is
/// given; it also numbers the routing table of the exit node.
pub const EXIT_MARK: u32 = 0x4c54;

/// True when this build can send all traffic through an exit node: Linux with
/// socket marks and policy routing, macOS with two half routes and host routes
/// for the daemon's own transport.
pub fn exit_available() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// True when the exit node keeps the daemon's traffic out of the tunnel with a
/// socket mark (Linux); macOS has no marks and uses host routes instead.
pub fn exit_uses_mark() -> bool {
    cfg!(target_os = "linux")
}

/// How the answerer is wanted.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsSettings {
    /// Answer DNS and connect the answerer to the system resolver.
    pub enabled: bool,
    /// Connect it by rewriting the resolver file instead of per domain.
    pub resolv_conf: bool,
    /// One more local address to serve, for containers on this host.
    pub listen: Option<std::net::SocketAddrV4>,
    /// The address of the local proxy, which serves the same answerer so a
    /// proxy application gets the mapped address of a private name.
    pub local_proxy: Option<std::net::SocketAddrV4>,
}

/// Why a TUN bridge did not start.
#[derive(Debug)]
pub enum StartError {
    /// Every candidate local address block is in use on this host; each
    /// candidate comes with the reason.
    NoFreeBlock(Vec<Blocked>),
    /// Anything else: no permission, no device, a route or resolver failure.
    Failed(ErrorObject),
}

/// Why TUN mode is off although it was asked for, for the `access` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Every candidate block is in use on this host.
    NoFreeBlock,
    /// The process may not create the device.
    NoPermission,
    /// The device or what it needs could not be set up.
    DeviceFailed,
}

impl Fallback {
    /// The stable code in `access.reason_code`.
    pub fn code(self) -> &'static str {
        match self {
            Fallback::NoFreeBlock => "no_free_block",
            Fallback::NoPermission => "no_permission",
            Fallback::DeviceFailed => "device_failed",
        }
    }
}

impl StartError {
    /// Which of the fallback reasons this failure is.
    pub fn fallback(&self) -> Fallback {
        match self {
            StartError::NoFreeBlock(_) => Fallback::NoFreeBlock,
            StartError::Failed(error) if error.code == ErrorCode::PermissionDenied => {
                Fallback::NoPermission
            }
            StartError::Failed(_) => Fallback::DeviceFailed,
        }
    }
}

impl From<ErrorObject> for StartError {
    fn from(error: ErrorObject) -> Self {
        StartError::Failed(error)
    }
}

impl From<StartError> for ErrorObject {
    fn from(error: StartError) -> Self {
        match error {
            StartError::NoFreeBlock(blocked) => crate::tun_check::no_free_block(&blocked),
            StartError::Failed(error) => error,
        }
    }
}

/// True when this platform offers the system-stack mode; elsewhere TUN mode
/// always runs the userspace stack.
pub fn system_stack_available() -> bool {
    crate::sys::tun::SYSTEM_STACK
}

/// Starts the bridge with the requested termination mode.
///
/// `system_stack` selects the rewrite mode and needs the platform's own TCP
/// stack to terminate the connections; without it the userspace stack runs.
/// The answerer always runs on the block's DNS address; `dns` connects it to
/// the system resolver and serves it on the extra addresses. `exit_mark` is
/// the socket mark of the daemon when the traffic no other route claims should
/// go through an exit node. `state_dir` keeps the chosen block and the address
/// seed across restarts; without one both are chosen anew on every start.
/// `given_up` are the blocks this daemon already gave up while it ran; they are
/// not chosen again.
///
/// Every address TUN mode hands out comes from the local block, so the bridge
/// needs nothing from the node but its names.
pub async fn start(
    node: Node,
    settings: &TunSettings,
    given_up: &[Blocked],
) -> Result<Bridge, StartError> {
    let settings = settings.clone();
    if settings.system_stack && system_stack_available() {
        system::start_system(node, settings, given_up)
            .await
            .map(|bridge| Bridge::System(Box::new(bridge)))
    } else {
        userspace::start(node, settings, given_up)
            .await
            .map(|bridge| Bridge::Userspace(Box::new(bridge)))
    }
}

/// How TUN mode was asked for; the same settings start it again on another
/// block.
#[derive(Debug, Clone)]
pub struct TunSettings {
    /// The answerer and its connection to the system resolver.
    pub dns: DnsSettings,
    /// The rewrite mode instead of the userspace stack, where available.
    pub system_stack: bool,
    /// Control plane host name or address.
    pub control_host: Option<String>,
    /// The daemon's socket mark with an exit node.
    pub exit_mark: Option<u32>,
    /// Where the block and the address seed are kept.
    pub state_dir: Option<PathBuf>,
}

/// Queries one source may send per second to an extra DNS address that other
/// hosts can reach.
const SOURCE_QUERIES_PER_SECOND: u32 = 200;
/// Sources the limiter remembers at once.
const LIMITED_SOURCES: usize = 1024;

/// Counts the queries of each source over one-second windows.
///
/// The answerer's name mapping table is small, so one host asking for endless
/// random names under a wildcard route would push the names of everyone else
/// out of it; the limit keeps a single source from doing that.
#[derive(Default)]
struct SourceLimit {
    windows: std::collections::HashMap<std::net::IpAddr, (u64, u32)>,
}

impl SourceLimit {
    fn allow(&mut self, source: std::net::IpAddr, now_ms: u64) -> bool {
        if self.windows.len() >= LIMITED_SOURCES && !self.windows.contains_key(&source) {
            self.windows
                .retain(|_, (start, _)| now_ms.saturating_sub(*start) < 1000);
            if self.windows.len() >= LIMITED_SOURCES {
                return false;
            }
        }
        let window = self.windows.entry(source).or_insert((now_ms, 0));
        if now_ms.saturating_sub(window.0) >= 1000 {
            *window = (now_ms, 0);
        }
        window.1 += 1;
        window.1 <= SOURCE_QUERIES_PER_SECOND
    }
}

/// Answers the datagrams that arrive on an extra DNS address.
///
/// The input is bounded by the answerer itself: a message larger than the
/// classic DNS limit is dropped, and the answer is never larger than that limit.
/// `limited` is set for an address other hosts can reach.
async fn serve_dns(socket: tokio::net::UdpSocket, responder: Arc<Mutex<Responder>>, limited: bool) {
    let mut buffer = vec![0u8; latchet_tun::dns::MAX_MESSAGE + 1];
    let mut limit = SourceLimit::default();
    loop {
        let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
            return;
        };
        let now = latchet_tun::now_ms();
        if limited && !limit.allow(source.ip(), now) {
            continue;
        }
        let reply = latchet_tun::lock_responder(&responder).answer(&buffer[..length], now);
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, source).await;
        }
    }
}

/// Serves the answerer on the extra addresses: one for the containers of this
/// host, which cannot see the host's resolver connection, and the local
/// proxy's, so a proxy application gets the address of a private name.
async fn serve_dns_on(
    settings: &DnsSettings,
    responder: &Arc<Mutex<Responder>>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, ErrorObject> {
    // The proxy's address belongs to this host alone, whatever the
    // preferences file says.
    if let Some(listen) = settings.local_proxy {
        if !listen.ip().is_loopback() {
            return Err(ErrorObject::new(
                latchet_proto::errors::ErrorCode::InvalidArgument,
                format!("The local proxy address {listen} is not a loopback address."),
            )
            .with_hint("Set the local proxy to 127.0.0.1 or another loopback address."));
        }
    }
    let mut listeners: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut addresses: Vec<std::net::SocketAddrV4> = Vec::with_capacity(2);
    // The container address and the proxy's may be the same; one socket
    // serves both.
    for listen in [settings.listen, settings.local_proxy]
        .into_iter()
        .flatten()
    {
        if !addresses.contains(&listen) {
            addresses.push(listen);
        }
    }
    for listen in addresses {
        match tokio::net::UdpSocket::bind(std::net::SocketAddr::V4(listen)).await {
            Ok(socket) => {
                tracing::info!(%listen, "the DNS answerer is also served on this address");
                listeners.push(tokio::spawn(serve_dns(
                    socket,
                    Arc::clone(responder),
                    !listen.ip().is_loopback(),
                )));
            }
            Err(error) => {
                for listener in listeners {
                    listener.abort();
                    let _ = listener.await;
                }
                return Err(ErrorObject::new(
                    latchet_proto::errors::ErrorCode::IoError,
                    format!("The DNS answerer cannot listen on {listen}: {error}."),
                )
                .with_hint(
                    "Use an address of this host, and check that nothing else listens on the port.",
                ));
            }
        }
    }
    Ok(listeners)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_source_cannot_use_more_than_its_share() {
        let mut limit = SourceLimit::default();
        let noisy = std::net::IpAddr::from([172, 17, 0, 9]);
        let quiet = std::net::IpAddr::from([172, 17, 0, 10]);
        let allowed = (0..1000).filter(|_| limit.allow(noisy, 5_000)).count();
        assert_eq!(allowed, SOURCE_QUERIES_PER_SECOND as usize);
        assert!(limit.allow(quiet, 5_000), "other sources are not affected");
        assert!(limit.allow(noisy, 6_000), "the next second starts afresh");
    }

    #[test]
    fn the_limiter_remembers_a_bounded_number_of_sources() {
        let mut limit = SourceLimit::default();
        for number in 0..(LIMITED_SOURCES as u32 + 50) {
            limit.allow(std::net::IpAddr::from(number.to_be_bytes()), 1_000);
        }
        assert!(limit.windows.len() <= LIMITED_SOURCES);
    }

    /// The container address and the proxy's can be the same; serving both
    /// must not try to bind the address twice.
    #[tokio::test]
    async fn the_same_address_for_containers_and_the_proxy_is_served_once() {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("free port");
        let std::net::SocketAddr::V4(listen) = probe.local_addr().expect("address") else {
            panic!("an IPv4 address");
        };
        drop(probe);
        let block = LocalBlock::candidates()[0];
        let responder = Arc::new(Mutex::new(Responder::for_block(block, 16, 60_000)));
        let settings = DnsSettings {
            enabled: true,
            resolv_conf: false,
            listen: Some(listen),
            local_proxy: Some(listen),
        };
        let listeners = serve_dns_on(&settings, &responder).await.expect("served");
        assert_eq!(listeners.len(), 1);
        for listener in listeners {
            listener.abort();
        }
    }
}
