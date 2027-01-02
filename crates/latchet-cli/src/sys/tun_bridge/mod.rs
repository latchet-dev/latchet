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
mod forward;
mod system;
mod userspace;

pub use system::SystemBridge;
pub use userspace::Bridge as UserspaceBridge;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, watch};

use crate::daemon::view::TunView;
use crate::tun_guard::{BlockMove, TunGuard};
use crate::tun_names::LocalNames;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_tun::networks::Networks;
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

    /// Becomes `true` when the bridge stopped by itself, for instance because
    /// the device was removed, and has cleaned up.
    pub fn ended(&self) -> watch::Receiver<bool> {
        match self {
            Bridge::Userspace(bridge) => bridge.ended(),
            Bridge::System(bridge) => bridge.ended(),
        }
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

/// Follows who looks up public names while the bridge runs, and gives up the
/// block when the exit node answers with addresses from the range it is in.
fn follow_names(
    exit: &exit::ExitSwitch,
    networks: &Arc<Networks>,
    guard: &Arc<TunGuard>,
) -> tokio::task::JoinHandle<()> {
    let names = Arc::clone(exit.names());
    let mut clash = names.proxy_range();
    let follow = names.follow(Arc::clone(networks), exit.pinned_watch());
    let guard = Arc::clone(guard);
    tokio::spawn(async move {
        tokio::pin!(follow);
        loop {
            tokio::select! {
                () = &mut follow => return,
                Ok(()) = clash.changed() => guard.give_up_block(String::from(
                    "the DNS server of the exit node answers public names with fake-ip addresses in 198.18.0.0/15",
                )),
            }
        }
    })
}

/// The socket mark the daemon uses with an exit node when no --bypass-mark is
/// given; it also numbers the routing table of the exit node.
pub const EXIT_MARK: u32 = 0x4c54;

/// True when this build can send all traffic through an exit node: Linux with
/// socket marks and policy routing, macOS and Windows with two half routes and
/// daemon sockets bound to the physical interface.
pub fn exit_available() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))
}

/// True when exit routing on this platform also covers IPv6: Linux with IPv6
/// policy routing, and macOS and Windows with IPv6 half-space routes.
pub fn exit_covers_ipv6() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))
}

/// True when the exit node keeps the daemon's traffic out of the tunnel with a
/// socket mark (Linux); macOS and Windows have no marks and bind the daemon's
/// own sockets to the physical interface instead.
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

/// Why one start on one block did not run.
enum StartFailure {
    /// The block turned out to be taken only when its route went in; the
    /// next free block may work.
    BlockTaken(Blocked),
    /// Anything else, which another block would not change.
    Failed(StartError),
}

impl From<StartError> for StartFailure {
    fn from(error: StartError) -> Self {
        StartFailure::Failed(error)
    }
}

impl From<ErrorObject> for StartFailure {
    fn from(error: ErrorObject) -> Self {
        StartFailure::Failed(StartError::Failed(error))
    }
}

/// Starts on the first block that works: a block whose route turns out to be
/// taken is given up for this start, and the next free one is tried. Ends,
/// at the latest, when every candidate is given up and the choice fails.
async fn first_block_that_starts<T, F, Started>(
    given_up: &[Blocked],
    mut attempt: F,
) -> Result<T, StartError>
where
    F: FnMut(Vec<Blocked>) -> Started,
    Started: std::future::Future<Output = Result<T, StartFailure>>,
{
    let mut given_up = given_up.to_vec();
    loop {
        match attempt(given_up.clone()).await {
            Ok(started) => return Ok(started),
            Err(StartFailure::Failed(error)) => return Err(error),
            Err(StartFailure::BlockTaken(blocked)) => {
                tracing::warn!(block = %blocked.block, reason = %blocked.reason, "a local address block is in use on this host");
                if given_up.iter().any(|gone| gone.block == blocked.block) {
                    // The choice never returns a block given up; this only
                    // guards the loop.
                    return Err(StartError::NoFreeBlock(given_up));
                }
                given_up.push(blocked);
            }
        }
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
/// the system resolver and serves it on the extra addresses. `exit`
/// says whether the traffic no other route claims should go through an exit
/// node. `state_dir` keeps the chosen block and the address seed across
/// restarts; without one both are chosen anew on every start.
/// `given_up` are the blocks this daemon already gave up while it ran; they are
/// not chosen again.
///
/// Every address TUN mode hands out comes from the local block, so the bridge
/// needs nothing from the node but its names.
pub async fn start(
    networks: Arc<Networks>,
    settings: &TunSettings,
    given_up: &[Blocked],
) -> Result<Bridge, StartError> {
    first_block_that_starts(given_up, |given_up| {
        let networks = Arc::clone(&networks);
        let settings = settings.clone();
        async move {
            if settings.system_stack && system_stack_available() {
                system::start_system(networks, settings, &given_up)
                    .await
                    .map(|bridge| Bridge::System(Box::new(bridge)))
            } else {
                userspace::start(networks, settings, &given_up)
                    .await
                    .map(|bridge| Bridge::Userspace(Box::new(bridge)))
            }
        }
    })
    .await
}

/// Pumps one network UDP association through two bounded channels.
///
/// The directions do not wait for each other. The flow at the other end of the
/// channels sends before it receives again: with both channels full, each side
/// would otherwise wait for the other for good.
pub(super) fn spawn_udp_pump(
    socket: latchet_core::udp::UdpSocket,
) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (to_network, mut outbound) = mpsc::channel::<Vec<u8>>(crate::tun::UDP_QUEUE);
    let (inbound, from_network) = mpsc::channel::<Vec<u8>>(crate::tun::UDP_QUEUE);
    tokio::spawn(async move {
        let send = async {
            while let Some(payload) = outbound.recv().await {
                if socket.send(&payload).is_err() {
                    break;
                }
            }
        };
        let receive = async {
            while let Some(payload) = socket.recv().await {
                if inbound.send(payload).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            () = send => {}
            () = receive => {}
        }
        socket.close();
    });
    (to_network, from_network)
}

/// How often a bridge checks that its device still exists.
const DEVICE_CHECK: std::time::Duration = std::time::Duration::from_secs(2);

/// Returns once the device `name` is gone from the host; never where the
/// system cannot tell, and the device's own end of file ends the bridge.
async fn device_removed(name: String) {
    if crate::sys::tun::device_present(&name).is_none() {
        return std::future::pending().await;
    }
    loop {
        tokio::time::sleep(DEVICE_CHECK).await;
        if crate::sys::tun::device_present(&name) == Some(false) {
            tracing::warn!(device = %name, "the TUN device was removed while the bridge ran");
            return;
        }
    }
}

/// Waits until `ended` is true or its sender is gone.
pub async fn wait_ended(mut ended: watch::Receiver<bool>) {
    loop {
        if *ended.borrow_and_update() {
            return;
        }
        if ended.changed().await.is_err() {
            return;
        }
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
    /// Whether this machine's traffic goes through an exit node; it can change
    /// while the bridge runs.
    pub exit: Arc<exit::ExitSwitch>,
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
/// classic DNS limit is dropped, and an answer of the answerer is never larger
/// than that limit. `limited` is set for an address other hosts can reach.
/// With a `forwarder`, a name the network does not own is answered by the
/// system's name servers, within the limits of [forward::Forwarder].
async fn serve_dns(
    socket: tokio::net::UdpSocket,
    responder: Arc<Mutex<Responder>>,
    limited: bool,
    forwarder: Option<Arc<forward::Forwarder>>,
) {
    let mut buffer = vec![0u8; crate::sys::local_dns::RECEIVE_BUFFER];
    let mut limit = SourceLimit::default();
    // The forwarding tasks do not hold the socket: they hand their answer
    // back to this loop. Dropping this future (the bridge ends) therefore
    // aborts them and frees the address at once, so a new bridge can bind it
    // again even while an upstream is still silent.
    let mut forwarding: tokio::task::JoinSet<(Vec<u8>, std::net::SocketAddr)> =
        tokio::task::JoinSet::new();
    loop {
        let received = tokio::select! {
            received = crate::sys::local_dns::receive(&socket, &mut buffer) => received,
            Some(done) = forwarding.join_next(), if !forwarding.is_empty() => {
                if let Ok((answer, source)) = done {
                    let _ = socket.send_to(&answer, source).await;
                }
                continue;
            }
        };
        let Some((length, source)) = received else {
            return;
        };
        let now = latchet_tun::now_ms();
        if limited && !limit.allow(source.ip(), now) {
            continue;
        }
        let reply = latchet_tun::lock_responder(&responder).answer(&buffer[..length], now);
        let Some(reply) = reply else { continue };
        match &forwarder {
            Some(forwarder)
                if forwarding.len() < MAX_FORWARDING
                    && may_forward(&responder, &buffer[..length], &reply, source.ip()) =>
            {
                // A name the network does not own goes to the system's name
                // servers; when none answers, the refusal still lets a
                // client move on to its next server.
                let forwarder = Arc::clone(forwarder);
                let query = buffer[..length].to_vec();
                forwarding.spawn(async move {
                    let answer = forwarder.forward(&query).await.unwrap_or(reply);
                    (answer, source)
                });
            }
            _ => {
                let _ = socket.send_to(&reply, source).await;
            }
        }
    }
}

/// Forwarding tasks alive at once; the query beyond gets the refusal.
const MAX_FORWARDING: usize = 64;

/// True when a refused query may go to the system's name servers: the source
/// is a private one, the class is IN, and the name does not belong to the
/// network. The answerer already says "refused" only for names it does not own;
/// the name is checked again here because a name of the network must never
/// leave the host, whatever the answerer did with it.
fn may_forward(
    responder: &Arc<Mutex<Responder>>,
    query: &[u8],
    reply: &[u8],
    source: std::net::IpAddr,
) -> bool {
    if !forward::is_refused(reply) || !forward::is_private_source(source) {
        return false;
    }
    let Ok(question) = latchet_tun::dns::parse_query(query) else {
        return false;
    };
    question.qclass == latchet_tun::dns::CLASS_IN
        && !latchet_tun::lock_responder(responder).owns(&question.name)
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
        let own = latchet_core::own_ports::OwnPort::claim(
            latchet_proto::policy::Proto::Udp,
            listen.into(),
        );
        let address = std::net::SocketAddr::V4(listen);
        let bound = match tokio::net::UdpSocket::bind(address).await {
            Ok(socket) => Some(socket),
            // The containers' network can come up after this daemon does,
            // and the device must not be given up for that.
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrNotAvailable
                    && settings.listen == Some(listen) =>
            {
                tracing::warn!(%listen, "the address is not there yet; the DNS answerer is served on it once it is");
                None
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
        };
        // Only the containers' address forwards public names; the local
        // proxy's own address has no use for it.
        let forwarder = (settings.listen == Some(listen)).then(|| {
            let reserved = latchet_tun::lock_responder(responder).address();
            forward::Forwarder::new(
                crate::tun::RESOLV_PATH,
                forward::own_addresses(listen, reserved),
            )
        });
        let responder = Arc::clone(responder);
        listeners.push(tokio::spawn(async move {
            let _own = own;
            let socket = match bound {
                Some(socket) => socket,
                None => loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    if let Ok(socket) = tokio::net::UdpSocket::bind(address).await {
                        break socket;
                    }
                },
            };
            tracing::info!(%listen, "the DNS answerer is also served on this address");
            serve_dns(socket, responder, !listen.ip().is_loopback(), forwarder).await;
        }));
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
        // A child process another test starts holds a copy until its exec.
        while std::net::UdpSocket::bind(listen).is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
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

    /// An address of a network that is not up yet, as a container bridge after
    /// a boot, must not fail the start.
    #[tokio::test]
    async fn an_extra_address_that_is_not_there_yet_is_waited_for() {
        let block = LocalBlock::candidates()[0];
        let responder = Arc::new(Mutex::new(Responder::for_block(block, 16, 60_000)));
        let settings = DnsSettings {
            enabled: true,
            resolv_conf: false,
            listen: Some("192.0.2.1:5300".parse().expect("address")),
            local_proxy: None,
        };
        let listeners = serve_dns_on(&settings, &responder).await.expect("started");
        assert_eq!(listeners.len(), 1);
        assert!(!listeners[0].is_finished());
        listeners[0].abort();
    }

    /// A query for a name nobody in the network owns; any answerer replies.
    fn reserved_query() -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["wpad", "example"] {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    /// A client that closes its port before the answer arrives must not switch
    /// the answerer off for everyone after it. Windows turns such an answer
    /// into an error of the next receive.
    #[tokio::test]
    async fn an_answer_that_finds_no_listener_does_not_stop_the_answerer() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = socket.local_addr().expect("address");
        let responder = Arc::new(Mutex::new(Responder::for_block(
            LocalBlock::candidates()[0],
            16,
            60_000,
        )));
        let query = reserved_query();
        {
            // Sent and closed before the answerer runs, so its answer finds
            // nobody listening.
            let gone = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            gone.send_to(&query, address).expect("send");
        }
        let task = tokio::spawn(serve_dns(socket, responder, false, None));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        // Let the first answer go out and the system report it while the
        // answerer waits for the next datagram.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        client.send_to(&query, address).await.expect("send");
        let mut buffer = [0u8; 512];
        let answered = matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.recv_from(&mut buffer),
            )
            .await,
            Ok(Ok((length, _))) if length >= 12 && buffer[..2] == query[..2]
        );
        assert!(answered, "the answerer stopped after an unanswered client");
        assert!(!task.is_finished());
        task.abort();
    }

    fn query_for(name: &str, class: u16) -> Vec<u8> {
        let mut message = vec![0x43, 0x21, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1]);
        message.extend_from_slice(&class.to_be_bytes());
        message
    }

    fn empty_responder() -> Arc<Mutex<Responder>> {
        Arc::new(Mutex::new(Responder::for_block(
            LocalBlock::candidates()[0],
            16,
            60_000,
        )))
    }

    /// An upstream that answers every query with `code`, so a forwarded
    /// answer differs from the answerer's own refusal.
    async fn answering_upstream(code: u8) -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            while let Ok((length, source)) = socket.recv_from(&mut buffer).await {
                let mut reply = buffer[..length].to_vec();
                reply[2] |= 0x80;
                reply[3] = (reply[3] & 0xf0) | code;
                let _ = socket.send_to(&reply, source).await;
            }
        });
        address
    }

    /// Serves with a forwarder over `upstreams`; returns the task and its
    /// address.
    async fn forwarding_answerer(
        upstreams: Vec<std::net::SocketAddr>,
    ) -> (tokio::task::JoinHandle<()>, std::net::SocketAddr) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(serve_dns(
            socket,
            empty_responder(),
            false,
            Some(forward::Forwarder::with_upstreams(upstreams)),
        ));
        (task, address)
    }

    async fn ask(address: std::net::SocketAddr, query: &[u8], wait_secs: u64) -> Option<Vec<u8>> {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(query, address).await.unwrap();
        let mut buffer = [0u8; 512];
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(wait_secs),
            client.recv_from(&mut buffer),
        )
        .await;
        match received {
            Ok(Ok((length, _))) => Some(buffer[..length].to_vec()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn a_private_source_gets_the_answer_of_the_upstream() {
        let upstream = answering_upstream(0).await;
        let (task, address) = forwarding_answerer(vec![upstream]).await;
        let reply = ask(address, &query_for("example.com", 1), 5)
            .await
            .expect("an answer");
        assert_eq!(reply[3] & 0x0f, 0, "the upstream's answer, not a refusal");
        task.abort();
    }

    #[tokio::test]
    async fn no_upstream_answering_ends_with_the_original_refusal() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (task, address) = forwarding_answerer(vec![silent.local_addr().unwrap()]).await;
        let reply = ask(address, &query_for("example.com", 1), 10)
            .await
            .expect("the refusal");
        assert_eq!(reply[3] & 0x0f, 5);
        task.abort();
    }

    /// The forwarding tasks must not keep the address after the answerer
    /// ends: a new bridge after a change of block binds it again while an
    /// upstream is still silent.
    #[tokio::test]
    async fn the_address_is_free_again_as_soon_as_the_answerer_is_aborted() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (task, address) = forwarding_answerer(vec![silent.local_addr().unwrap()]).await;
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&query_for("example.com", 1), address)
            .await
            .unwrap();
        // The query is in flight at the silent upstream.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        task.abort();
        let _ = task.await;
        // A child process that another test starts holds a copy of every socket
        // until it runs its program, so the address may be busy for a moment.
        // The silent upstream would keep it busy for far longer.
        let mut attempts = 0;
        while let Err(error) = tokio::net::UdpSocket::bind(address).await {
            attempts += 1;
            assert!(attempts < 50, "the address is still in use: {error}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn only_a_refused_private_query_of_a_foreign_name_is_forwarded() {
        let responder = empty_responder();
        let owned = Arc::new(Mutex::new(Responder::for_block(
            LocalBlock::candidates()[0],
            16,
            60_000,
        )));
        latchet_tun::lock_responder(&owned).set_records(latchet_tun::dns::fixture_records());
        let refuse = |query: &[u8]| {
            let mut reply = query.to_vec();
            reply[2] |= 0x80;
            reply[3] = (reply[3] & 0xf0) | 5;
            reply
        };
        let private: std::net::IpAddr = "172.17.0.2".parse().unwrap();
        let public: std::net::IpAddr = "8.8.8.8".parse().unwrap();
        let foreign = query_for("example.com", 1);
        assert!(may_forward(
            &responder,
            &foreign,
            &refuse(&foreign),
            private
        ));
        assert!(
            !may_forward(&responder, &foreign, &refuse(&foreign), public),
            "a public source is never served"
        );
        let mut answered = refuse(&foreign);
        answered[3] &= 0xf0;
        assert!(!may_forward(&responder, &foreign, &answered, private));
        // Even when the answerer said "refused", a name of the network or a
        // class other than IN stays on the host.
        for name in [
            "node.latchet.internal",
            "x.latchet.internal",
            "1.0.64.100.in-addr.arpa",
        ] {
            let query = query_for(name, 1);
            assert!(
                !may_forward(&owned, &query, &refuse(&query), private),
                "{name}"
            );
        }
        let chaos = query_for("example.com", 3);
        assert!(!may_forward(&responder, &chaos, &refuse(&chaos), private));
    }

    fn taken(block: LocalBlock) -> Blocked {
        Blocked {
            block,
            reason: format!("a table shadows {block}"),
        }
    }

    #[tokio::test]
    async fn a_block_whose_route_is_taken_is_skipped_for_the_next() {
        let all = LocalBlock::candidates();
        let mut tried = Vec::new();
        let started = first_block_that_starts(&[], |given_up| {
            // What the choice does: the first candidate not given up.
            let block = all
                .iter()
                .copied()
                .find(|block| given_up.iter().all(|gone| gone.block != *block));
            tried.push(block);
            let first = all[0];
            async move {
                match block {
                    Some(block) if block == first => Err(StartFailure::BlockTaken(taken(block))),
                    Some(block) => Ok((block, given_up)),
                    None => Err(StartError::NoFreeBlock(given_up).into()),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the second block starts"));
        assert_eq!(started.0, all[1]);
        assert_eq!(started.1, vec![taken(all[0])]);
        assert_eq!(tried, vec![Some(all[0]), Some(all[1])]);
    }

    #[tokio::test]
    async fn every_block_taken_ends_without_a_free_block() {
        let all = LocalBlock::candidates();
        let mut attempts = 0;
        let result: Result<(), StartError> = first_block_that_starts(&[], |given_up| {
            attempts += 1;
            let block = all
                .iter()
                .copied()
                .find(|block| given_up.iter().all(|gone| gone.block != *block));
            async move {
                match block {
                    Some(block) => Err(StartFailure::BlockTaken(taken(block))),
                    None => Err(StartError::NoFreeBlock(given_up).into()),
                }
            }
        })
        .await;
        match result {
            Err(StartError::NoFreeBlock(blocked)) => assert_eq!(blocked.len(), all.len()),
            _ => panic!("no block may be left"),
        }
        assert_eq!(attempts, all.len() + 1);
    }

    #[tokio::test]
    async fn any_other_failure_is_not_tried_on_another_block() {
        let mut attempts = 0;
        let result: Result<(), StartError> = first_block_that_starts(&[], |_| {
            attempts += 1;
            async { Err(ErrorObject::new(ErrorCode::PermissionDenied, "no permission").into()) }
        })
        .await;
        assert!(matches!(result, Err(StartError::Failed(_))));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn exit_covers_ipv6_matches_supported_platforms() {
        assert_eq!(
            exit_covers_ipv6(),
            cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            ))
        );
    }
}
