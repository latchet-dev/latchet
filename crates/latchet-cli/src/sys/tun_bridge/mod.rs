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

use std::net::Ipv4Addr;

use crate::daemon::view::TunView;
use latchet_core::node::Node;
use latchet_proto::errors::ErrorObject;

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

    /// Stops the bridge and waits for its cleanup.
    pub async fn shutdown(self) {
        match self {
            Bridge::Userspace(bridge) => bridge.shutdown().await,
            Bridge::System(bridge) => bridge.shutdown().await,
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

/// True when this platform offers the system-stack mode; elsewhere TUN mode
/// always runs the userspace stack.
pub fn system_stack_available() -> bool {
    crate::sys::tun::SYSTEM_STACK
}

/// Starts the bridge with the requested termination mode.
///
/// `system_stack` selects the rewrite mode and needs the platform's own TCP
/// stack to terminate the connections; without it the userspace stack runs.
/// `dns` starts the reserved answerer in either mode. `exit_mark` is the socket
/// mark of the daemon when the traffic no other route claims should go through
/// an exit node.
pub async fn start(
    node: Node,
    address: Ipv4Addr,
    dns: DnsSettings,
    system_stack: bool,
    control_host: Option<String>,
    exit_mark: Option<u32>,
) -> Result<Bridge, ErrorObject> {
    if system_stack && system_stack_available() {
        system::start_system(node, address, dns, control_host, exit_mark)
            .await
            .map(|bridge| Bridge::System(Box::new(bridge)))
    } else {
        userspace::start(node, address, dns, control_host, exit_mark)
            .await
            .map(|bridge| Bridge::Userspace(Box::new(bridge)))
    }
}
