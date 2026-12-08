//! The optional TUN bridge, attached to a running node.
//!
//! The packet stack and the device layer are platform code; this module is the
//! small surface the daemon uses, so the rest of the crate neither creates a
//! device nor knows that TUN mode exists on only some platforms. TUN mode is
//! not available on Windows; asking for it there is refused instead of being
//! silently ignored.
//!
//! Two termination modes share this surface: the userspace packet stack and the
//! system-stack rewrite, where the local kernel terminates TCP. Both are started
//! through [start]; the daemon only ever holds the returned [Bridge].

#[cfg(unix)]
pub mod exit;
#[cfg(unix)]
mod system;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use system::SystemBridge;
#[cfg(unix)]
pub use unix::Bridge as UserspaceBridge;
#[cfg(windows)]
pub use windows::Bridge;

use std::net::Ipv4Addr;

#[cfg(unix)]
use crate::daemon::view::TunView;
#[cfg(any(unix, windows))]
use latchet_core::node::Node;
#[cfg(any(unix, windows))]
use latchet_proto::errors::ErrorObject;

/// A running TUN bridge of either termination mode.
#[cfg(unix)]
pub enum Bridge {
    /// The userspace packet stack terminates every connection.
    Userspace(Box<UserspaceBridge>),
    /// The local kernel terminates TCP; this process only rewrites addresses.
    System(Box<SystemBridge>),
}

#[cfg(unix)]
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

/// Starts the bridge with the requested termination mode.
///
/// `system_stack` selects the rewrite mode and needs the platform's own TCP
/// stack to terminate the connections; `dns` starts the reserved answerer in
/// either mode. `exit_mark` is the socket mark of the daemon when the traffic
/// no other route claims should go through an exit node.
#[cfg(unix)]
pub async fn start(
    node: Node,
    address: Ipv4Addr,
    dns: DnsSettings,
    system_stack: bool,
    control_host: Option<String>,
    exit_mark: Option<u32>,
) -> Result<Bridge, ErrorObject> {
    if system_stack {
        system::start_system(node, address, dns, control_host, exit_mark)
            .await
            .map(|bridge| Bridge::System(Box::new(bridge)))
    } else {
        unix::start(node, address, dns, control_host, exit_mark)
            .await
            .map(|bridge| Bridge::Userspace(Box::new(bridge)))
    }
}

/// Starts the bridge with the requested termination mode.
#[cfg(windows)]
pub async fn start(
    node: Node,
    address: Ipv4Addr,
    dns: DnsSettings,
    system_stack: bool,
    control_host: Option<String>,
    exit_mark: Option<u32>,
) -> Result<Bridge, ErrorObject> {
    let _ = (control_host, exit_mark);
    if system_stack {
        return Err(ErrorObject::new(
            latchet_proto::errors::ErrorCode::Unsupported,
            "TUN mode is not available on Windows.",
        )
        .with_hint("Start the daemon without --tun, or run TUN mode on Linux or macOS."));
    }
    windows::start(node, address, dns).await
}

/// True when this build can create a TUN device.
pub fn available() -> bool {
    #[cfg(unix)]
    {
        true
    }
    #[cfg(windows)]
    {
        false
    }
}
