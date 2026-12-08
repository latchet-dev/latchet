//! TUN mode is not available on Windows.
//!
//! The product ships the library API and the daemon on Windows; the TUN device
//! layer, the overlay route and the managed hosts block are Unix only. Asking
//! for TUN mode is refused with a clear error instead of starting a daemon that
//! silently does nothing.

use std::net::Ipv4Addr;

use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::daemon::view::TunView;

/// A bridge that never exists on this platform.
pub struct Bridge {
    view: TunView,
}

impl Bridge {
    /// What the status output shows about the bridge.
    pub fn view(&self) -> &TunView {
        &self.view
    }

    /// No checks exist because no bridge does.
    pub fn checks(&self) -> crate::tun_check::SharedChecks {
        Default::default()
    }

    /// Nothing to stop.
    pub async fn shutdown(self) {}
}

/// Refuses to start TUN mode.
pub async fn start(
    _node: Node,
    address: Ipv4Addr,
    dns: super::DnsSettings,
) -> Result<Bridge, ErrorObject> {
    let _ = (address, dns);
    Err(ErrorObject::new(
        ErrorCode::Unsupported,
        "TUN mode is not available on Windows.",
    )
    .with_hint(
        "Start the daemon without --tun and use the library API, or run TUN mode on Linux or macOS.",
    ))
}
