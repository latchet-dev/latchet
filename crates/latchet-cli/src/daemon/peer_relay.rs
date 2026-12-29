//! Feature-gated peer-relay host handle for the daemon.
//!
//! When the `peer-relay` feature is enabled, the daemon installs a
//! [`crate::peer_relay::DaemonPeerRelayHost`] on each [`Node`]. When built
//! without `peer-relay` (slim CLI profile), the handle is a zero-sized no-op
//! and the node never advertises peer-relay hosting.

#[cfg(feature = "peer-relay")]
use std::sync::Arc;

use latchet_core::node::Node;

#[cfg(feature = "peer-relay")]
pub(super) struct PeerRelaySlot {
    host: Arc<crate::peer_relay::DaemonPeerRelayHost>,
}

#[cfg(not(feature = "peer-relay"))]
pub(super) struct PeerRelaySlot;

impl PeerRelaySlot {
    #[cfg(feature = "peer-relay")]
    pub(super) fn install(node: &Node, relay: bool) -> Self {
        let mut slot: Option<Arc<crate::peer_relay::DaemonPeerRelayHost>> = None;
        node.install_peer_relay_host_with(|local_id, seed| {
            let host = crate::peer_relay::DaemonPeerRelayHost::new(local_id, seed, relay);
            slot = Some(Arc::clone(&host));
            host
        });
        node.set_peer_relay_offer_host(relay);
        Self {
            host: slot.expect("daemon peer-relay host installed"),
        }
    }

    #[cfg(not(feature = "peer-relay"))]
    pub(super) fn install(node: &Node, _relay: bool) -> Self {
        node.set_peer_relay_offer_host(false);
        Self
    }

    #[cfg(feature = "peer-relay")]
    pub(super) fn set_local_enabled(&self, node: &Node, on: bool) {
        self.host.set_local_enabled(on);
        node.set_peer_relay_offer_host(on);
    }

    #[cfg(not(feature = "peer-relay"))]
    pub(super) fn set_local_enabled(&self, node: &Node, _on: bool) {
        node.set_peer_relay_offer_host(false);
    }
}
