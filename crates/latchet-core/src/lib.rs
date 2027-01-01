//! Node runtime for Latchet.
//!
//! This crate is how the SDK, the daemon and the servers are built. It is not
//! a supported interface: every module is public only so the other crates of
//! this project can use it, none of it is covered by a compatibility promise,
//! and any of it can change or disappear in any release. Applications use the
//! `latchet` crate.
//!
//! The crate is split into a control client, a path layer, QUIC sessions and
//! the local service handling. Platform specific code lives in `sys`.
#![deny(unsafe_code)]

#[doc(hidden)]
pub mod naming {
    pub use latchet_proto::naming::*;
}

#[doc(hidden)]
pub mod control;
#[cfg(feature = "cross-org")]
#[doc(hidden)]
pub mod cross_org;
#[doc(hidden)]
pub mod cut;
#[doc(hidden)]
pub mod dataplane;
#[doc(hidden)]
pub mod discovery;
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub mod dns_exit;
#[doc(hidden)]
pub mod egress;
mod foreign;
#[doc(hidden)]
pub mod gateway;
/// Forwards that listen on an address of the local network.
#[cfg(feature = "daemon")]
pub mod lan;
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub mod local_proxy;
pub mod lock;
#[doc(hidden)]
pub mod netmap_view;
#[doc(hidden)]
pub mod node;
#[doc(hidden)]
pub mod own_ports;
pub mod pace;
#[doc(hidden)]
pub mod path;
#[doc(hidden)]
pub mod proxy;
#[cfg(feature = "router")]
#[doc(hidden)]
pub mod routes;
#[doc(hidden)]
pub mod runtime;
#[doc(hidden)]
pub mod server_key;
#[doc(hidden)]
pub mod services;
#[doc(hidden)]
pub mod session;
#[doc(hidden)]
pub mod state;
mod stop;
#[doc(hidden)]
pub mod sys;
#[doc(hidden)]
pub mod tls;
#[doc(hidden)]
pub mod transport;
#[doc(hidden)]
pub mod udp;
#[doc(hidden)]
pub mod udp_reassembly;

/// Reclaims excess hash map capacity once a burst shrinks back toward idle.
pub(crate) fn shrink_map_if_sparse<K, V, S>(
    map: &mut std::collections::HashMap<K, V, S>,
    keep_capacity: usize,
) where
    K: Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    let cap = map.capacity();
    if map.is_empty() && cap > keep_capacity {
        map.shrink_to_fit();
    } else if cap > keep_capacity.saturating_mul(2) && map.len().saturating_mul(4) <= cap {
        map.shrink_to(map.len().saturating_mul(2).max(keep_capacity));
    }
}

/// Reclaims excess queue capacity once every buffered entry has drained.
pub(crate) fn shrink_deque_if_empty<T>(
    queue: &mut std::collections::VecDeque<T>,
    keep_capacity: usize,
) {
    if queue.is_empty() && queue.capacity() > keep_capacity {
        *queue = std::collections::VecDeque::new();
    }
}
