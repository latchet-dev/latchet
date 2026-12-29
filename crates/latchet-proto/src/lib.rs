//! Wire types and codecs for the Latchet protocol.
//!
//! Everything that crosses the network boundary is encoded here. Decoders are
//! fed by untrusted peers, so each one enforces the length limits defined in
//! [limits] and reports errors instead of panicking.
//!
//! The crate is a pure data and codec layer: it performs no I/O, holds no keys
//! and makes no policy decisions. Protocol semantics that depend on state belong
//! to the node runtime; the encodings, validation rules and matching helpers
//! that both the node and the control plane must agree on belong here.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod b64;
mod bounded;
pub mod codec;
pub mod control;
#[cfg(feature = "cross-org")]
pub mod cross_org;
pub mod discovery;
pub mod errors;
pub mod identity;
pub mod ip;
pub mod json;
pub mod limits;
pub mod lock;
pub mod names;
pub mod naming;
pub mod netmap;
pub mod path;
pub mod policy;
pub mod relay;
pub mod relay_stats;
pub mod routes;
pub mod routing_table;
pub mod session;
pub mod sign;
#[doc(hidden)]
pub mod sort;
pub mod varint;
