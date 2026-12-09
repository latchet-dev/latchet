// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Relay library: forwards opaque packets between nodes that cannot reach each
//! other directly.
//!
//! A relay forwards between nodes of one network, addressed by node key. It
//! never sees plaintext: the payloads it copies are QUIC packets and path
//! control messages whose contents it does not parse, not even to validate
//! them. Its only inputs are its own ed25519 key, the public key of the server
//! that signs relay tickets, and the messages defined by the relay protocol.
//!
//! # Starting a relay
//!
//! Relay::bind takes a RelayConfig and returns a running Relay. The
//! configuration carries the relay identity (its TLS certificate is derived
//! from it), the server key, the listen addresses and the limits:
//!
//!     use std::net::SocketAddr;
//!     use std::sync::Arc;
//!     use latchet_core::tls::Identity;
//!     use latchet_proto::identity::NodeId;
//!     use latchet_relay::{Relay, RelayConfig};
//!
//!     async fn start() -> Result<(), Box<dyn std::error::Error>> {
//!         let identity = Arc::new(Identity::generate()?);
//!         let server_key = NodeId::from_bytes([7u8; 32]);
//!         let listen: SocketAddr = "0.0.0.0:7301".parse()?;
//!         let relay = Relay::bind(RelayConfig::new(identity, vec![server_key], listen)).await?;
//!         println!("forwarding on {} as {}", relay.local_addr(), relay.key().to_hex());
//!         relay.shutdown().await;
//!         Ok(())
//!     }
//!
//! # Defaults
//!
//! The limits of RelayLimits are the ones the protocol specifies and every one
//! of them can be changed:
//!
//! | Limit | Default |
//! |---|---|
//! | pre-authentication datagrams per source address | 100/s, burst 200 |
//! | HELLOs per source address | 20/s, burst 40 |
//! | failed AUTH messages per source address | 10 per minute |
//! | forwarded packets per session | 20000/s, burst 2000 |
//! | forwarded bytes per session | 25 MiB/s, burst 4 MiB |
//! | PEER_GONE per destination | 1/s |
//! | PEER_GONE per source | 10/s |
//! | concurrent sessions | 10000 |
//! | concurrent TCP/TLS fallback connections | 1024 |
//! | pre-authentication source addresses tracked | 4096 |
//! | keepalive interval announced in AUTH_OK | 5 s |
//! | session expiry without a message | 60 s |
//!
//! The fallback connection cap and the source table capacity are relay side
//! resource bounds rather than protocol values: the protocol bounds sessions
//! but not the connections or source addresses that never authenticate, and an
//! unbounded table would be a denial of service vector.
//!
//! # What is not state
//!
//! Before a successful AUTH the relay keeps nothing per client. The challenge
//! cookie is recomputed from the source address, the node key and a thirty
//! second time slice, so a HELLO leaves no trace. The only structure that
//! exists before authentication is the fixed capacity source address limiter,
//! which holds a counter and a timestamp per address and no node key.
//!
//! # Transports
//!
//! UDP is the primary transport: one datagram carries one message. The TCP
//! listener with TLS 1.3 is the fallback; inside TLS each message is preceded
//! by its length as a big-endian u16. The relay presents its certificate but
//! requests none and negotiates no application protocol, because on this path
//! the node identifies itself in AUTH rather than in TLS. Both transports use
//! the same messages, the same ticket verification and the same limits.
#![forbid(unsafe_code)]

pub mod advertise;
pub mod auth;
pub mod clock;
pub mod config;
pub mod cookie;
pub mod error;
pub mod key;
pub mod limit;
pub mod link;
pub mod multihop;
pub mod nat_probe;
pub mod server;
pub mod session;
pub mod stats_socket;

pub use clock::{Clock, SystemClock};
pub use config::{RelayConfig, RelayLimits, DEFAULT_LISTEN, SESSION_EXPIRY_SECS};
pub use error::RelayError;
pub use server::{Relay, RelayShutdown};
