// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Errors raised while starting or running a relay.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use latchet_core::tls::TlsError;

/// Something the relay could not do.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// The configuration is not usable.
    #[error("the relay configuration is invalid: {0}")]
    Config(&'static str),
    /// The configured advertised address cannot be used by clients.
    #[error("the relay advertised address {0:?} does not name a usable endpoint")]
    Advertise(String),
    /// A socket could not be bound.
    #[error("the relay could not listen on {addr}: {source}")]
    Bind {
        /// The address that failed.
        addr: SocketAddr,
        /// The operating system error.
        #[source]
        source: io::Error,
    },
    /// A listening socket could not report its address.
    #[error("the relay could not read a listening address: {0}")]
    LocalAddr(#[source] io::Error),
    /// The TLS identity could not be built.
    #[error("the relay key could not be turned into a TLS identity: {0}")]
    Tls(#[from] TlsError),
    /// The operating system random number generator failed.
    #[error("the operating system random number generator failed")]
    Random,
    /// The key file could not be read or written.
    #[error("the relay key file could not be read or written: {0}")]
    KeyFile(#[source] io::Error),
    /// The key file does not hold a well formed ed25519 seed.
    #[error("the relay key file does not contain a 32 byte hexadecimal seed")]
    BadKeyFile,
    /// The local statistics Unix socket could not be prepared.
    #[error("the relay could not bind statistics socket {path}: {source}")]
    StatsSocket {
        /// Path that failed to bind or restrict permissions on.
        path: PathBuf,
        /// The operating system error.
        #[source]
        source: io::Error,
    },
    /// The handlers for the stop signals could not be installed.
    #[error("the relay could not watch for stop signals: {0}")]
    Signal(#[source] io::Error),
    /// A background task could not be joined.
    #[error("a relay task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

impl From<latchet_relay_core::CoreError> for RelayError {
    fn from(error: latchet_relay_core::CoreError) -> Self {
        match error {
            latchet_relay_core::CoreError::Config(msg) => Self::Config(msg),
            latchet_relay_core::CoreError::Random => Self::Random,
        }
    }
}
