// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The relay embedded in the server process.
//!
//! A standalone relay runs from the relay crate's own binary; this module
//! starts the same library inside the control plane so that one process serves
//! a small network. The embedded relay keeps its own ed25519 identity: the
//! server key signs relay tickets, and a relay that held that key could mint
//! access for any node. The relay verifies tickets with the server public key
//! it is configured with, exactly like a standalone relay. The identity is kept
//! in the data directory: nodes pin it, and older nodes do not notice when a
//! relay comes back under the same id with a different key.
//!
//! The startup lines mirror the standalone binary, because the lab and an
//! operator register a relay by reading them: one plain value per line, no
//! timestamps. The addresses are the ones the relay is registered with in the
//! network map (the advertised host and the bound ports), not the wildcard
//! address the sockets listen on.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use latchet_core::tls::Identity;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{Relay, RelayId};
use latchet_relay::advertise;
use latchet_relay::key::load_or_create_identity;
use latchet_relay::{Relay as RelayServer, RelayConfig, RelayError, RelayLimits, RelayShutdown};

use crate::state::{validate_relay_address, ServerConfig};

/// Identifier the embedded relay uses in the network map.
pub const EMBEDDED_RELAY_ID: &str = "r1";
/// Region label reported for the embedded relay.
pub const EMBEDDED_RELAY_REGION: &str = "default";
/// File in the data directory that holds the embedded relay's seed.
pub const RELAY_KEY_FILE: &str = "relay.key";
/// Prefix of the startup line that carries the relay public key.
pub const RELAY_KEY_LINE: &str = "relay-key: ";
/// Prefix of the startup line that carries the UDP service address.
pub const RELAY_UDP_LINE: &str = "relay-udp: ";
/// Prefix of the startup line that carries the TCP/TLS fallback address.
pub const RELAY_TCP_LINE: &str = "relay-tcp: ";
/// Value printed for a transport the relay does not serve.
pub const RELAY_NONE: &str = "none";

/// The relay running inside the server process.
pub struct EmbeddedRelay {
    relay: RelayServer,
    /// The relay identity its TLS certificate is made from.
    identity: Arc<Identity>,
    /// The relay as nodes receive it in their network map.
    entry: Relay,
    /// The token bucket limits the relay was started with.
    limits: RelayLimits,
}

/// Reads the relay key of this data directory, creating it on the first start.
fn load_identity(data_dir: &Path) -> Result<Arc<Identity>, ErrorObject> {
    let path = data_dir.join(RELAY_KEY_FILE);
    match load_or_create_identity(&path) {
        Ok((identity, _)) => Ok(Arc::new(identity)),
        Err(error) => Err(ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The embedded relay key {} is not usable: {error}.",
                path.display()
            ),
        )
        .with_hint(
            "Check that the server can read and write the file. If it is damaged, remove it: the server creates a new one at the next start.",
        )),
    }
}

impl EmbeddedRelay {
    /// Binds the relay described by the server configuration.
    pub async fn bind(
        config: &ServerConfig,
        data_dir: &Path,
        server_keys: Vec<NodeId>,
    ) -> Result<Self, ErrorObject> {
        let Some(text) = config.relay.as_deref() else {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The embedded relay was requested but no relay address is configured.",
            ));
        };
        let listen = validate_relay_address(text)?;
        let identity = load_identity(data_dir)?;
        let limits = relay_limits(config);
        let relay = RelayServer::bind(
            RelayConfig::new(Arc::clone(&identity), server_keys, listen).with_limits(limits),
        )
        .await
        .map_err(|error| match error {
            RelayError::Config(message) => ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The embedded relay configuration is not usable: {message}."),
            ),
            other => ErrorObject::new(
                ErrorCode::IoError,
                format!("The embedded relay could not bind {listen}: {other}."),
            )
            .with_hint("Free the relay address, or pass a different --relay address."),
        })?;
        let entry = relay_entry(config, &relay).await?;
        Ok(Self {
            relay,
            identity,
            entry,
            limits,
        })
    }

    /// Binds the relay for single-port mode.
    ///
    /// The relay keeps its own identity and its own UDP listener, but it does
    /// not open a TCP listener: the server's single port carries the control
    /// channel and the relay fallback on one address, and the network map
    /// advertises that address as the relay's fallback address.
    pub async fn bind_single_port(
        config: &ServerConfig,
        data_dir: &Path,
        server_keys: Vec<NodeId>,
        tcp: EndpointAddr,
    ) -> Result<Self, ErrorObject> {
        let Some(text) = config.relay.as_deref() else {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The embedded relay was requested but no relay address is configured.",
            ));
        };
        let listen = validate_relay_address(text)?;
        let identity = load_identity(data_dir)?;
        let limits = relay_limits(config);
        let relay = RelayServer::bind(
            RelayConfig::new(Arc::clone(&identity), server_keys, listen)
                .with_tcp_listen(None)
                .with_limits(limits),
        )
        .await
        .map_err(|error| match error {
            RelayError::Config(message) => ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The embedded relay configuration is not usable: {message}."),
            ),
            other => ErrorObject::new(
                ErrorCode::IoError,
                format!("The embedded relay could not bind {listen}: {other}."),
            )
            .with_hint("Free the relay address, or pass a different --relay address."),
        })?;
        let udp = advertised_endpoint(config, relay.local_addr()).await?;
        let entry = Relay {
            id: RelayId::parse(EMBEDDED_RELAY_ID).expect("the embedded relay id is a literal"),
            key: relay.key(),
            udp: vec![udp],
            tcp: vec![tcp],
            region: EMBEDDED_RELAY_REGION.to_owned(),
            shared: false,
        };
        Ok(Self {
            relay,
            identity,
            entry,
            limits,
        })
    }

    /// The relay identity its TLS certificate is made from.
    pub fn identity(&self) -> &Arc<Identity> {
        &self.identity
    }

    /// Serves one already accepted TLS fallback connection.
    pub async fn serve_fallback(
        &self,
        stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        peer: SocketAddr,
    ) {
        self.relay.serve_fallback(stream, peer).await;
    }

    /// The relay identity nodes verify the fallback certificate against.
    pub fn key(&self) -> NodeId {
        self.relay.key()
    }

    /// The server keys the relay verifies tickets with right now.
    pub fn server_keys(&self) -> Vec<NodeId> {
        self.relay.server_keys()
    }

    /// Replaces the server keys the relay verifies tickets with.
    ///
    /// The server calls this when a rotation is announced and when the switch
    /// changes which keys are trusted, so a node whose ticket was signed by the
    /// new key can authenticate without a relay restart.
    pub fn set_server_keys(&self, server_keys: Vec<NodeId>) -> Result<(), ErrorObject> {
        self.relay.set_server_keys(server_keys).map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The embedded relay was given an unusable server key list: {error}."),
            )
        })
    }

    /// UDP address the relay is actually bound to.
    pub fn udp_addr(&self) -> SocketAddr {
        self.relay.local_addr()
    }

    /// TCP/TLS fallback address the relay is actually bound to.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.relay.tcp_local_addr()
    }

    /// The network map entry for this relay.
    pub fn entry(&self) -> &Relay {
        &self.entry
    }

    /// The token bucket limits the relay was started with.
    pub fn limits(&self) -> RelayLimits {
        self.limits
    }

    /// How many relay sessions are live right now.
    pub fn session_count(&self) -> usize {
        self.relay.session_count()
    }

    /// The stable startup lines, in the same form the standalone binary prints.
    pub fn startup_lines(&self) -> [String; 3] {
        let udp = join_addresses(&self.entry.udp);
        let tcp = join_addresses(&self.entry.tcp);
        [
            format!("{RELAY_KEY_LINE}{}", self.entry.key.to_hex()),
            format!("{RELAY_UDP_LINE}{udp}"),
            format!(
                "{RELAY_TCP_LINE}{}",
                if tcp.is_empty() {
                    RELAY_NONE.to_owned()
                } else {
                    tcp
                }
            ),
        ]
    }

    /// A handle that stops the relay from another task.
    pub fn shutdown_handle(&self) -> RelayShutdown {
        self.relay.shutdown_handle()
    }

    /// Stops the relay and waits for its tasks.
    pub async fn shutdown(self) {
        self.relay.shutdown().await;
    }
}

/// Administration sees the relay's session count without the server owning the
/// relay type: main binds the relay and hands over this handle.
impl crate::state::RelaySessionCount for EmbeddedRelay {
    fn session_count(&self) -> usize {
        EmbeddedRelay::session_count(self)
    }
}

impl fmt::Debug for EmbeddedRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedRelay")
            .field("key", &self.entry.key.short())
            .field("udp", &self.entry.udp)
            .field("tcp", &self.entry.tcp)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn join_addresses(addresses: &[EndpointAddr]) -> String {
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The relay limits configured in the server configuration.
///
/// Only the two rates the server exposes are overridden; every other limit
/// keeps the relay library's protocol default.
fn relay_limits(config: &ServerConfig) -> RelayLimits {
    RelayLimits {
        session_packets_per_sec: config.relay_limits.packets_per_second,
        session_bytes_per_sec: config.relay_limits.bytes_per_second,
        ..RelayLimits::default()
    }
}

/// The map entry for an embedded relay that was just bound.
async fn relay_entry(config: &ServerConfig, relay: &RelayServer) -> Result<Relay, ErrorObject> {
    let udp = advertised_endpoint(config, relay.local_addr()).await?;
    let tcp = match relay.tcp_local_addr() {
        Some(address) if address == relay.local_addr() || config.relay_advertise.is_some() => udp,
        Some(address) => advertised_endpoint(config, address).await?,
        None => {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The embedded relay has no TCP listen address.".to_owned(),
            ))
        }
    };
    Ok(Relay {
        id: RelayId::parse(EMBEDDED_RELAY_ID).expect("the embedded relay id is a literal"),
        key: relay.key(),
        udp: vec![udp],
        tcp: vec![tcp],
        region: EMBEDDED_RELAY_REGION.to_owned(),
        shared: false,
    })
}

/// The explicit address takes precedence, even when the listener is private.
async fn advertised_endpoint(
    config: &ServerConfig,
    bound: SocketAddr,
) -> Result<EndpointAddr, ErrorObject> {
    if let Some(text) = &config.relay_advertise {
        return resolve_advertised(text).await;
    }
    advertise_endpoint(config, bound).await
}

/// The address for a listener without a relay-specific override (including
/// the control listener when it also serves the relay TCP fallback).
pub async fn advertise_endpoint(
    config: &ServerConfig,
    bound: SocketAddr,
) -> Result<EndpointAddr, ErrorObject> {
    if bound.ip().is_unspecified() {
        let advertise_host = latchet_proto::identity::ControlEndpoint::parse(&config.advertise)
            .map(|endpoint| endpoint.host().to_owned())
            .unwrap_or_else(|_| config.advertise.clone());
        let text = match advertise_host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, bound.port()).to_string(),
            Err(_) => format!("{advertise_host}:{}", bound.port()),
        };
        resolve_advertised(&text).await
    } else {
        advertise::endpoint(bound).ok_or_else(|| advertise_error(&bound.to_string()))
    }
}

async fn resolve_advertised(text: &str) -> Result<EndpointAddr, ErrorObject> {
    advertise::resolve(text)
        .await
        .map_err(|_| advertise_error(text))
}

fn advertise_error(text: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("The relay advertised address {text:?} does not name a usable endpoint."),
    )
    .with_hint("Set --relay-advertise to a reachable IPv4 address or hostname and port, and check its DNS record.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{RelayLimitConfig, ServerConfig};
    use std::net::SocketAddr;

    fn temporary_directory() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "latchet-embedded-relay-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temporary directory");
        path
    }

    fn test_config(relay: Option<&str>) -> ServerConfig {
        ServerConfig {
            relay: relay.map(str::to_owned),
            advertise: "127.0.0.1".to_owned(),
            listen: "127.0.0.1:7300".to_owned(),
            ..ServerConfig::default()
        }
    }

    #[tokio::test]
    async fn a_wildcard_bind_is_advertised_with_the_configured_host() {
        let config = test_config(Some("0.0.0.0:7301"));
        let endpoint = advertised_endpoint(&config, SocketAddr::from(([0, 0, 0, 0], 7301)))
            .await
            .expect("address");
        assert_eq!(endpoint.to_string(), "127.0.0.1:7301");

        let mut config = test_config(Some("0.0.0.0:7301"));
        config.advertise = "203.0.113.9".to_owned();
        let endpoint = advertised_endpoint(&config, SocketAddr::from(([0, 0, 0, 0], 7301)))
            .await
            .expect("address");
        assert_eq!(endpoint.to_string(), "203.0.113.9:7301");

        let mut config = test_config(Some("0.0.0.0:7301"));
        config.advertise = "203.0.113.9:17300".to_owned();
        let endpoint = advertised_endpoint(&config, SocketAddr::from(([0, 0, 0, 0], 7301)))
            .await
            .expect("address with port in advertise");
        assert_eq!(endpoint.to_string(), "203.0.113.9:7301");
    }

    #[tokio::test]
    async fn a_specific_bind_address_wins_over_the_control_host() {
        let mut config = test_config(Some("198.51.100.7:7301"));
        config.advertise = "203.0.113.9".to_owned();
        let endpoint = advertised_endpoint(&config, SocketAddr::from(([198, 51, 100, 7], 7301)))
            .await
            .expect("address");
        assert_eq!(endpoint.to_string(), "198.51.100.7:7301");
    }

    #[tokio::test]
    async fn a_wildcard_bind_resolves_the_control_hostname_or_refuses_startup() {
        let mut config = test_config(Some("0.0.0.0:7301"));
        let bound = SocketAddr::from(([0, 0, 0, 0], 7301));
        config.advertise = "localhost".to_owned();
        assert_eq!(
            advertised_endpoint(&config, bound)
                .await
                .unwrap()
                .to_string(),
            "127.0.0.1:7301"
        );
        config.advertise = "relay.invalid.".to_owned();
        let error = advertised_endpoint(&config, bound).await.unwrap_err();
        assert!(error.hint.contains("--relay-advertise"));
    }

    #[tokio::test]
    async fn an_explicit_endpoint_overrides_the_private_bind_address_and_port() {
        let mut config = test_config(Some("127.0.0.1:0"));
        config.relay_advertise = Some("203.0.113.9:8301".to_owned());
        let directory = temporary_directory();
        let relay = EmbeddedRelay::bind(&config, &directory, vec![NodeId::from_bytes([1; 32])])
            .await
            .unwrap();
        assert_eq!(relay.entry().udp[0].to_string(), "203.0.113.9:8301");
        assert_eq!(relay.entry().tcp[0], relay.entry().udp[0]);
        assert_eq!(relay.udp_addr().ip().to_string(), "127.0.0.1");
        relay.shutdown().await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn custom_relay_limits_reach_the_relay() {
        let mut config = test_config(Some("127.0.0.1:0"));
        config.relay_limits = RelayLimitConfig {
            packets_per_second: 20_000,
            bytes_per_second: 67_108_864,
        };
        let server_key = NodeId::from_slice(&[1u8; 32]).expect("server key");
        let directory = temporary_directory();
        let relay = EmbeddedRelay::bind(&config, &directory, vec![server_key])
            .await
            .expect("bind");
        assert_eq!(relay.limits().session_packets_per_sec, 20_000);
        assert_eq!(relay.limits().session_bytes_per_sec, 67_108_864);
        // Every other limit keeps the library default.
        assert_eq!(
            relay.limits().max_sessions,
            RelayLimits::default().max_sessions
        );
        relay.shutdown().await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn the_default_limits_are_the_library_defaults() {
        let config = test_config(Some("127.0.0.1:0"));
        let server_key = NodeId::from_slice(&[2u8; 32]).expect("server key");
        let directory = temporary_directory();
        let relay = EmbeddedRelay::bind(&config, &directory, vec![server_key])
            .await
            .expect("bind");
        assert_eq!(relay.limits(), RelayLimits::default());
        // A relay that has not accepted a session reports none, which is what
        // `admin stats` reads through the `RelaySessionCount` handle.
        assert_eq!(relay.session_count(), 0);
        relay.shutdown().await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn the_relay_key_survives_a_restart() {
        let config = test_config(Some("127.0.0.1:0"));
        let directory = temporary_directory();
        let server_key = NodeId::from_slice(&[3u8; 32]).expect("server key");
        let mut keys = Vec::new();
        for _ in 0..2 {
            let relay = EmbeddedRelay::bind(&config, &directory, vec![server_key])
                .await
                .expect("bind");
            keys.push(relay.key());
            relay.shutdown().await;
        }
        assert_eq!(keys[0], keys[1]);

        std::fs::write(directory.join(RELAY_KEY_FILE), "half a key").expect("damage the key");
        let error = EmbeddedRelay::bind(&config, &directory, vec![server_key])
            .await
            .expect_err("a damaged key must not be replaced silently");
        assert!(error.message.contains(RELAY_KEY_FILE), "{}", error.message);
        assert!(error.hint.contains("remove it"), "{}", error.hint);
        let _ = std::fs::remove_dir_all(&directory);
    }
}
