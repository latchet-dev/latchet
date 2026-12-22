// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Single-port mode: control channel and relay fallback on one TCP port.
//!
//! A host that only allows one outbound TCP port (typically 443) cannot be
//! reached on two separate ports, so both profiles share one listener. The
//! client says which profile it wants with ALPN: a hello that offers
//! `latchet-relay/1` gets the relay profile, everything else gets the control
//! profile, which closes any connection that did not negotiate the control
//! ALPN.
//!
//! The two profiles keep their own TLS identities. The relay pins its own key
//! and the control plane pins the server key, so a single listener has to pick
//! the certificate before the handshake finishes; the client hello is read
//! first and the matching configuration is used for the rest of the handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::naming;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, info, warn};

use crate::control::{self, ControlError, ControlServer};
use crate::embedded::EmbeddedRelay;

/// How long the client hello may take to arrive.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// True when a client hello's ALPN list asks for the relay fallback profile.
///
/// This is the whole first-packet decision: rustls parses the hello itself, and
/// the only thing this listener does with it is look for the relay ALPN. It is
/// separate from the listener so a fuzz target can drive the decision with
/// arbitrary protocol lists.
pub fn wants_relay_alpn<'a, I>(protocols: I) -> bool
where
    I: IntoIterator<Item = &'a [u8]>,
{
    protocols
        .into_iter()
        .any(|protocol| protocol == naming::RELAY_ALPN)
}
/// How long the rest of the handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves control and relay-fallback connections on one listener.
pub async fn serve<H: control::Handler>(
    listener: TcpListener,
    control: Arc<ControlServer<H>>,
    relay: Option<Arc<EmbeddedRelay>>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), ControlError> {
    let relay_config = match relay.as_ref() {
        Some(relay) => {
            let mut config = latchet_core::tls::server_config_relay_fallback(relay.identity())?;
            // A reconnecting node always does a full handshake against the
            // pinned relay key, exactly as on the dedicated listener.
            config.send_tls13_tickets = 0;
            Some(Arc::new(config))
        }
        None => None,
    };
    let bound = listener.local_addr().ok();
    info!(?bound, "single-port listener ready");
    loop {
        let accepted = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(value) => value,
            Err(error) => {
                warn!(%error, "single-port accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // Taken before the handshake, so that connections which never finish
        // one are bounded as well. Which profile it is shows only later, so a
        // relay connection holds it until its handshake is done.
        let Some(admission) = control.admit(peer.ip()) else {
            debug!(%peer, "rejecting connection: too many unregistered connections");
            continue;
        };
        let control = Arc::clone(&control);
        let relay_config = relay_config.clone();
        let relay = relay.clone();
        tokio::spawn(async move {
            let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            let start = match tokio::time::timeout(HELLO_TIMEOUT, acceptor).await {
                Ok(Ok(start)) => start,
                Ok(Err(error)) => {
                    debug!(%peer, %error, "single-port client hello failed");
                    return;
                }
                Err(_) => {
                    debug!(%peer, "single-port client hello timed out");
                    return;
                }
            };
            let wants_relay = start
                .client_hello()
                .alpn()
                .map(wants_relay_alpn)
                .unwrap_or(false);
            // The control identity is chosen per connection so an announced
            // server key rotation takes effect without a restart.
            let control_config = match control.tls_config() {
                Ok(config) => config,
                Err(error) => {
                    debug!(%peer, %error, "control TLS configuration failed");
                    return;
                }
            };
            let (config, is_relay) = match (wants_relay, relay_config) {
                (true, Some(config)) => (config, true),
                _ => (control_config, false),
            };
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, start.into_stream(config)).await
            {
                Ok(Ok(tls)) => tls,
                Ok(Err(error)) => {
                    debug!(%peer, %error, "single-port handshake failed");
                    return;
                }
                Err(_) => {
                    debug!(%peer, "single-port handshake timed out");
                    return;
                }
            };
            match (is_relay, relay) {
                (true, Some(relay)) => {
                    // The relay counts its own connections.
                    drop(admission);
                    serve_relay(relay, tls, peer).await;
                }
                _ => control.serve_tls(tls, peer, admission).await,
            }
        });
    }
    info!("single-port listener stopped");
    Ok(())
}

/// Finishes the relay fallback side of one connection.
async fn serve_relay(
    relay: Arc<EmbeddedRelay>,
    tls: TlsStream<tokio::net::TcpStream>,
    peer: SocketAddr,
) {
    relay.serve_fallback(tls, peer).await;
}
