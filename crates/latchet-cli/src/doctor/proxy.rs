//! Outbound proxy TLS interception check for `latchet doctor`.

use latchet_core::proxy::{ProxyError, ProxySettings, TargetAddr};
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{JoinToken, NodeId};

use crate::daemon::view::DoctorSnapshot;

use super::{parse_target_addr, Check, PROXY_PROBE_TIMEOUT};

/// The control endpoint and server key this node knows, if any.
pub(super) fn known_control_endpoint(snapshot: &DoctorSnapshot) -> Option<(String, u16, NodeId)> {
    // A join key in the environment is what a standalone doctor run has; a
    // starting daemon reports its endpoint directly in the snapshot; a
    // registered node has its endpoint in the state file.
    if let Ok(text) = std::env::var(latchet_proto::naming::JOIN_TOKEN_ENV) {
        if let Ok(token) = JoinToken::parse(&text) {
            return Some((
                token.endpoint().host().to_owned(),
                token.endpoint().port(),
                token.server_key(),
            ));
        }
    }
    if let (Some(endpoint), Some(key_hex)) = (
        snapshot.control_endpoint.as_deref(),
        snapshot.server_key.as_deref(),
    ) {
        if let (Ok(target), Ok(key)) = (parse_target_addr(endpoint), NodeId::from_hex(key_hex)) {
            return Some((target.host().to_owned(), target.port(), key));
        }
    }
    let location = latchet_core::state::StateLocation::directory(&snapshot.status.state_dir);
    let state = latchet_core::state::load(&location).ok().flatten()?;
    let endpoint = state.endpoint().ok()?;
    Some((
        endpoint.host().to_owned(),
        endpoint.port(),
        state.server_key,
    ))
}

/// Which key the far end of a proxy tunnel presents.
pub(super) async fn observed_server_certificate(
    settings: &ProxySettings,
    target: &TargetAddr,
) -> Result<Option<Vec<u8>>, ProxyError> {
    let stream = settings.connect(target, PROXY_PROBE_TIMEOUT).await?;
    // Use the shared web TLS 1.3 provider rather than latchet_core::tls::crypto_provider():
    // an intercepting proxy typically presents an RSA or ECDSA certificate and
    // would abort the handshake before sending it if we only advertised Ed25519.
    let provider = crate::tls_probe::web_crypto_provider();
    let (connector, seen) =
        crate::tls_probe::control_probe_connector(provider).map_err(|error| {
            ProxyError::Handshake {
                reason: error.to_string(),
            }
        })?;
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(String::from("node")) else {
        return Ok(None);
    };
    // The outcome of the handshake is deliberately ignored: the control
    // listener wants a client certificate this probe does not have, so a
    // successful certificate observation followed by a failure is the normal
    // case for an honest tunnel.
    let _ = tokio::time::timeout(PROXY_PROBE_TIMEOUT, connector.connect(server_name, stream)).await;
    let certificate = seen.lock().ok().and_then(|seen| seen.clone());
    Ok(certificate)
}

/// Explains what the configured outbound proxy does to the control channel.
///
/// Latchet pins the control plane key, so a proxy that terminates TLS cannot
/// work. The check connects through the proxy, watches which certificate comes
/// back and reports whether that is the pinned key or an interposed one.
pub(super) async fn proxy_check(
    snapshot: &DoctorSnapshot,
    settings: &ProxySettings,
    from_daemon_with_auth: bool,
) -> Check {
    let Some((host, port, expected)) = known_control_endpoint(snapshot) else {
        return Check::warn(
            "proxy",
            format!(
                "The outbound proxy {} is configured but the control endpoint is unknown, so its effect was not checked.",
                settings.proxy()
            ),
            String::from(
                "Run latchet doctor with the join key or from the node's state directory.",
            ),
        );
    };
    let Ok(target) = TargetAddr::new(host.clone(), port) else {
        return Check::warn(
            "proxy",
            format!(
                "The control endpoint {host}:{port} is not an address the proxy can be asked for."
            ),
            String::from("Check the join key or the node state file."),
        );
    };
    if !settings.uses_proxy_for(&target) {
        return Check::ok(
            "proxy",
            format!(
                "The outbound proxy {} is configured; the control endpoint matches NO_PROXY and is dialled directly.",
                settings.proxy()
            ),
        );
    }
    match observed_server_certificate(settings, &target).await {
        // The tunnel carried the control plane's own certificate when the
        // presented certificate parses to the pinned key.
        Ok(Some(certificate))
            if latchet_core::tls::peer_key_from_certificate(&certificate)
                .is_ok_and(|key| key == *expected.as_bytes()) =>
        {
            Check::ok(
                "proxy",
                format!(
                    "The outbound proxy {} tunnelled TLS to the control plane without decrypting it.",
                    settings.proxy()
                ),
            )
        }
        Ok(Some(_)) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            String::from(
                "An intercepting proxy is terminating TLS for the control plane: the proxy presented a certificate for a different key than the server has.",
            ),
            String::from(
                "Latchet pins the control plane key, so a proxy that decrypts TLS cannot be used. Add the control endpoint to NO_PROXY, or use a proxy that only tunnels TCP.",
            ),
        ),
        Ok(None) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            format!(
                "The outbound proxy {} accepted the tunnel but no TLS certificate came back from the control plane.",
                settings.proxy()
            ),
            String::from(
                "Check that the proxy forwards the connection; a proxy that answers itself instead of tunnelling cannot be used.",
            ),
        ),
        Err(ProxyError::Authentication) if from_daemon_with_auth => Check::warn(
            "proxy",
            format!(
                "The daemon uses outbound proxy {} with credentials that are not set in this shell, so it could not be probed from here.",
                settings.proxy()
            ),
            String::from(
                "Run latchet doctor with the same LATCHET_PROXY or HTTPS_PROXY environment as the daemon to probe it.",
            ),
        ),
        Err(error) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            format!("The outbound proxy could not be used: {error}."),
            String::from(
                "Check the proxy URL, the credentials in it, and that this host may reach the proxy.",
            ),
        ),
    }
}
