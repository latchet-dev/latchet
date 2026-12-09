// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors

//! Addresses that clients can use to reach a relay.

use std::net::{IpAddr, SocketAddr};

use latchet_proto::ip::EndpointAddr;

use crate::RelayError;

/// Resolves a relay endpoint before it is announced or registered. Explicit IP
/// addresses retain their family; a DNS name must have a usable IPv4 address.
pub async fn resolve(text: &str) -> Result<EndpointAddr, RelayError> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return endpoint(address).ok_or(RelayError::Advertise(text.to_owned()));
    }
    let error = || RelayError::Advertise(text.to_owned());
    let addresses = tokio::net::lookup_host(text).await.map_err(|_| error())?;
    addresses
        .filter(SocketAddr::is_ipv4)
        .find_map(endpoint)
        .ok_or_else(error)
}

/// Builds a map endpoint from a concrete listener or a resolved address.
pub fn endpoint(address: SocketAddr) -> Option<EndpointAddr> {
    let ip = address.ip();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return None;
    }
    EndpointAddr::from_socket_addr(address)
}
