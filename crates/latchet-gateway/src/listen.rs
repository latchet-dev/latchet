//! Validation of `--listen` addresses and derivation of allowed `--from`
//! source ranges for the device listener.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use latchet_core::lan::{is_private, Interfaces, IpNet, NotAttached, Sources};

use crate::limits::MAX_FROM;
use crate::local::Failure;

/// Rejects bind addresses that are wildcard, multicast, broadcast, IPv6
/// link-local, or IPv4-mapped IPv6.
pub fn validate_listen(address: IpAddr) -> Result<IpAddr, Failure> {
    let refused = |why: &str, hint: &str| {
        Failure::invalid(
            &format!("The gateway cannot listen on {address}: {why}."),
            hint,
        )
    };
    const DEFAULT_HINT: &str = "Pass one concrete address of this host, such as 10.0.1.10:7443.";
    if address.is_unspecified() {
        return Err(refused(
            "unspecified addresses (0.0.0.0, ::) are not allowed",
            DEFAULT_HINT,
        ));
    }
    if address.is_multicast() {
        return Err(refused("multicast addresses are not allowed", DEFAULT_HINT));
    }
    if matches!(address, IpAddr::V4(v4) if v4.is_broadcast()) {
        return Err(refused("broadcast addresses are not allowed", DEFAULT_HINT));
    }
    // IPv6 link-local addresses require an interface scope id.
    if matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80) {
        return Err(refused(
            "it is a link-local address",
            "Use another address of this host, such as its private IPv6 or IPv4 address.",
        ));
    }
    // An IPv4 address written in IPv6 form would bypass the IPv4 rules above.
    if address.to_canonical() != address {
        return Err(refused("write the IPv4 address itself", DEFAULT_HINT));
    }
    Ok(address)
}

/// Validates and parses `--from` CIDR ranges for `address`.
pub fn parse_from(address: IpAddr, from: &[String]) -> Result<Vec<IpNet>, Failure> {
    if address.is_loopback() {
        return if from.is_empty() {
            Ok(Vec::new())
        } else {
            Err(Failure::invalid(
                "--from is for a gateway that other machines reach, and this one listens only on this machine.",
                "Pass an address of the device network in --listen, or drop --from.",
            ))
        };
    }
    if from.len() > MAX_FROM {
        return Err(Failure::invalid(
            &format!("The gateway takes at most {MAX_FROM} --from ranges."),
            "Use wider ranges.",
        ));
    }
    if from.is_empty() && !is_private(address) {
        return Err(Failure::invalid(
            &format!(
                "{address} is not a private address, so say who may connect to it with --from."
            ),
            "Add --from with the range that should reach it, such as --from 203.0.113.0/24.",
        ));
    }
    from.iter()
        .map(|text| {
            let net: IpNet = text.parse().map_err(|why| {
                Failure::invalid(
                    &format!("--from {text} is not a range of addresses: {why}."),
                    "Write it as 10.0.1.0/24, or 10.0.1.20/32 for one machine.",
                )
            })?;
            if net.is_ipv4() != address.is_ipv4() {
                return Err(Failure::invalid(
                    &format!(
                        "--from {text} can never connect to {address}: one is IPv4 and the other IPv6."
                    ),
                    "Give a range of the same kind as the address in --listen.",
                ));
            }
            Ok(net)
        })
        .collect()
}

/// Chooses the allowed source ranges for a non-loopback `address` from its
/// interface subnets and any explicit `--from` ranges.
pub fn allowed_sources(
    address: IpAddr,
    subnets: Result<Vec<IpNet>, NotAttached>,
    from: &[IpNet],
) -> Result<Vec<IpNet>, Failure> {
    let subnets = subnets.map_err(|why| match why {
        NotAttached::NotHere => Failure::invalid(
            &format!("This machine does not have the address {address} now."),
            "Pass an address of this host on the device network.",
        ),
        NotAttached::Tunnel => Failure::invalid(
            &format!(
                "{address} is a Latchet tunnel address, not an address of the device network."
            ),
            "Pass this host's address on the local device network in --listen.",
        ),
    })?;
    if !from.is_empty() {
        return Ok(from.to_vec());
    }
    if subnets.iter().all(IpNet::is_single) {
        return Err(Failure::invalid(
            &format!(
                "The subnet of {address} is that one address, so say who may connect to it with --from."
            ),
            "No other machine is in a /32 or /128 subnet; add --from with the range that should reach it.",
        ));
    }
    Ok(subnets)
}

/// The loopback range matching `address`'s IP family.
fn loopback_net(address: IpAddr) -> IpNet {
    match address {
        IpAddr::V4(_) => IpNet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8),
        IpAddr::V6(_) => IpNet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
    }
}

/// Validates `--listen` and `--from` and derives the allowed source ranges
/// using the host's network interfaces.
pub fn resolve_allowed(listen: SocketAddr, from: &[String]) -> Result<Vec<IpNet>, Failure> {
    let address = validate_listen(listen.ip())?;
    let parsed = parse_from(address, from)?;
    if address.is_loopback() {
        return Ok(vec![loopback_net(address)]);
    }
    let interfaces = Interfaces::read().map_err(|error| {
        Failure::new(
            "io_error",
            &format!("The network interfaces could not be listed: {error}."),
            "Check the host network configuration and try again.",
        )
    })?;
    allowed_sources(address, interfaces.subnets_of(address, None, None), &parsed)
}

/// Validates `--listen` and `--from` and builds the `Sources` guard for it.
pub fn resolve_sources(listen: SocketAddr, from: &[String]) -> Result<Arc<Sources>, Failure> {
    let allowed = resolve_allowed(listen, from)?;
    Ok(Sources::new(listen, allowed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn unsafe_listen_addresses_are_rejected_with_hints() {
        for bad in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "fe80::1",
            "::ffff:10.0.1.10",
            "::ffff:0.0.0.0",
        ] {
            let failure = validate_listen(ip(bad)).expect_err(bad);
            assert_eq!(failure.code, "invalid_argument", "{bad}");
            assert!(!failure.hint.is_empty(), "{bad}");
        }
        for ok in ["127.0.0.1", "::1", "10.0.1.10", "fd00::5", "203.0.113.10"] {
            assert_eq!(validate_listen(ip(ok)).unwrap(), ip(ok), "{ok}");
        }
    }

    #[test]
    fn from_rules_check_loopback_private_family_syntax_and_cap() {
        // Loopback allows empty --from and rejects any --from.
        for loopback in ["127.0.0.1", "::1"] {
            assert!(parse_from(ip(loopback), &[]).unwrap().is_empty());
            let err = parse_from(ip(loopback), &["10.0.0.0/8".to_owned()]).expect_err(loopback);
            assert_eq!(err.code, "invalid_argument");
            assert!(!err.hint.is_empty());
        }

        // Non-private requires --from.
        for public in ["203.0.113.10", "2001:db8::10"] {
            let err = parse_from(ip(public), &[]).expect_err(public);
            assert_eq!(err.code, "invalid_argument");
            assert!(err.hint.contains("--from"), "{}", err.hint);
        }
        assert_eq!(
            parse_from(ip("203.0.113.10"), &["203.0.113.0/24".to_owned()]).unwrap(),
            vec![net("203.0.113.0/24")]
        );

        // Private allows empty --from and valid matching CIDRs.
        assert!(parse_from(ip("10.0.1.10"), &[]).unwrap().is_empty());
        assert_eq!(
            parse_from(
                ip("10.0.1.10"),
                &["10.0.1.0/24".to_owned(), "10.0.2.5/32".to_owned()]
            )
            .unwrap(),
            vec![net("10.0.1.0/24"), net("10.0.2.5/32")]
        );

        // Invalid CIDR syntax or host bits set.
        for bad in ["10.0.1.1", "10.0.1.1/24", "10.0.1.0/33", "not-a-cidr"] {
            assert!(
                parse_from(ip("10.0.1.10"), &[bad.to_owned()]).is_err(),
                "{bad}"
            );
        }

        // Mismatched IP family.
        for (listen, from) in [("10.0.1.10", "fd00::/64"), ("fd00::5", "10.0.1.0/24")] {
            let err = parse_from(ip(listen), &[from.to_owned()]).expect_err(from);
            assert_eq!(err.code, "invalid_argument");
            assert!(!err.hint.is_empty());
        }

        // Cap at MAX_FROM.
        let at_cap: Vec<String> = (0..MAX_FROM).map(|i| format!("10.0.{i}.0/24")).collect();
        assert_eq!(
            parse_from(ip("10.0.1.10"), &at_cap).unwrap().len(),
            MAX_FROM
        );
        let over_cap: Vec<String> = (0..=MAX_FROM).map(|i| format!("10.0.{i}.0/24")).collect();
        assert!(parse_from(ip("10.0.1.10"), &over_cap).is_err());
    }

    #[test]
    fn allowed_sources_handles_subnets_host_only_and_tunnel_interfaces() {
        // Private bind defaults to its interface subnets.
        assert_eq!(
            allowed_sources(ip("10.0.1.10"), Ok(vec![net("10.0.1.0/24")]), &[]).unwrap(),
            vec![net("10.0.1.0/24")]
        );

        // Host-only /32 and /128 require --from.
        for (address, alone, explicit) in [
            ("10.0.1.10", "10.0.1.10/32", "10.0.0.0/8"),
            ("fd00::5", "fd00::5/128", "fd00::/64"),
        ] {
            let err = allowed_sources(ip(address), Ok(vec![net(alone)]), &[]).expect_err(alone);
            assert!(err.hint.contains("/32"), "{}", err.hint);
            assert_eq!(
                allowed_sources(ip(address), Ok(vec![net(alone)]), &[net(explicit)]).unwrap(),
                vec![net(explicit)]
            );
        }

        // Tunnel and missing addresses are rejected even when --from is supplied.
        let tunnel = allowed_sources(ip("fd00::1"), Err(NotAttached::Tunnel), &[net("fd00::/64")])
            .expect_err("tunnel");
        assert_eq!(tunnel.code, "invalid_argument");
        assert!(!tunnel.hint.is_empty());

        let missing = allowed_sources(
            ip("10.0.1.10"),
            Err(NotAttached::NotHere),
            &[net("10.0.1.0/24")],
        )
        .expect_err("not here");
        assert_eq!(missing.code, "invalid_argument");
        assert!(!missing.hint.is_empty());
    }

    #[test]
    fn resolve_sources_allows_loopback_and_rejects_unattached_addresses() {
        let sources = resolve_sources("127.0.0.1:7443".parse().unwrap(), &[]).unwrap();
        assert!(sources.allows(ip("127.0.0.1")));
        assert!(sources.allows(ip("127.0.1.5")));
        assert!(!sources.allows(ip("10.0.1.1")));

        let v6 = resolve_sources("[::1]:7443".parse().unwrap(), &[]).unwrap();
        assert!(v6.allows(ip("::1")));
        assert!(!v6.allows(ip("127.0.0.1")));

        assert!(resolve_sources(
            "127.0.0.1:7443".parse().unwrap(),
            &["127.0.0.0/8".to_owned()]
        )
        .is_err());
        assert!(resolve_sources(
            "192.0.2.77:7443".parse().unwrap(),
            &["192.0.2.0/24".to_owned()]
        )
        .is_err());
    }
}
