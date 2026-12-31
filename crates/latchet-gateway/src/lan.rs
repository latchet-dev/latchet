//! Which addresses of the local network the gateway may stand in for.
//!
//! This keeps a typing mistake, or a host that moved to another network, from
//! publishing a machine nobody meant. It does not hold back a person with
//! access to this host, who can connect to any address from here anyway.

use std::net::IpAddr;

use latchet_core::lan::Interfaces;

/// Why the gateway does not connect to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No other machine can have it.
    NotAMachine,
    /// It is an address of this host.
    ThisHost,
    /// No interface of this host is in its subnet.
    NotAttached,
}

impl Refused {
    /// The code `devices` shows for a device that is not served because of it.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAMachine => "address_not_allowed",
            Self::ThisHost => "address_is_this_host",
            Self::NotAttached => "address_not_local",
        }
    }

    /// The refusal behind a code.
    pub fn parse(code: &str) -> Option<Self> {
        [Self::NotAMachine, Self::ThisHost, Self::NotAttached]
            .into_iter()
            .find(|refused| refused.code() == code)
    }

    /// What is wrong with `address` and what to do about it.
    pub fn explain(self, address: IpAddr) -> (String, &'static str) {
        match self {
            Self::NotAMachine => (
                format!("{address} is not the address of one machine on the local network."),
                "Pass the machine's own address, such as 10.0.1.23.",
            ),
            Self::ThisHost => (
                format!("{address} is an address of this host."),
                "To publish a service of this host, run Latchet here instead.",
            ),
            Self::NotAttached => (
                format!("{address} is not in a network this host is attached to."),
                "Run the gateway on a host in the same subnet as the machine.",
            ),
        }
    }
}

/// Checks `address` against the interfaces this host has now.
pub fn check(address: IpAddr, interfaces: &Interfaces) -> Result<(), Refused> {
    let single = match address {
        IpAddr::V4(v4) => !v4.is_broadcast() && !v4.is_link_local(),
        // An IPv4 address in IPv6 form would be compared with no interface.
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_none() && v6.segments()[0] & 0xffc0 != 0xfe80,
    };
    if !single || address.is_unspecified() || address.is_multicast() || address.is_loopback() {
        return Err(Refused::NotAMachine);
    }
    if interfaces.has(address) {
        return Err(Refused::ThisHost);
    }
    let subnet = interfaces
        .subnet_holding(address)
        .ok_or(Refused::NotAttached)?;
    if subnet.is_edge(address) {
        return Err(Refused::NotAMachine);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_that_are_not_one_other_machine_here_are_refused() {
        let interfaces = Interfaces::read().unwrap();
        for bad in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "224.0.0.251",
            "ff02::fb",
            "255.255.255.255",
            "::ffff:10.0.1.23",
        ] {
            let address = bad.parse().unwrap();
            assert_eq!(
                check(address, &interfaces),
                Err(Refused::NotAMachine),
                "{bad}"
            );
        }
        // Ranges for documentation, which no interface has.
        for away in ["192.0.2.7", "2001:db8::7"] {
            let address = away.parse().unwrap();
            assert_eq!(
                check(address, &interfaces),
                Err(Refused::NotAttached),
                "{away}"
            );
        }
    }
}
