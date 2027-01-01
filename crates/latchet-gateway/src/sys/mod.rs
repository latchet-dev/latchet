//! Everything that depends on the operating system.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(not(unix))]
mod unsupported;
#[cfg(not(unix))]
pub use unsupported::*;

/// A parsed snapshot of the kernel's ARP table, holding only complete entries.
#[derive(Debug, Clone, Default)]
pub struct ArpTable {
    entries: HashMap<IpAddr, Vec<(String, String)>>,
}

impl ArpTable {
    /// Parses `/proc/self/net/arp`: IP address, type, flags, hardware address,
    /// mask and device. Incomplete entries are ignored and hardware addresses
    /// are normalized to ASCII lowercase.
    pub fn parse(table: &str) -> Self {
        /// The kernel knows the hardware address.
        const COMPLETE: u32 = 0x2;
        let mut entries: HashMap<IpAddr, Vec<(String, String)>> = HashMap::new();
        for line in table.lines().skip(1) {
            let mut fields = line.split_ascii_whitespace();
            let Some(ip) = fields.next().and_then(|field| field.parse::<IpAddr>().ok()) else {
                continue;
            };
            let Some(flags) = fields
                .nth(1)
                .and_then(|field| field.strip_prefix("0x"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            else {
                continue;
            };
            if flags & COMPLETE == 0 {
                continue;
            }
            let Some(hardware) = fields.next() else {
                continue;
            };
            let Some(device) = fields.nth(1) else {
                continue;
            };
            entries
                .entry(ip)
                .or_default()
                .push((device.to_owned(), hardware.to_ascii_lowercase()));
        }
        Self { entries }
    }

    /// Looks up the hardware address of `address` on one of `interfaces`.
    /// Other interfaces are left out, as anyone there can claim the address.
    /// Two of `interfaces` that disagree say nothing.
    pub fn lookup(&self, address: IpAddr, interfaces: &[&str]) -> io::Result<String> {
        let entries = self
            .entries
            .get(&address)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mut found = entries
            .iter()
            .filter(|(device, _)| interfaces.contains(&device.as_str()))
            .map(|(_, hardware)| hardware.as_str());
        match found.next() {
            Some(first) if found.all(|other| other == first) => Ok(first.to_owned()),
            _ => Err(io::ErrorKind::NotFound.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_table_lookup_matches_complete_interface_and_conflict_rules() {
        let raw = "IP address       HW type     Flags       HW address            Mask     Device
10.0.1.23        0x1         0x2         02:42:AC:11:00:02     *        eth0
10.0.1.2         0x1         0x6         02:42:ac:11:00:09     *        eth0
10.0.1.24        0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.1.25        0x1         0x2         02:42:ac:11:00:03     *        eth0
10.0.1.25        0x1         0x2         02:42:ac:11:00:04     *        eth1
10.0.1.26        0x1         0x2         02:42:AC:11:00:05     *        eth0
10.0.1.26        0x1         0x2         02:42:ac:11:00:05     *        eth1
not-an-ip        0x1         0x2         02:42:ac:11:00:06     *        eth0
10.0.1.27        0x1         bad         02:42:ac:11:00:07     *        eth0
10.0.1.28        0x1         0x2         02:42:ac:11:00:08     *
";
        let table = ArpTable::parse(raw);
        let on = |address: &str, interfaces: &[&str]| {
            table.lookup(address.parse().unwrap(), interfaces).ok()
        };
        assert_eq!(
            on("10.0.1.23", &["eth0", "eth1"]).as_deref(),
            Some("02:42:ac:11:00:02")
        );
        assert_eq!(on("10.0.1.23", &["eth1"]), None);
        assert_eq!(
            on("10.0.1.2", &["eth0"]).as_deref(),
            Some("02:42:ac:11:00:09")
        );
        assert_eq!(on("10.0.1.24", &["eth0", "eth1"]), None);
        assert_eq!(
            on("10.0.1.25", &["eth0"]).as_deref(),
            Some("02:42:ac:11:00:03")
        );
        assert_eq!(
            on("10.0.1.25", &["eth1"]).as_deref(),
            Some("02:42:ac:11:00:04")
        );
        assert_eq!(on("10.0.1.25", &["eth0", "eth1"]), None);
        assert_eq!(
            on("10.0.1.26", &["eth0", "eth1"]).as_deref(),
            Some("02:42:ac:11:00:05")
        );
        for unknown in ["10.0.1.27", "10.0.1.28", "10.0.1.29"] {
            assert_eq!(on(unknown, &["eth0", "eth1"]), None, "{unknown}");
        }
        assert_eq!(
            table
                .lookup("10.0.1.25".parse().unwrap(), &["eth0", "eth1"])
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }
}
