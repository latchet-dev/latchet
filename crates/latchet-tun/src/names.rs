//! The names of every network on this device and the local address of each.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use latchet_core::state::{LocalNamesWriter, StateLocation};
use latchet_proto::identity::NetworkId;
use latchet_proto::netmap::Netmap;

use crate::networks::View;
use crate::{LocalBlock, MappingTable, Ownership, PinnedNames, Records};

/// The full names of the peers of a map, as keys of the pinned table.
///
/// Only node names are pinned: a custom name can move between nodes, so it is
/// answered from the mapping table and chooses its node per connection.
pub fn peer_names(map: &Netmap) -> Vec<String> {
    let suffix = map.network.suffix.as_str();
    let own = map.self_node.name.with_suffix(suffix).to_ascii_lowercase();
    map.named_peers()
        .map(|peer| peer.name.with_suffix(suffix).to_ascii_lowercase())
        .filter(|name| *name != own)
        .collect()
}

/// The pinned table saved in `location` for this block and seed, or an empty
/// one when there is none or it cannot be used.
pub fn restore_pinned(location: &StateLocation, block: LocalBlock, seed: [u8; 16]) -> PinnedNames {
    let saved = latchet_core::state::load_local_names(location).map_err(|error| error.message);
    PinnedNames::restore(block, seed, saved)
}

/// Cuts the names of the networks to what fits in `room` together. Each has an
/// even share, and what one does not need goes to the others in join order.
fn share_room(names: &mut [(NetworkId, Vec<String>)], room: usize) {
    let share = room / names.len().max(1);
    let least = |names: &Vec<String>| names.len().min(share);
    let mut spare = room - names.iter().map(|(_, names)| least(names)).sum::<usize>();
    for (_, names) in names {
        let more = (names.len() - least(names)).min(spare);
        spare -= more;
        names.truncate(least(names) + more);
    }
}

/// Which network owns a name, by network id: the place in the join order
/// changes when an earlier network is left.
#[derive(Default)]
struct Owners {
    ownership: Ownership,
    networks: Vec<Option<NetworkId>>,
    /// Every network the device is in, also those without a map.
    joined: Vec<NetworkId>,
}

impl Owners {
    fn of(view: &View) -> Self {
        let mut networks = Vec::new();
        for (index, map) in view.maps() {
            networks.resize(index + 1, None);
            networks[index] = Some(map.network.id);
        }
        Self {
            ownership: view.ownership().clone(),
            networks,
            joined: view.networks().collect(),
        }
    }

    fn of_name(&self, name: &str) -> Option<NetworkId> {
        let index = self.ownership.network_of_name(name)?;
        *self.networks.get(index)?
    }
}

/// The peer names of one interface and where they point on this host.
pub struct LocalNames {
    block: LocalBlock,
    pinned: Mutex<PinnedNames>,
    /// Whether the device carries IPv6; off for the rest of the run once the
    /// guard found the overlay leaking.
    ip6: AtomicBool,
    /// Saves the table after a change, when the node has a state directory.
    writer: Option<LocalNamesWriter>,
    /// Who owned the names at the last [forget_moved](Self::forget_moved).
    owners: Mutex<Owners>,
    /// The networks at the last [apply](Self::apply).
    networks: Mutex<Vec<NetworkId>>,
}

impl LocalNames {
    /// The table on `block` with the node's address seed, as it was saved in
    /// `location`. `ip6` says whether the adapter carries IPv6, which decides
    /// the IPv6 hosts lines.
    pub fn new(block: LocalBlock, seed: [u8; 16], location: &StateLocation, ip6: bool) -> Self {
        Self {
            block,
            pinned: Mutex::new(restore_pinned(location, block, seed)),
            ip6: AtomicBool::new(ip6),
            writer: LocalNamesWriter::start(location),
            owners: Mutex::default(),
            networks: Mutex::default(),
        }
    }

    /// The block the addresses are in.
    pub fn block(&self) -> LocalBlock {
        self.block
    }

    /// Stops giving IPv6 addresses to names from the next [apply](Self::apply).
    pub fn withdraw_ipv6(&self) {
        self.ip6.store(false, Ordering::Release);
    }

    /// True while names get IPv6 addresses: the device carries IPv6 and it
    /// was not taken off.
    pub fn has_ipv6(&self) -> bool {
        self.ip6.load(Ordering::Acquire)
    }

    fn pinned(&self) -> MutexGuard<'_, PinnedNames> {
        // Every change under the lock is one `sync` call that leaves the table
        // whole, so a panic elsewhere cannot leave it half updated.
        self.pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The table itself, for tests of what is built on it.
    #[doc(hidden)]
    pub fn pinned_for_test(&self) -> MutexGuard<'_, PinnedNames> {
        self.pinned()
    }

    /// Takes the names of every network: pins new peer names, keeps the old
    /// ones and returns the answerer records. `read` sees the table, whether
    /// names get IPv6 addresses, and the records before another change.
    pub fn apply<T>(
        &self,
        view: &View,
        read: impl FnOnce(&PinnedNames, bool, &Records) -> T,
    ) -> (Records, T) {
        let mut pinned = self.pinned();
        {
            let now: Vec<NetworkId> = view.networks().collect();
            let mut before = self
                .networks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for left in before.iter().filter(|id| !now.contains(id)) {
                pinned.retire_network(*left);
            }
            *before = now;
        }
        let ownership = view.ownership();
        let mut names: Vec<(NetworkId, Vec<String>)> = view
            .maps()
            .filter(|(index, _)| ownership.holds_suffix(*index))
            .map(|(_, map)| (map.network.id, peer_names(map)))
            .collect();
        share_room(&mut names, crate::pinned::MAX_REMEMBERED);
        pinned.sync_owned(
            names.iter().flat_map(|(network, names)| {
                names.iter().map(|name| (name.as_str(), Some(*network)))
            }),
        );
        if let Some(writer) = &self.writer {
            if let Some(bytes) = pinned.take_unsaved() {
                writer.save(bytes);
            }
        }
        let ip6 = self.ip6.load(Ordering::Acquire);
        let records = Records::join(
            view.maps()
                .map(|(index, map)| (index, Records::from_block(map, self.block, &pinned)))
                .collect(),
            ownership,
        )
        .with_away(view.away_names());
        let records = if ip6 { records } else { records.without_v6() };
        let seen = read(&pinned, ip6, &records);
        (records, seen)
    }

    /// Drops the mapped addresses of names another network owns now, so an
    /// address an application kept does not lead into that network. Call it
    /// before the answerer gets the new records.
    pub fn forget_moved(&self, view: &View, mapping: &MappingTable) {
        let mut before = self
            .owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Owners::of(view);
        let several = before.networks.len() > 1 || now.networks.len() > 1;
        if several || before.joined != now.joined {
            mapping.retain(|name| before.of_name(name) == now.of_name(name));
        }
        *before = now;
    }

    /// The live peer name behind a pinned address.
    pub fn name_of(&self, address: Ipv4Addr) -> Option<String> {
        self.pinned().name_of(address).map(str::to_owned)
    }

    /// The pinned address of a live peer name.
    pub fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        self.pinned().address_of(name)
    }

    /// Every pinned address in use.
    pub fn active(&self) -> Vec<Ipv4Addr> {
        self.pinned().iter().map(|(_, address)| address).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_network_leaves_the_others_their_share_of_addresses() {
        let of = |byte, count: usize| {
            let names = (0..count).map(|index| format!("n{index}")).collect();
            (NetworkId::from_bytes([byte; 16]), names)
        };
        let cut = |mut names: Vec<(NetworkId, Vec<String>)>| {
            share_room(&mut names, 100);
            let counts = names.iter().map(|(_, names)| names.len());
            counts.collect::<Vec<_>>()
        };
        assert_eq!(cut(vec![of(1, 90)]), [90]);
        assert_eq!(cut(vec![of(1, 90), of(2, 10)]), [90, 10]);
        assert_eq!(cut(vec![of(1, 90), of(2, 90)]), [50, 50]);
        assert_eq!(cut(vec![of(1, 90), of(2, 40), of(3, 2)]), [65, 33, 2]);
        assert_eq!(cut(Vec::new()), [0; 0]);
    }
}
