//! The names of every network on this device and the local address of each.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use latchet_core::state::{LocalNamesWriter, StateLocation};
use latchet_proto::identity::NetworkId;
use latchet_proto::netmap::Netmap;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::networks::{Networks, View};
use crate::{lock_responder, LocalBlock, MappingTable, Ownership, PinnedNames, Records, Responder};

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

/// Divides `room` places among networks that want so many each. Each has an
/// even share, and what one does not need goes to the others in join order.
pub fn shares(wanted: impl Iterator<Item = usize> + Clone, room: usize) -> Vec<usize> {
    let share = room / wanted.clone().count().max(1);
    let mut spare = room
        - wanted
            .clone()
            .map(|wanted| wanted.min(share))
            .sum::<usize>();
    let give = |wanted: usize| {
        let more = wanted.saturating_sub(share).min(spare);
        spare -= more;
        wanted.min(share) + more
    };
    wanted.map(give).collect()
}

/// Cuts the names of the networks to what fits in `room` together.
fn share_room(names: &mut [(NetworkId, Vec<String>)], room: usize) {
    let shares = shares(names.iter().map(|(_, names)| names.len()), room);
    for ((_, names), share) in names.iter_mut().zip(shares) {
        names.truncate(share);
    }
}

/// Which network owns a name, by network id: the place in the join order
/// changes when an earlier network is left.
#[derive(Debug, Default)]
pub(crate) struct Owners {
    ownership: Ownership,
    /// Every network the device is in, also those without a map.
    networks: Vec<NetworkId>,
}

impl Owners {
    fn of(view: &View) -> Self {
        Self {
            ownership: view.ownership().clone(),
            networks: view.networks().collect(),
        }
    }

    pub(crate) fn of_name(&self, name: &str) -> Option<NetworkId> {
        let index = self.ownership.network_of_name(name)?;
        self.networks.get(index).copied()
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
    owners: Mutex<Arc<Owners>>,
    /// The networks at the last call.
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

    /// Learns which network the names of the table belong to and gives up those
    /// of a network the device left.
    ///
    /// A bridge calls it before it has a map: a saved table may not say whose
    /// its names are, and later another network can have their suffix. The view
    /// has every network the device is in: the names of any other go.
    pub fn adopt(&self, view: &View) {
        self.adopt_in(&mut self.pinned(), view, true);
    }

    fn adopt_in(&self, pinned: &mut PinnedNames, view: &View, complete: bool) {
        let now: Vec<NetworkId> = view.networks().collect();
        pinned.adopt(now.len() > 1, |name| {
            now.get(view.ownership().suffix_owner(name)?).copied()
        });
        // A device that has not joined yet has a network without an id.
        if now.is_empty() || now.contains(&NetworkId::NONE) {
            return;
        }
        // The names of a network nothing is known about yet may be among the
        // unknown ones, and it gets their addresses back when it returns.
        // A packet interface gets its networks one after the other, so one that
        // is missing there was only left when it was there before.
        let mut before = self
            .networks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let left = |owner| !now.contains(&owner) && (complete || before.contains(&owner));
        pinned.retire_networks(left, view.is_known_whole());
        *before = now;
    }

    /// Takes the names of every network: pins new peer names, keeps the old
    /// ones, also those of a network that is away, and returns the answerer
    /// records. `read` sees the table, whether
    /// names get IPv6 addresses, and the records before another change.
    pub fn apply<T>(
        &self,
        view: &View,
        read: impl FnOnce(&PinnedNames, bool, &Records) -> T,
    ) -> (Records, T) {
        let mut pinned = self.pinned();
        self.adopt_in(&mut pinned, view, false);
        let ownership = view.ownership();
        // Without any map there is nothing to change.
        if view.is_ready() {
            let maps: HashMap<usize, &Netmap> = view.maps().collect();
            let mut names: Vec<(NetworkId, Vec<String>)> = view
                .networks()
                .enumerate()
                .filter(|(index, _)| ownership.holds_suffix(*index))
                .map(|(index, id)| match maps.get(&index) {
                    Some(map) => (id, peer_names(map)),
                    None => (id, pinned.names_of(id)),
                })
                .collect();
            let networks = view.networks().count();
            share_room(&mut names, pinned.room(networks));
            pinned.sync_owned(
                names.iter().flat_map(|(network, names)| {
                    names.iter().map(|name| (name.as_str(), Some(*network)))
                }),
                networks,
            );
        }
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
        .with_away(view.away_names())
        .with_away_short(&view.away_short_names());
        let records = if ip6 { records } else { records.without_v6() };
        let seen = read(&pinned, ip6, &records);
        (records, seen)
    }

    /// Puts `view` in force, after [apply](Self::apply) took its names and
    /// returned `records`.
    ///
    /// The answerer waits meanwhile, so it cannot map a name for its old owner
    /// once the addresses of that owner are taken back.
    pub fn switch(
        &self,
        networks: &Networks,
        view: &Arc<View>,
        responder: &Mutex<Responder>,
        records: Records,
    ) {
        let mut responder = lock_responder(responder);
        self.forget_moved(view, responder.mapping());
        networks.put_in_force(view);
        responder.set_records(records);
    }

    /// Drops the mapped addresses of names another network owns now, so an
    /// address an application kept does not lead into that network. Call it
    /// before `view` is in force.
    pub fn forget_moved(&self, view: &View, mapping: &MappingTable) {
        let mut before = self
            .owners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Arc::new(Owners::of(view));
        let several = before.networks.len() > 1 || now.networks.len() > 1;
        if several || before.networks != now.networks {
            // One without an owner could get the next network as its owner
            // later, when the device is in a single network again.
            mapping.retain(|name| {
                let owner = now.of_name(name);
                before.of_name(name) == owner && (owner.is_some() || !view.is_known_whole())
            });
        }
        mapping.set_owners(Arc::clone(&now));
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

/// Leaves time for the packets between two updates.
///
/// Taking a map in costs time a network can use up by sending one after the
/// other. The first map is taken in at once; the next one waits so long that
/// updates get a tenth of the time.
#[derive(Debug)]
pub struct Pace {
    next: Instant,
}

impl Default for Pace {
    fn default() -> Self {
        let next = Instant::now();
        Self { next }
    }
}

impl Pace {
    /// Longest wait before the next update.
    const LONGEST: Duration = Duration::from_secs(5);

    /// Waits for a change that may be taken in now. The caller sees the latest
    /// state then, so changes in between cost nothing.
    pub async fn changed(
        &self,
        changes: &mut watch::Receiver<u64>,
    ) -> Result<(), watch::error::RecvError> {
        tokio::time::sleep_until(self.next).await;
        changes.changed().await
    }

    /// Runs one update.
    pub fn update<T>(&mut self, update: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let done = update();
        let end = Instant::now();
        self.next = end + ((end - start) * 9).min(Self::LONGEST);
        done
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

    use crate::ownership::Claims;
    use latchet_proto::identity::NodeName;

    const NODES: [&str; 2] = ["db", "web"];

    /// A map of the network `id` with these peers.
    fn map_of(id: u8, suffix: &str, peers: impl IntoIterator<Item = String>) -> Netmap {
        let mut map = crate::dns::block_fixture().2;
        map.network.id = NetworkId::from_bytes([id; 16]);
        map.network.suffix = suffix.to_owned();
        let peer = map.peers[0].clone();
        map.peers = peers
            .into_iter()
            .map(|name| {
                let mut peer = peer.clone();
                peer.name = NodeName::parse(&name).unwrap();
                peer
            })
            .collect();
        map
    }

    fn alpha() -> Netmap {
        map_of(1, "alpha-fox", NODES.map(String::from))
    }

    /// The view of networks that are here, or away with what they had.
    fn view(networks: &[(&Netmap, bool)]) -> Arc<View> {
        let parts: Vec<_> = networks
            .iter()
            .map(|(map, here)| {
                let saved = Claims::from_map(map, "", true);
                (map.network.id, "", here.then_some(*map), Some(saved))
            })
            .collect();
        Arc::new(View::of_parts(&parts))
    }

    /// A state directory, removed at the end of the test.
    struct Saved(std::path::PathBuf);

    impl Saved {
        fn new(tag: &str) -> Self {
            let name = format!("latchet-names-{tag}-{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// The table as it is after a start.
        fn start(&self) -> LocalNames {
            let block = crate::dns::block_fixture().0;
            LocalNames::new(block, [7; 16], &StateLocation::directory(&self.0), false)
        }
    }

    impl Drop for Saved {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn addresses(names: &LocalNames) -> [Option<Ipv4Addr>; 2] {
        NODES.map(|node| names.address_of(&format!("{node}.alpha-fox")))
    }

    #[test]
    fn another_network_takes_no_address_of_one_that_is_away() {
        let saved = Saved::new("away");
        let first = alpha();
        let second = |round: usize, count| {
            map_of(2, "beta-owl", (0..count).map(|n| format!("r{round}-{n}")))
        };
        let names = saved.start();
        names.apply(
            &view(&[(&first, true), (&second(0, 2), true)]),
            |_, _, _| (),
        );
        let before = addresses(&names);
        assert!(before.iter().all(Option::is_some));
        drop(names);

        let names = saved.start();
        names.adopt(&view(&[(&first, false), (&second(0, 2), false)]));
        for round in 1..4 {
            let second = second(round, 10_000);
            names.apply(&view(&[(&first, false), (&second, true)]), |_, _, _| ());
            assert_eq!(addresses(&names), before, "round {round}");
        }
        names.apply(
            &view(&[(&first, true), (&second(4, 9), true)]),
            |_, _, _| (),
        );
        assert_eq!(addresses(&names), before);
    }

    #[test]
    fn leaving_a_network_keeps_the_addresses_of_one_that_is_away() {
        for known in [true, false] {
            let saved = Saved::new(&format!("leave-{known}"));
            let (first, second) = (alpha(), map_of(2, "beta-owl", NODES.map(String::from)));
            let names = saved.start();
            names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
            let before = addresses(&names);
            let gone = names.address_of("db.beta-owl").unwrap();
            drop(names);

            // What the first network had may not be known either.
            let away = |networks: &[&Netmap]| {
                let parts: Vec<_> = networks
                    .iter()
                    .map(|map| {
                        let saved = Claims::from_map(map, "", true);
                        let saved = (known || map.network.id != first.network.id).then_some(saved);
                        (map.network.id, "", None, saved)
                    })
                    .collect();
                View::of_parts(&parts)
            };
            let names = saved.start();
            names.adopt(&away(&[&first, &second]));
            names.adopt(&away(&[&first]));
            assert_eq!(names.name_of(gone), None);
            names.apply(&view(&[(&first, true)]), |_, _, _| ());
            assert_eq!(addresses(&names), before, "{known}");
        }
    }

    /// Also when nothing is connected in between, as on a host that takes the
    /// node off first.
    #[test]
    fn a_name_of_a_network_that_was_left_does_not_lead_to_the_next_owner() {
        let block = crate::dns::block_fixture().0;
        let with_name = |byte, suffix, name: Option<&str>| {
            let mut map = map_of(byte, suffix, NODES.map(String::from));
            let mut entry = map.names.take().unwrap().swap_remove(0);
            map.names = name.map(|name| {
                entry.name = name.to_owned();
                vec![entry]
            });
            map
        };
        let name = "crm.example.com";
        let first = with_name(1, "alpha-fox", Some(name));
        let second = with_name(2, "beta-owl", None);
        let later = with_name(2, "beta-owl", Some(name));
        let both_away = view(&[(&first, false), (&second, false)]);
        for steps in [
            vec![view(&[(&first, true), (&second, false)]), both_away.clone()],
            vec![view(&[(&first, true)]), view(&[(&first, false)]), both_away],
        ] {
            let names = LocalNames::new(block, [7; 16], &StateLocation::Memory, false);
            let responder = Responder::for_block(block, 64, 300_000);
            let mapping = responder.mapping().clone();
            names.forget_moved(&steps[0], &mapping);
            let address = mapping.bind(name, 0).unwrap();
            for step in &steps[1..] {
                names.forget_moved(step, &mapping);
                assert_eq!(mapping.lookup(address, 1).as_deref(), Some(name));
            }
            names.forget_moved(&view(&[(&second, false)]), &mapping);
            names.forget_moved(&view(&[(&later, true)]), &mapping);
            assert_eq!(mapping.lookup(address, 1), None);
        }
    }

    /// A page of one network can make a browser look up any number of its names.
    #[test]
    fn a_network_does_not_get_the_mapped_addresses_of_another() {
        let block = crate::dns::block_fixture().0;
        let with_name = |byte, suffix, name: &str| {
            let mut map = map_of(byte, suffix, NODES.map(String::from));
            let mut entry = map.names.take().unwrap().swap_remove(0);
            entry.name = name.to_owned();
            map.names = Some(vec![entry]);
            map
        };
        let first = with_name(1, "alpha-fox", "*.crm.example");
        let second = with_name(2, "beta-owl", "*.b.example");
        let names = LocalNames::new(block, [7; 16], &StateLocation::Memory, false);
        let mapping = Responder::for_block(block, 256, 300_000).mapping().clone();
        names.forget_moved(&view(&[(&first, true)]), &mapping);
        let of_first: Vec<_> = (0..200)
            .map(|name| mapping.bind(&format!("n{name}.crm.example"), 0).unwrap())
            .collect();
        names.forget_moved(&view(&[(&first, true), (&second, true)]), &mapping);
        let mut taken = std::collections::HashSet::new();
        for name in 0..40_000 {
            let name = format!("n{name}.b.example");
            taken.insert(mapping.bind(&name, 1).unwrap());
        }
        assert!(of_first.iter().all(|address| !taken.contains(address)));
        // Each has half of the room, and the first one still gets addresses.
        let kept = of_first.iter();
        let kept = kept.filter(|address| mapping.lookup(**address, 2).is_some());
        assert_eq!(kept.count(), 128);
        let new = mapping.bind("new.crm.example", 3).unwrap();
        assert!(!taken.contains(&new));
        // An address is used again only after all the others of its network.
        let mut before: Vec<_> = Vec::new();
        for name in 0..5_000 {
            let name = format!("o{name}.b.example");
            before.push(mapping.bind(&name, 4).unwrap());
            let own = mapping.bind(&format!("p{}.crm.example", before.len()), 4);
            assert!(!taken.contains(&own.unwrap()));
        }
        let newest = before[4_999];
        let distance = before.iter().rev().skip(1).position(|at| *at == newest);
        assert!(distance.unwrap() > 1_000, "{distance:?}");
        // Also after the second one lost all its names.
        names.forget_moved(&view(&[(&first, true)]), &mapping);
        for name in 0..2_000 {
            let name = format!("m{name}.crm.example");
            assert!(!taken.contains(&mapping.bind(&name, 4).unwrap()));
        }
    }

    /// The device was in the second network only for a while.
    #[test]
    fn a_name_no_network_has_loses_its_address_before_another_one_takes_it() {
        let block = crate::dns::block_fixture().0;
        let bare = |byte, suffix| {
            let mut map = map_of(byte, suffix, NODES.map(String::from));
            map.names = None;
            map
        };
        let (first, second) = (bare(1, "alpha-fox"), bare(2, "beta-owl"));
        let names = LocalNames::new(block, [7; 16], &StateLocation::Memory, false);
        let mapping = Responder::for_block(block, 64, 300_000).mapping().clone();
        names.forget_moved(&view(&[(&first, true)]), &mapping);
        let address = mapping.bind("crm.example.com", 0).unwrap();
        names.forget_moved(&view(&[(&first, true)]), &mapping);
        assert!(mapping.lookup(address, 1).is_some());
        names.forget_moved(&view(&[(&first, true), (&second, true)]), &mapping);
        names.forget_moved(&view(&[(&second, true)]), &mapping);
        assert_eq!(mapping.lookup(address, 1), None);
    }

    #[test]
    fn a_suffix_that_changes_hands_after_a_start_takes_no_address_along() {
        let saved = Saved::new("suffix");
        let (first, second) = (alpha(), map_of(2, "beta-owl", NODES.map(String::from)));
        let names = saved.start();
        names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
        let before = addresses(&names);
        drop(names);

        let names = saved.start();
        names.adopt(&view(&[(&first, false), (&second, false)]));
        let mut second = second;
        second.network.suffix = first.network.suffix.clone();
        names.apply(&view(&[(&second, true)]), |_, _, _| ());
        for (old, new) in before.into_iter().zip(addresses(&names)) {
            assert!(new.is_some() && new != old);
            assert_eq!(names.name_of(old.unwrap()), None);
        }
    }

    /// The device was renamed out of a suffix, or left its network while no
    /// bridge ran. Whoever has the suffix next gets none of the addresses.
    #[test]
    fn a_suffix_given_up_before_a_start_takes_no_address_along() {
        for left in [false, true] {
            let saved = Saved::new(&format!("given-up-{left}"));
            let mut first = alpha();
            let mut second = map_of(2, "beta-owl", NODES.map(String::from));
            let names = saved.start();
            names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
            let before = addresses(&names);
            let suffix = std::mem::replace(&mut first.network.suffix, String::from("gamma-elk"));
            if !left {
                names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
            }
            drop(names);

            second.network.suffix = suffix;
            let names = saved.start();
            if left {
                names.adopt(&view(&[(&second, false)]));
                names.apply(&view(&[(&second, true)]), |_, _, _| ());
            } else {
                names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
            }
            for (old, new) in before.into_iter().zip(addresses(&names)) {
                assert!(new.is_some() && new != old, "{left}");
                assert_eq!(names.name_of(old.unwrap()), None);
            }
        }
    }

    /// As a packet interface does at every start.
    #[test]
    fn networks_added_one_after_the_other_keep_their_addresses() {
        let saved = Saved::new("one-by-one");
        let (first, second) = (alpha(), map_of(2, "beta-owl", NODES.map(String::from)));
        let mut before = None;
        for start in 0..3 {
            let names = saved.start();
            names.apply(&view(&[(&first, true)]), |_, _, _| ());
            names.apply(&view(&[(&first, true), (&second, true)]), |_, _, _| ());
            let now = (addresses(&names), names.address_of("db.beta-owl"));
            assert!(now.1.is_some());
            assert_eq!(*before.get_or_insert(now), now, "{start}");
        }
    }

    /// Whoever takes the view and then looks an address up must never get a
    /// name of the old owner with a view of the new one.
    #[tokio::test]
    async fn old_addresses_are_taken_back_before_the_view_changes() {
        let mut second = map_of(2, "alpha-fox", NODES.map(String::from));
        second.names = None;
        let first = alpha();
        let block = crate::dns::block_fixture().0;
        let networks = Networks::new(Vec::new(), None);
        let names = LocalNames::new(block, [7; 16], &StateLocation::Memory, false);
        let responder = Mutex::new(Responder::for_block(block, 8, 60_000));
        let both = view(&[(&first, true), (&second, true)]);
        let (records, ()) = names.apply(&both, |_, _, _| ());
        names.switch(&networks, &both, &responder, records);
        let old = addresses(&names)[0].unwrap();
        let api = lock_responder(&responder)
            .mapping()
            .bind("api.example.com", 0)
            .unwrap();

        let left = view(&[(&second, true)]);
        let (records, ()) = names.apply(&left, |pinned, _, _| {
            assert_eq!(networks.view().first(), Some(first.network.id));
            assert_eq!(pinned.name_of(old), None);
        });
        assert_eq!(networks.view().first(), Some(first.network.id));
        names.switch(&networks, &left, &responder, records);
        assert_eq!(networks.view().first(), Some(second.network.id));
        assert_eq!(names.name_of(old), None);
        assert_eq!(lock_responder(&responder).mapping().lookup(api, 1), None);
    }

    #[tokio::test]
    async fn the_first_change_is_taken_in_at_once_and_the_next_after_a_rest() {
        let (sender, mut changes) = watch::channel(0);
        let mut pace = Pace::default();
        assert!(pace.next <= Instant::now());
        let start = Instant::now();
        pace.update(|| std::thread::sleep(Duration::from_millis(20)));
        sender.send_replace(1);
        pace.changed(&mut changes).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(200));
    }
}
