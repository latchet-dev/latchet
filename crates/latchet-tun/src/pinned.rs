//! Local IPv4 addresses pinned to peer names.
//!
//! In TUN mode a peer is reached by name, and the host needs an IPv4 address
//! for that name. The address is local to this machine: it comes from the
//! pinned part of the chosen block and never leaves the host. An application
//! may keep an address it resolved for a long time, so a name keeps its address
//! for as long as the table lives: names are only ever added into free slots,
//! never moved, and a name that leaves the network map leaves a tombstone that
//! keeps its slot until the slot is really needed.
//!
//! The first slot a name tries is derived from a per-node random seed and the
//! name, so a restart with the same seed and the same names gives every name
//! the same address. The hash only spreads names over the slots; nothing about
//! it is secret or security relevant.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

use crate::block::LocalBlock;
use crate::mapping;

/// Usable addresses of the pinned range: a /18 without its first and last
/// address.
pub const PINNED_SLOTS: u16 = 16_382;

/// Live names plus tombstones the table keeps before it gives up the oldest
/// tombstone for a new name.
pub const MAX_REMEMBERED: usize = 12_000;

/// Slots a new name probes before the oldest tombstone is given up.
pub const MAX_PROBE: u16 = 64;

/// Domain separation for the slot hash.
const SLOT_DOMAIN: &[u8] = b"latchet local-addr v1";

#[derive(Debug, Clone)]
struct Slot {
    name: String,
    /// Set while the name is absent from the network map: the order the
    /// tombstone was made in, oldest first.
    tombstone: Option<u64>,
}

/// The name to address table of one node.
#[derive(Debug, Clone)]
pub struct PinnedNames {
    block: LocalBlock,
    seed: [u8; 16],
    /// Occupied slots, live or tombstone, by slot index.
    slots: BTreeMap<u16, Slot>,
    /// Every name with a slot, live or tombstone.
    by_name: HashMap<String, u16>,
    /// Tombstones by age.
    tombstones: BTreeMap<u64, u16>,
    next_tombstone: u64,
}

impl PinnedNames {
    /// An empty table for one block and one seed.
    pub fn new(block: LocalBlock, seed: [u8; 16]) -> Self {
        Self {
            block,
            seed,
            slots: BTreeMap::new(),
            by_name: HashMap::new(),
            tombstones: BTreeMap::new(),
            next_tombstone: 0,
        }
    }

    /// The block the addresses are in.
    pub fn block(&self) -> LocalBlock {
        self.block
    }

    /// The number of live names.
    pub fn len(&self) -> usize {
        self.slots.len() - self.tombstones.len()
    }

    /// True when no name is live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Makes the table hold exactly `names` as live names.
    ///
    /// Names are full names (`db.<suffix>`); case and a trailing dot do not
    /// matter, and a name that is not a valid host name is left out. The first
    /// call places every name in the order of its first slot and then its name,
    /// so the result does not depend on the order the caller passes. Later calls
    /// never move a live name: a name that is gone becomes a tombstone, a name
    /// that comes back takes its old slot, and a new name takes a free slot.
    pub fn sync<'a, I>(&mut self, names: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        let wanted: HashSet<String> = names.into_iter().filter_map(mapping::normalize).collect();
        let gone: Vec<String> = self
            .slots
            .values()
            .filter(|slot| slot.tombstone.is_none() && !wanted.contains(&slot.name))
            .map(|slot| slot.name.clone())
            .collect();
        for name in gone {
            self.bury(&name);
        }
        let mut new = Vec::new();
        for name in wanted {
            match self.by_name.get(&name).copied() {
                Some(index) => self.revive(index),
                None => new.push((self.first_slot(&name), name)),
            }
        }
        new.sort_unstable();
        for (first, name) in new {
            self.insert(first, name);
        }
    }

    /// The address of a live name.
    pub fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        let name = mapping::normalize(name)?;
        let index = *self.by_name.get(&name)?;
        self.slots
            .get(&index)
            .filter(|slot| slot.tombstone.is_none())
            .map(|_| self.address(index))
    }

    /// The live name behind an address, or `None` for any other address,
    /// including a tombstone's.
    pub fn name_of(&self, address: Ipv4Addr) -> Option<&str> {
        let index = self.index(address)?;
        self.slots
            .get(&index)
            .filter(|slot| slot.tombstone.is_none())
            .map(|slot| slot.name.as_str())
    }

    /// Every live name and its address, in address order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Ipv4Addr)> + '_ {
        self.slots
            .iter()
            .filter(|(_, slot)| slot.tombstone.is_none())
            .map(|(index, slot)| (slot.name.as_str(), self.address(*index)))
    }

    /// Moves the table to another block. Every name keeps its offset, so the
    /// same seed and names give the same last two bytes in any block.
    pub fn rebuild(&mut self, block: LocalBlock) {
        self.block = block;
    }

    fn address(&self, index: u16) -> Ipv4Addr {
        let base = u32::from(self.block.pinned().network());
        Ipv4Addr::from(base + 1 + u32::from(index))
    }

    fn index(&self, address: Ipv4Addr) -> Option<u16> {
        if !self.block.pinned().contains(address) {
            return None;
        }
        let offset = u32::from(address) - u32::from(self.block.pinned().network());
        let index = offset.checked_sub(1)?;
        u16::try_from(index)
            .ok()
            .filter(|index| *index < PINNED_SLOTS)
    }

    fn first_slot(&self, name: &str) -> u16 {
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(SLOT_DOMAIN);
        context.update(&self.seed);
        context.update(name.as_bytes());
        let digest = context.finish();
        let bytes = digest.as_ref();
        let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        (value % u32::from(PINNED_SLOTS)) as u16
    }

    fn bury(&mut self, name: &str) {
        let Some(&index) = self.by_name.get(name) else {
            return;
        };
        let Some(slot) = self.slots.get_mut(&index) else {
            return;
        };
        if slot.tombstone.is_some() {
            return;
        }
        let age = self.next_tombstone;
        self.next_tombstone += 1;
        slot.tombstone = Some(age);
        self.tombstones.insert(age, index);
    }

    fn revive(&mut self, index: u16) {
        if let Some(slot) = self.slots.get_mut(&index) {
            if let Some(age) = slot.tombstone.take() {
                self.tombstones.remove(&age);
            }
        }
    }

    /// Gives up the oldest tombstone, freeing its slot and forgetting its name.
    fn reclaim_oldest(&mut self) -> bool {
        let Some((_, index)) = self.tombstones.pop_first() else {
            return false;
        };
        if let Some(slot) = self.slots.remove(&index) {
            self.by_name.remove(&slot.name);
        }
        true
    }

    fn insert(&mut self, first: u16, name: String) {
        while self.slots.len() >= MAX_REMEMBERED && self.reclaim_oldest() {}
        let mut index = first;
        let mut probes: u16 = 0;
        let mut reclaimed = false;
        loop {
            if let Entry::Vacant(vacant) = self.slots.entry(index) {
                vacant.insert(Slot {
                    name: name.clone(),
                    tombstone: None,
                });
                self.by_name.insert(name, index);
                return;
            }
            probes += 1;
            if probes == MAX_PROBE && !reclaimed {
                // A long probe means the neighbourhood is crowded; an old
                // tombstone is now worth less than a short chain. The freed
                // slot may lie behind this probe, so the walk starts over.
                reclaimed = true;
                if self.reclaim_oldest() {
                    index = first;
                    probes = 0;
                    continue;
                }
            }
            if probes >= PINNED_SLOTS {
                // Every slot holds a live name: this one gets no address.
                return;
            }
            index = if index + 1 >= PINNED_SLOTS {
                0
            } else {
                index + 1
            };
        }
    }

    #[cfg(test)]
    fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 16] = [7; 16];

    fn block(index: usize) -> LocalBlock {
        LocalBlock::candidates()[index]
    }

    fn names(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("node-{index}.latchet.internal"))
            .collect()
    }

    fn table(names: &[String]) -> PinnedNames {
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync(names.iter().map(String::as_str));
        table
    }

    fn snapshot(table: &PinnedNames) -> Vec<(String, Ipv4Addr)> {
        table
            .iter()
            .map(|(name, address)| (name.to_owned(), address))
            .collect()
    }

    #[test]
    fn the_same_seed_and_names_give_the_same_table_in_any_order() {
        let forward = names(500);
        let mut backward = forward.clone();
        backward.reverse();
        let mut shuffled = forward.clone();
        shuffled.rotate_left(137);
        let expected = snapshot(&table(&forward));
        assert_eq!(expected.len(), 500);
        assert_eq!(snapshot(&table(&backward)), expected);
        assert_eq!(snapshot(&table(&shuffled)), expected);
        // Case and a trailing dot are the same name.
        let mut upper = PinnedNames::new(block(0), SEED);
        upper.sync(["NODE-1.Latchet.Internal."]);
        let mut lower = PinnedNames::new(block(0), SEED);
        lower.sync(["node-1.latchet.internal"]);
        assert!(upper.address_of("node-1.latchet.internal").is_some());
        assert_eq!(snapshot(&upper), snapshot(&lower));
    }

    #[test]
    fn a_pinned_name_never_moves_while_the_table_lives() {
        let mut table = table(&names(300));
        let before = snapshot(&table);
        // New names arrive, some old ones go and come back, in several rounds.
        for round in 0..20 {
            let mut current: Vec<String> = names(300);
            current.retain(|name| !name.ends_with(&format!("{round}.latchet.internal")));
            current.extend((0..50).map(|index| format!("new-{round}-{index}.latchet.internal")));
            table.sync(current.iter().map(String::as_str));
            for (name, address) in &before {
                if current.contains(name) {
                    assert_eq!(table.address_of(name), Some(*address), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_returning_name_gets_its_old_address() {
        let all = names(100);
        let mut table = table(&all);
        let address = table.address_of(&all[42]).expect("an address");
        let without: Vec<&str> = all
            .iter()
            .map(String::as_str)
            .filter(|name| *name != all[42])
            .collect();
        table.sync(without.iter().copied());
        assert_eq!(table.address_of(&all[42]), None);
        assert_eq!(
            table.name_of(address),
            None,
            "a tombstone resolves to nothing"
        );
        let mut with_more: Vec<String> = all.clone();
        with_more.extend((0..200).map(|index| format!("later-{index}.latchet.internal")));
        table.sync(with_more.iter().map(String::as_str));
        assert_eq!(table.address_of(&all[42]), Some(address));
        assert_eq!(table.name_of(address), Some(all[42].as_str()));
        assert_eq!(table.tombstone_count(), 0);
    }

    #[test]
    fn a_released_address_is_not_reused_while_free_slots_remain() {
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync(["gone.latchet.internal"]);
        let released = table
            .address_of("gone.latchet.internal")
            .expect("an address");
        // Fill well past half of the table; none of the new names may take the
        // tombstone's slot, even those whose first slot is that slot.
        let many = names(8_000);
        table.sync(many.iter().map(String::as_str));
        assert_eq!(table.len(), 8_000);
        assert_eq!(table.tombstone_count(), 1);
        assert_eq!(table.name_of(released), None);
        assert!(table.iter().all(|(_, address)| address != released));
        let mut back = many.clone();
        back.push(String::from("gone.latchet.internal"));
        table.sync(back.iter().map(String::as_str));
        assert_eq!(table.address_of("gone.latchet.internal"), Some(released));
    }

    #[test]
    fn tombstones_beyond_the_limit_give_way_oldest_first() {
        let mut table = PinnedNames::new(block(0), SEED);
        let first = names(MAX_REMEMBERED);
        table.sync(first.iter().map(String::as_str));
        // Drop the first name, then the rest, so the first is the oldest
        // tombstone.
        table.sync(first[1..].iter().map(String::as_str));
        table.sync(std::iter::empty());
        assert_eq!(table.tombstone_count(), MAX_REMEMBERED);
        table.sync(["fresh.latchet.internal"]);
        assert_eq!(table.len(), 1);
        assert_eq!(table.slots.len(), MAX_REMEMBERED);
        // Only the oldest tombstone was forgotten.
        assert!(!table.by_name.contains_key(first[0].as_str()));
        assert!(table.by_name.contains_key(first[1].as_str()));
        assert!(table
            .by_name
            .contains_key(first[MAX_REMEMBERED - 1].as_str()));
    }

    #[test]
    fn ten_thousand_names_all_get_addresses() {
        let all = names(10_000);
        let table = table(&all);
        let mut seen = HashSet::new();
        for name in &all {
            let address = table.address_of(name).expect("an address");
            assert!(block(0).pinned().contains(address), "{address}");
            assert_ne!(address, block(0).pinned().network());
            assert_ne!(
                u32::from(address),
                u32::from(block(0).pinned().network()) + (1 << 14) - 1
            );
            assert!(seen.insert(address), "{address} given twice");
            assert_eq!(table.name_of(address), Some(name.as_str()));
        }
    }

    #[test]
    fn two_seeds_give_different_addresses() {
        let all = names(200);
        let one = table(&all);
        let mut other = PinnedNames::new(block(0), [9; 16]);
        other.sync(all.iter().map(String::as_str));
        let same = all
            .iter()
            .filter(|name| one.address_of(name) == other.address_of(name))
            .count();
        assert!(same < 10, "{same} of 200 names kept their address");
    }

    #[test]
    fn rebuilding_on_another_block_keeps_every_offset() {
        let all = names(1_000);
        let mut table = table(&all);
        let before = snapshot(&table);
        for target in LocalBlock::candidates() {
            table.rebuild(target);
            assert_eq!(table.block(), target);
            for (name, address) in &before {
                let moved = table.address_of(name).expect("an address");
                assert!(target.pinned().contains(moved));
                assert_eq!(moved.octets()[2..], address.octets()[2..], "{name}");
                assert_eq!(table.name_of(moved), Some(name.as_str()));
            }
        }
    }

    #[test]
    fn an_unknown_address_in_the_block_resolves_to_nothing() {
        let table = table(&names(10));
        let pinned = block(0).pinned();
        let base = u32::from(pinned.network());
        let taken: HashSet<Ipv4Addr> = table.iter().map(|(_, address)| address).collect();
        let free = (1..u32::from(PINNED_SLOTS))
            .map(|offset| Ipv4Addr::from(base + offset))
            .find(|address| !taken.contains(address))
            .expect("a free address");
        assert_eq!(table.name_of(free), None);
        assert_eq!(table.name_of(pinned.network()), None);
        assert_eq!(table.name_of(Ipv4Addr::from(base + (1 << 14) - 1)), None);
        assert_eq!(table.name_of(block(0).self_addr()), None);
        assert_eq!(table.name_of(block(0).dns()), None);
        // The same offset in another block is not this table's address.
        let (_, inside) = table.iter().next().expect("a name");
        let [_, _, third, fourth] = inside.octets();
        let [first, second, _, _] = block(1).network().octets();
        assert_eq!(
            table.name_of(Ipv4Addr::new(first, second, third, fourth)),
            None
        );
    }
}
