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
//! name. That alone does not make a restart give every name the same address:
//! a name that arrived after another one with the same first slot holds the
//! next slot, and placing both again from scratch would swap them. So the table
//! is written out with [PinnedNames::encode] whenever it changes and read back
//! with [PinnedNames::decode] on the next start. The seed is random so that
//! nobody who only knows the names can pick one that lands on a given slot.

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

/// First line of a saved v1 (single-network) table.
const SAVED_HEADER_V1: &str = "latchet local-names 1";

/// First line of a saved v2 (multi-network) table.
const SAVED_HEADER_V2: &str = "latchet local-names 2";

/// Domain separation for the seed fingerprint in a saved table.
const SEED_DOMAIN: &[u8] = b"latchet local-names seed";

/// Largest saved table [PinnedNames::decode] reads: the header lines plus
/// [MAX_REMEMBERED] entries of the longest name and a network id.
pub const MAX_SAVED_BYTES: usize = 128 + MAX_REMEMBERED * (48 + mapping::MAX_MAPPED_NAME);

/// Why a saved table was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError {
    /// The table was saved for another block or another seed; its offsets
    /// mean nothing now.
    Stale,
    /// The file is not a table this release wrote.
    Damaged(&'static str),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RestoreError::Stale => f.write_str("it was saved for another block or seed"),
            RestoreError::Damaged(reason) => write!(f, "it is damaged: {reason}"),
        }
    }
}

#[derive(Debug, Clone)]
struct Slot {
    network_id: String,
    name: String,
    /// Set while the name is absent from the network map: the order the
    /// tombstone was made in, oldest first.
    tombstone: Option<u64>,
}

/// The name to address table shared across one or more networks on one block.
#[derive(Debug, Clone)]
pub struct PinnedNames {
    block: LocalBlock,
    seed: [u8; 16],
    /// Occupied slots, live or tombstone, by slot index.
    slots: BTreeMap<u16, Slot>,
    /// Every `(network_id, name)` with a slot, live or tombstone.
    by_key: HashMap<(String, String), u16>,
    /// Tombstones by age.
    tombstones: BTreeMap<u64, u16>,
    next_tombstone: u64,
    /// Counts changes to the slots, so a caller saves only after a change.
    revision: u64,
    /// The revision [take_unsaved](PinnedNames::take_unsaved) last returned.
    saved: u64,
}

impl PinnedNames {
    /// An empty table for one block and one seed.
    pub fn new(block: LocalBlock, seed: [u8; 16]) -> Self {
        Self {
            block,
            seed,
            slots: BTreeMap::new(),
            by_key: HashMap::new(),
            tombstones: BTreeMap::new(),
            next_tombstone: 0,
            revision: 0,
            saved: 0,
        }
    }

    /// The table saved for this block and seed, or an empty one.
    ///
    /// `saved` is what the state directory holds: nothing, the bytes of the
    /// file, or why it could not be read. A table that cannot be used is
    /// logged and replaced by an empty one, which only costs the names the
    /// addresses they had before.
    pub fn restore(
        block: LocalBlock,
        seed: [u8; 16],
        saved: Result<Option<Vec<u8>>, String>,
    ) -> Self {
        let bytes = match saved {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Self::new(block, seed),
            Err(error) => {
                tracing::warn!(%error, "the saved local addresses of the peer names could not be read; they are given out again");
                return Self::new(block, seed);
            }
        };
        match Self::decode(block, seed, &bytes) {
            Ok(table) => table,
            Err(error @ RestoreError::Stale) => {
                tracing::info!(reason = %error, "the saved local addresses of the peer names are not used");
                Self::new(block, seed)
            }
            Err(error) => {
                tracing::warn!(reason = %error, "the saved local addresses of the peer names are not used; they are given out again");
                Self::new(block, seed)
            }
        }
    }

    /// The encoded table when it changed since the last call (or since it was
    /// made or restored), so the caller writes the file only after a change.
    pub fn take_unsaved(&mut self) -> Option<Vec<u8>> {
        if self.revision == self.saved {
            return None;
        }
        self.saved = self.revision;
        Some(self.encode())
    }

    /// Changes with every name placed, buried, revived or forgotten. Equal
    /// revisions of one table hold the same slots.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Reassigns legacy entries with an empty `network_id` to `network_id`,
    /// preserving every slot index and local IPv4 address.
    pub fn assign_empty_network(&mut self, network_id: &str) {
        let Some(net) = normalize_network_id(network_id) else {
            return;
        };
        let to_move: Vec<(u16, String)> = self
            .slots
            .iter()
            .filter(|(_, slot)| slot.network_id.is_empty())
            .map(|(index, slot)| (*index, slot.name.clone()))
            .collect();
        if to_move.is_empty() {
            return;
        }
        for (index, name) in to_move {
            if self.by_key.contains_key(&(net.clone(), name.clone())) {
                continue;
            }
            self.by_key.remove(&(String::new(), name.clone()));
            if let Some(slot) = self.slots.get_mut(&index) {
                slot.network_id = net.clone();
            }
            self.by_key.insert((net.clone(), name), index);
            self.revision += 1;
        }
    }

    /// The table as text for the state directory.
    ///
    /// Uses v1 format when all entries belong to the default empty network id
    /// and v2 format (`L <slot> <network_id> <name>` / `T <slot> <network_id>
    /// <name>`) when any entry carries a network id.
    pub fn encode(&self) -> Vec<u8> {
        use std::fmt::Write as _;
        let scoped = self.slots.values().any(|slot| !slot.network_id.is_empty());
        let header = if scoped {
            SAVED_HEADER_V2
        } else {
            SAVED_HEADER_V1
        };
        let mut out = String::with_capacity(96 + self.slots.len() * 64);
        let _ = writeln!(out, "{header}");
        let _ = writeln!(out, "block {}", self.block.network());
        let _ = writeln!(out, "seed {}", seed_fingerprint(&self.seed));
        for (index, slot) in &self.slots {
            if slot.tombstone.is_none() {
                if scoped {
                    let net = if slot.network_id.is_empty() {
                        "-"
                    } else {
                        slot.network_id.as_str()
                    };
                    let _ = writeln!(out, "L {index} {net} {}", slot.name);
                } else {
                    let _ = writeln!(out, "L {index} {}", slot.name);
                }
            }
        }
        for index in self.tombstones.values() {
            if let Some(slot) = self.slots.get(index) {
                if scoped {
                    let net = if slot.network_id.is_empty() {
                        "-"
                    } else {
                        slot.network_id.as_str()
                    };
                    let _ = writeln!(out, "T {index} {net} {}", slot.name);
                } else {
                    let _ = writeln!(out, "T {index} {}", slot.name);
                }
            }
        }
        out.into_bytes()
    }

    /// Reads a table [encode](Self::encode) wrote for the same block and seed.
    ///
    /// Accepts both v1 (single-network) and v2 (network-scoped) formats.
    /// Every name keeps the slot it had, live names stay live and tombstones
    /// keep their order, so the next [sync](Self::sync) treats the names as if
    /// the table had never gone away. Anything that is not exactly such a
    /// table is refused whole; the caller then starts an empty one.
    pub fn decode(block: LocalBlock, seed: [u8; 16], bytes: &[u8]) -> Result<Self, RestoreError> {
        if bytes.len() > MAX_SAVED_BYTES {
            return Err(RestoreError::Damaged("larger than the limit"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| RestoreError::Damaged("not UTF-8 text"))?;
        let mut lines = text.lines();
        let scoped = match lines.next() {
            Some(SAVED_HEADER_V1) => false,
            Some(SAVED_HEADER_V2) => true,
            _ => return Err(RestoreError::Damaged("unknown header")),
        };
        let saved_block = lines
            .next()
            .and_then(|line| line.strip_prefix("block "))
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
            .ok_or(RestoreError::Damaged("no block line"))?;
        let saved_seed = lines
            .next()
            .and_then(|line| line.strip_prefix("seed "))
            .ok_or(RestoreError::Damaged("no seed line"))?;
        if saved_block != block.network() || saved_seed != seed_fingerprint(&seed) {
            return Err(RestoreError::Stale);
        }
        let mut table = Self::new(block, seed);
        for line in lines {
            if table.slots.len() >= MAX_REMEMBERED {
                return Err(RestoreError::Damaged("too many names"));
            }
            let mut parts = line.split(' ');
            let live = match parts.next() {
                Some("L") => true,
                Some("T") => false,
                _ => return Err(RestoreError::Damaged("unknown entry")),
            };
            let index = parts
                .next()
                .and_then(|value| value.parse::<u16>().ok())
                .filter(|index| *index < PINNED_SLOTS)
                .ok_or(RestoreError::Damaged("bad slot"))?;
            let network_id = if scoped {
                let raw = parts.next().ok_or(RestoreError::Damaged("no network"))?;
                if raw == "-" {
                    String::new()
                } else {
                    normalize_network_id(raw).ok_or(RestoreError::Damaged("bad network"))?
                }
            } else {
                String::new()
            };
            let name = parts.next().ok_or(RestoreError::Damaged("no name"))?;
            if parts.next().is_some() || mapping::normalize(name).as_deref() != Some(name) {
                return Err(RestoreError::Damaged("bad name"));
            }
            let key = (network_id.clone(), name.to_owned());
            if table.slots.contains_key(&index) || table.by_key.contains_key(&key) {
                return Err(RestoreError::Damaged("a slot or name twice"));
            }
            let tombstone = if live {
                None
            } else {
                let age = table.next_tombstone;
                table.next_tombstone += 1;
                table.tombstones.insert(age, index);
                Some(age)
            };
            table.slots.insert(
                index,
                Slot {
                    network_id,
                    name: name.to_owned(),
                    tombstone,
                },
            );
            table.by_key.insert(key, index);
        }
        Ok(table)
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

    /// Makes the table hold exactly `names` as live names for the default
    /// single-network scope.
    pub fn sync<'a, I>(&mut self, names: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.sync_network("", names);
    }

    /// Makes the table hold exactly `names` as live names for `network_id`,
    /// leaving entries belonging to all other networks untouched.
    pub fn sync_network<'a, I>(&mut self, network_id: &str, names: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        let net = if network_id.is_empty() {
            String::new()
        } else {
            let Some(normalized) = normalize_network_id(network_id) else {
                return;
            };
            normalized
        };
        let wanted: HashSet<String> = names.into_iter().filter_map(mapping::normalize).collect();
        let gone: Vec<String> = self
            .slots
            .values()
            .filter(|slot| {
                slot.network_id == net && slot.tombstone.is_none() && !wanted.contains(&slot.name)
            })
            .map(|slot| slot.name.clone())
            .collect();
        for name in gone {
            self.bury(&net, &name);
        }
        let mut new = Vec::new();
        for name in wanted {
            let key = (net.clone(), name.clone());
            match self.by_key.get(&key).copied() {
                Some(index) => self.revive(index),
                None => new.push((self.first_slot(&net, &name), name)),
            }
        }
        new.sort_unstable();
        for (first, name) in new {
            self.insert(first, net.clone(), name);
        }
    }

    /// Makes the table hold exactly `entries` (`(network_id, name)`) across
    /// all networks.
    pub fn sync_scoped<'a, I>(&mut self, entries: I)
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut wanted: HashSet<(String, String)> = HashSet::new();
        for (network_id, name) in entries {
            let net = if network_id.is_empty() {
                String::new()
            } else {
                let Some(normalized) = normalize_network_id(network_id) else {
                    continue;
                };
                normalized
            };
            if let Some(name) = mapping::normalize(name) {
                wanted.insert((net, name));
            }
        }
        let gone: Vec<(String, String)> = self
            .slots
            .values()
            .filter(|slot| {
                slot.tombstone.is_none()
                    && !wanted.contains(&(slot.network_id.clone(), slot.name.clone()))
            })
            .map(|slot| (slot.network_id.clone(), slot.name.clone()))
            .collect();
        for (net, name) in gone {
            self.bury(&net, &name);
        }
        let mut new = Vec::new();
        for (net, name) in wanted {
            match self.by_key.get(&(net.clone(), name.clone())).copied() {
                Some(index) => self.revive(index),
                None => new.push((self.first_slot(&net, &name), net, name)),
            }
        }
        new.sort_unstable();
        for (first, net, name) in new {
            self.insert(first, net, name);
        }
    }

    /// Buries every live entry belonging to `network_id`.
    pub fn remove_network(&mut self, network_id: &str) {
        self.sync_network(network_id, std::iter::empty());
    }

    /// The address of a live name in the default scope, or the first matching
    /// live name across scopes when the table holds scoped entries.
    pub fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        let name = mapping::normalize(name)?;
        if let Some(&index) = self.by_key.get(&(String::new(), name.clone())) {
            return self
                .slots
                .get(&index)
                .filter(|slot| slot.tombstone.is_none())
                .map(|_| self.address(index));
        }
        self.slots
            .iter()
            .find(|(_, slot)| slot.tombstone.is_none() && slot.name == name)
            .map(|(index, _)| self.address(*index))
    }

    /// The address of a live name scoped to `network_id`.
    pub fn address_of_in(&self, network_id: &str, name: &str) -> Option<Ipv4Addr> {
        let net = if network_id.is_empty() {
            String::new()
        } else {
            normalize_network_id(network_id)?
        };
        let name = mapping::normalize(name)?;
        let index = *self.by_key.get(&(net, name))?;
        self.slots
            .get(&index)
            .filter(|slot| slot.tombstone.is_none())
            .map(|_| self.address(index))
    }

    /// The live name behind an address, or `None` for any other address,
    /// including a tombstone's.
    pub fn name_of(&self, address: Ipv4Addr) -> Option<&str> {
        self.entry_of(address).map(|(_, name)| name)
    }

    /// The `(network_id, name)` behind a live pinned address.
    pub fn entry_of(&self, address: Ipv4Addr) -> Option<(&str, &str)> {
        let index = self.index(address)?;
        self.slots
            .get(&index)
            .filter(|slot| slot.tombstone.is_none())
            .map(|slot| (slot.network_id.as_str(), slot.name.as_str()))
    }

    /// Every live name and its address, in address order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Ipv4Addr)> + '_ {
        self.slots
            .iter()
            .filter(|(_, slot)| slot.tombstone.is_none())
            .map(|(index, slot)| (slot.name.as_str(), self.address(*index)))
    }

    /// Every live `(network_id, name, address)` triple, in address order.
    pub fn iter_scoped(&self) -> impl Iterator<Item = (&str, &str, Ipv4Addr)> + '_ {
        self.slots
            .iter()
            .filter(|(_, slot)| slot.tombstone.is_none())
            .map(|(index, slot)| {
                (
                    slot.network_id.as_str(),
                    slot.name.as_str(),
                    self.address(*index),
                )
            })
    }

    /// Moves the table to another block. Every name keeps its offset, so the
    /// same seed and names give the same last two bytes in any block.
    pub fn rebuild(&mut self, block: LocalBlock) {
        if self.block != block {
            self.block = block;
            self.revision += 1;
        }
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

    fn first_slot(&self, network_id: &str, name: &str) -> u16 {
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        context.update(SLOT_DOMAIN);
        context.update(&self.seed);
        if !network_id.is_empty() {
            context.update(network_id.as_bytes());
            context.update(&[0]);
        }
        context.update(name.as_bytes());
        let digest = context.finish();
        let bytes = digest.as_ref();
        let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        (value % u32::from(PINNED_SLOTS)) as u16
    }

    fn bury(&mut self, network_id: &str, name: &str) {
        let Some(&index) = self.by_key.get(&(network_id.to_owned(), name.to_owned())) else {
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
        self.revision += 1;
    }

    fn revive(&mut self, index: u16) {
        if let Some(slot) = self.slots.get_mut(&index) {
            if let Some(age) = slot.tombstone.take() {
                self.tombstones.remove(&age);
                self.revision += 1;
            }
        }
    }

    /// Gives up the oldest tombstone, freeing its slot and forgetting its name.
    fn reclaim_oldest(&mut self) -> bool {
        let Some((_, index)) = self.tombstones.pop_first() else {
            return false;
        };
        if let Some(slot) = self.slots.remove(&index) {
            self.by_key.remove(&(slot.network_id, slot.name));
        }
        self.revision += 1;
        true
    }

    fn insert(&mut self, first: u16, network_id: String, name: String) {
        while self.slots.len() >= MAX_REMEMBERED && self.reclaim_oldest() {}
        if self.slots.len() >= MAX_REMEMBERED {
            // Every remembered name is live. A saved table with more than the
            // limit would be refused as damaged on the next start and all
            // pinned addresses lost, so this name gets no address instead.
            return;
        }
        let mut index = first;
        let mut probes: u16 = 0;
        let mut reclaimed = false;
        loop {
            if let Entry::Vacant(vacant) = self.slots.entry(index) {
                vacant.insert(Slot {
                    network_id: network_id.clone(),
                    name: name.clone(),
                    tombstone: None,
                });
                self.by_key.insert((network_id, name), index);
                self.revision += 1;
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

fn normalize_network_id(network_id: &str) -> Option<String> {
    let lowered = network_id.trim().to_ascii_lowercase();
    if lowered.is_empty() || lowered.len() > 64 {
        return None;
    }
    if !lowered
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return None;
    }
    Some(lowered)
}

/// A short value that tells whether a saved table belongs to a seed, without
/// writing the seed a second time.
fn seed_fingerprint(seed: &[u8; 16]) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(SEED_DOMAIN);
    context.update(seed);
    let digest = context.finish();
    digest.as_ref()[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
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
        assert!(!table
            .by_key
            .contains_key(&(String::new(), first[0].clone())));
        assert!(table
            .by_key
            .contains_key(&(String::new(), first[1].clone())));
        assert!(table
            .by_key
            .contains_key(&(String::new(), first[MAX_REMEMBERED - 1].clone())));
    }

    #[test]
    fn more_live_names_than_the_limit_never_make_the_saved_table_unreadable() {
        let all = names(MAX_REMEMBERED + 20);
        let table = table(&all);
        assert_eq!(table.len(), MAX_REMEMBERED);
        let restored = PinnedNames::decode(block(0), SEED, &table.encode()).expect("restored");
        assert_eq!(restored.len(), MAX_REMEMBERED);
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

    /// Two names with the same first slot under [SEED], in name order, and
    /// that slot.
    fn colliding_pair(skip: &[u16]) -> (String, String, u16) {
        let table = PinnedNames::new(block(0), SEED);
        let mut seen: HashMap<u16, String> = HashMap::new();
        for index in 0..5_000 {
            let name = format!("p{index}.latchet.internal");
            let first = table.first_slot("", &name);
            if first + 2 >= PINNED_SLOTS || skip.iter().any(|taken| first.abs_diff(*taken) < 3) {
                continue;
            }
            if let Some(other) = seen.get(&first) {
                let mut pair = [other.clone(), name];
                pair.sort();
                let [low, high] = pair;
                return (low, high, first);
            }
            seen.insert(first, name);
        }
        panic!("no two names share a first slot");
    }

    fn restart(table: &PinnedNames) -> PinnedNames {
        PinnedNames::decode(table.block(), SEED, &table.encode()).expect("the saved table")
    }

    fn slot_address(index: u16) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(block(0).pinned().network()) + 1 + u32::from(index))
    }

    /// The name that sorts last arrives first and takes the shared first slot;
    /// the other one arrives later and takes the next slot. Placing both again
    /// from scratch would swap them, so the saved table is what a restart uses.
    #[test]
    fn a_late_name_with_a_taken_first_slot_keeps_its_address_after_a_restart() {
        let (low, high, first) = colliding_pair(&[]);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync([high.as_str()]);
        table.sync([high.as_str(), low.as_str()]);
        assert_eq!(table.address_of(&high), Some(slot_address(first)));
        assert_eq!(table.address_of(&low), Some(slot_address(first + 1)));

        // What a restart without the saved table would give.
        let mut fresh = PinnedNames::new(block(0), SEED);
        fresh.sync([high.as_str(), low.as_str()]);
        assert_eq!(fresh.address_of(&low), Some(slot_address(first)));

        let mut restarted = restart(&table);
        restarted.sync([low.as_str(), high.as_str()]);
        assert_eq!(snapshot(&restarted), snapshot(&table));
        assert_eq!(restarted.address_of(&high), Some(slot_address(first)));
        assert_eq!(restarted.address_of(&low), Some(slot_address(first + 1)));
    }

    /// A tombstone keeps its slot, so a later name with the same first slot
    /// goes next to it; after a restart that name stays there, and the buried
    /// name still gets its old slot back.
    #[test]
    fn a_name_pushed_aside_by_a_tombstone_keeps_its_address_after_a_restart() {
        let (low, high, first) = colliding_pair(&[]);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync([low.as_str()]);
        table.sync(std::iter::empty());
        table.sync([high.as_str()]);
        assert_eq!(table.address_of(&high), Some(slot_address(first + 1)));
        assert_eq!(table.tombstone_count(), 1);

        let mut restarted = restart(&table);
        assert_eq!(restarted.tombstone_count(), 1);
        restarted.sync([high.as_str()]);
        assert_eq!(restarted.address_of(&high), Some(slot_address(first + 1)));
        assert_eq!(restarted.name_of(slot_address(first)), None);
        restarted.sync([high.as_str(), low.as_str()]);
        assert_eq!(restarted.address_of(&low), Some(slot_address(first)));
    }

    /// Tombstones come back in the order they were made, so the oldest one is
    /// still the first to give way.
    #[test]
    fn a_saved_table_keeps_the_tombstone_order() {
        let all = names(5);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync(all.iter().map(String::as_str));
        for index in [3, 0, 4] {
            let kept: Vec<&str> = all
                .iter()
                .map(String::as_str)
                .filter(|name| table.address_of(name).is_some() && *name != all[index])
                .collect();
            table.sync(kept);
        }
        let mut restarted = restart(&table);
        assert_eq!(restarted.take_unsaved(), None, "a restored table is saved");
        let order = |table: &PinnedNames| -> Vec<String> {
            table
                .tombstones
                .values()
                .map(|index| table.slots[index].name.clone())
                .collect()
        };
        assert_eq!(
            order(&restarted),
            [all[3].clone(), all[0].clone(), all[4].clone()]
        );
        assert_eq!(order(&restarted), order(&table));
        assert_eq!(restarted.encode(), table.encode());
    }

    #[test]
    fn a_saved_table_for_another_block_or_seed_is_stale() {
        let table = table(&names(20));
        let bytes = table.encode();
        assert_eq!(
            PinnedNames::decode(block(1), SEED, &bytes).err(),
            Some(RestoreError::Stale)
        );
        assert_eq!(
            PinnedNames::decode(block(0), [8; 16], &bytes).err(),
            Some(RestoreError::Stale)
        );
        assert!(PinnedNames::decode(block(0), SEED, &bytes).is_ok());
    }

    #[test]
    fn a_damaged_saved_table_is_refused_whole() {
        let table = table(&names(20));
        let good = String::from_utf8(table.encode()).expect("text");
        let (head, body) = good.split_at(good.find("\nL ").expect("an entry") + 1);
        let first_entry = body.lines().next().expect("an entry");
        let cases: Vec<(&str, String)> = vec![
            ("empty", String::new()),
            ("header", good.replacen("local-names 1", "local-names 2", 1)),
            ("block", good.replacen("block ", "block x", 1)),
            ("no seed", good.replacen("seed ", "sead ", 1)),
            ("kind", format!("{head}X{}", &body[1..])),
            (
                "slot range",
                format!("{head}L 16382 x.latchet.internal\n{body}"),
            ),
            (
                "slot text",
                format!("{head}L -1 x.latchet.internal\n{body}"),
            ),
            (
                "upper case",
                format!("{head}L 9 X.latchet.internal\n{body}"),
            ),
            ("bad name", format!("{head}L 9 a..b\n{body}")),
            (
                "extra field",
                format!("{head}L 9 x.latchet.internal 1\n{body}"),
            ),
            ("no name", format!("{head}L 9\n{body}")),
            ("slot twice", format!("{head}{first_entry}\n{body}")),
            (
                "name twice",
                format!(
                    "{head}L 16000 {}\n{body}",
                    first_entry.rsplit(' ').next().expect("name")
                ),
            ),
        ];
        for (case, text) in cases {
            assert!(
                matches!(
                    PinnedNames::decode(block(0), SEED, text.as_bytes()),
                    Err(RestoreError::Damaged(_))
                ),
                "{case}"
            );
        }
        let mut binary = good.clone().into_bytes();
        binary.push(0xff);
        assert!(PinnedNames::decode(block(0), SEED, &binary).is_err());
        let huge = vec![b'L'; MAX_SAVED_BYTES + 1];
        assert!(PinnedNames::decode(block(0), SEED, &huge).is_err());
    }

    #[test]
    fn a_saved_table_holds_at_most_the_remembered_names() {
        let table = table(&names(MAX_REMEMBERED));
        let bytes = table.encode();
        assert!(bytes.len() <= MAX_SAVED_BYTES);
        let restored = PinnedNames::decode(block(0), SEED, &bytes).expect("restored");
        assert_eq!(restored.len(), MAX_REMEMBERED);
        let mut text = String::from_utf8(bytes).expect("text");
        let free = (0..PINNED_SLOTS)
            .find(|index| !table.slots.contains_key(index))
            .expect("a free slot");
        text.push_str(&format!("T {free} one-more.latchet.internal\n"));
        assert_eq!(
            PinnedNames::decode(block(0), SEED, text.as_bytes()).err(),
            Some(RestoreError::Damaged("too many names"))
        );
    }

    #[test]
    fn the_revision_moves_only_when_a_slot_changes() {
        let all = names(10);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync(all.iter().map(String::as_str));
        let placed = table.revision();
        table.sync(all.iter().rev().map(String::as_str));
        assert_eq!(table.revision(), placed);
        table.sync(all[1..].iter().map(String::as_str));
        let buried = table.revision();
        assert_ne!(buried, placed);
        table.sync(all.iter().map(String::as_str));
        assert_ne!(table.revision(), buried);
        let revived = table.revision();
        table.rebuild(block(0));
        assert_eq!(table.revision(), revived);
        assert!(table.take_unsaved().is_some());
        assert_eq!(table.take_unsaved(), None);
        table.sync(all.iter().map(String::as_str));
        assert_eq!(table.take_unsaved(), None);
        table.sync(all[2..].iter().map(String::as_str));
        assert!(table.take_unsaved().is_some());
    }

    #[test]
    fn restoring_falls_back_to_an_empty_table() {
        let saved = table(&names(5)).encode();
        let restored = PinnedNames::restore(block(0), SEED, Ok(Some(saved.clone())));
        assert_eq!(restored.len(), 5);
        assert!(PinnedNames::restore(block(0), SEED, Ok(None)).is_empty());
        assert!(PinnedNames::restore(block(0), SEED, Err("unreadable".into())).is_empty());
        assert!(PinnedNames::restore(block(1), SEED, Ok(Some(saved))).is_empty());
        assert!(PinnedNames::restore(block(0), SEED, Ok(Some(b"junk".to_vec()))).is_empty());
    }

    #[test]
    fn multi_network_names_get_distinct_addresses_and_roundtrip_v2() {
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync_scoped([
            ("net-a", "db.a.latchet.internal"),
            ("net-b", "db.a.latchet.internal"),
            ("net-b", "api.b.latchet.internal"),
        ]);
        let a = table
            .address_of_in("net-a", "db.a.latchet.internal")
            .expect("net-a address");
        let b = table
            .address_of_in("net-b", "db.a.latchet.internal")
            .expect("net-b address");
        let api = table
            .address_of_in("net-b", "api.b.latchet.internal")
            .expect("api address");
        assert_ne!(a, b);
        assert_ne!(a, api);
        assert_ne!(b, api);
        assert_eq!(table.entry_of(a), Some(("net-a", "db.a.latchet.internal")));
        assert_eq!(table.entry_of(b), Some(("net-b", "db.a.latchet.internal")));
        assert_eq!(
            table.entry_of(api),
            Some(("net-b", "api.b.latchet.internal"))
        );

        let bytes = table.encode();
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(text.starts_with("latchet local-names 2\n"));
        let restored = PinnedNames::decode(block(0), SEED, &bytes).expect("decode v2");
        assert_eq!(
            restored.address_of_in("net-a", "db.a.latchet.internal"),
            Some(a)
        );
        assert_eq!(
            restored.address_of_in("net-b", "db.a.latchet.internal"),
            Some(b)
        );
        assert_eq!(
            restored.address_of_in("net-b", "api.b.latchet.internal"),
            Some(api)
        );
    }

    #[test]
    fn legacy_v1_table_adopts_network_without_moving_addresses() {
        let legacy = table(&["db.latchet.internal".into(), "web.latchet.internal".into()]);
        let db_addr = legacy.address_of("db.latchet.internal").expect("db");
        let web_addr = legacy.address_of("web.latchet.internal").expect("web");
        let bytes = legacy.encode();
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(text.starts_with("latchet local-names 1\n"));

        let mut restored = PinnedNames::decode(block(0), SEED, &bytes).expect("decode v1");
        restored.assign_empty_network("net-default");
        assert_eq!(
            restored.address_of_in("net-default", "db.latchet.internal"),
            Some(db_addr)
        );
        assert_eq!(
            restored.address_of_in("net-default", "web.latchet.internal"),
            Some(web_addr)
        );
        assert_eq!(
            restored.entry_of(db_addr),
            Some(("net-default", "db.latchet.internal"))
        );

        // Removing a network leaves other networks untouched.
        restored.sync_scoped([
            ("net-default", "db.latchet.internal"),
            ("net-other", "api.other.internal"),
        ]);
        restored.remove_network("net-other");
        assert_eq!(
            restored.address_of_in("net-default", "db.latchet.internal"),
            Some(db_addr)
        );
        assert_eq!(
            restored.address_of_in("net-other", "api.other.internal"),
            None
        );
    }
}
