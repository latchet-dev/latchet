//! Local IPv4 addresses pinned to peer names.
//!
//! In TUN mode a peer is reached by name, and the host needs an IPv4 address
//! for that name. The address is local to this machine: it comes from the
//! pinned part of the chosen block and never leaves the host. An application
//! may keep an address it resolved for a long time, so a name keeps its address
//! for as long as the table lives: names are never moved, and a name that leaves
//! the network map leaves a tombstone that keeps its slot until the slot is
//! really needed.
//!
//! The networks of a device share the table. A slot that stood for a name of one
//! network is only given to another name of the same network. Every other slot
//! that is given up is retired: it stands for nothing from then on, so an
//! address an application kept never leads into another network.
//!
//! The first slot a name tries is derived from a per-node random seed and the
//! name. That alone does not make a restart give every name the same address:
//! a name that arrived after another one with the same first slot holds the
//! next slot, and placing both again from scratch would swap them. So the table
//! is written out with [PinnedNames::encode] whenever it changes and read back
//! with [PinnedNames::decode] on the next start. The seed is random so that
//! nobody who only knows the names can pick one that lands on a given slot.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::Ipv4Addr;

use latchet_proto::identity::NetworkId;

use crate::block::LocalBlock;
use crate::mapping;

/// Usable addresses of the pinned range: a /18 without its first and last
/// address.
pub const PINNED_SLOTS: u16 = 16_382;

/// Live names plus tombstones the table keeps before a new name takes the
/// place of the oldest tombstone. Also the most entries a saved table has.
pub const MAX_REMEMBERED: usize = 12_000;

/// Domain separation for the slot hash.
const SLOT_DOMAIN: &[u8] = b"latchet local-addr v1";

/// First line of a saved table; another version is not read.
const SAVED_HEADER: &str = "latchet local-names 1";

/// Domain separation for the seed fingerprint in a saved table.
const SEED_DOMAIN: &[u8] = b"latchet local-names seed";

/// Largest saved table [PinnedNames::decode] reads: the header lines plus
/// [MAX_REMEMBERED] entries of the longest name with its network.
pub const MAX_SAVED_BYTES: usize = 128 + MAX_REMEMBERED * (8 + mapping::MAX_MAPPED_NAME + 33);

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

/// Bits in one word of a [SlotSet].
const WORD_BITS: usize = 64;

/// Words that hold a bit for every slot.
const SLOT_WORDS: usize = (PINNED_SLOTS as usize).div_ceil(WORD_BITS);

/// Words of a [SlotSet] in one entry of a saved table.
const SAVED_WORDS: usize = 8;

/// A set of slots, as bits: finding a free one stays cheap however many are
/// taken.
#[derive(Debug, Clone)]
struct SlotSet([u64; SLOT_WORDS]);

impl SlotSet {
    fn new() -> Self {
        Self([0; SLOT_WORDS])
    }

    fn bit(index: u16) -> (usize, u64) {
        let index = usize::from(index);
        (index / WORD_BITS, 1 << (index % WORD_BITS))
    }

    fn insert(&mut self, index: u16) {
        let (word, bit) = Self::bit(index);
        self.0[word] |= bit;
    }

    fn remove(&mut self, index: u16) {
        let (word, bit) = Self::bit(index);
        self.0[word] &= !bit;
    }

    fn first(&self) -> Option<u16> {
        let word = self.0.iter().position(|word| *word != 0)?;
        Some((word * WORD_BITS) as u16 + self.0[word].trailing_zeros() as u16)
    }

    /// The first slot from `from` on, around the end, that is not in the set.
    fn next_absent(&self, from: u16) -> Option<u16> {
        let (start, bit) = Self::bit(from);
        // The first word comes twice: from `from` on, and whole at the end.
        (0..=SLOT_WORDS).find_map(|step| {
            let word = (start + step) % SLOT_WORDS;
            let before = if step == 0 { bit - 1 } else { 0 };
            let absent = !(self.0[word] | before);
            let index = (word * WORD_BITS) as u16 + absent.trailing_zeros() as u16;
            (absent != 0 && index < PINNED_SLOTS).then_some(index)
        })
    }
}

/// What the names of one network take up in the table.
#[derive(Default)]
struct Held {
    /// Live names and tombstones.
    slots: usize,
    /// The slots of its tombstones, oldest first.
    tombstones: VecDeque<u16>,
}

#[derive(Debug, Clone)]
struct Slot {
    name: String,
    /// Set while the name is absent from the network map: the order the
    /// tombstone was made in, oldest first.
    tombstone: Option<u64>,
    /// The network the name belonged to when it was last live, if known.
    owner: Option<NetworkId>,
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
    /// Slots that stand for nothing and are used again only when no other is
    /// left.
    retired: SlotSet,
    /// Occupied and retired slots.
    taken: SlotSet,
    /// The device is or was in several networks, so the saved table says whose
    /// each name is.
    shared: bool,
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
            by_name: HashMap::new(),
            tombstones: BTreeMap::new(),
            next_tombstone: 0,
            retired: SlotSet::new(),
            taken: SlotSet::new(),
            shared: false,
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

    /// The table as text for the state directory.
    ///
    /// One header line, the block, a fingerprint of the seed (the seed itself
    /// stays in the node preferences), then one line per slot: `L <slot>
    /// <name>` for a live name and `T <slot> <name>` for a tombstone, the
    /// tombstones oldest first. Retired slots come last, many in one line: a
    /// tombstone under a name no network can have, see [retired_name]. A
    /// release that does not know them reads these lines as well.
    ///
    /// Once the device was in several networks, the id of its network follows
    /// each name. A release for one network does not read such a table and
    /// starts an empty one.
    pub fn encode(&self) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(96 + self.slots.len() * 48);
        let _ = writeln!(out, "{SAVED_HEADER}");
        let _ = writeln!(out, "block {}", self.block.network());
        let _ = writeln!(out, "seed {}", seed_fingerprint(&self.seed));
        let mut entry = |kind: char, index: u16, slot: &Slot| {
            let _ = write!(out, "{kind} {index} {}", slot.name);
            if let Some(owner) = slot.owner.filter(|_| self.shared) {
                let _ = write!(out, " {owner}");
            }
            out.push('\n');
        };
        for (index, slot) in &self.slots {
            if slot.tombstone.is_none() {
                entry('L', *index, slot);
            }
        }
        for index in self.tombstones.values() {
            if let Some(slot) = self.slots.get(index) {
                entry('T', *index, slot);
            }
        }
        for (part, words) in self.retired.0.chunks(SAVED_WORDS).enumerate() {
            if let Some(word) = words.iter().position(|word| *word != 0) {
                let index =
                    (part * SAVED_WORDS + word) * WORD_BITS + words[word].trailing_zeros() as usize;
                let _ = writeln!(out, "T {index} {}", retired_name(part, words));
            }
        }
        out.into_bytes()
    }

    /// Reads a table [encode](Self::encode) wrote for the same block and seed.
    ///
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
        if lines.next() != Some(SAVED_HEADER) {
            return Err(RestoreError::Damaged("unknown header"));
        }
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
        for (count, line) in lines.enumerate() {
            if count >= MAX_REMEMBERED {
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
            let name = parts.next().ok_or(RestoreError::Damaged("no name"))?;
            let owner = parts
                .next()
                .map(|value| {
                    value
                        .parse::<NetworkId>()
                        .map_err(|_| RestoreError::Damaged("bad network"))
                })
                .transpose()?;
            if parts.next().is_some() || mapping::normalize(name).as_deref() != Some(name) {
                return Err(RestoreError::Damaged("bad name"));
            }
            table.shared |= owner.is_some();
            if let Some(words) = retired_words(name).filter(|_| !live) {
                let part = usize::from(index) / WORD_BITS / SAVED_WORDS * SAVED_WORDS;
                for (word, bits) in table.retired.0[part..].iter_mut().zip(words) {
                    *word |= bits;
                }
                continue;
            }
            if table.slots.contains_key(&index) || table.by_name.contains_key(name) {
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
                    name: name.to_owned(),
                    tombstone,
                    owner,
                },
            );
            table.by_name.insert(name.to_owned(), index);
        }
        // A release that does not know retired slots can have used one again.
        for index in table.slots.keys() {
            table.retired.remove(*index);
            table.taken.insert(*index);
        }
        for index in PINNED_SLOTS..(SLOT_WORDS * WORD_BITS) as u16 {
            table.retired.remove(index);
        }
        for (taken, retired) in table.taken.0.iter_mut().zip(table.retired.0) {
            *taken |= retired;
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

    /// The most names the table remembers for a device in `networks` networks.
    /// Where slots can be retired, a saved table needs room for their entries.
    pub fn room(&self, networks: usize) -> usize {
        if networks > 1 || self.retired.first().is_some() {
            MAX_REMEMBERED - SLOT_WORDS / SAVED_WORDS
        } else {
            MAX_REMEMBERED
        }
    }

    /// Makes the table hold exactly `names` as live names of one network.
    /// See [sync_owned](Self::sync_owned).
    pub fn sync<'a, I>(&mut self, names: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.sync_owned(names.into_iter().map(|name| (name, None)), 1);
    }

    /// Makes the table hold exactly `names` as live names, each with the
    /// network it belongs to. The device is in `networks` networks.
    ///
    /// Names are full names (`db.<suffix>`); case and a trailing dot do not
    /// matter, and a name that is not a valid host name is left out. The first
    /// call places every name in the order of its first slot and then its name,
    /// so the result does not depend on the order the caller passes. Later calls
    /// never move a live name: a name that is gone becomes a tombstone, a name
    /// that comes back takes its old slot, and a new name takes a free slot.
    ///
    /// A full table gives up tombstones: the oldest one of the network a new
    /// name belongs to or, while that network has less than an even share, one
    /// of another network.
    ///
    /// A name that now belongs to another network is a new name. Its old
    /// address leads nowhere from then on, so an application that kept it does
    /// not reach a machine of the other network.
    pub fn sync_owned<'a, I>(&mut self, names: I, networks: usize)
    where
        I: IntoIterator<Item = (&'a str, Option<NetworkId>)>,
    {
        let mut wanted: HashMap<String, Option<NetworkId>> = HashMap::new();
        for (name, owner) in names {
            if let Some(name) = mapping::normalize(name) {
                wanted.entry(name).or_insert(owner);
            }
        }
        let gone: Vec<u16> = self
            .slots
            .iter()
            .filter(|(_, slot)| slot.tombstone.is_none() && !wanted.contains_key(&slot.name))
            .map(|(index, _)| *index)
            .collect();
        for index in gone {
            self.bury(index);
        }
        let mut new = Vec::new();
        for (name, owner) in wanted {
            if let Some(index) = self.by_name.get(&name).copied() {
                if self.belongs_to(index, owner) {
                    self.revive(index, owner);
                    continue;
                }
                self.retire(index);
            }
            new.push((self.first_slot(&name), name, owner));
        }
        if new.is_empty() {
            return;
        }
        new.sort_unstable_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));

        // With one network there is nobody else a name could have belonged to.
        let party = |owner: Option<NetworkId>| owner.filter(|_| networks > 1);
        let mut held: HashMap<Option<NetworkId>, Held> = HashMap::new();
        for slot in self.slots.values() {
            held.entry(party(slot.owner)).or_default().slots += 1;
        }
        for index in self.tombstones.values() {
            if let Some(slot) = self.slots.get(index) {
                let held = held.entry(party(slot.owner)).or_default();
                held.tombstones.push_back(*index);
            }
        }
        let room = self.room(networks);
        for (first, name, owner) in new {
            let party = party(owner);
            let mut own = held.remove(&party).unwrap_or_default();
            if let Some(index) = self.slot_for(first, &mut own, &mut held, room, networks) {
                self.slots.insert(
                    index,
                    Slot {
                        name: name.clone(),
                        tombstone: None,
                        owner,
                    },
                );
                self.by_name.insert(name, index);
                self.taken.insert(index);
                self.revision += 1;
            }
            held.insert(party, own);
        }
    }

    /// Tells the table whose the names are that it was saved with: the table of
    /// a device in one network does not say it. `owner_of` gives the network a
    /// name belongs to. `shared` says that the device is in several.
    pub fn adopt(&mut self, shared: bool, owner_of: impl Fn(&str) -> Option<NetworkId>) {
        if shared && !self.shared {
            self.shared = true;
            self.revision += 1;
        }
        for slot in self.slots.values_mut() {
            if slot.owner.is_none() {
                slot.owner = owner_of(&slot.name);
                self.revision += u64::from(self.shared && slot.owner.is_some());
            }
        }
    }

    /// Keeps only the names of these networks, and with `unknown` also gives
    /// up those whose network is not known. None of the addresses given up
    /// leads to a machine of another network later, also not after a restart.
    pub fn retain_networks(&mut self, networks: &[NetworkId], unknown: bool) {
        let gone: Vec<u16> = self
            .slots
            .iter()
            .filter(|(_, slot)| {
                slot.owner
                    .map_or(unknown, |owner| !networks.contains(&owner))
            })
            .map(|(index, _)| *index)
            .collect();
        for index in gone {
            self.retire(index);
        }
    }

    /// The live names of one network.
    pub fn names_of(&self, network: NetworkId) -> Vec<String> {
        self.slots
            .values()
            .filter(|slot| slot.owner == Some(network) && slot.tombstone.is_none())
            .map(|slot| slot.name.clone())
            .collect()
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

    fn bury(&mut self, index: u16) {
        let Some(slot) = self.slots.get_mut(&index) else {
            return;
        };
        let age = self.next_tombstone;
        self.next_tombstone += 1;
        slot.tombstone = Some(age);
        self.tombstones.insert(age, index);
        self.revision += 1;
    }

    /// False when the slot's name is known to belong to another network.
    fn belongs_to(&self, index: u16, owner: Option<NetworkId>) -> bool {
        let known = self.slots.get(&index).and_then(|slot| slot.owner);
        known.is_none() || owner.is_none() || known == owner
    }

    /// Forgets the name of a slot. The slot stays taken.
    fn forget(&mut self, index: u16) {
        if let Some(slot) = self.slots.remove(&index) {
            self.by_name.remove(&slot.name);
            if let Some(age) = slot.tombstone {
                self.tombstones.remove(&age);
            }
            self.revision += 1;
        }
    }

    /// Forgets the name of a slot and lets the slot stand for nothing.
    fn retire(&mut self, index: u16) {
        self.forget(index);
        self.retired.insert(index);
    }

    fn revive(&mut self, index: u16, owner: Option<NetworkId>) {
        if let Some(slot) = self.slots.get_mut(&index) {
            slot.owner = owner.or(slot.owner);
            if let Some(age) = slot.tombstone.take() {
                self.tombstones.remove(&age);
                self.revision += 1;
            }
        }
    }

    /// Finds a slot for a new name that wants the slot `first`, or none when
    /// its network has to do with what it has. `own` is what that network
    /// holds, `others` what the others do.
    fn slot_for(
        &mut self,
        first: u16,
        own: &mut Held,
        others: &mut HashMap<Option<NetworkId>, Held>,
        room: usize,
        networks: usize,
    ) -> Option<u16> {
        let share = room / networks.max(1);
        let full = self.slots.len() >= room;
        let free = self.taken.next_absent(first);
        if !full && free.is_some() {
            own.slots += 1;
            return free;
        }
        // The address goes from one name of the network to another one.
        if let Some(index) = own.tombstones.pop_front() {
            self.forget(index);
            return Some(index);
        }
        // More than one when the device has just joined a second network.
        while self.slots.len() >= room {
            // Rather from a network that has more than its share.
            let other = others
                .values_mut()
                .filter(|held| own.slots < share && !held.tombstones.is_empty())
                .max_by_key(|held| (held.slots > share, held.tombstones.len()))?;
            self.retire(other.tombstones.pop_front()?);
            other.slots -= 1;
        }
        // Without a free slot, one that was retired has to do.
        let index = free.or_else(|| self.retired.first())?;
        self.retired.remove(index);
        own.slots += 1;
        Some(index)
    }

    #[cfg(test)]
    fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

/// The name that stands for retired slots in a saved table: which part of the
/// table, so that no name comes twice, and their bits. The middle label is
/// longer than one of a real name can be.
fn retired_name(part: usize, words: &[u64]) -> String {
    let bits: String = words.iter().map(|word| format!("{word:016x}")).collect();
    format!("retired-{part}.{bits}.invalid")
}

/// The bits in a name [retired_name] made.
fn retired_words(name: &str) -> Option<Vec<u64>> {
    let (_, bits) = name.strip_prefix("retired-")?.split_once('.')?;
    let bits = bits.strip_suffix(".invalid")?;
    (bits.len() == SAVED_WORDS * 16).then_some(())?;
    let words = (0..SAVED_WORDS).map(|word| bits.get(word * 16..(word + 1) * 16));
    words
        .map(|word| u64::from_str_radix(word?, 16).ok())
        .collect()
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
    use std::collections::HashSet;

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
    fn a_name_that_moves_to_another_network_leaves_its_address_behind() {
        let [a, b] = [1, 2].map(|id| Some(NetworkId::from_bytes([id; 16])));
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync_owned([("db.corp.example", a), ("web.corp.example", a)], 2);
        let db = table.address_of("db.corp.example").expect("address");
        let web = table.address_of("web.corp.example").expect("address");
        // Gone for a while and back in the same network: the same address.
        table.sync_owned([("web.corp.example", a)], 2);
        table.sync_owned([("db.corp.example", a), ("web.corp.example", a)], 2);
        assert_eq!(table.address_of("db.corp.example"), Some(db));
        // Now the other network owns it, with and without a gap in between.
        for gap in [false, true] {
            let mut table = table.clone();
            if gap {
                table.sync_owned([("web.corp.example", a)], 2);
            }
            table.sync_owned([("db.corp.example", b), ("web.corp.example", a)], 2);
            let moved = table.address_of("db.corp.example").expect("address");
            assert_ne!(moved, db);
            assert_eq!(table.name_of(db), None);
            assert_eq!(table.address_of("web.corp.example"), Some(web));
            // The old address stays out of use after a restart, too.
            let restored = PinnedNames::decode(block(0), SEED, &table.encode()).expect("saved");
            assert_eq!(restored.name_of(db), None);
            assert_eq!(restored.address_of("db.corp.example"), Some(moved));
        }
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
            let first = table.first_slot(&name);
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

    fn network(id: u8) -> NetworkId {
        NetworkId::from_bytes([id; 16])
    }

    /// Names of one network, new ones in every round.
    fn fresh(round: usize, count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("r{round}-{index}.beta-owl"))
            .collect()
    }

    fn owned(names: &[String], id: u8) -> impl Iterator<Item = (&str, Option<NetworkId>)> {
        names
            .iter()
            .map(move |name| (name.as_str(), Some(network(id))))
    }

    /// Fails when a name of round after round is given an address of `kept`.
    fn fill_with_new_names(
        table: &mut PinnedNames,
        kept: &HashSet<Ipv4Addr>,
        id: u8,
        networks: usize,
    ) {
        for round in 0..5 {
            let names = fresh(round, 10_000);
            table.sync_owned(owned(&names, id), networks);
            assert!(table.len() >= 6_000, "{}", table.len());
            for (name, address) in table.iter() {
                assert!(!kept.contains(&address), "{name} got {address}");
            }
            let saved = table.encode();
            assert!(saved.len() <= MAX_SAVED_BYTES);
            assert!(saved.split(|byte| *byte == b'\n').count() <= MAX_REMEMBERED + 4);
            *table = PinnedNames::decode(block(0), SEED, &saved).expect("saved");
            table.adopt(true, |name| {
                Some(network(if name.ends_with(".beta-owl") { id } else { 1 }))
            });
        }
    }

    #[test]
    fn a_network_with_ever_new_names_gets_no_address_of_another_one() {
        let first = names(3_000);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync_owned(owned(&first, 1), 2);
        let kept: HashSet<_> = table.iter().map(|(_, address)| address).collect();
        let before = snapshot(&table);
        // The names of the first network are all gone, and come back later.
        fill_with_new_names(&mut table, &kept, 2, 2);
        table.sync_owned(owned(&first, 1), 2);
        assert_eq!(snapshot(&table), before);
    }

    #[test]
    fn the_addresses_of_a_network_that_was_left_go_to_no_other_one() {
        let first = names(6_000);
        let mut table = PinnedNames::new(block(0), SEED);
        table.sync_owned(owned(&first, 1), 2);
        let kept: HashSet<_> = table.iter().map(|(_, address)| address).collect();
        table.retain_networks(&[network(2)], true);
        assert!(table.is_empty());
        fill_with_new_names(&mut table, &kept, 2, 1);
    }

    #[test]
    fn a_network_gets_its_share_of_a_table_another_one_filled() {
        let mut table = PinnedNames::new(block(0), SEED);
        for round in 0..2 {
            table.sync_owned(owned(&fresh(round, 10_000), 2), 1);
        }
        assert_eq!(table.slots.len(), MAX_REMEMBERED);
        let used: HashSet<_> = table
            .slots
            .keys()
            .map(|index| table.address(*index))
            .collect();
        let first = names(2_000);
        let second = fresh(1, 9_900);
        table.sync_owned(owned(&first, 1).chain(owned(&second, 2)), 2);
        for name in &first {
            let address = table.address_of(name).expect("an address");
            assert!(!used.contains(&address), "{address} was the other one's");
        }
        assert_eq!(table.len(), 11_900);
        assert_eq!(restart(&table).len(), table.len());
    }

    /// The first name of a full table to go makes room for the next one, so
    /// the address stays in the network.
    #[test]
    fn a_new_name_in_a_full_table_takes_the_oldest_address_of_its_network() {
        let first = names(MAX_REMEMBERED);
        let mut table = table(&first);
        let address = table.address_of(&first[0]);
        table.sync(first[1..].iter().map(String::as_str));
        table.sync(
            first[1..]
                .iter()
                .map(String::as_str)
                .chain(["new.latchet.internal"]),
        );
        assert_eq!(table.address_of("new.latchet.internal"), address);
    }

    /// Every address was used: names still get one.
    #[test]
    fn retired_addresses_are_used_again_when_no_other_is_left() {
        let mut table = PinnedNames::new(block(0), SEED);
        for id in 1..=2 {
            let names: Vec<_> = (0..8_191).map(|index| format!("n{id}-{index}")).collect();
            table.sync_owned(owned(&names, id), 1);
            table.retain_networks(&[], true);
        }
        assert_eq!(table.taken.next_absent(0), None);
        let mut table = restart(&table);
        assert_eq!(table.taken.next_absent(0), None);
        table.sync(names(100).iter().map(String::as_str));
        assert_eq!(table.len(), 100);
        assert_eq!(restart(&table).len(), 100);
    }

    #[test]
    fn the_next_absent_slot_is_found_around_the_end() {
        let mut set = SlotSet::new();
        assert_eq!(set.next_absent(PINNED_SLOTS - 1), Some(PINNED_SLOTS - 1));
        for index in (100..PINNED_SLOTS).chain(0..70) {
            set.insert(index);
        }
        for (from, found) in [(0, 70), (69, 70), (75, 75), (100, 70), (16_381, 70)] {
            assert_eq!(set.next_absent(from), Some(found), "{from}");
        }
        for index in 70..100 {
            set.insert(index);
        }
        assert_eq!(set.next_absent(80), None);
        set.remove(80);
        assert_eq!(set.next_absent(81), Some(80));
        assert_eq!(set.first(), Some(0));
    }

    /// Compared with the first fill and not with a clock: names that all
    /// change must not make a crowded table slow.
    #[test]
    fn names_that_all_change_cost_about_as_much_as_the_first_ones() {
        let mut table = PinnedNames::new(block(0), SEED);
        let mut time = |round: usize| {
            let names = fresh(round, 10_000);
            let start = std::time::Instant::now();
            table.sync_owned(owned(&names, 2), 2);
            start.elapsed()
        };
        let first = time(0);
        let later = (1..4).map(&mut time).min().expect("a time");
        assert!(later < first * 15, "{later:?} after {first:?}");
    }
}
