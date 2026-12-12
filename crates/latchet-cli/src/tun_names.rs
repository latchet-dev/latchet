//! The names TUN mode gives the host: the pinned addresses of the peers, the
//! hosts file block and the system resolver configuration.
//!
//! A network map arrives often (a peer roams, comes online, changes its
//! endpoints) and is applied on the packet path, so applying it only updates
//! tables in memory. Writing the hosts file and the resolver configuration is
//! file and process work; it runs in its own task and only when what it would
//! write changed: the pinned names, the routed domains or the block.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use latchet_core::state::{LocalNamesWriter, StateLocation};
use latchet_proto::netmap::Netmap;
use latchet_tun::dns::{Domains, Records};
use latchet_tun::{LocalBlock, PinnedNames};

use crate::tun::{HostsBlock, Resolver};
use crate::tun_check::SharedChecks;

/// Most names the hosts block carries.
///
/// A hosts file is read line by line on every lookup on some systems; past this
/// size the resolver connection is what names the rest.
pub const MAX_HOSTS_NAMES: usize = 1000;

/// One thing name resolution found on this host, in three short parts: where
/// it is, what was done about it, and what is left for the user to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// Where the problem is, for example a file and line.
    pub place: String,
    /// What was done about it.
    pub did: String,
    /// What the user can do, or an empty string when nothing is needed.
    pub todo: String,
}

/// Hands the notes of the last name update to status and doctor.
pub fn publish_notes(checks: &SharedChecks, notes: Vec<Note>) {
    if let Ok(mut checks) = checks.lock() {
        checks.notes = notes;
    }
}

/// What the name task writes: the hosts block entries and the domains the
/// resolver routes to the answerer, for one block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameSet {
    /// The block the addresses are in.
    pub block: Option<LocalBlock>,
    /// The hosts block entries.
    pub hosts: Vec<(IpAddr, String)>,
    /// The domains the resolver sends to the answerer.
    pub domains: Domains,
}

/// The full names of the peers of a map, as keys of the pinned table.
///
/// Only node names are pinned: a custom name can move between nodes, so it is
/// answered from the mapping table and chooses its node per connection.
pub fn peer_names(map: &Netmap) -> Vec<String> {
    let suffix = map.network.suffix.as_str();
    let own = map.self_node.name.with_suffix(suffix).to_ascii_lowercase();
    map.peers
        .iter()
        .map(|peer| peer.name.with_suffix(suffix).to_ascii_lowercase())
        .filter(|name| *name != own)
        .collect()
}

/// The names this node and its peers answer to, as hosts file entries.
///
/// Every node name is written in full and as its short name, since without a
/// search domain the hosts file is the only thing that makes `ssh db` work.
/// Peers get their pinned address and this node the adapter address. IPv6
/// lines are only written when the adapter carries IPv6, so a name never
/// resolves to an address this host has no route for. An exact custom name
/// points at the pinned address of the first of its targets that is online, or
/// the first one when none is; a hosts file cannot choose again per connection
/// and cannot hold a wildcard. At most [MAX_HOSTS_NAMES] names are written, in
/// name order.
pub fn hosts_entries(
    map: &Netmap,
    block: LocalBlock,
    pinned: &PinnedNames,
    ip6: bool,
) -> Vec<(IpAddr, String)> {
    let suffix = map.network.suffix.as_str();
    // (full name, short name, IPv4, IPv6)
    let mut names: Vec<(String, Option<String>, Ipv4Addr, Option<std::net::Ipv6Addr>)> =
        Vec::with_capacity(map.peers.len() + 1);
    names.push((
        map.self_node.name.with_suffix(suffix).to_ascii_lowercase(),
        Some(map.self_node.name.as_str().to_ascii_lowercase()),
        block.self_addr(),
        map.self_node.ip6,
    ));
    for peer in &map.peers {
        let full = peer.name.with_suffix(suffix).to_ascii_lowercase();
        if let Some(address) = pinned.address_of(&full) {
            names.push((
                full,
                Some(peer.name.as_str().to_ascii_lowercase()),
                address,
                peer.ip6,
            ));
        }
    }
    for entry in map.names.iter().flatten() {
        if entry.name.starts_with("*.") {
            continue;
        }
        let chosen = entry
            .targets
            .iter()
            .filter_map(|target| {
                let key = target.node();
                if key == map.self_node.key {
                    return Some((true, block.self_addr(), map.self_node.ip6));
                }
                let peer = map.peers.iter().find(|peer| peer.key == key)?;
                let address = pinned.address_of(&peer.name.with_suffix(suffix))?;
                Some((peer.online, address, peer.ip6))
            })
            .min_by_key(|(online, _, _)| !*online);
        if let Some((_, address, address6)) = chosen {
            names.push((entry.name.to_ascii_lowercase(), None, address, address6));
        }
    }
    // Windows looks these labels up by itself; a hosts line for one would
    // answer for the whole machine.
    names.retain(|(full, _, _, _)| {
        !latchet_proto::identity::is_reserved_label(full.split('.').next().unwrap_or(""))
    });
    names.sort_by(|left, right| left.0.cmp(&right.0));
    names.dedup_by(|left, right| left.0 == right.0);
    names.truncate(MAX_HOSTS_NAMES);
    // A custom name shares its target's address, and a reverse lookup through
    // the hosts file answers with the first name on an address: node names go
    // first so that answer is the node's full name, as the answerer's is.
    names.sort_by_key(|(_, short, _, _)| short.is_none());
    let mut entries = Vec::with_capacity(4 * names.len());
    for (full, short, address, address6) in names {
        let address6 = address6.filter(|_| ip6);
        for name in std::iter::once(full).chain(short) {
            entries.push((IpAddr::V4(address), name.clone()));
            if let Some(address6) = address6 {
                entries.push((IpAddr::V6(address6), name));
            }
        }
    }
    entries
}

/// The pinned table saved in `location` for this block and seed, or an empty
/// one when there is none or it cannot be used.
pub fn restore_pinned(location: &StateLocation, block: LocalBlock, seed: [u8; 16]) -> PinnedNames {
    let saved = latchet_core::state::load_local_names(location).map_err(|error| error.message);
    PinnedNames::restore(block, seed, saved)
}

/// The peer names of one bridge and where they point on this host.
pub struct LocalNames {
    block: LocalBlock,
    pinned: Mutex<PinnedNames>,
    ip6: bool,
    /// Saves the table after a change, when the node has a state directory.
    writer: Option<LocalNamesWriter>,
}

impl LocalNames {
    /// The table on `block` with the node's address seed, as it was saved in
    /// `location`. `ip6` says whether the adapter carries IPv6, which decides
    /// the IPv6 hosts lines.
    pub fn new(block: LocalBlock, seed: [u8; 16], location: &StateLocation, ip6: bool) -> Self {
        Self {
            block,
            pinned: Mutex::new(restore_pinned(location, block, seed)),
            ip6,
            writer: LocalNamesWriter::start(location),
        }
    }

    /// The block the addresses are in.
    pub fn block(&self) -> LocalBlock {
        self.block
    }

    fn pinned(&self) -> MutexGuard<'_, PinnedNames> {
        // Every change under the lock is one `sync` call that leaves the table
        // whole, so a panic elsewhere cannot leave it half updated.
        self.pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes the names of a map: pins new peer names, keeps the old ones and
    /// returns the answerer records and what the name task should write.
    pub fn apply(&self, map: &Netmap) -> (Records, NameSet) {
        let mut pinned = self.pinned();
        let names = peer_names(map);
        pinned.sync(names.iter().map(String::as_str));
        if let Some(writer) = &self.writer {
            if let Some(bytes) = pinned.take_unsaved() {
                writer.save(bytes);
            }
        }
        let records = Records::from_block(map, self.block, &pinned);
        let set = NameSet {
            block: Some(self.block),
            hosts: hosts_entries(map, self.block, &pinned, self.ip6),
            domains: records.domains(),
        };
        (records, set)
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

/// The hosts block and the resolver connection one bridge writes.
///
/// Both are written by the name task and removed by the bridge's cleanup; the
/// lock around this keeps a late write from landing after the removal.
pub struct NameFiles {
    hosts: Option<HostsBlock>,
    resolver: Option<Resolver>,
    dns: Ipv4Addr,
    closed: bool,
    writes: u64,
}

impl NameFiles {
    /// Files for answers on the answerer address `dns`.
    pub fn new(hosts: Option<HostsBlock>, resolver: Option<Resolver>, dns: Ipv4Addr) -> Self {
        Self {
            hosts,
            resolver,
            dns,
            closed: false,
            writes: 0,
        }
    }

    /// What the answerer is connected to, when it is.
    pub fn resolver_kind(&self) -> Option<&'static str> {
        self.resolver.as_ref().map(Resolver::kind)
    }

    /// True when the hosts block is written.
    pub fn has_hosts(&self) -> bool {
        self.hosts.is_some()
    }

    /// Writes the hosts block and the resolver configuration.
    ///
    /// A hosts block that cannot be written is logged and the resolver is
    /// still written; a resolver that cannot be updated is the error.
    pub fn write(&mut self, set: &NameSet) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.writes += 1;
        if let Some(hosts) = &self.hosts {
            if let Err(error) = hosts.write(&set.hosts) {
                warn!(%error, "the managed hosts block could not be written");
            }
        }
        if let Some(resolver) = &self.resolver {
            resolver.write(self.dns, &set.domains)?;
        }
        Ok(())
    }

    /// How many times the files were written, for tests.
    pub fn writes(&self) -> u64 {
        self.writes
    }

    /// Removes what was written and stops later writes.
    ///
    /// Returns the first error; the remaining removals still run.
    pub fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let mut result = Ok(());
        if let Some(resolver) = &self.resolver {
            if let Err(error) = resolver.remove() {
                result = Err(error);
            }
        }
        if let Some(hosts) = &self.hosts {
            if let Err(error) = hosts.remove() {
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        result
    }
}

/// Locks the files; a write that panicked left nothing half done in memory.
pub fn lock_files(files: &Mutex<NameFiles>) -> MutexGuard<'_, NameFiles> {
    files
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The background task that writes the name files.
pub struct NameSync {
    updates: watch::Sender<NameSet>,
    task: JoinHandle<()>,
}

impl NameSync {
    /// Starts the task. `written` is what the files already hold, so the task
    /// does not write it again.
    pub fn start(files: Arc<Mutex<NameFiles>>, written: NameSet) -> Self {
        let (updates, mut receiver) = watch::channel(written);
        let task = tokio::spawn(async move {
            while receiver.changed().await.is_ok() {
                let set = receiver.borrow_and_update().clone();
                let files = Arc::clone(&files);
                let result =
                    tokio::task::spawn_blocking(move || lock_files(&files).write(&set)).await;
                if let Ok(Err(error)) = result {
                    warn!(%error, "the system resolver could not be updated");
                }
            }
        });
        Self { updates, task }
    }

    /// Hands the task what should be written now. Nothing is written when it
    /// equals what was handed over last, and a set that arrives while the task
    /// is still writing replaces any set that is waiting.
    pub fn update(&self, set: NameSet) {
        self.updates.send_if_modified(|current| {
            if *current == set {
                false
            } else {
                *current = set;
                true
            }
        });
    }

    /// Stops the task; the files stay until the bridge removes them.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for NameSync {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use latchet_proto::identity::{NodeId, NodeName};
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::names::{NameEntry, NameTarget};
    use latchet_proto::netmap::{Endpoint, EndpointKind, Peer};

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "latchet-tun-names-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn block() -> LocalBlock {
        LocalBlock::candidates()[0]
    }

    fn map() -> Netmap {
        latchet_tun::dns::block_fixture().2
    }

    fn names_for(map: &Netmap) -> LocalNames {
        let names = LocalNames::new(block(), [7; 16], &StateLocation::Memory, true);
        names.apply(map);
        names
    }

    #[test]
    fn peers_get_their_pinned_address_and_this_node_the_adapter_address() {
        let map = map();
        let names = names_for(&map);
        let pinned = names.pinned();
        let entries = hosts_entries(&map, block(), &pinned, false);
        let suffix = map.network.suffix.as_str();
        let own = map.self_node.name.with_suffix(suffix);
        assert!(entries.contains(&(IpAddr::V4(block().self_addr()), own.clone())));
        assert!(entries.contains(&(
            IpAddr::V4(block().self_addr()),
            map.self_node.name.as_str().to_owned()
        )));
        for peer in &map.peers {
            let full = peer.name.with_suffix(suffix);
            let address = pinned.address_of(&full).expect("pinned");
            assert!(block().pinned().contains(address));
            assert!(entries.contains(&(IpAddr::V4(address), full)));
            assert!(entries.contains(&(IpAddr::V4(address), peer.name.as_str().to_owned())));
        }
        assert!(
            entries.iter().all(|(address, _)| address.is_ipv4()),
            "no IPv6 lines without IPv6 on the adapter: {entries:?}"
        );
        let with6 = hosts_entries(&map, block(), &pinned, true);
        let ip6 = map.peers[0].ip6.expect("the fixture peer has IPv6");
        assert!(with6.contains(&(IpAddr::V6(ip6), map.peers[0].name.with_suffix(suffix))));
    }

    #[test]
    fn an_exact_custom_name_points_at_its_first_online_target() {
        let mut map = map();
        let suffix = map.network.suffix.clone();
        let first = map.peers[0].key;
        let second = map.peers[1].key;
        map.peers[0].online = false;
        map.peers[1].online = true;
        let own = map.self_node.key;
        map.names = Some(vec![
            NameEntry {
                name: format!("api.{suffix}"),
                targets: vec![
                    NameTarget::Node { key: first },
                    NameTarget::Node { key: second },
                ],
            },
            NameEntry {
                name: format!("me.{suffix}"),
                targets: vec![NameTarget::Node { key: own }],
            },
            NameEntry {
                name: format!("*.wild.{suffix}"),
                targets: vec![NameTarget::Node { key: first }],
            },
        ]);
        let names = names_for(&map);
        let pinned = names.pinned();
        let entries = hosts_entries(&map, block(), &pinned, false);
        let second_address = pinned
            .address_of(&map.peers[1].name.with_suffix(&suffix))
            .expect("pinned");
        assert!(entries.contains(&(IpAddr::V4(second_address), format!("api.{suffix}"))));
        // On the shared address the node's own name comes first, so a reverse
        // lookup through the hosts file gives the node name.
        let on_second: Vec<&str> = entries
            .iter()
            .filter(|(address, _)| *address == IpAddr::V4(second_address))
            .map(|(_, name)| name.as_str())
            .collect();
        assert_eq!(
            on_second.first().copied(),
            Some(map.peers[1].name.with_suffix(&suffix).as_str())
        );
        assert!(entries.contains(&(IpAddr::V4(block().self_addr()), format!("me.{suffix}"))));
        assert!(!entries.iter().any(|(_, name)| name.contains("wild")));
    }

    #[test]
    fn the_hosts_block_never_names_proxy_discovery_labels() {
        let mut map = map();
        map.peers[0].name = NodeName::parse("wpad").expect("name");
        let names = names_for(&map);
        let entries = hosts_entries(&map, block(), &names.pinned(), false);
        assert!(!entries
            .iter()
            .any(|(_, name)| name.split('.').next() == Some("wpad")));
    }

    #[test]
    fn the_hosts_block_stops_at_the_name_limit_in_name_order() {
        let mut map = map();
        let template = map.peers[0].clone();
        map.peers.clear();
        for index in 0..(MAX_HOSTS_NAMES + 10) {
            let mut peer: Peer = template.clone();
            peer.name = NodeName::parse(&format!("n{index:05}")).expect("name");
            peer.key = NodeId::from_bytes([(index % 251) as u8; 32]);
            map.peers.push(peer);
        }
        let names = names_for(&map);
        let entries = hosts_entries(&map, block(), &names.pinned(), false);
        let full: Vec<&String> = entries
            .iter()
            .map(|(_, name)| name)
            .filter(|name| name.contains('.'))
            .collect();
        assert_eq!(full.len(), MAX_HOSTS_NAMES);
        assert!(entries.iter().any(|(_, name)| name == "n00000"));
        assert!(!entries.iter().any(|(_, name)| name == "n01009"));
    }

    /// Only a change of what would be written reaches the files: a map that
    /// differs in endpoints alone leaves them alone.
    #[tokio::test]
    async fn the_name_task_does_not_write_when_only_endpoints_change() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts");
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&hosts_path)),
            None,
            block().dns(),
        )));
        let mut map = map();
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        let (_, first) = names.apply(&map);
        lock_files(&files).write(&first).expect("first write");
        let sync = NameSync::start(Arc::clone(&files), first);

        map.peers[0].endpoints = vec![Endpoint {
            addr: EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 7), 4242),
            kind: EndpointKind::Reflexive,
        }];
        map.peers[0].online = !map.peers[0].online;
        let (_, same) = names.apply(&map);
        sync.update(same);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            lock_files(&files).writes(),
            1,
            "an endpoint change must not write"
        );

        let mut grown = map.clone();
        let mut peer = grown.peers[0].clone();
        peer.name = NodeName::parse("newcomer").expect("name");
        peer.key = NodeId::from_bytes([42; 32]);
        grown.peers.push(peer);
        let (_, changed) = names.apply(&grown);
        sync.update(changed);
        for _ in 0..50 {
            if lock_files(&files).writes() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(lock_files(&files).writes(), 2, "a new name must be written");
        let written = std::fs::read_to_string(&hosts_path).expect("hosts");
        assert!(written.contains("newcomer"), "{written}");

        sync.stop();
        lock_files(&files).close().expect("close");
        let after = std::fs::read_to_string(&hosts_path).expect("hosts");
        assert_eq!(after, "127.0.0.1 localhost\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The table a bridge built is saved in the state directory and is what
    /// the next bridge starts from; a damaged file only costs the old
    /// addresses.
    #[test]
    fn the_pinned_table_survives_a_new_bridge_and_a_damaged_file_is_dropped() {
        let dir = temp_dir();
        let location = StateLocation::directory(&dir);
        let map = map();
        let first = LocalNames::new(block(), [5; 16], &location, false);
        first.apply(&map);
        let before: Vec<(String, Ipv4Addr)> = first
            .pinned()
            .iter()
            .map(|(name, address)| (name.to_owned(), address))
            .collect();
        assert!(!before.is_empty());
        let saved = first.pinned().encode();
        drop(first);
        assert_eq!(
            std::fs::read(dir.join(latchet_core::state::LOCAL_NAMES_FILE)).expect("saved"),
            saved
        );
        let restored = restore_pinned(&location, block(), [5; 16]);
        assert_eq!(restored.encode(), saved);
        let second = LocalNames::new(block(), [5; 16], &location, false);
        second.apply(&map);
        for (name, address) in &before {
            assert_eq!(second.address_of(name), Some(*address), "{name}");
        }
        // Another seed does not use the saved table.
        assert!(restore_pinned(&location, block(), [6; 16]).is_empty());
        drop(second);

        std::fs::write(
            dir.join(latchet_core::state::LOCAL_NAMES_FILE),
            b"latchet local-names 1\nblock 1.2.3.4\n\xff",
        )
        .expect("damage");
        assert!(restore_pinned(&location, block(), [5; 16]).is_empty());
        let third = LocalNames::new(block(), [5; 16], &location, false);
        third.apply(&map);
        drop(third);
        let rewritten =
            std::fs::read(dir.join(latchet_core::state::LOCAL_NAMES_FILE)).expect("saved");
        assert!(PinnedNames::decode(block(), [5; 16], &rewritten).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
