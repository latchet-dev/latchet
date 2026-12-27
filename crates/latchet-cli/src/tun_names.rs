//! The names TUN mode gives the host: the pinned addresses of the peers, the
//! hosts file block and the system resolver configuration.
//!
//! A network map arrives often (a peer roams, comes online, changes its
//! endpoints) and is applied on the packet path, so applying it only updates
//! tables in memory. Writing the hosts file and the resolver configuration is
//! file and process work; it runs in its own task and only when what it would
//! write changed: the pinned names, the routed domains or the block.

use std::io;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use latchet_core::state::{LocalNamesWriter, StateLocation};
use latchet_proto::identity::NetworkId;
use latchet_proto::netmap::Netmap;
use latchet_tun::dns::{Domains, Records};
use latchet_tun::{LocalBlock, MappingTable, Ownership, PinnedNames};

use crate::sys::proxy_detect::SystemProxy;
use crate::sys::resolver::ResolverConflict;
use crate::tun::{plain_reason, HostsBlock, HostsClaim, Resolver};
use crate::tun_check::SharedChecks;
use latchet_tun::networks::View;

/// Most names the hosts block carries.
///
/// A hosts file is read line by line on every lookup on some systems; past this
/// size the resolver connection is what names the rest.
pub const MAX_HOSTS_NAMES: usize = 1000;

/// How much a note matters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteLevel {
    /// Something to know; names still work.
    #[default]
    Hint,
    /// A name does not resolve the way it should.
    Error,
}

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
    /// Whether names are broken or it is only worth knowing.
    #[serde(default)]
    pub level: NoteLevel,
}

impl Note {
    fn new(level: NoteLevel, place: String, did: String, todo: String) -> Self {
        Self {
            place,
            did,
            todo,
            level,
        }
    }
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
    /// The full name of this node, which the self-check looks up.
    pub own_name: String,
    /// Only the entries of this node, for when the resolver answers for the
    /// rest.
    pub hosts_local: Vec<(IpAddr, String)>,
    /// True when `hosts` was cut at [MAX_HOSTS_NAMES].
    pub over_limit: bool,
}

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

/// One name of the hosts block and where it points.
#[derive(Clone)]
struct HostName {
    full: String,
    short: Option<String>,
    /// A node's own name, not a custom name.
    node: bool,
    address: Ipv4Addr,
    address6: Option<std::net::Ipv6Addr>,
}

/// What the hosts block would hold, and what it would hold with this node's
/// names alone.
pub struct HostsPlan {
    /// The entries, cut at [MAX_HOSTS_NAMES].
    pub entries: Vec<(IpAddr, String)>,
    /// The entries of this node's own names.
    pub local: Vec<(IpAddr, String)>,
    /// True when there were more names than the block holds.
    pub over_limit: bool,
}

/// The names this node and its peers answer to, as hosts file entries.
///
/// The networks follow each other in join order and only the first one has
/// short names, so a short name means the same with and without a resolver.
///
/// Every node name is written in full and as its short name, since without a
/// search domain the hosts file is the only thing that makes `ssh db` work.
/// Peers get their pinned address and this node the adapter address. IPv6
/// lines are only written when the adapter carries IPv6, so a name never
/// resolves to an address this host has no route for. An exact custom name
/// points at the pinned address of the first of its targets that is online, or
/// the first one when none is; a hosts file cannot choose again per connection
/// and cannot hold a wildcard. At most [MAX_HOSTS_NAMES] names are written, in
/// name order within a network, and every network keeps this node's own name.
pub fn hosts_plan(view: &View, block: LocalBlock, pinned: &PinnedNames, ip6: bool) -> HostsPlan {
    let mut plan = HostsPlan {
        entries: Vec::new(),
        local: Vec::new(),
        over_limit: false,
    };
    let networks = view.maps().count();
    let mut room = MAX_HOSTS_NAMES;
    for (place, (index, map)) in view.maps().enumerate() {
        let mut names = network_names(view, index, map, block, pinned);
        // One place stays free for this node's name in each later network.
        let limit = room.saturating_sub(networks - 1 - place);
        plan.over_limit |= names.len() > limit;
        let own = names
            .iter()
            .find(|name| name.node && name.address == block.self_addr())
            .cloned();
        names.truncate(limit);
        // The self-check looks this node's own name up; a cut that dropped it
        // would report a fault that is not there.
        if let Some(own) = &own {
            if !names.iter().any(|name| name.full == own.full) {
                names.pop();
                names.push(own.clone());
            }
        }
        room -= names.len().min(room);
        // A custom name shares its target's address, and a reverse lookup
        // through the hosts file answers with the first name on an address:
        // node names go first so that answer is the node's full name, as the
        // answerer's is.
        let (mut names, custom): (Vec<_>, Vec<_>) = names.into_iter().partition(|name| name.node);
        names.extend(custom);
        let ip6 = ip6 && view.ownership().holds_ipv6(index);
        add_lines(&mut plan.entries, names, ip6);
        add_lines(&mut plan.local, own.into_iter().collect(), ip6);
    }
    plan
}

/// The names of one network, in name order.
fn network_names(
    view: &View,
    index: usize,
    map: &Netmap,
    block: LocalBlock,
    pinned: &PinnedNames,
) -> Vec<HostName> {
    let suffix = map.network.suffix.as_str();
    let short = |name: &str| (index == 0).then(|| name.to_ascii_lowercase());
    let mut names: Vec<HostName> = Vec::with_capacity(map.peers.len() + 1);
    if view.ownership().holds_suffix(index) {
        names.push(HostName {
            full: map.self_node.name.with_suffix(suffix).to_ascii_lowercase(),
            short: short(map.self_node.name.as_str()),
            node: true,
            address: block.self_addr(),
            address6: Some(map.self_node.ip6),
        });
        for peer in map.named_peers() {
            let full = peer.name.with_suffix(suffix).to_ascii_lowercase();
            if let Some(address) = pinned.address_of(&full) {
                names.push(HostName {
                    full,
                    short: short(peer.name.as_str()),
                    node: true,
                    address,
                    address6: Some(peer.ip6),
                });
            }
        }
    }
    for entry in map.names.iter().flatten() {
        if entry.name.starts_with("*.") || !view.ownership().has_name(index, &entry.name) {
            continue;
        }
        let chosen = entry
            .targets
            .iter()
            .filter_map(|target| {
                let key = target.node();
                if key == map.self_node.key {
                    return Some((true, block.self_addr(), Some(map.self_node.ip6)));
                }
                let peer = map.peers.iter().find(|peer| peer.key == key)?;
                let address = pinned.address_of(&peer.name.with_suffix(suffix))?;
                Some((peer.online, address, Some(peer.ip6)))
            })
            .min_by_key(|(online, _, _)| !*online);
        if let Some((_, address, address6)) = chosen {
            names.push(HostName {
                full: entry.name.to_ascii_lowercase(),
                short: None,
                node: false,
                address,
                address6,
            });
        }
    }
    // Windows looks these labels up by itself; a hosts line for one would
    // answer for the whole machine.
    names.retain(|name| {
        !latchet_proto::identity::is_reserved_label(name.full.split('.').next().unwrap_or(""))
    });
    // A node keeps its name when a custom name says the same.
    names.sort_unstable_by(|left, right| (&left.full, !left.node).cmp(&(&right.full, !right.node)));
    names.dedup_by(|left, right| left.full == right.full);
    if !view.ownership().holds_ipv6(index) {
        for name in &mut names {
            name.address6 = None;
        }
    }
    names
}

fn add_lines(entries: &mut Vec<(IpAddr, String)>, names: Vec<HostName>, ip6: bool) {
    for name in names {
        let address6 = name.address6.filter(|_| ip6);
        // That name is this machine for every program on it.
        let short = name.short.filter(|short| short != "localhost");
        for text in std::iter::once(name.full).chain(short) {
            entries.push((IpAddr::V4(name.address), text.clone()));
            if let Some(address6) = address6 {
                entries.push((IpAddr::V6(address6), text));
            }
        }
    }
}

/// The pinned table saved in `location` for this block and seed, or an empty
/// one when there is none or it cannot be used.
pub fn restore_pinned(location: &StateLocation, block: LocalBlock, seed: [u8; 16]) -> PinnedNames {
    let saved = latchet_core::state::load_local_names(location).map_err(|error| error.message);
    PinnedNames::restore(block, seed, saved)
}

/// Which network owns a name, by network id: the place in the join order
/// changes when an earlier network is left.
#[derive(Default)]
struct Owners {
    ownership: Ownership,
    networks: Vec<Option<NetworkId>>,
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
        }
    }

    fn of_name(&self, name: &str) -> Option<NetworkId> {
        let index = self.ownership.network_of_name(name)?;
        *self.networks.get(index)?
    }
}

/// The peer names of one bridge and where they point on this host.
pub struct LocalNames {
    block: LocalBlock,
    pinned: Mutex<PinnedNames>,
    /// Whether the device carries IPv6; off for the rest of the run once the
    /// guard found the overlay leaking.
    ip6: std::sync::atomic::AtomicBool,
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
            ip6: std::sync::atomic::AtomicBool::new(ip6),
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
        self.ip6.store(false, std::sync::atomic::Ordering::Release);
    }

    /// True while names get IPv6 addresses: the device carries IPv6 and it
    /// was not taken off.
    pub fn has_ipv6(&self) -> bool {
        self.ip6.load(std::sync::atomic::Ordering::Acquire)
    }

    fn pinned(&self) -> MutexGuard<'_, PinnedNames> {
        // Every change under the lock is one `sync` call that leaves the table
        // whole, so a panic elsewhere cannot leave it half updated.
        self.pinned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes the names of every network: pins new peer names, keeps the old
    /// ones and returns the answerer records and what the name task should
    /// write.
    pub fn apply(&self, view: &View) -> (Records, NameSet) {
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
        let names: Vec<(String, NetworkId)> = view
            .maps()
            .filter(|(index, _)| ownership.holds_suffix(*index))
            .flat_map(|(_, map)| {
                peer_names(map)
                    .into_iter()
                    .map(|name| (name, map.network.id))
            })
            .collect();
        pinned.sync_owned(
            names
                .iter()
                .map(|(name, network)| (name.as_str(), Some(*network))),
        );
        if let Some(writer) = &self.writer {
            if let Some(bytes) = pinned.take_unsaved() {
                writer.save(bytes);
            }
        }
        let ip6 = self.ip6.load(std::sync::atomic::Ordering::Acquire);
        let records = Records::join(
            view.maps()
                .map(|(index, map)| (index, Records::from_block(map, self.block, &pinned)))
                .collect(),
            ownership,
        );
        let records = if ip6 { records } else { records.without_v6() };
        let plan = hosts_plan(view, self.block, &pinned, ip6);
        let set = NameSet {
            block: Some(self.block),
            hosts: plan.entries,
            domains: records.domains(),
            own_name: plan
                .local
                .first()
                .map(|(_, name)| name.clone())
                .unwrap_or_default(),
            hosts_local: plan.local,
            over_limit: plan.over_limit,
        };
        (records, set)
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
        if before.networks.len() > 1 || now.networks.len() > 1 {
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

/// The hosts block and the resolver connection one bridge writes.
///
/// Both are written by the name task and removed by the bridge's cleanup; the
/// lock around this keeps a late write from landing after the removal.
pub struct NameFiles {
    hosts: Option<HostsBlock>,
    /// Shared so the self-check can ask it for conflicts, which may run a
    /// command, without holding the lock the cleanup needs.
    resolver: Option<Arc<Resolver>>,
    dns: Ipv4Addr,
    closed: bool,
    writes: u64,
    /// Why the last hosts write failed, when it did.
    hosts_failure: Option<String>,
    /// Why the last resolver write failed, when it did.
    resolver_failure: Option<String>,
    /// Why IPv6 was taken off the device, when it was.
    ipv6_off: Option<String>,
    /// Lines of other programs in the hosts file that take one of our names.
    claims: Vec<HostsClaim>,
    /// Another daemon on this machine writes names of this network too.
    shared_hosts: bool,
    /// Where the notes of the self-check go.
    checks: Option<SharedChecks>,
    /// The notes the last self-check gave.
    notes: Vec<Note>,
    /// What the last write said about the answerer being unused, kept for a
    /// self-check that is connected after the first write.
    dns_unused: Option<String>,
    /// See [TunChecks::libc_skips_resolver].
    libc_skips_resolver: bool,
}

impl NameFiles {
    /// Files for answers on the answerer address `dns`.
    pub fn new(hosts: Option<HostsBlock>, resolver: Option<Resolver>, dns: Ipv4Addr) -> Self {
        Self {
            hosts,
            resolver: resolver.map(Arc::new),
            dns,
            closed: false,
            writes: 0,
            hosts_failure: None,
            resolver_failure: None,
            ipv6_off: None,
            claims: Vec::new(),
            shared_hosts: false,
            checks: None,
            notes: Vec::new(),
            dns_unused: None,
            libc_skips_resolver: false,
        }
    }

    /// Where the self-check publishes its notes for `status` and `doctor`.
    ///
    /// The bridge writes the files once before the self-check exists; what
    /// that write found is handed over here, since a later write of the same
    /// names is skipped and would never report it.
    pub fn set_checks(&mut self, checks: SharedChecks) {
        if let Ok(mut shared) = checks.lock() {
            shared.dns_unused = self.dns_unused.clone();
            shared.libc_skips_resolver = self.libc_skips_resolver;
        }
        self.checks = Some(checks);
    }

    /// Records that IPv6 was taken off the device for the rest of the run, and
    /// tells status and doctor now instead of at the next name update.
    pub fn withdraw_ipv6(&mut self, reason: &str) {
        let note = ipv6_note(reason);
        self.ipv6_off = Some(reason.to_owned());
        if let Some(checks) = &self.checks {
            if let Ok(mut checks) = checks.lock() {
                checks.notes.push(note);
            }
        }
    }

    /// What the answerer is connected to, when it is.
    pub fn resolver_kind(&self) -> Option<&'static str> {
        self.resolver.as_deref().map(Resolver::kind)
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
        let mut changed = self.write_hosts(&set.hosts);
        let mut result = Ok(());
        let mut unused = None;
        if let Some(resolver) = &self.resolver {
            match resolver.write(self.dns, &set.domains) {
                Ok(did) => {
                    changed |= did;
                    self.resolver_failure = None;
                    unused = resolver
                        .left_to_others(&set.domains)
                        .map(|place| format!("{place} keeps the network's domain"));
                }
                Err(error) => {
                    unused = Some(format!("the update failed ({})", plain_reason(&error)));
                    self.resolver_failure = Some(plain_reason(&error));
                    result = Err(error);
                }
            }
        }
        self.publish_dns_unused(unused);
        self.publish_libc_skips(
            self.resolver
                .as_deref()
                .is_some_and(Resolver::libc_bypasses_resolver),
        );
        if changed {
            crate::sys::resolver::flush_dns_cache();
        }
        result
    }

    /// Tells status and doctor whether this machine's C library lookups skip
    /// the resolver the answerer is connected to.
    fn publish_libc_skips(&mut self, skips: bool) {
        if let Some(checks) = &self.checks {
            if let Ok(mut checks) = checks.lock() {
                checks.libc_skips_resolver = skips;
            }
        }
        self.libc_skips_resolver = skips;
    }

    /// Tells status and doctor whether the answerer is really connected and,
    /// when it is not, what names the peers instead.
    fn publish_dns_unused(&mut self, reason: Option<String>) {
        let text = reason.map(|reason| match &self.hosts_failure {
            None if self.hosts.is_some() => {
                format!("{reason}; the hosts file names the peers")
            }
            Some(failure) => {
                format!("{reason}, and the hosts file cannot be written either ({failure})")
            }
            None => format!("{reason}, and no hosts file is written"),
        });
        if let Some(checks) = &self.checks {
            if let Ok(mut checks) = checks.lock() {
                checks.dns_unused = text.clone();
            }
        }
        self.dns_unused = text;
    }

    /// Writes the hosts block alone and reports whether the file changed.
    fn write_hosts(&mut self, entries: &[(IpAddr, String)]) -> bool {
        // A write that was already in flight when the files were closed must
        // not bring the block back after the removal.
        if self.closed {
            return false;
        }
        let Some(hosts) = &self.hosts else {
            return false;
        };
        let changed = match hosts.write(entries) {
            Ok(changed) => {
                self.hosts_failure = None;
                changed
            }
            Err(error) => {
                warn!(%error, "the managed hosts block could not be written");
                self.hosts_failure = Some(plain_reason(&error));
                false
            }
        };
        self.claims = hosts.claims(entries).unwrap_or_default();
        self.shared_hosts = hosts.shares_names_with_other_instance(entries);
        changed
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
        // The system keeps answering from its cache for a while; without this
        // the names would still resolve after the daemon is gone.
        crate::sys::resolver::flush_dns_cache();
        result
    }
}

/// Locks the files; a write that panicked left nothing half done in memory.
pub fn lock_files(files: &Mutex<NameFiles>) -> MutexGuard<'_, NameFiles> {
    files
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What a lookup of this node's own name through the system gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The address of this node's adapter, and nothing else.
    Right,
    /// Other addresses.
    Elsewhere(Vec<Ipv4Addr>),
    /// No answer.
    Missing,
}

/// Longest the system gets to answer one lookup.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Most lookup threads that may be stuck in the system at once.
const MAX_PROBES: usize = 2;

static PROBES_RUNNING: AtomicUsize = AtomicUsize::new(0);

/// Holds one of the few lookup slots until the lookup thread ends, so a
/// resolver that never answers cannot pile up threads.
struct ProbeSlot;

impl ProbeSlot {
    fn take() -> Option<Self> {
        take_slot(&PROBES_RUNNING, MAX_PROBES).then_some(Self)
    }
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        PROBES_RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Takes one of `max` places in `running`, if one is free.
fn take_slot(running: &AtomicUsize, max: usize) -> bool {
    running
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
            (now < max).then_some(now + 1)
        })
        .is_ok()
}

/// Looks `name` up the way any program on this machine does.
///
/// The lookup runs on a thread of its own: a resolver that does not answer can
/// hold it for longer than the daemon should wait, and a thread that is left
/// behind does not hold up the daemon's exit.
pub fn probe_system(name: &str, expected: Ipv4Addr) -> Probe {
    let Some(slot) = ProbeSlot::take() else {
        return Probe::Missing;
    };
    let (sender, receiver) = mpsc::channel();
    let target = name.to_owned();
    let spawned = std::thread::Builder::new()
        .name(String::from("latchet-name-check"))
        .spawn(move || {
            let _slot = slot;
            let found = (target.as_str(), 0)
                .to_socket_addrs()
                .map(|found| {
                    found
                        .filter_map(|address| match address.ip() {
                            IpAddr::V4(address) => Some(address),
                            IpAddr::V6(_) => None,
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let _ = sender.send(found);
        });
    if spawned.is_err() {
        return Probe::Missing;
    }
    match receiver.recv_timeout(PROBE_TIMEOUT) {
        Ok(found) => judge(found, expected),
        Err(_) => Probe::Missing,
    }
}

/// Sorts the answers of a lookup.
fn judge(mut found: Vec<Ipv4Addr>, expected: Ipv4Addr) -> Probe {
    found.dedup();
    if found.is_empty() {
        Probe::Missing
    } else if found.iter().all(|address| *address == expected) {
        Probe::Right
    } else {
        Probe::Elsewhere(found)
    }
}

/// Everything the notes of one self-check depend on.
struct NoteInput<'a> {
    suffix: &'a str,
    block: LocalBlock,
    own_name: &'a str,
    probe: &'a Probe,
    hosts_file: Option<&'a str>,
    hosts_failure: Option<&'a str>,
    entries: &'a [(IpAddr, String)],
    claims: &'a [HostsClaim],
    shared_hosts: bool,
    resolver_conflicts: &'a [ResolverConflict],
    proxy: Option<&'a SystemProxy>,
    cut: bool,
}

/// Turns what was found into what the user is told.
///
/// Claims of hosts lines are reported whatever the lookup gave: they are
/// facts of the file. Everything else is only worth saying when the node's own
/// name does not resolve, since then the system has no other way to the names.
fn compose_notes(input: &NoteInput<'_>) -> Vec<Note> {
    let mut notes = Vec::new();
    let file = input.hosts_file.unwrap_or("hosts file");
    let own_label = input.own_name.split('.').next().unwrap_or("");
    for claim in input.claims {
        // Debian writes the machine's own name on a loopback line, which is
        // what anyone who types that name on this machine means.
        if claim.name == own_label && claim.address.is_loopback() {
            continue;
        }
        let place = format!("{file}, line {}", claim.line);
        if claim.name.contains('.') {
            notes.push(Note::new(
                NoteLevel::Error,
                place,
                format!(
                    "Latchet left that line alone, so {} goes to {} on this machine.",
                    claim.name, claim.address
                ),
                String::from("Delete that line from the hosts file."),
            ));
        } else {
            let full = input
                .entries
                .iter()
                .map(|(_, name)| name)
                .find(|name| {
                    name.strip_prefix(claim.name.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
                })
                .cloned()
                .unwrap_or_else(|| format!("{}.{}", claim.name, input.suffix));
            notes.push(Note::new(
                NoteLevel::Hint,
                place,
                format!(
                    "Latchet left that line alone, so {} still goes to {}.",
                    claim.name, claim.address
                ),
                format!("Use the full name {full} for the Latchet node."),
            ));
        }
    }
    if input.shared_hosts {
        notes.push(Note::new(
            NoteLevel::Hint,
            file.to_owned(),
            String::from(
                "Another Latchet on this machine also writes names for this network; the block that comes first in the file decides where a name goes.",
            ),
            String::new(),
        ));
    }
    if input.cut {
        notes.push(Note::new(
            NoteLevel::Hint,
            file.to_owned(),
            format!("Latchet wrote the first {MAX_HOSTS_NAMES} names only."),
            String::from("Use the library API or the local proxy for the other names."),
        ));
    }
    let failing = *input.probe != Probe::Right;
    if failing {
        for conflict in input.resolver_conflicts {
            notes.push(Note::new(
                NoteLevel::Error,
                conflict.place.clone(),
                conflict.did.clone(),
                conflict.todo.clone(),
            ));
        }
        if let Some(reason) = input.hosts_failure {
            notes.push(Note::new(
                NoteLevel::Error,
                format!("{file} ({reason})"),
                String::from("Latchet could not add its names to the hosts file."),
                String::from("Make the file writable for Latchet and start it again."),
            ));
        }
        if let (Probe::Missing, Some(proxy)) = (input.probe, input.proxy) {
            notes.push(Note::new(
                NoteLevel::Error,
                format!("the system proxy ({})", proxy.source),
                String::from("Latchet does not overwrite an existing system proxy."),
                format!(
                    "Add {} and {} to the direct rules of the proxy.",
                    input.suffix, input.block
                ),
            ));
        }
        if !notes.iter().any(|note| note.level == NoteLevel::Error) {
            let did = match input.probe {
                Probe::Elsewhere(found) => format!(
                    "Latchet looked up {} and got {} instead of {}.",
                    input.own_name,
                    found
                        .iter()
                        .map(Ipv4Addr::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    input.block.self_addr()
                ),
                _ => format!("Latchet looked up {} and got no answer.", input.own_name),
            };
            notes.push(Note::new(
                NoteLevel::Error,
                String::from("name lookup on this machine"),
                did,
                String::from("Check the hosts file and the DNS settings of this machine."),
            ));
        }
    }
    notes
}

/// What the self-check last found right, so the same files are not looked up
/// again.
/// The own name, the adapter address and whether a resolver connection exists.
type AloneKey = (String, Ipv4Addr, bool);

#[derive(Default)]
pub struct Passed {
    /// The key of the last lookup that was right.
    right: Mutex<Option<(String, Ipv4Addr, bool, bool)>>,
    /// Whether the resolver connection answered alone, for one set of names
    /// over the hosts limit; the emptied-block lookup is not repeated on every
    /// update.
    alone: Mutex<Option<(AloneKey, bool)>>,
}

/// A lookup of a name that says whether it is the given adapter address.
pub type ProbeFn = dyn Fn(&str, Ipv4Addr) -> Probe + Send + Sync;

/// The two lookups the self-check makes, replaceable in tests.
pub struct Lookups {
    /// Resolves a name the way the system does, and says if it is this node's
    /// adapter address.
    pub probe: Box<ProbeFn>,
    /// Reads the system proxy setting.
    pub proxy: Box<dyn Fn() -> SystemProxy + Send + Sync>,
}

impl Lookups {
    /// The lookups of the running system.
    pub fn system() -> Self {
        Self {
            probe: Box::new(probe_system),
            proxy: Box::new(crate::sys::proxy_detect::system_proxy),
        }
    }
}

/// Looks up this node's own name after a write and says what was found.
///
/// Returns nothing to say when the name is right and the hosts file holds no
/// line of another program for one of ours. With more names than the hosts
/// block holds, the block is first emptied to see whether the resolver
/// connection answers on its own; only when it does not does the block carry
/// the first names.
fn settle(
    files: &Mutex<NameFiles>,
    set: &NameSet,
    lookups: &Lookups,
    passed: &Passed,
) -> Vec<Note> {
    let Some(block) = set.block else {
        return Vec::new();
    };
    let suffix = match set.domains.search.first() {
        Some(suffix) if !set.own_name.is_empty() => suffix.as_str(),
        _ => return Vec::new(),
    };
    let expected = block.self_addr();
    let mut cut = false;
    let mut probe = None;
    if set.over_limit {
        let akey = (
            set.own_name.clone(),
            expected,
            lock_files(files).resolver.is_some(),
        );
        let cached = passed
            .alone
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .filter(|(key, _)| *key == akey)
            .map(|(_, alone)| *alone);
        let alone = match cached {
            Some(alone) => alone,
            None => {
                {
                    let mut locked = lock_files(files);
                    if locked.closed {
                        return Vec::new();
                    }
                    if locked.write_hosts(&[]) {
                        crate::sys::resolver::flush_dns_cache();
                    }
                }
                let alone = (lookups.probe)(&set.own_name, expected) == Probe::Right;
                *passed
                    .alone
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((akey, alone));
                alone
            }
        };
        let mut locked = lock_files(files);
        // The lookup above can take seconds; the files may be closed by now.
        if locked.closed {
            return Vec::new();
        }
        let changed = if alone {
            probe = Some(Probe::Right);
            locked.write_hosts(&set.hosts_local)
        } else {
            cut = true;
            locked.write_hosts(&set.hosts)
        };
        if changed {
            crate::sys::resolver::flush_dns_cache();
        }
    }
    let (hosts_file, hosts_failure, claims, shared_hosts, has_resolver) = {
        let locked = lock_files(files);
        (
            locked
                .hosts
                .as_ref()
                .map(|hosts| hosts.path().display().to_string()),
            locked.hosts_failure.clone(),
            locked.claims.clone(),
            locked.shared_hosts,
            locked.resolver.is_some(),
        )
    };
    let key = (
        set.own_name.clone(),
        expected,
        hosts_failure.is_some(),
        has_resolver,
    );
    let probe = match probe {
        Some(probe) => probe,
        None => {
            let known = passed
                .right
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_ref()
                == Some(&key);
            if known && !cut {
                Probe::Right
            } else {
                (lookups.probe)(&set.own_name, expected)
            }
        }
    };
    *passed
        .right
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = (probe == Probe::Right).then_some(key);
    let failing = probe != Probe::Right;
    let resolver = if failing {
        lock_files(files).resolver.clone()
    } else {
        None
    };
    let resolver_conflicts = resolver
        .map(|resolver| resolver.conflicts(&set.domains))
        .unwrap_or_default();
    let proxy = (probe == Probe::Missing).then(|| (lookups.proxy)());
    compose_notes(&NoteInput {
        suffix,
        block,
        own_name: &set.own_name,
        probe: &probe,
        hosts_file: hosts_file.as_deref(),
        hosts_failure: hosts_failure.as_deref(),
        entries: &set.hosts,
        claims: &claims,
        shared_hosts,
        resolver_conflicts: &resolver_conflicts,
        proxy: proxy.as_ref().filter(|proxy| proxy.set),
        cut,
    })
}

/// The note for IPv6 taken off the device.
fn ipv6_note(reason: &str) -> Note {
    Note::new(
        NoteLevel::Hint,
        String::from("IPv6 overlay"),
        format!(
            "It is off until the daemon restarts, because {reason}; names and IPv4 work as before."
        ),
        String::from("Remove the route that takes these addresses, then restart the daemon."),
    )
}

/// Hands the notes to status and doctor, when there is somewhere to hand them,
/// and writes them to the log when they changed.
fn publish(files: &Mutex<NameFiles>, mut notes: Vec<Note>) {
    let (checks, changed) = {
        let mut locked = lock_files(files);
        // A resolver that refuses the write leaves the hosts file to name the
        // peers; the tunnel itself is not at fault, so it is a note and not a
        // reason to drop the device.
        if let Some(reason) = &locked.ipv6_off {
            notes.push(ipv6_note(reason));
        }
        if let Some(reason) = &locked.resolver_failure {
            notes.push(Note::new(
                NoteLevel::Hint,
                String::from("system resolver"),
                format!(
                    "It could not be updated ({reason}); names are served from the hosts file."
                ),
                String::from("Fix the problem named above; names are retried on the next change."),
            ));
        }
        let changed = locked.notes != notes;
        locked.notes = notes.clone();
        (locked.checks.clone(), changed)
    };
    if changed {
        for note in &notes {
            warn!(
                level = ?note.level,
                place = %note.place,
                did = %note.did,
                todo = %note.todo,
                "names on this machine do not resolve cleanly"
            );
        }
    }
    if let Some(checks) = checks {
        publish_notes(&checks, notes);
    }
}

/// The background task that writes the name files.
pub struct NameSync {
    updates: watch::Sender<NameSet>,
    task: JoinHandle<()>,
}

impl NameSync {
    /// Starts the task. `written` is what the files already hold, so the task
    /// does not write it again; it is looked up once, as every later write is.
    pub fn start(files: Arc<Mutex<NameFiles>>, written: NameSet) -> Self {
        Self::start_with(files, written, Arc::new(Lookups::system()))
    }

    /// Starts the task with other lookups, for tests.
    pub fn start_with(
        files: Arc<Mutex<NameFiles>>,
        written: NameSet,
        lookups: Arc<Lookups>,
    ) -> Self {
        let (updates, mut receiver) = watch::channel(written.clone());
        let passed: Arc<Passed> = Arc::new(Passed::default());
        let task = tokio::spawn(async move {
            let first = {
                let (files, lookups, passed) = (
                    Arc::clone(&files),
                    Arc::clone(&lookups),
                    Arc::clone(&passed),
                );
                tokio::task::spawn_blocking(move || {
                    let notes = settle(&files, &written, &lookups, &passed);
                    publish(&files, notes);
                })
            };
            if first.await.is_err() {
                debug!("the first name check did not finish");
            }
            while receiver.changed().await.is_ok() {
                let set = receiver.borrow_and_update().clone();
                let (files, lookups, passed) = (
                    Arc::clone(&files),
                    Arc::clone(&lookups),
                    Arc::clone(&passed),
                );
                let result = tokio::task::spawn_blocking(move || {
                    let result = lock_files(&files).write(&set);
                    let notes = settle(&files, &set, &lookups, &passed);
                    publish(&files, notes);
                    result
                })
                .await;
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

    fn hosts_entries(
        map: &Netmap,
        block: LocalBlock,
        pinned: &PinnedNames,
        ip6: bool,
    ) -> Vec<(IpAddr, String)> {
        hosts_plan(&View::of(map), block, pinned, ip6).entries
    }

    #[test]
    fn a_second_network_has_full_names_and_keeps_its_own_past_the_limit() {
        let first = map();
        let mut second = map();
        second.network.id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
        second.network.suffix = String::from("beta-owl");
        let names = LocalNames::new(block(), [7; 16], &StateLocation::Memory, true);
        let (records, set) = names.apply(&View::of_all(&[&first, &second]));
        let peer = first.peers[0].name.as_str();
        let at = |name: &str| {
            set.hosts
                .iter()
                .filter(|(address, entry)| entry == name && address.is_ipv4())
                .map(|(address, _)| *address)
                .collect::<Vec<_>>()
        };
        let own = |map: &Netmap| map.peers[0].name.with_suffix(&map.network.suffix);
        let (a, b) = (at(&own(&first)), at(&own(&second)));
        assert_eq!((a.len(), b.len()), (1, 1));
        assert_ne!(a, b, "two nodes share no local address");
        assert_eq!(at(peer), a, "the short name is the first network's");
        assert_eq!(
            set.own_name,
            first.self_node.name.with_suffix(&first.network.suffix)
        );
        assert_eq!(
            records.domains().search,
            std::slice::from_ref(&first.network.suffix)
        );

        let mut large = first.clone();
        for index in 0..MAX_HOSTS_NAMES {
            let mut peer = large.peers[0].clone();
            peer.name = NodeName::parse(&format!("n{index:04}")).expect("name");
            large.peers.push(peer);
        }
        let (_, set) = names.apply(&View::of_all(&[&large, &second]));
        assert!(set.over_limit);
        let own_b = second.self_node.name.with_suffix("beta-owl");
        assert!(set.hosts.iter().any(|(_, name)| *name == own_b));
    }

    /// Leaving a network hands its names to the next one that has them. An
    /// address an application resolved before must not lead there.
    #[test]
    fn a_mapped_name_that_moves_to_another_network_loses_its_address() {
        let shared = "db.corp.example";
        let with_route = |id: u8, suffix: &str, host: &str| {
            let mut map = map();
            map.network.id = latchet_proto::identity::NetworkId::from_bytes([id; 16]);
            map.network.suffix = suffix.to_owned();
            map.self_node.routes_out = Some(vec![latchet_proto::routes::RouteOut {
                name: String::from("corp"),
                via: map.peers[0].key,
                targets: vec![latchet_proto::routes::RouteTarget::parse(host).expect("host")],
                ports: Default::default(),
                standby: Vec::new(),
            }]);
            map
        };
        let first = with_route(1, "alpha-fox", shared);
        let second = with_route(2, "beta-owl", shared);
        let other = with_route(3, "gamma-elk", "wiki.corp.example");
        let names = LocalNames::new(block(), [7; 16], &StateLocation::Memory, true);
        let mapping = MappingTable::new(block().dynamic(), 16, 300_000);
        names.forget_moved(&View::of_all(&[&first, &second, &other]), &mapping);
        let old = mapping.bind(shared, 0).expect("address");
        let wiki = mapping.bind("wiki.corp.example", 0).expect("address");
        names.forget_moved(&View::of_all(&[&second, &other]), &mapping);
        assert_eq!(mapping.lookup(old, 1), None);
        assert_ne!(mapping.bind(shared, 1), Some(old));
        assert_eq!(
            mapping.lookup(wiki, 1).as_deref(),
            Some("wiki.corp.example"),
            "a name that stays keeps its address"
        );
    }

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
        names.apply(&View::of(map));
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
        let ip6 = map.peers[0].ip6;
        assert!(with6.contains(&(IpAddr::V6(ip6), map.peers[0].name.with_suffix(suffix))));
    }

    /// Another network chooses the names of its nodes, so they must neither
    /// name a host on this machine nor push a real peer out of the block.
    #[test]
    fn names_from_another_network_stay_out_of_the_hosts_block() {
        let mut map = map();
        let own = map.peers.clone();
        let mut foreign = own[0].clone();
        foreign.shared = true;
        foreign.allow_out = Default::default();
        for index in 0..MAX_HOSTS_NAMES {
            foreign.name = NodeName::parse(&format!("a{index:04}-lab")).expect("name");
            map.peers.push(foreign.clone());
        }
        // A node shared in both directions is one this node connects to.
        foreign.name = NodeName::parse("mutual").expect("name");
        foreign.allow_out = latchet_proto::policy::AllowList::canonicalise(vec![
            latchet_proto::policy::PortSpec::tcp(22),
        ]);
        map.peers.push(foreign);
        let names = names_for(&map);
        let entries = hosts_entries(&map, block(), &names.pinned(), true);
        let listed = |text: &str| entries.iter().any(|(_, name)| name == text);
        for peer in &own {
            assert!(listed(peer.name.as_str()), "{} was pushed out", peer.name);
        }
        assert!(listed("mutual"));
        assert!(!listed("a0000-lab") && !listed("a0999-lab"));
        assert_eq!(peer_names(&map).len(), own.len() + 1);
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
    fn a_node_called_localhost_keeps_only_its_full_name() {
        let mut map = map();
        map.peers[0].name = NodeName::parse("localhost").expect("name");
        let full = map.peers[0].name.with_suffix(&map.network.suffix);
        let names = names_for(&map);
        let entries = hosts_entries(&map, block(), &names.pinned(), false);
        assert!(entries.iter().any(|(_, name)| *name == full));
        assert!(!entries.iter().any(|(_, name)| name == "localhost"));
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

    /// A node whose name sorts after the cut still finds its own name in the
    /// hosts block.
    #[test]
    fn the_hosts_block_keeps_the_own_name_past_the_name_limit() {
        let mut map = map();
        map.self_node.name = NodeName::parse("zz-self").expect("name");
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
        let full = entries
            .iter()
            .filter(|(_, name)| name.contains('.'))
            .count();
        assert_eq!(full, MAX_HOSTS_NAMES);
        assert!(entries.iter().any(|(_, name)| name == "zz-self"));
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
        let (_, first) = names.apply(&View::of(&map));
        lock_files(&files).write(&first).expect("first write");
        let sync = NameSync::start(Arc::clone(&files), first);

        map.peers[0].endpoints = vec![Endpoint {
            addr: EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 7), 4242),
            kind: EndpointKind::Reflexive,
        }];
        map.peers[0].online = !map.peers[0].online;
        let (_, same) = names.apply(&View::of(&map));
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
        let (_, changed) = names.apply(&View::of(&grown));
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
        first.apply(&View::of(&map));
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
        second.apply(&View::of(&map));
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
        third.apply(&View::of(&map));
        drop(third);
        let rewritten =
            std::fs::read(dir.join(latchet_core::state::LOCAL_NAMES_FILE)).expect("saved");
        assert!(PinnedNames::decode(block(), [5; 16], &rewritten).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- the name self-check and its notes ---------------------------------

    fn lookups(probe: impl Fn(&str, Ipv4Addr) -> Probe + Send + Sync + 'static) -> Lookups {
        Lookups {
            probe: Box::new(probe),
            proxy: Box::new(SystemProxy::default),
        }
    }

    /// A set for the fixture map on the test block, with its hosts file.
    fn set_with_file(hosts_text: &str) -> (NameSet, Arc<Mutex<NameFiles>>, PathBuf, Netmap) {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, hosts_text).expect("hosts");
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&hosts_path)),
            None,
            block().dns(),
        )));
        let map = map();
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        let (_, set) = names.apply(&View::of(&map));
        (set, files, hosts_path, map)
    }

    fn passed() -> Passed {
        Passed::default()
    }

    /// Runs `resolvectl domain` and records whether the name files were
    /// locked while it ran.
    #[derive(Default)]
    struct LockWatcher {
        files: Mutex<Option<std::sync::Weak<Mutex<NameFiles>>>>,
        locked: Mutex<Vec<bool>>,
    }

    impl crate::tun::CommandRunner for LockWatcher {
        fn run(&self, _program: &str, args: &[String]) -> io::Result<crate::tun::CommandOutput> {
            if args.first().map(String::as_str) == Some("domain") {
                let files = self.files.lock().expect("lock").clone();
                if let Some(files) = files.and_then(|files| files.upgrade()) {
                    let busy = matches!(files.try_lock(), Err(std::sync::TryLockError::WouldBlock));
                    self.locked.lock().expect("lock").push(busy);
                }
            }
            Ok(crate::tun::CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    /// A resolver file of another program for the network's domain keeps the
    /// answerer out; status says so instead of calling it connected.
    #[test]
    fn a_domain_kept_by_another_resolver_file_is_reported_as_not_connected() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "").expect("hosts");
        let resolvers = dir.join("resolver");
        std::fs::create_dir_all(&resolvers).expect("resolver dir");
        let map = map();
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        let (_, set) = names.apply(&View::of(&map));
        let domain = set.domains.search[0].clone();
        let foreign = resolvers.join(&domain);
        std::fs::write(&foreign, "nameserver 10.0.0.53\n").expect("foreign file");
        let resolver = Resolver::Directory(crate::sys::resolver::ResolverDir::new(&resolvers));
        let checks: SharedChecks = Arc::new(Mutex::new(Default::default()));
        let files = Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&hosts_path)),
            Some(resolver),
            block().dns(),
        ));
        lock_files(&files).set_checks(Arc::clone(&checks));
        lock_files(&files).write(&set).expect("write");
        let unused = checks
            .lock()
            .expect("checks")
            .dns_unused
            .clone()
            .expect("not connected");
        assert!(unused.contains(&foreign.display().to_string()), "{unused}");
        assert!(unused.contains("hosts file names the peers"), "{unused}");
        // Once the other file is gone the answerer is connected again.
        std::fs::remove_file(&foreign).expect("remove");
        let (_, set) = names.apply(&View::of(&map));
        lock_files(&files).write(&set).expect("write");
        assert_eq!(checks.lock().expect("checks").dns_unused, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Asking the resolver for conflicts can run a slow command; the cleanup
    /// must not wait for it behind the lock of the name files.
    #[test]
    fn resolver_conflicts_are_read_without_holding_the_name_files() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "").expect("hosts");
        let watcher = Arc::new(LockWatcher::default());
        let resolver = Resolver::Resolved(crate::sys::resolver::ResolvedLink::new(
            "/usr/bin/resolvectl",
            "latchet0",
            Arc::clone(&watcher) as Arc<dyn crate::tun::CommandRunner>,
        ));
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&hosts_path)),
            Some(resolver),
            block().dns(),
        )));
        *watcher.files.lock().expect("lock") = Some(Arc::downgrade(&files));
        let map = map();
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        let (_, set) = names.apply(&View::of(&map));
        settle(&files, &set, &lookups(|_, _| Probe::Missing), &passed());
        assert_eq!(*watcher.locked.lock().expect("lock"), vec![false]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lines of other programs that take one of our names stay as they are,
    /// and the user is told the line number: a short name is a hint, a full
    /// name an error.
    #[test]
    fn hosts_lines_that_take_our_names_are_kept_and_reported() {
        let (set, files, path, map) = set_with_file("");
        let suffix = map.network.suffix.as_str();
        let short = map.peers[0].name.as_str().to_owned();
        let full = map.peers[1].name.with_suffix(suffix);
        let before = format!("127.0.0.1 localhost\n10.9.9.9 {short}\n10.9.9.8 {full} # mine\n");
        std::fs::write(&path, &before).expect("hosts");
        lock_files(&files).write(&set).expect("write");
        let written = std::fs::read_to_string(&path).expect("hosts");
        assert!(written.starts_with(&before), "{written}");
        assert!(
            written.contains(&format!("\t{short}\n")),
            "our own line is there too"
        );

        let notes = settle(
            &files,
            &set,
            &lookups(|_, _| Probe::Elsewhere(vec![])),
            &passed(),
        );
        let hint = notes
            .iter()
            .find(|note| note.level == NoteLevel::Hint)
            .expect("a hint");
        assert!(hint.place.ends_with("line 2"), "{hint:?}");
        assert!(
            hint.todo.contains(&map.peers[0].name.with_suffix(suffix)),
            "{hint:?}"
        );
        let error = notes
            .iter()
            .find(|note| note.level == NoteLevel::Error && note.place.ends_with("line 3"))
            .expect("an error for the full name");
        assert!(
            error.todo.to_ascii_lowercase().contains("delete that line"),
            "{error:?}"
        );
        assert!(error.did.contains(&full), "{error:?}");

        // Our removal leaves exactly the lines that were there.
        lock_files(&files).close().expect("close");
        assert_eq!(std::fs::read_to_string(&path).expect("hosts"), before);
    }

    /// A claim with the address we would write anyway is no conflict, and a
    /// name that resolves right needs no note beyond the claims.
    #[test]
    fn a_line_with_our_own_address_and_a_right_answer_say_nothing() {
        let (set, files, path, _) = set_with_file("");
        let (address, name) = set.hosts[0].clone();
        std::fs::write(&path, format!("{address} {name}\n")).expect("hosts");
        lock_files(&files).write(&set).expect("write");
        let notes = settle(&files, &set, &lookups(|_, _| Probe::Right), &passed());
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn a_lookup_is_not_repeated_while_nothing_it_depends_on_changed() {
        let (set, files, _, _) = set_with_file("");
        lock_files(&files).write(&set).expect("write");
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let lookups = lookups(move |_, _| {
            counted.fetch_add(1, Ordering::Relaxed);
            Probe::Right
        });
        let passed = passed();
        settle(&files, &set, &lookups, &passed);
        settle(&files, &set, &lookups, &passed);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // A different hosts state is looked at again.
        lock_files(&files).hosts_failure = Some(String::from("Read-only file system"));
        settle(&files, &set, &lookups, &passed);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    /// A hosts file that cannot be written is skipped; with no resolver
    /// connection either, the user gets one error with the file and the reason.
    #[test]
    fn an_unwritable_hosts_file_without_a_resolver_is_an_error_with_its_reason() {
        let (set, files, path, _) = set_with_file("");
        // A directory in place of the file: every read and write fails.
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("directory");
        let _ = lock_files(&files).write(&set);
        let notes = settle(&files, &set, &lookups(|_, _| Probe::Missing), &passed());
        let error = notes
            .iter()
            .find(|note| note.level == NoteLevel::Error)
            .expect("an error");
        assert!(
            error.place.contains(&path.display().to_string()),
            "{error:?}"
        );
        // The reason follows the path in plain words; its wording is the
        // system's.
        assert!(error.place.ends_with(')'), "{error:?}");
        assert!(!error.place.contains("os error"), "{error:?}");
    }

    /// With a resolver connection that works, an unwritable hosts file is
    /// nothing to report: the names resolve.
    #[test]
    fn an_unwritable_hosts_file_is_quiet_when_the_resolver_answers() {
        let (set, files, path, _) = set_with_file("");
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("directory");
        let _ = lock_files(&files).write(&set);
        let notes = settle(&files, &set, &lookups(|_, _| Probe::Right), &passed());
        assert!(notes.is_empty(), "{notes:?}");
    }

    fn input<'a>(probe: &'a Probe, conflicts: &'a [ResolverConflict]) -> NoteInput<'a> {
        NoteInput {
            suffix: "latchet.internal",
            block: block(),
            own_name: "me.latchet.internal",
            probe,
            hosts_file: Some("/etc/hosts"),
            hosts_failure: None,
            entries: &[],
            claims: &[],
            shared_hosts: false,
            resolver_conflicts: conflicts,
            proxy: None,
            cut: false,
        }
    }

    /// Conflicts of the resolver setup are told only when the name does not
    /// resolve in the end.
    #[test]
    fn resolver_conflicts_are_told_only_when_the_own_name_fails() {
        let conflicts = [ResolverConflict {
            place: String::from("link corp0"),
            did: String::from("Latchet set up its own link and left this one as it is."),
            todo: String::from("Remove latchet.internal from the domains of link corp0."),
        }];
        assert!(compose_notes(&input(&Probe::Right, &conflicts)).is_empty());
        let notes = compose_notes(&input(&Probe::Missing, &conflicts));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].place, "link corp0");
        assert_eq!(notes[0].level, NoteLevel::Error);
    }

    /// Names another daemon wrote are told as a plain fact, never as a line to
    /// delete.
    #[test]
    fn names_shared_with_another_daemon_are_a_hint_without_a_todo() {
        let mut shared = input(&Probe::Right, &[]);
        shared.shared_hosts = true;
        let notes = compose_notes(&shared);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].level, NoteLevel::Hint);
        assert!(notes[0].todo.is_empty());
        assert!(!notes[0].did.contains("Delete"));
    }

    #[test]
    fn a_proxy_that_hides_the_names_gets_the_direct_rule_advice() {
        let proxy = SystemProxy {
            set: true,
            source: String::from("macos"),
            settings: vec![String::from("http 127.0.0.1:7890")],
        };
        let mut wanted = input(&Probe::Missing, &[]);
        wanted.proxy = Some(&proxy);
        let notes = compose_notes(&wanted);
        let todo = &notes[0].todo;
        assert!(todo.contains("latchet.internal"), "{todo}");
        assert!(todo.contains(&block().to_string()), "{todo}");
        assert!(todo.contains("direct"), "{todo}");
        // Another answer than none is not a proxy's doing.
        let elsewhere = Probe::Elsewhere(vec![Ipv4Addr::new(10, 9, 9, 9)]);
        let mut other = input(&elsewhere, &[]);
        other.proxy = Some(&proxy);
        assert!(compose_notes(&other)
            .iter()
            .all(|note| !note.todo.contains("direct")));
    }

    #[test]
    fn a_name_that_resolves_elsewhere_with_no_known_cause_still_gets_one_error() {
        let elsewhere = Probe::Elsewhere(vec![Ipv4Addr::new(10, 9, 9, 9)]);
        let notes = compose_notes(&input(&elsewhere, &[]));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].did.contains("10.9.9.9"), "{notes:?}");
        assert!(
            notes[0].did.contains(&block().self_addr().to_string()),
            "{notes:?}"
        );
    }

    #[test]
    fn a_loopback_line_for_this_machine_s_own_name_is_not_reported() {
        let claim = |name: &str, address: &str| HostsClaim {
            line: 2,
            name: String::from(name),
            address: address.parse().expect("address"),
        };
        let claims = [claim("me", "127.0.1.1")];
        let mut own = input(&Probe::Right, &[]);
        own.claims = &claims;
        assert!(compose_notes(&own).is_empty());
        for other in [claim("db", "127.0.1.1"), claim("me", "10.0.0.9")] {
            let claims = [other];
            let mut input = input(&Probe::Right, &[]);
            input.claims = &claims;
            assert_eq!(compose_notes(&input).len(), 1);
        }
    }

    #[test]
    fn answers_are_sorted_into_right_elsewhere_and_missing() {
        let me = Ipv4Addr::new(100, 127, 1, 1);
        assert_eq!(judge(vec![me, me], me), Probe::Right);
        assert_eq!(judge(Vec::new(), me), Probe::Missing);
        let other = Ipv4Addr::new(10, 9, 9, 9);
        assert_eq!(
            judge(vec![other, me], me),
            Probe::Elsewhere(vec![other, me])
        );
    }

    /// With more names than the block holds: when the resolver answers on its
    /// own the block carries only this node's names, otherwise the first ones
    /// and a hint.
    #[test]
    fn over_the_limit_the_block_shrinks_to_this_node_only_when_the_resolver_answers() {
        let mut map = map();
        let template = map.peers[0].clone();
        map.peers.clear();
        for index in 0..(MAX_HOSTS_NAMES + 10) {
            let mut peer: Peer = template.clone();
            peer.name = NodeName::parse(&format!("n{index:05}")).expect("name");
            peer.key = NodeId::from_bytes([(index % 251) as u8; 32]);
            map.peers.push(peer);
        }
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        let (_, set) = names.apply(&View::of(&map));
        assert!(set.over_limit);
        assert!(set.hosts_local.len() <= 2);

        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts");
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&path)),
            None,
            block().dns(),
        )));
        lock_files(&files).write(&set).expect("write");
        // The resolver answers only while the hosts block does not already.
        let watched = path.clone();
        let own = set.own_name.clone();
        let answers = lookups(move |_, _| {
            let text = std::fs::read_to_string(&watched).expect("hosts");
            if text.contains(&own) {
                panic!("the own name must not be in the block while the resolver is tried");
            }
            Probe::Right
        });
        let notes = settle(&files, &set, &answers, &passed());
        assert!(notes.is_empty(), "{notes:?}");
        let text = std::fs::read_to_string(&path).expect("hosts");
        assert!(text.contains(&set.own_name), "{text}");
        assert!(!text.contains("n00005"), "only this node is in the block");

        // A resolver that does not answer: the first 1000 names and a hint.
        let notes = settle(&files, &set, &lookups(|_, _| Probe::Missing), &passed());
        let text = std::fs::read_to_string(&path).expect("hosts");
        assert!(text.contains("n00005"), "{}", text.len());
        assert!(
            notes
                .iter()
                .any(|note| note.level == NoteLevel::Hint && note.did.contains("1000")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn over_limit_set() -> NameSet {
        let mut map = map();
        let template = map.peers[0].clone();
        map.peers.clear();
        for index in 0..(MAX_HOSTS_NAMES + 10) {
            let mut peer: Peer = template.clone();
            peer.name = NodeName::parse(&format!("n{index:05}")).expect("name");
            peer.key = NodeId::from_bytes([(index % 251) as u8; 32]);
            map.peers.push(peer);
        }
        let names = LocalNames::new(block(), [3; 16], &StateLocation::Memory, false);
        names.apply(&View::of(&map)).1
    }

    #[test]
    fn a_closed_name_file_set_does_not_write_the_hosts_block_again() {
        let (set, files, path, _) = set_with_file("127.0.0.1 localhost\n");
        lock_files(&files).write(&set).expect("write");
        lock_files(&files).close().expect("close");
        let after_close = std::fs::read_to_string(&path).expect("hosts");
        assert!(!after_close.contains(&set.own_name), "{after_close}");
        assert!(!lock_files(&files).write_hosts(&set.hosts));
        assert_eq!(std::fs::read_to_string(&path).expect("hosts"), after_close);
    }

    /// `latchet down` can land while the over-the-limit lookup is waiting on
    /// the system; the block must not come back afterwards.
    #[test]
    fn closing_during_the_over_the_limit_lookup_leaves_no_block_behind() {
        let set = over_limit_set();
        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts");
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&path)),
            None,
            block().dns(),
        )));
        lock_files(&files).write(&set).expect("write");
        let closer = Arc::clone(&files);
        let answers = lookups(move |_, _| {
            lock_files(&closer).close().expect("close");
            Probe::Right
        });
        settle(&files, &set, &answers, &passed());
        let text = std::fs::read_to_string(&path).expect("hosts");
        assert_eq!(text, "127.0.0.1 localhost\n", "{}", text.len());
    }

    /// The emptied-block lookup runs once for a set of names, not on every
    /// update.
    #[test]
    fn the_over_the_limit_lookup_is_remembered() {
        let set = over_limit_set();
        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts");
        let files = Arc::new(Mutex::new(NameFiles::new(
            Some(HostsBlock::new(&path)),
            None,
            block().dns(),
        )));
        let count = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        let answers = lookups(move |_, _| {
            counted.fetch_add(1, Ordering::SeqCst);
            Probe::Missing
        });
        let memory = passed();
        settle(&files, &set, &answers, &memory);
        let first = count.load(Ordering::SeqCst);
        settle(&files, &set, &answers, &memory);
        // Once for the emptied block; the check after it is the other lookup.
        assert!(count.load(Ordering::SeqCst) <= first + 1, "{first}");
        assert_eq!(first, 2);
        let text = std::fs::read_to_string(&path).expect("hosts");
        assert!(text.contains("n00005"));
    }

    #[test]
    fn lookup_threads_are_limited() {
        let running = AtomicUsize::new(0);
        assert!(take_slot(&running, 2));
        assert!(take_slot(&running, 2));
        assert!(!take_slot(&running, 2));
        running.fetch_sub(1, Ordering::SeqCst);
        assert!(take_slot(&running, 2));
    }

    /// A resolver that cannot be written is a note, and the hosts file is
    /// still written.
    #[test]
    fn a_resolver_that_cannot_be_written_is_a_note_not_a_failure_to_start() {
        let (set, files, path, _map) = set_with_file("");
        struct Refusing;
        impl crate::tun::CommandRunner for Refusing {
            fn run(&self, _: &str, _: &[String]) -> io::Result<crate::tun::CommandOutput> {
                Ok(crate::tun::CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: String::from("Failed to set DNS configuration"),
                })
            }
        }
        let link =
            crate::sys::resolver::ResolvedLink::new("resolvectl", "latchet0", Arc::new(Refusing));
        lock_files(&files).resolver = Some(Arc::new(Resolver::Resolved(link)));
        let checks: SharedChecks = Default::default();
        lock_files(&files).set_checks(Arc::clone(&checks));
        assert!(lock_files(&files).write(&set).is_err());
        let notes = settle(&files, &set, &lookups(|_, _| Probe::Right), &passed());
        publish(&files, notes);
        let found = checks.lock().expect("checks").notes.clone();
        assert!(
            found
                .iter()
                .any(|note| note.place == "system resolver" && note.level == NoteLevel::Hint),
            "{found:?}"
        );
        let text = std::fs::read_to_string(&path).expect("hosts");
        assert!(text.contains(&set.own_name), "{text}");
    }

    /// The bridge writes the files before the self-check is connected; a
    /// resolver the first write could not use must still reach doctor, since
    /// the next write of the same names is skipped.
    #[test]
    fn a_resolver_failure_of_the_first_write_reaches_checks_connected_later() {
        let (set, files, _path, _map) = set_with_file("");
        struct Refusing;
        impl crate::tun::CommandRunner for Refusing {
            fn run(&self, _: &str, _: &[String]) -> io::Result<crate::tun::CommandOutput> {
                Ok(crate::tun::CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: String::from("Failed to set DNS configuration"),
                })
            }
        }
        let link =
            crate::sys::resolver::ResolvedLink::new("resolvectl", "latchet0", Arc::new(Refusing));
        lock_files(&files).resolver = Some(Arc::new(Resolver::Resolved(link)));
        assert!(lock_files(&files).write(&set).is_err());
        let checks: SharedChecks = Default::default();
        lock_files(&files).set_checks(Arc::clone(&checks));
        let unused = checks.lock().expect("checks").dns_unused.clone();
        let unused = unused.expect("the first write's failure is kept");
        assert!(unused.contains("the update failed"), "{unused}");
        assert!(unused.contains("hosts file names the peers"), "{unused}");
    }

    /// The task looks the name up once at the start and again after a write,
    /// and hands the notes over.
    #[tokio::test]
    async fn the_name_task_checks_after_it_writes_and_publishes_the_notes() {
        let (set, files, path, map) = set_with_file("");
        let suffix = map.network.suffix.clone();
        let full = map.peers[0].name.with_suffix(&suffix);
        let checks: SharedChecks = Default::default();
        lock_files(&files).set_checks(Arc::clone(&checks));
        lock_files(&files).write(&set).expect("write");
        let sync = NameSync::start_with(
            Arc::clone(&files),
            set.clone(),
            Arc::new(lookups(|_, _| Probe::Right)),
        );
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(checks.lock().expect("checks").notes.is_empty());

        // A new foreign line plus a new name: the next write reports it.
        std::fs::write(
            &path,
            format!(
                "{}10.9.9.7 {full}\n",
                std::fs::read_to_string(&path).expect("hosts")
            ),
        )
        .expect("hosts");
        let mut grown = set.clone();
        grown.hosts.push((
            IpAddr::V4(Ipv4Addr::new(100, 127, 9, 9)),
            String::from("extra"),
        ));
        sync.update(grown);
        let mut found = Vec::new();
        for _ in 0..100 {
            found = checks.lock().expect("checks").notes.clone();
            if !found.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            found.iter().any(|note| note.level == NoteLevel::Error),
            "{found:?}"
        );
        sync.stop();
        lock_files(&files).close().expect("close");
    }
}
