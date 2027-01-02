// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Per-domain resolver configuration: systemd-resolved, NetworkManager,
//! openresolv, the dnsmasq of an OpenWrt router and the resolver files of
//! macOS.
//!
//! The first section is systemd-resolved. On a machine that runs it, `/etc/resolv.conf` belongs to it: a
//! managed block would either be overwritten by resolved or freeze the
//! machine's own name servers when the block is restored. systemd-resolved has
//! per-link configuration for exactly this case:
//!
//! ```text
//! resolvectl dns <device> <reserved address>
//! resolvectl domain <device> ~<domain>... <search domain>...
//! resolvectl dnssec <device> no
//! resolvectl dnsovertls <device> no
//! resolvectl revert <device>
//! ```
//!
//! The routing domains (the `~` prefix) send only the names under those
//! suffixes to the device, so the machine keeps using its own resolver for
//! everything else. This module drives those commands through the same
//! [CommandRunner] the route code uses, so no part of the daemon needs to know
//! how the resolver is configured, and tests can record the commands.

use std::env;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use latchet_tun::dns::Domains;

use crate::tun::CommandRunner;

/// The directory systemd-resolved publishes while it runs.
pub const RESOLVED_RUN_DIR: &str = "/run/systemd/resolve";

/// Something another program set up that covers one of our domains and that
/// we left alone. The three parts become one note for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverConflict {
    /// Where it is: a link, a file or a rule source.
    pub place: String,
    /// What was done about it.
    pub did: String,
    /// What the user can do.
    pub todo: String,
}

/// Empties the system's name cache so a name that was just added or removed
/// takes effect at once.
///
/// Only macOS keeps a cache the hosts file and resolver files do not reach by
/// themselves. A failure only costs the wait for the cache to expire, so it is
/// logged and nothing more.
pub fn flush_dns_cache() {
    if !cfg!(target_os = "macos") {
        return;
    }
    for (program, args) in [
        ("/usr/bin/dscacheutil", &["-flushcache"][..]),
        ("/usr/bin/killall", &["-HUP", "mDNSResponder"][..]),
    ] {
        let result = std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match result {
            Ok(status) if status.success() => {}
            Ok(status) => {
                tracing::debug!(program, %status, "the system name cache was not flushed")
            }
            Err(error) => tracing::debug!(program, %error, "the system name cache was not flushed"),
        }
    }
}

/// The routed domain that stands for every name.
const ROOT: &str = ".";

/// One TUN device's configuration inside systemd-resolved.
pub struct ResolvedLink {
    resolvectl: PathBuf,
    device: String,
    runner: Arc<dyn CommandRunner>,
}

impl std::fmt::Debug for ResolvedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedLink")
            .field("resolvectl", &self.resolvectl)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl ResolvedLink {
    /// The per-link resolver for `device`, when systemd-resolved is running.
    ///
    /// The resolved runtime directory exists, `resolvectl` is an executable on
    /// `PATH`, and the service runs (see [resolved_running]).
    ///
    /// The directory and the command outlive a stopped service, and
    /// `resolvectl` would start it through D-Bus activation, so neither says
    /// the service runs. Its sockets are no proof either: newer systemd
    /// versions create them ahead of the service, and connecting to one
    /// activates it.
    pub fn detect(device: &str, runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let program = find_executable("resolvectl")?;
        Self::detect_with(
            Path::new(RESOLVED_RUN_DIR),
            Path::new("/proc"),
            &resolved_service_state,
            &program,
            device,
            runner,
        )
    }

    /// Detection with explicit paths and service state, so a test can build
    /// every outcome.
    pub fn detect_with(
        run_dir: &Path,
        proc_dir: &Path,
        service: &dyn Fn() -> Option<bool>,
        program: &Path,
        device: &str,
        runner: Arc<dyn CommandRunner>,
    ) -> Option<Self> {
        if !run_dir.is_dir() || !is_executable(program) || !resolved_running(service, proc_dir) {
            return None;
        }
        Some(Self {
            resolvectl: program.to_path_buf(),
            device: device.to_owned(),
            runner,
        })
    }

    /// A link configuration that runs `program` for `device`.
    pub fn new(
        program: impl Into<PathBuf>,
        device: impl Into<String>,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self {
            resolvectl: program.into(),
            device: device.into(),
            runner,
        }
    }

    /// The device this configuration belongs to.
    pub fn device(&self) -> &str {
        &self.device
    }

    /// Points the device at the answerer and routes the domains to it.
    ///
    /// Every domain is a routing domain (`~`), and the search domains are listed
    /// once more without the mark so that a single label such as `db` is
    /// searched under them. The device is told not to validate DNSSEC: the
    /// private names carry no signatures, and a resolver that validates would
    /// treat every answer for them as forged. DNS over TLS is turned off on the
    /// device too, because the answerer speaks plain DNS only and the device
    /// would otherwise inherit the global setting. All commands are idempotent;
    /// a network map update calls this again with the new list, which replaces
    /// the previous domains.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        self.run(&[
            String::from("dns"),
            self.device.clone(),
            resolver.to_string(),
        ])?;
        let mut list: Vec<String> = Vec::with_capacity(domains.route.len() + domains.search.len());
        let mut room = MAX_LINK_DOMAINS.saturating_sub(domains.search.len());
        if domains.route.iter().any(|domain| domain == ROOT) {
            list.push(String::from("~."));
            room = room.saturating_sub(1);
        }
        for domain in valid_domains(&domains.route).into_iter().take(room) {
            let routed = format!("~{domain}");
            if !list.contains(&routed) {
                list.push(routed);
            }
        }
        for domain in &domains.search {
            if crate::tun::valid_host_name(domain) && !list.contains(domain) {
                list.push(domain.clone());
            }
        }
        let mut args = vec![String::from("domain"), self.device.clone()];
        if list.is_empty() {
            // An empty domain list resets the split DNS configuration; without
            // it the device would keep routing domains from a previous map.
            args.push(String::new());
        } else {
            args.extend(list);
        }
        self.run(&args)?;
        self.run(&[
            String::from("dnssec"),
            self.device.clone(),
            String::from("no"),
        ])?;
        // A systemd that does not know the verb must keep the rest.
        if let Err(error) = self.run(&[
            String::from("dnsovertls"),
            self.device.clone(),
            String::from("no"),
        ]) {
            tracing::debug!(%error, "DNS over TLS stays as the machine has it");
        }
        Ok(true)
    }

    /// Restores the device to the resolver configuration it had before.
    pub fn revert(&self) -> io::Result<()> {
        self.run(&[String::from("revert"), self.device.clone()])
    }

    /// Empties the cache. A failure costs a minute of old answers.
    pub fn flush(&self) {
        if let Err(error) = self.run(&[String::from("flush-caches")]) {
            tracing::debug!(%error, "the system name cache was not flushed");
        }
    }

    /// The other links that already route one of the search domains.
    ///
    /// systemd-resolved asks every link that routes a domain, so our link
    /// still works next to them; this only names them for the user when the
    /// names do not resolve after all. Nothing about them is changed.
    pub fn conflicts(&self, domains: &Domains) -> Vec<ResolverConflict> {
        let program = self.resolvectl.to_string_lossy();
        match self.runner.run(program.as_ref(), &[String::from("domain")]) {
            Ok(output) if output.success => {
                foreign_links(&output.stdout, &self.device, &domains.search)
            }
            _ => Vec::new(),
        }
    }

    fn run(&self, args: &[String]) -> io::Result<()> {
        let program = self.resolvectl.to_string_lossy();
        let output = self.runner.run(program.as_ref(), args)?;
        if output.success {
            return Ok(());
        }
        let action = args.first().map(String::as_str).unwrap_or("resolvectl");
        Err(io::Error::other(format!(
            "resolvectl {action} failed: {}",
            output.stderr.trim()
        )))
    }
}

/// What systemd-resolved sends names to besides our own link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherLink {
    /// The name of the link; none for the settings of systemd-resolved itself.
    pub link: Option<String>,
    /// Its domains without the mark for routing, `.` for every name.
    pub domains: Vec<String>,
}

/// The links other than `own` with their domains, from the output of
/// `resolvectl domain`: a `Link <n> (<name>): <domains>` line for each and a
/// `Global: <domains>` line. It wraps long lists: a line that starts with a
/// space goes on with the one before.
fn other_links(text: &str, own: &str) -> Vec<OtherLink> {
    let line = |line: &str| {
        let line = line.trim();
        let (link, domains) = match line.strip_prefix("Global:") {
            Some(domains) => (None, domains),
            None => {
                let (head, domains) = line.strip_prefix("Link ")?.split_once("):")?;
                (Some(head.split_once(" (")?.1.to_owned()), domains)
            }
        };
        let domains: Vec<String> = domains
            .split_whitespace()
            .map(|domain| domain.trim_start_matches('~').to_ascii_lowercase())
            .collect();
        (link.as_deref() != Some(own) && !domains.is_empty()).then_some(OtherLink { link, domains })
    };
    let mut whole: Vec<String> = Vec::new();
    for part in text.lines() {
        let heads = ["Link ", "Global:"];
        let goes_on = part.starts_with(char::is_whitespace)
            && !heads.iter().any(|head| part.trim_start().starts_with(head));
        match whole.last_mut() {
            Some(last) if goes_on => {
                last.push(' ');
                last.push_str(part.trim());
            }
            _ => whole.push(part.to_owned()),
        }
    }
    whole.iter().filter_map(|text| line(text)).collect()
}

/// [other_links] of this machine for the TUN device `own`.
pub fn other_links_now(own: &str) -> Vec<OtherLink> {
    let Some(program) = find_executable("resolvectl") else {
        return Vec::new();
    };
    let program = program.to_string_lossy();
    match crate::tun::SystemRunner.run(program.as_ref(), &[String::from("domain")]) {
        Ok(output) if output.success => other_links(&output.stdout, own),
        _ => Vec::new(),
    }
}

/// The links other than `own` that list one of `search` among their domains.
fn foreign_links(text: &str, own: &str, search: &[String]) -> Vec<ResolverConflict> {
    let mut found = Vec::new();
    for other in other_links(text, own) {
        let is_ours = |domain: &&String| search.iter().any(|own| own.eq_ignore_ascii_case(domain));
        let Some(domain) = other.domains.iter().find(is_ours) else {
            continue;
        };
        let (place, todo) = match other.link {
            Some(name) => (
                format!("link {name}"),
                format!("Remove {domain} from the domains of link {name}."),
            ),
            None => (
                String::from("the settings of systemd-resolved"),
                format!("Remove {domain} from Domains= in /etc/systemd/resolved.conf."),
            ),
        };
        found.push(ResolverConflict {
            place,
            did: String::from("Latchet set up its own link and left this one as it is."),
            todo,
        });
    }
    found
}

/// Removes the per-domain resolver settings a killed run of instance
/// `instance` left behind, and nothing of another instance or program; reports
/// whether there were any. The resolver file of `--dns=resolv-conf` is restored
/// elsewhere, through its backup.
pub fn remove_stale_own(instance: &str) -> io::Result<bool> {
    if cfg!(windows) {
        return crate::sys::nrpt::remove_stale_own(
            &crate::tun::SystemRunner,
            &crate::sys::tun::powershell(),
            instance,
        );
    }
    if cfg!(target_os = "macos") {
        return ResolverDir::new(MACOS_RESOLVER_DIR)
            .with_instance(instance)
            .remove_stale_own();
    }
    Ok(false)
}

/// The file in the state directory that says a TUN run of this node may have
/// set resolver settings that only a command can read back: the NRPT rules of
/// Windows, where looking for them starts PowerShell.
const SETTINGS_MARK: &str = "resolver-settings";

/// Notes in the state directory that a TUN run sets per-domain resolver
/// settings, before it sets any, so a start without TUN after a killed run
/// knows to look for them.
pub fn note_settings(state_dir: &Path) {
    write_mark(cfg!(windows), state_dir);
}

fn write_mark(needs_mark: bool, state_dir: &Path) {
    if needs_mark {
        let _ = std::fs::write(state_dir.join(SETTINGS_MARK), b"");
    }
}

/// For any start: removes the per-domain resolver settings of
/// instance `instance` a killed TUN run left behind, and reports whether there
/// were any, whether or not this run uses TUN. macOS reads its resolver directory, which costs nothing; Windows
/// looks only when the state directory says a TUN run set rules.
pub fn remove_stale_own_at_start(instance: &str, state_dir: &Path) -> io::Result<bool> {
    stale_own_after_mark(cfg!(windows), state_dir, || remove_stale_own(instance))
}

fn stale_own_after_mark(
    needs_mark: bool,
    state_dir: &Path,
    remove: impl FnOnce() -> io::Result<bool>,
) -> io::Result<bool> {
    let mark = state_dir.join(SETTINGS_MARK);
    if needs_mark && !mark.exists() {
        return Ok(false);
    }
    let removed = remove()?;
    let _ = std::fs::remove_file(mark);
    Ok(removed)
}

/// What the service manager says about `systemd-resolved.service`: `Some` when
/// it answered, `None` when it cannot be asked (no `systemctl`, or systemd is
/// not this machine's init, as in many containers).
///
/// `is-active` only reads the manager's state, so unlike `resolvectl` or a
/// connection to a resolved socket it cannot start the service.
pub fn resolved_service_state() -> Option<bool> {
    let status = crate::sys::tool::command("systemctl")
        .args(["is-active", "--quiet", "systemd-resolved.service"])
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    service_state_from_code(status.code())
}

/// 0 is active; 3 (inactive, failed) and 4 (no such unit) say it does not run.
/// Anything else, including "cannot connect to the manager", is no answer.
fn service_state_from_code(code: Option<i32>) -> Option<bool> {
    match code? {
        0 => Some(true),
        3 | 4 => Some(false),
        _ => None,
    }
}

/// Whether `systemd-resolved` runs on this machine.
///
/// The service manager is asked first (`service`). Without an answer the
/// process list under `proc_dir` decides, counting only processes of this
/// process's own PID namespace that are not zombies: a container's resolved is
/// visible in the host's `/proc` and is not the host's. Where `/proc` cannot be
/// read, or hides the resolved user's processes (`hidepid`), the answer is
/// "not running", so the hosts file names the peers rather than a resolver
/// that may not be there being started.
pub fn resolved_running(service: &dyn Fn() -> Option<bool>, proc_dir: &Path) -> bool {
    service().unwrap_or_else(|| resolved_process_running(proc_dir))
}

/// The PID namespace of this process, where `proc_dir` tells it.
pub(super) fn own_pid_namespace(proc_dir: &Path) -> Option<PathBuf> {
    std::fs::read_link(proc_dir.join("self/ns/pid")).ok()
}

/// Whether the process under `process_dir` is of the namespace `own`. A
/// namespace that cannot be read on either side is not held against it.
pub(super) fn in_pid_namespace(own: Option<&Path>, process_dir: &Path) -> bool {
    match (own, std::fs::read_link(process_dir.join("ns/pid")).ok()) {
        (Some(own), Some(theirs)) => own == theirs,
        _ => true,
    }
}

/// Whether a `systemd-resolved` process of this PID namespace exists, from the
/// process list under `proc_dir`. The kernel cuts a process name at 15
/// characters, so the name reads `systemd-resolve`.
fn resolved_process_running(proc_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(proc_dir) else {
        return false;
    };
    let own_namespace = own_pid_namespace(proc_dir);
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .filter(|entry| {
            std::fs::read_to_string(entry.path().join("comm"))
                .is_ok_and(|name| name.trim_end() == "systemd-resolve")
        })
        .filter(|entry| in_pid_namespace(own_namespace.as_deref(), &entry.path()))
        .any(|entry| {
            std::fs::read_to_string(entry.path().join("stat"))
                .map(|stat| process_state(&stat) != Some('Z'))
                .unwrap_or(true)
        })
}

/// The state letter of `/proc/<pid>/stat`: the field after the command name,
/// which is in parentheses and may itself contain parentheses.
fn process_state(stat: &str) -> Option<char> {
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// Where the C library reads the order of its name sources.
pub const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";
/// The addresses of systemd-resolved's stub listeners: the one that answers
/// and, since systemd 253, the one that passes queries on unchanged.
const RESOLVED_STUBS: [&str; 2] = ["127.0.0.53", "127.0.0.54"];

/// Whether programs that use the C library's name lookup reach systemd-resolved
/// on this machine: the first server in the resolver file is a stub listener,
/// or the `hosts` line of `nsswitch.conf` has the `resolve` module. A resolver
/// file that lists the upstream servers directly (the one resolved keeps for
/// programs that read it themselves), or lists one before the stub, does
/// neither: the library asks the first server that answers, and such programs
/// never see the per-domain settings. A file that cannot be read is not held
/// against the machine.
pub fn libc_reaches_resolved(resolv_conf: &Path, nsswitch: &Path) -> bool {
    let Ok(resolv) = std::fs::read_to_string(resolv_conf) else {
        return true;
    };
    let first_server = resolv.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver") {
            words.next()
        } else {
            None
        }
    });
    if first_server.is_some_and(|server| RESOLVED_STUBS.contains(&server)) {
        return true;
    }
    let text = std::fs::read_to_string(nsswitch).unwrap_or_default();
    // A trailing backslash continues the line.
    text.replace("\\\n", " ")
        .lines()
        .filter_map(|line| line.split('#').next())
        .filter_map(|line| line.trim().strip_prefix("hosts:"))
        .any(|sources| {
            sources
                .split_whitespace()
                .any(|word| word == "resolve" || word.starts_with("resolve["))
        })
}

/// [libc_reaches_resolved] for the files of this machine.
pub fn libc_reaches_resolved_now() -> bool {
    libc_reaches_resolved(Path::new(crate::tun::RESOLV_PATH), Path::new(NSSWITCH_PATH))
}

/// Picks the first connection the machine offers, in the fixed order.
pub fn detect(
    device: &str,
    instance: &str,
    runner: Arc<dyn CommandRunner>,
) -> Option<crate::tun::Resolver> {
    use crate::tun::Resolver;
    if cfg!(windows) {
        return Some(Resolver::Nrpt(
            crate::sys::nrpt::NrptRules::new(device, crate::sys::tun::powershell(), runner)
                .with_instance(instance),
        ));
    }
    if cfg!(target_os = "macos") {
        return Some(Resolver::Directory(
            ResolverDir::new(MACOS_RESOLVER_DIR).with_instance(instance),
        ));
    }
    if let Some(link) = ResolvedLink::detect(device, Arc::clone(&runner)) {
        return Some(Resolver::Resolved(link));
    }
    if let Some(link) = NetworkManagerLink::detect(device, Arc::clone(&runner)) {
        return Some(Resolver::NetworkManager(link));
    }
    DnsmasqLink::detect(runner).map(Resolver::Dnsmasq)
}

/// Where macOS reads per-domain resolver files.
pub const MACOS_RESOLVER_DIR: &str = "/etc/resolver";
/// What follows the tag in the first line of every resolver file this process
/// writes; files without it belong to someone else and are never changed or
/// removed.
const RESOLVER_FILE_MARK: &str = "managed resolver file, removed when latchet stops";
/// Most domains given to systemd-resolved, which refuses the whole list of a
/// link when it has more than 1024.
const MAX_LINK_DOMAINS: usize = 1000;

/// Most resolver files written; a map with more domains is cut at this many.
const MAX_RESOLVER_FILES: usize = 256;

/// Per-domain resolver files: `<dir>/<domain>` names the answerer and, for the
/// search domains, lists the domain itself as a search domain.
///
/// macOS sends every query under a domain that has a file in `/etc/resolver`
/// to the name servers in that file, and every other query to the machine's
/// own resolver, so only the private names reach the answerer. The files carry
/// a mark; a file without it is somebody else's and is left alone, and marked
/// files of a run that did not stop cleanly are removed by the next write.
#[derive(Debug)]
pub struct ResolverDir {
    dir: PathBuf,
    instance: String,
}

impl ResolverDir {
    /// The resolver files under `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            instance: String::new(),
        }
    }

    /// Makes the files belong to one daemon: marked files of another daemon
    /// are neither rewritten nor removed. Files of a version without tags are
    /// still taken as this daemon's own leftovers.
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = instance.into();
        self
    }

    fn is_marked(&self, text: &str) -> bool {
        let first = text.lines().next();
        first == Some(crate::tun::mark(&self.instance, RESOLVER_FILE_MARK).as_str())
            || first == Some(crate::tun::mark("", RESOLVER_FILE_MARK).as_str())
    }

    /// Writes one file per routed domain and removes marked files of domains
    /// that are no longer routed.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let wanted: Vec<String> = valid_domains(&domains.route)
            .into_iter()
            .map(|domain| domain.to_ascii_lowercase())
            .take(MAX_RESOLVER_FILES)
            .collect();
        let mut changed = self.remove_except(&wanted)?;
        if wanted.is_empty() {
            return Ok(changed);
        }
        if !self.dir.is_dir() {
            std::fs::create_dir_all(&self.dir)?;
            // mDNSResponder runs as another user and reads the directory, so
            // it must not inherit a restrictive umask from the caller.
            set_world_readable(&self.dir, 0o755)?;
        }
        let searched: Vec<String> = valid_domains(&domains.search)
            .into_iter()
            .map(|domain| domain.to_ascii_lowercase())
            .collect();
        for domain in &wanted {
            // A `search` line makes the system try `<name>.<domain>` for a
            // single label such as `db`, the same as the Linux resolvers do.
            // It sits in the file of the domain itself, so the lookup it
            // causes is routed to the answerer and no other file is needed.
            let mut content = format!(
                "{}\nnameserver {resolver}\n",
                crate::tun::mark(&self.instance, RESOLVER_FILE_MARK)
            );
            if searched.contains(domain) {
                content.push_str(&format!("search {domain}\n"));
            }
            let path = self.dir.join(domain);
            // A link is somebody else's arrangement, and writing through a
            // dangling one would create a file wherever it points.
            if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                tracing::warn!(file = %path.display(), "a resolver file of another program already covers this domain; it is left alone");
                continue;
            }
            match std::fs::read_to_string(&path) {
                Ok(current) if current == content => continue,
                Ok(current) if !self.is_marked(&current) => {
                    tracing::warn!(file = %path.display(), "a resolver file of another program already covers this domain; it is left alone");
                    continue;
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            write_world_readable(&path, content.as_bytes())?;
            changed = true;
        }
        Ok(changed)
    }

    /// Removes every marked file.
    pub fn revert(&self) -> io::Result<()> {
        self.remove_except(&[]).map(|_| ())
    }

    /// Removes the files with this instance's own mark and no other: unlike
    /// [ResolverDir::revert], untagged files of an older version are left too,
    /// since a run that does not own the directory cannot tell whose they are.
    pub fn remove_stale_own(&self) -> io::Result<bool> {
        if self.instance.is_empty() {
            return Ok(false);
        }
        let own = crate::tun::mark(&self.instance, RESOLVER_FILE_MARK);
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut changed = false;
        for entry in entries.take(4 * MAX_RESOLVER_FILES).flatten() {
            let path = entry.path();
            // A link is somebody else's arrangement, whatever it points at.
            if entry
                .file_type()
                .map(|kind| !kind.is_file())
                .unwrap_or(true)
            {
                continue;
            }
            let ours = std::fs::read_to_string(&path)
                .map(|text| text.lines().next() == Some(own.as_str()))
                .unwrap_or(false);
            if ours {
                std::fs::remove_file(&path)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// The files of other programs that cover one of the search domains. They
    /// are never changed; the names go through the hosts file instead.
    pub fn conflicts(&self, domains: &Domains) -> Vec<ResolverConflict> {
        let mut found = Vec::new();
        for domain in valid_domains(&domains.search) {
            let path = self.dir.join(domain.to_ascii_lowercase());
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if !self.is_marked(&text) {
                found.push(ResolverConflict {
                    place: path.display().to_string(),
                    did: String::from(
                        "Latchet left this file as it is and uses the hosts file for the names.",
                    ),
                    todo: format!(
                        "Delete the file, or move it away so that Latchet can use {domain}."
                    ),
                });
            }
        }
        found
    }

    fn remove_except(&self, keep: &[String]) -> io::Result<bool> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut changed = false;
        for entry in entries.take(4 * MAX_RESOLVER_FILES).flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if keep.contains(&name) {
                continue;
            }
            let path = entry.path();
            let marked = std::fs::read_to_string(&path)
                .map(|text| self.is_marked(&text))
                .unwrap_or(false);
            if marked {
                std::fs::remove_file(&path)?;
                changed = true;
            }
        }
        Ok(changed)
    }
}

/// Sets the mode of a directory or file that other users must be able to read.
#[cfg(unix)]
fn set_world_readable(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_world_readable(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Replaces `path` with `content` in one step, readable by everyone.
///
/// mDNSResponder reads the file as its own user, so the mode is set to 0644
/// whatever umask the process was started with. The content goes to a new
/// file next to the target that is created exclusively and renamed over it, so
/// nothing is written through a link that appeared in between.
fn write_world_readable(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let mut attempt = 0;
    let (temporary, mut file) = loop {
        let name = format!(
            ".latchet-{}-{}.tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let candidate = directory.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 8 => {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    };
    let result = file
        .write_all(content)
        .and_then(|()| file.flush())
        .and_then(|()| set_world_readable(&temporary, 0o644))
        .and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// The valid domains of a list, as text.
fn valid_domains(domains: &[String]) -> Vec<&String> {
    domains
        .iter()
        .filter(|domain| crate::tun::valid_host_name(domain))
        .collect()
}

fn run_checked(
    runner: &dyn CommandRunner,
    program: &Path,
    args: &[String],
    what: &str,
) -> io::Result<()> {
    let output = runner.run(&program.to_string_lossy(), args)?;
    if output.success {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{what} failed: {}",
        output.stderr.trim()
    )))
}

/// One TUN device's configuration inside NetworkManager.
///
/// ```text
/// nmcli device modify <device> ipv4.dns <address> ipv4.dns-search ~<domain>,...
/// ```
///
/// The `~` domains are routing domains, as in systemd-resolved. Only the dnsmasq
/// mode of NetworkManager honours them: in its default mode NetworkManager merges
/// every connection's servers into the resolver file, which would put the
/// answerer in front of every query on the machine, so that mode is not used.
/// No priority is set: a negative one would make the answerer the only server
/// the machine asks.
pub struct NetworkManagerLink {
    nmcli: PathBuf,
    device: String,
    runner: Arc<dyn CommandRunner>,
}

impl NetworkManagerLink {
    /// The configuration for `device`, when NetworkManager is running in its
    /// dnsmasq mode.
    pub fn detect(device: &str, runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let program = find_executable("nmcli")?;
        let daemon = find_executable("NetworkManager").or_else(|| {
            let fallback = PathBuf::from("/usr/sbin/NetworkManager");
            is_executable(&fallback).then_some(fallback)
        })?;
        Self::detect_with(&program, &daemon, device, runner)
    }

    /// Detection with an explicit program, so a test can build both outcomes.
    pub fn detect_with(
        program: &Path,
        daemon: &Path,
        device: &str,
        runner: Arc<dyn CommandRunner>,
    ) -> Option<Self> {
        let output = runner
            .run(
                &program.to_string_lossy(),
                &[
                    String::from("-t"),
                    String::from("-f"),
                    String::from("RUNNING"),
                    String::from("general"),
                    String::from("status"),
                ],
            )
            .ok()?;
        if !output.success || output.stdout.trim() != "running" {
            return None;
        }
        let config = runner
            .run(&daemon.to_string_lossy(), &[String::from("--print-config")])
            .ok()?;
        if !config.success
            || !config
                .stdout
                .lines()
                .any(|line| line.trim() == "dns=dnsmasq")
        {
            return None;
        }
        Some(Self {
            nmcli: program.to_path_buf(),
            device: device.to_owned(),
            runner,
        })
    }

    /// Points the device at the answerer and routes the domains to it.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let mut search: Vec<String> = valid_domains(&domains.route)
            .into_iter()
            .map(|domain| format!("~{domain}"))
            .collect();
        for domain in valid_domains(&domains.search) {
            if !search.contains(domain) {
                search.push(domain.clone());
            }
        }
        run_checked(
            self.runner.as_ref(),
            &self.nmcli,
            &[
                String::from("device"),
                String::from("modify"),
                self.device.clone(),
                String::from("ipv4.dns"),
                resolver.to_string(),
                String::from("ipv4.dns-search"),
                search.join(","),
            ],
            "nmcli device modify",
        )?;
        Ok(true)
    }

    /// Removes what [NetworkManagerLink::write] set.
    pub fn revert(&self) -> io::Result<()> {
        run_checked(
            self.runner.as_ref(),
            &self.nmcli,
            &[
                String::from("device"),
                String::from("modify"),
                self.device.clone(),
                String::from("ipv4.dns"),
                String::new(),
                String::from("ipv4.dns-search"),
                String::new(),
            ],
            "nmcli device modify",
        )
    }
}

/// One TUN device's entry in openresolv.
///
/// ```text
/// resolvconf -a <device>.latchet   (reads "nameserver" and "search" lines)
/// resolvconf -d <device>.latchet
/// ```
///
/// openresolv merges the entries into the resolver file it owns. It routes no
/// single domain by itself, so the answerer sits among the machine's servers
/// and sees every query, like a rewritten resolver file. It is therefore used
/// only when the resolver file was asked for, in place of editing the file.
pub struct OpenresolvLink {
    resolvconf: PathBuf,
    interface: String,
    /// Where the entry is noted, for a start or an uninstall after a kill.
    record: Option<PathBuf>,
    runner: Arc<dyn CommandRunner>,
}

impl OpenresolvLink {
    /// The entry for `device`, when the `resolvconf` on the machine is openresolv.
    pub fn detect(device: &str, runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let program = find_executable("resolvconf")?;
        Self::detect_with(&program, device, runner)
    }

    /// Detection with an explicit program, so a test can build both outcomes.
    pub fn detect_with(
        program: &Path,
        device: &str,
        runner: Arc<dyn CommandRunner>,
    ) -> Option<Self> {
        let output = runner
            .run(&program.to_string_lossy(), &[String::from("--version")])
            .ok()?;
        let text = format!("{}{}", output.stdout, output.stderr).to_ascii_lowercase();
        if !text.contains("openresolv") {
            return None;
        }
        Some(Self {
            resolvconf: program.to_path_buf(),
            interface: format!("{device}.latchet"),
            record: None,
            runner,
        })
    }

    /// Notes the entry in `state_dir` for [remove_stale_openresolv].
    pub fn recorded_in(mut self, state_dir: Option<&Path>) -> Self {
        self.record = state_dir.map(|dir| dir.join(OPENRESOLV_RECORD));
        self
    }

    /// Adds or replaces the interface entry.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let mut input = format!("nameserver {resolver}\n");
        let search = valid_domains(&domains.search);
        if !search.is_empty() {
            let joined: Vec<&str> = search.iter().map(|domain| domain.as_str()).collect();
            input.push_str(&format!("search {}\n", joined.join(" ")));
        }
        if let Some(record) = &self.record {
            // The entry matters more than its note, so a failure is not one.
            let _ = std::fs::write(record, &self.interface);
        }
        let output = self.runner.run_with_input(
            &self.resolvconf.to_string_lossy(),
            &[String::from("-a"), self.interface.clone()],
            &input,
        )?;
        if !output.success {
            return Err(io::Error::other(format!(
                "resolvconf -a failed: {}",
                output.stderr.trim()
            )));
        }
        Ok(true)
    }

    /// Deletes the interface entry.
    pub fn revert(&self) -> io::Result<()> {
        run_checked(
            self.runner.as_ref(),
            &self.resolvconf,
            &[String::from("-d"), self.interface.clone()],
            "resolvconf -d",
        )?;
        if let Some(record) = &self.record {
            let _ = std::fs::remove_file(record);
        }
        Ok(())
    }
}

/// The file in the state directory that names the openresolv entry of a run.
pub const OPENRESOLV_RECORD: &str = "openresolv-entry";

/// Deletes the openresolv entry a killed run noted in `state_dir`, and reports
/// whether there was one. Its answerer is gone, and lookups would wait for it.
pub fn remove_stale_openresolv(state_dir: &Path) -> io::Result<bool> {
    let Some(program) = find_executable("resolvconf") else {
        // The entry went with the program that held it.
        let _ = std::fs::remove_file(state_dir.join(OPENRESOLV_RECORD));
        return Ok(false);
    };
    remove_recorded_entry(&program, state_dir, Arc::new(crate::tun::SystemRunner))
}

fn remove_recorded_entry(
    program: &Path,
    state_dir: &Path,
    runner: Arc<dyn CommandRunner>,
) -> io::Result<bool> {
    let Ok(noted) = std::fs::read_to_string(state_dir.join(OPENRESOLV_RECORD)) else {
        return Ok(false);
    };
    let Some(device) = noted
        .strip_suffix(".latchet")
        .filter(|device| device.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    else {
        return Ok(false);
    };
    let Some(link) = OpenresolvLink::detect_with(program, device, runner) else {
        return Ok(false);
    };
    link.recorded_in(Some(state_dir)).revert()?;
    Ok(true)
}

/// The dnsmasq of an OpenWrt router, configured through `uci`.
///
/// ```text
/// uci add_list dhcp.@dnsmasq[0].server=/<domain>/<address>
/// uci commit dhcp && /etc/init.d/dnsmasq reload
/// ```
///
/// Entries that point at the answerer's reserved address are removed first, so
/// the leftovers of a daemon that was killed do not pile up.
pub struct DnsmasqLink {
    uci: PathBuf,
    init: PathBuf,
    runner: Arc<dyn CommandRunner>,
    added: std::sync::Mutex<Vec<String>>,
}

/// The release file every OpenWrt system carries.
pub const OPENWRT_RELEASE: &str = "/etc/openwrt_release";

/// The service script that reloads dnsmasq on OpenWrt.
pub const OPENWRT_DNSMASQ_INIT: &str = "/etc/init.d/dnsmasq";

const UCI_SERVER: &str = "dhcp.@dnsmasq[0].server";

/// The domain and the address of a `/<domain>/<address>` server entry.
fn split_entry(entry: &str) -> Option<(String, Ipv4Addr)> {
    let (domain, address) = entry.strip_prefix('/')?.rsplit_once('/')?;
    Some((domain.to_owned(), address.parse().ok()?))
}

impl DnsmasqLink {
    /// The configuration, when the machine is an OpenWrt router with `uci`.
    pub fn detect(runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let uci = find_executable("uci")?;
        Self::detect_with(
            Path::new(OPENWRT_RELEASE),
            &uci,
            Path::new(OPENWRT_DNSMASQ_INIT),
            runner,
        )
    }

    /// Detection with explicit paths, so a test can build both outcomes.
    pub fn detect_with(
        release: &Path,
        uci: &Path,
        init: &Path,
        runner: Arc<dyn CommandRunner>,
    ) -> Option<Self> {
        if !release.is_file() || !is_executable(uci) || !init.is_file() {
            return None;
        }
        Some(Self {
            uci: uci.to_path_buf(),
            init: init.to_path_buf(),
            runner,
            added: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Makes dnsmasq forward the domains to the answerer.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let wanted: Vec<String> = valid_domains(&domains.route)
            .into_iter()
            .map(|domain| format!("/{domain}/{resolver}"))
            .collect();
        let mut added = self.added.lock().unwrap_or_else(|p| p.into_inner());
        if *added == wanted {
            return Ok(false);
        }
        let domains: Vec<String> = valid_domains(&domains.route).into_iter().cloned().collect();
        let mut changed = self.remove_entries(resolver, &domains, &mut added)?;
        for entry in &wanted {
            run_checked(
                self.runner.as_ref(),
                &self.uci,
                &[String::from("add_list"), format!("{UCI_SERVER}={entry}")],
                "uci add_list",
            )?;
            added.push(entry.clone());
            changed = true;
        }
        if changed {
            self.commit_and_reload()?;
        }
        Ok(changed)
    }

    /// Removes every entry this link added, and every other one that points
    /// at the answerer it wrote.
    pub fn revert(&self) -> io::Result<()> {
        let mut added = self.added.lock().unwrap_or_else(|p| p.into_inner());
        let written: Vec<(String, Ipv4Addr)> = added
            .iter()
            .filter_map(|entry| split_entry(entry))
            .collect();
        let Some((_, resolver)) = written.first().cloned() else {
            return Ok(());
        };
        let domains: Vec<String> = written.into_iter().map(|(domain, _)| domain).collect();
        let removed = self.remove_entries(resolver, &domains, &mut added)?;
        if removed {
            self.commit_and_reload()?;
        }
        Ok(())
    }

    /// For an uninstall: removes the entries that point at the answerer a
    /// killed run used, since no later start will.
    pub fn remove_stale(&self, resolver: Ipv4Addr) -> io::Result<bool> {
        let removed = self.remove_entries(resolver, &[], &mut Vec::new())?;
        if removed {
            self.commit_and_reload()?;
        }
        Ok(removed)
    }

    /// Removes the entries that point at `resolver`, and those for one of
    /// `domains` that point at the answerer of another candidate block: a run
    /// that was killed on one block and starts on another leaves them behind.
    /// Another daemon's entries for other domains are left alone.
    fn remove_entries(
        &self,
        resolver: Ipv4Addr,
        domains: &[String],
        added: &mut Vec<String>,
    ) -> io::Result<bool> {
        let listed = self.runner.run(
            &self.uci.to_string_lossy(),
            &[
                String::from("-q"),
                String::from("get"),
                UCI_SERVER.to_owned(),
            ],
        )?;
        let answerers: Vec<Ipv4Addr> = latchet_tun::LocalBlock::candidates()
            .into_iter()
            .map(|block| block.dns())
            .collect();
        let mut stale: Vec<String> = listed
            .stdout
            .split_whitespace()
            .filter(|entry| {
                split_entry(entry).is_some_and(|(domain, address)| {
                    address == resolver
                        || (answerers.contains(&address)
                            && domains
                                .iter()
                                .any(|ours| ours.eq_ignore_ascii_case(&domain)))
                })
            })
            .map(str::to_owned)
            .collect();
        for entry in added.drain(..) {
            if !stale.contains(&entry) {
                stale.push(entry);
            }
        }
        for entry in &stale {
            run_checked(
                self.runner.as_ref(),
                &self.uci,
                &[String::from("del_list"), format!("{UCI_SERVER}={entry}")],
                "uci del_list",
            )?;
        }
        Ok(!stale.is_empty())
    }

    fn commit_and_reload(&self) -> io::Result<()> {
        run_checked(
            self.runner.as_ref(),
            &self.uci,
            &[String::from("commit"), String::from("dhcp")],
            "uci commit",
        )?;
        run_checked(
            self.runner.as_ref(),
            &self.init,
            &[String::from("reload")],
            "dnsmasq reload",
        )
    }
}

/// Finds a system tool, in the system directories before `PATH`.
pub fn find_executable(program: &str) -> Option<PathBuf> {
    crate::sys::tool::find(program)
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn find_in_path(program: &str, path: Option<std::ffi::OsString>) -> Option<PathBuf> {
    if program.contains('/') {
        let candidate = PathBuf::from(program);
        return is_executable(&candidate).then_some(candidate);
    }
    for directory in env::split_paths(&path?) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(program);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// True when the path is a regular file any user may execute.
#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// True when the path is a regular file. Windows has no execute bit, and the
/// tools looked up here exist only on Linux.
#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where looking costs a PowerShell run, the leftovers of a killed TUN
    /// run are looked for only after a TUN run noted that it set some.
    #[test]
    fn stale_resolver_settings_are_looked_for_only_after_a_noted_run() {
        let dir =
            std::env::temp_dir().join(format!("latchet-settings-mark-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("state directory");
        let looked = std::cell::Cell::new(0);
        let look = || {
            looked.set(looked.get() + 1);
            Ok(true)
        };
        assert!(!stale_own_after_mark(true, &dir, look).expect("not looked"));
        assert_eq!(looked.get(), 0);
        std::fs::write(dir.join(SETTINGS_MARK), b"").expect("mark");
        assert!(stale_own_after_mark(true, &dir, look).expect("looked"));
        assert_eq!(looked.get(), 1);
        assert!(
            !dir.join(SETTINGS_MARK).exists(),
            "the mark goes with the leftovers"
        );
        assert!(!stale_own_after_mark(true, &dir, look).expect("not again"));
        assert_eq!(looked.get(), 1);
        // Where looking is cheap, it does not wait for a mark.
        assert!(stale_own_after_mark(false, &dir, look).expect("looked"));
        assert_eq!(looked.get(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The mark is on disk before the first rule is written, so a run killed
    /// right after that write is still looked for at the next start.
    #[test]
    fn the_settings_mark_is_written_where_looking_needs_it() {
        let dir = std::env::temp_dir().join(format!("latchet-mark-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("state directory");
        write_mark(false, &dir);
        assert!(!dir.join(SETTINGS_MARK).exists());
        write_mark(true, &dir);
        assert!(dir.join(SETTINGS_MARK).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    use std::sync::Mutex;

    fn resolver_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "latchet-resolver-dir-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn routed(domains: &[&str]) -> Domains {
        Domains {
            search: vec![domains[0].to_owned()],
            route: domains.iter().map(|domain| (*domain).to_owned()).collect(),
        }
    }

    /// One file per routed domain names the answerer; a domain that leaves the
    /// map loses its file, and stopping removes every file this process wrote.
    #[test]
    fn resolver_files_follow_the_domains_and_are_removed_again() {
        let dir = resolver_dir("follow");
        let files = ResolverDir::new(&dir);
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        assert!(files
            .write(answerer, &routed(&["corp.example", "db.example.org"]))
            .expect("write"));
        let text = std::fs::read_to_string(dir.join("corp.example")).expect("file");
        assert_eq!(
            text,
            format!(
                "{}\nnameserver 100.127.255.53\nsearch corp.example\n",
                crate::tun::mark("", RESOLVER_FILE_MARK)
            )
        );
        // Only the search domain carries a `search` line.
        let other = std::fs::read_to_string(dir.join("db.example.org")).expect("file");
        assert_eq!(
            other,
            format!(
                "{}\nnameserver 100.127.255.53\n",
                crate::tun::mark("", RESOLVER_FILE_MARK)
            )
        );
        assert!(!files
            .write(answerer, &routed(&["corp.example", "db.example.org"]))
            .expect("rewrite"));
        assert!(files
            .write(answerer, &routed(&["corp.example"]))
            .expect("shrink"));
        assert!(!dir.join("db.example.org").exists());
        files.revert().expect("revert");
        assert!(!dir.join("corp.example").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two daemons on one machine: each writes and removes only its own files,
    /// and each cleans up the untagged files of an older version.
    #[cfg(unix)]
    #[test]
    fn a_resolver_file_is_world_readable_and_never_written_through_a_link() {
        use std::os::unix::fs::PermissionsExt;

        let dir = resolver_dir("mode");
        let outside = resolver_dir("outside");
        let files = ResolverDir::new(&dir);
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        files
            .write(answerer, &routed(&["corp.example", "link.example"]))
            .expect("write");
        let mode =
            |path: &Path| std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&dir.join("corp.example")), 0o644);
        assert!(std::fs::read_dir(&dir).expect("dir").all(|entry| !entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));

        std::fs::remove_file(dir.join("link.example")).expect("remove");
        std::os::unix::fs::symlink(&outside, dir.join("link.example")).expect("link");
        files
            .write(answerer, &routed(&["corp.example", "link.example"]))
            .expect("write again");
        assert!(!outside.exists(), "nothing is created behind the link");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// A run that fell back removes the files its killed predecessor left.
    /// Files of another daemon or program, untagged files and links stay.
    #[test]
    fn a_fallback_removes_only_the_resolver_files_of_its_own_instance() {
        let dir = resolver_dir("stale-own");
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        let ours = ResolverDir::new(&dir).with_instance("aaaaaaaa");
        let theirs = ResolverDir::new(&dir).with_instance("bbbbbbbb");
        ours.write(answerer, &routed(&["one.example", "three.example"]))
            .expect("ours");
        theirs
            .write(answerer, &routed(&["two.example"]))
            .expect("theirs");
        std::fs::write(
            dir.join("old.example"),
            format!(
                "{}\nnameserver 100.127.255.53\n",
                crate::tun::mark("", RESOLVER_FILE_MARK)
            ),
        )
        .expect("legacy");
        std::fs::write(dir.join("vpn.example"), "nameserver 10.0.0.53\n").expect("foreign");
        // Our mark, but a mark copied into a file further down is not ours.
        std::fs::write(
            dir.join("copied.example"),
            format!(
                "nameserver 10.0.0.53\n{}\n",
                crate::tun::mark("aaaaaaaa", RESOLVER_FILE_MARK)
            ),
        )
        .expect("copied");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("one.example"), dir.join("link.example"))
            .expect("link");

        assert!(ResolverDir::new(&dir)
            .remove_stale_own()
            .map(|changed| !changed)
            .expect("untagged"));
        assert!(ours.remove_stale_own().expect("removed"));
        assert!(!dir.join("one.example").exists());
        assert!(!dir.join("three.example").exists());
        for kept in [
            "two.example",
            "old.example",
            "vpn.example",
            "copied.example",
        ] {
            assert!(dir.join(kept).is_file(), "{kept} was removed");
        }
        #[cfg(unix)]
        assert!(std::fs::symlink_metadata(dir.join("link.example")).is_ok());
        assert!(!ours.remove_stale_own().expect("nothing left"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_resolver_dir_leaves_the_files_of_another_instance_alone() {
        let dir = resolver_dir("instances");
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        let first = ResolverDir::new(&dir).with_instance("aaaaaaaa");
        let second = ResolverDir::new(&dir).with_instance("bbbbbbbb");
        first
            .write(answerer, &routed(&["one.example"]))
            .expect("first");
        second
            .write(answerer, &routed(&["two.example"]))
            .expect("second");
        // The second write did not remove the first one's file.
        assert!(dir.join("one.example").is_file());
        assert!(dir.join("two.example").is_file());
        // A domain both want stays with the one that wrote it first.
        second
            .write(answerer, &routed(&["one.example"]))
            .expect("same domain");
        assert!(dir.join("one.example").is_file());
        assert!(!dir.join("two.example").exists());
        assert!(!second.conflicts(&routed(&["one.example"])).is_empty());
        second.revert().expect("revert second");
        assert!(dir.join("one.example").is_file());
        // An untagged file of an older version is cleaned up by either.
        std::fs::write(
            dir.join("old.example"),
            format!(
                "{}\nnameserver 100.127.255.53\n",
                crate::tun::mark("", RESOLVER_FILE_MARK)
            ),
        )
        .expect("legacy");
        first.revert().expect("revert first");
        assert!(!dir.join("one.example").exists());
        assert!(!dir.join("old.example").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file another program wrote for the same domain is neither replaced
    /// nor removed, and a marked file of an earlier run that did not stop is
    /// cleaned up by the next write.
    #[test]
    fn foreign_resolver_files_are_kept_and_leftovers_cleaned() {
        let dir = resolver_dir("foreign");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("corp.example"), "nameserver 10.0.0.53\n").expect("foreign");
        std::fs::write(
            dir.join("old.example"),
            format!(
                "{}\nnameserver 100.127.255.53\n",
                crate::tun::mark("", RESOLVER_FILE_MARK)
            ),
        )
        .expect("leftover");
        let files = ResolverDir::new(&dir);
        files
            .write(Ipv4Addr::new(100, 127, 255, 53), &routed(&["corp.example"]))
            .expect("write");
        assert_eq!(
            std::fs::read_to_string(dir.join("corp.example")).expect("foreign"),
            "nameserver 10.0.0.53\n"
        );
        assert!(!dir.join("old.example").exists());
        files.revert().expect("revert");
        assert!(dir.join("corp.example").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    use crate::tun::CommandOutput;

    #[derive(Default)]
    struct RecordingRunner {
        commands: Mutex<Vec<(String, Vec<String>)>>,
        failing: Mutex<bool>,
        stdout: Mutex<String>,
        /// Output for one program, by file name, instead of `stdout`.
        stdout_for: Mutex<std::collections::HashMap<String, String>>,
        inputs: Mutex<Vec<String>>,
        unknown_verb: Mutex<Option<&'static str>>,
    }

    impl RecordingRunner {
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.commands.lock().expect("runner lock").clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run_with_input(
            &self,
            program: &str,
            args: &[String],
            input: &str,
        ) -> io::Result<CommandOutput> {
            self.inputs
                .lock()
                .expect("runner lock")
                .push(input.to_owned());
            self.run(program, args)
        }

        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            self.commands
                .lock()
                .expect("runner lock")
                .push((program.to_owned(), args.to_vec()));
            let name = Path::new(program)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stdout = self
                .stdout_for
                .lock()
                .expect("runner lock")
                .get(&name)
                .cloned()
                .unwrap_or_else(|| self.stdout.lock().expect("runner lock").clone());
            Ok(CommandOutput {
                success: !*self.failing.lock().expect("runner lock")
                    && *self.unknown_verb.lock().expect("runner lock")
                        != args.first().map(String::as_str),
                stdout,
                stderr: String::from("resolvectl said no"),
            })
        }
    }

    #[cfg(unix)]
    fn temporary(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "latchet-resolved-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// Debian's cloud image: the resolver file lists the uplink servers and
    /// nsswitch has no `resolve`, so the C library never asks resolved.
    #[cfg(unix)]
    #[test]
    fn the_c_library_reaches_resolved_through_the_stub_or_nss() {
        let dir = temporary("libc");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let resolv = dir.join("resolv.conf");
        let nss = dir.join("nsswitch.conf");
        std::fs::write(&nss, "hosts: files myhostname dns\n").expect("nss");
        std::fs::write(&resolv, "# uplink\nnameserver 10.0.2.3\nsearch lan\n").expect("resolv");
        assert!(!libc_reaches_resolved(&resolv, &nss));
        std::fs::write(&resolv, "nameserver 127.0.0.53\noptions edns0\n").expect("resolv");
        assert!(libc_reaches_resolved(&resolv, &nss));
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv");
        std::fs::write(
            &nss,
            "passwd: files\nhosts: mymachines resolve [!UNAVAIL=return] files dns\n",
        )
        .expect("nss");
        assert!(libc_reaches_resolved(&resolv, &nss));
        // A comment or another database does not count.
        std::fs::write(
            &nss,
            "# hosts: resolve\nnetworks: resolve\nhosts: files dns\n",
        )
        .expect("nss");
        assert!(!libc_reaches_resolved(&resolv, &nss));
        // The stub of systemd 253 and later, and the bracket written tight.
        std::fs::write(&resolv, "nameserver 127.0.0.54\n").expect("resolv");
        std::fs::write(&nss, "hosts: files dns\n").expect("nss");
        assert!(libc_reaches_resolved(&resolv, &nss));
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv");
        std::fs::write(&nss, "hosts: files resolve[!UNAVAIL=return] dns\n").expect("nss");
        assert!(libc_reaches_resolved(&resolv, &nss));
        // A continued line.
        std::fs::write(&nss, "hosts: files \\\n    resolve [!UNAVAIL=return] dns\n").expect("nss");
        assert!(libc_reaches_resolved(&resolv, &nss));
        // A server before the stub is asked first.
        std::fs::write(&nss, "hosts: files dns\n").expect("nss");
        std::fs::write(&resolv, "nameserver 10.0.2.3\nnameserver 127.0.0.53\n").expect("resolv");
        assert!(!libc_reaches_resolved(&resolv, &nss));
        std::fs::write(&resolv, "nameserver 127.0.0.53\nnameserver 10.0.2.3\n").expect("resolv");
        assert!(libc_reaches_resolved(&resolv, &nss));
        std::fs::write(&resolv, "nameserver 10.0.2.3\n").expect("resolv");
        // No nsswitch.conf: the library's default is files then dns.
        assert!(!libc_reaches_resolved(&resolv, &dir.join("missing")));
        // An unreadable resolver file is not held against the machine.
        assert!(libc_reaches_resolved(&dir.join("missing"), &nss));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Execute bits exist on Unix only, where these tools live.
    #[cfg(unix)]
    #[test]
    fn detection_needs_both_the_run_directory_and_the_command() {
        let dir = temporary("detect");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let program = dir.join("resolvectl");
        let runner: Arc<dyn CommandRunner> = Arc::new(RecordingRunner::default());

        let proc_dir = dir.join("proc");
        std::fs::create_dir_all(proc_dir.join("4242")).expect("proc");
        std::fs::write(proc_dir.join("4242").join("comm"), "systemd-resolve\n").expect("comm");
        // No run directory yet.
        assert!(ResolvedLink::detect_with(
            &dir.join("missing"),
            &proc_dir,
            &|| None,
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_none());
        // The directory exists but resolvectl is missing.
        assert!(ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| None,
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_none());
        // A plain file is not executable.
        std::fs::write(
            &program,
            "#!/bin/sh
",
        )
        .expect("program");
        assert!(ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| None,
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_none());
        // An executable in the directory is detected.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let detected = ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| None,
            &program,
            "latchet0",
            Arc::clone(&runner),
        )
        .expect("detect");
        assert_eq!(detected.device(), "latchet0");
        // The directory and the command are there but the service is stopped,
        // as after `systemctl stop systemd-resolved`.
        std::fs::write(proc_dir.join("4242").join("comm"), "sshd\n").expect("comm");
        assert!(ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| None,
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_none());
        assert!(!resolved_running(&|| None, &dir.join("missing")));
        // The manager's answer wins over the process list in both directions.
        assert!(ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| Some(true),
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_some());
        std::fs::write(proc_dir.join("4242").join("comm"), "systemd-resolve\n").expect("comm");
        assert!(ResolvedLink::detect_with(
            &dir,
            &proc_dir,
            &|| Some(false),
            &program,
            "latchet0",
            Arc::clone(&runner)
        )
        .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_service_manager_exit_codes_mean_what_they_say() {
        assert_eq!(service_state_from_code(Some(0)), Some(true));
        assert_eq!(service_state_from_code(Some(3)), Some(false));
        assert_eq!(service_state_from_code(Some(4)), Some(false));
        // Cannot reach the manager (1), killed by a signal: no answer.
        assert_eq!(service_state_from_code(Some(1)), None);
        assert_eq!(service_state_from_code(None), None);
    }

    // Symlinks need Unix, where /proc is.
    #[cfg(unix)]
    #[test]
    fn the_process_list_skips_zombies_and_other_pid_namespaces() {
        let dir = temporary("procscan");
        let proc_dir = dir.join("proc");
        let process = |pid: &str, comm: &str, state: &str, ns: &str| {
            let at = proc_dir.join(pid);
            std::fs::create_dir_all(at.join("ns")).expect("proc");
            std::fs::write(at.join("comm"), format!("{comm}\n")).expect("comm");
            std::fs::write(at.join("stat"), format!("{pid} ({comm} (x)) {state} 1 1 1"))
                .expect("stat");
            std::os::unix::fs::symlink(ns, at.join("ns/pid")).expect("ns");
        };
        std::fs::create_dir_all(proc_dir.join("self/ns")).expect("self");
        std::os::unix::fs::symlink("pid:[100]", proc_dir.join("self/ns/pid")).expect("link");
        // A container's resolved, a zombie, and another program.
        process("10", "systemd-resolve", "S", "pid:[200]");
        process("11", "systemd-resolve", "Z", "pid:[100]");
        process("12", "sshd", "S", "pid:[100]");
        assert!(!resolved_running(&|| None, &proc_dir));
        process("13", "systemd-resolve", "S", "pid:[100]");
        assert!(resolved_running(&|| None, &proc_dir));
        assert_eq!(process_state("13 (a) b) S 1"), Some('S'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Execute bits exist on Unix only, where these tools live.
    #[cfg(unix)]
    #[test]
    fn a_path_lookup_finds_an_executable_and_skips_the_rest() {
        let dir = temporary("path");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let program = bin.join("resolvectl");
        std::fs::write(
            &program,
            "#!/bin/sh
",
        )
        .expect("program");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let path = std::env::join_paths([dir.join("empty"), bin.clone()]).expect("path");
        assert_eq!(find_in_path("resolvectl", Some(path)), Some(program));
        // A command that is not there is not invented.
        assert!(find_in_path("resolvectl-not-there", std::env::var_os("PATH")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn domains(search: &[&str], route: &[&str]) -> Domains {
        Domains {
            search: strings(search),
            route: strings(route),
        }
    }

    #[test]
    fn the_link_is_configured_by_dns_and_routing_domains() {
        let runner = Arc::new(RecordingRunner::default());
        let link = ResolvedLink::new(
            "/usr/bin/resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        link.write(
            Ipv4Addr::new(100, 127, 255, 53),
            &domains(
                &["latchet.internal"],
                &["latchet.internal", "db.corp.internal", "latchet.internal"],
            ),
        )
        .expect("write");
        let calls = runner.calls();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].0, "/usr/bin/resolvectl");
        assert_eq!(calls[0].1, strings(&["dns", "latchet0", "100.127.255.53"]));
        // Routing domains first, then the search domain without the mark.
        assert_eq!(
            calls[1].1,
            strings(&[
                "domain",
                "latchet0",
                "~latchet.internal",
                "~db.corp.internal",
                "latchet.internal"
            ])
        );
        // The private names are not signed, so the link does not validate.
        assert_eq!(calls[2].1, strings(&["dnssec", "latchet0", "no"]));
        // The answerer has no TLS, whatever the machine's global setting is.
        assert_eq!(calls[3].1, strings(&["dnsovertls", "latchet0", "no"]));
    }

    #[test]
    fn a_resolvectl_without_dns_over_tls_still_configures_the_link() {
        let runner = Arc::new(RecordingRunner::default());
        *runner.unknown_verb.lock().expect("runner lock") = Some("dnsovertls");
        let link = ResolvedLink::new("resolvectl", "latchet0", runner as Arc<dyn CommandRunner>);
        link.write(
            Ipv4Addr::new(100, 127, 255, 53),
            &domains(&[], &["latchet.internal"]),
        )
        .expect("write");
    }

    /// `~.` is what sends the names of every domain here, so it has to survive
    /// a long list, and a domain of ours keeps its longer match.
    #[test]
    fn every_name_is_routed_by_the_root_domain_first() {
        let runner = Arc::new(RecordingRunner::default());
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        let mut routed = vec![String::from("."), String::from("latchet.internal")];
        routed.extend((0..MAX_LINK_DOMAINS).map(|number| format!("n{number}.internal")));
        let routed = Domains {
            search: Vec::new(),
            route: routed,
        };
        link.write(Ipv4Addr::new(100, 127, 255, 53), &routed)
            .expect("write");
        let calls = runner.calls();
        assert_eq!(
            calls[1].1[..4],
            strings(&["domain", "latchet0", "~.", "~latchet.internal"])
        );
        assert_eq!(calls[1].1.len() - 2, MAX_LINK_DOMAINS);
    }

    #[test]
    fn other_links_and_the_global_line_are_read() {
        let text = "Global: ~.\nLink 2 (eth0): Lan\nLink 3 (wg0):\nLink 7 (latchet0): ~.\n";
        let other = |link: Option<&str>, domain: &str| OtherLink {
            link: link.map(str::to_owned),
            domains: vec![domain.to_owned()],
        };
        assert_eq!(
            other_links(text, "latchet0"),
            [other(None, "."), other(Some("eth0"), "lan")]
        );
    }

    #[test]
    fn a_wrapped_list_of_domains_is_read_to_its_end() {
        let text = "Global:\n\
            Link 6 (wlan0): office.example-corporation.test lab.example-corporation.test\n\
            \x20               guest.example-corporation.test com\n\
            Link 7 (latchet0): ~a.internal\n\
            \x20                  ~b.internal\n\
            Link 8 (eth0): lan\n";
        let links = other_links(text, "latchet0");
        let names: Vec<_> = links.iter().map(|other| other.link.as_deref()).collect();
        assert_eq!(names, [Some("wlan0"), Some("eth0")]);
        let all = [
            "office.example-corporation.test",
            "lab.example-corporation.test",
            "guest.example-corporation.test",
            "com",
        ];
        assert_eq!(links[0].domains, all);
        assert_eq!(links[1].domains, ["lan"]);
        let search = [String::from("com")];
        assert_eq!(foreign_links(text, "latchet0", &search).len(), 1);
    }

    #[test]
    fn an_update_replaces_the_routing_domains() {
        let runner = Arc::new(RecordingRunner::default());
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        let address = Ipv4Addr::new(100, 127, 255, 53);
        link.write(address, &domains(&[], &["a.internal"]))
            .expect("first map");
        link.write(address, &domains(&[], &["b.internal"]))
            .expect("second map");
        let calls = runner.calls();
        assert_eq!(calls[5].1, strings(&["domain", "latchet0", "~b.internal"]));
    }

    #[test]
    fn an_empty_domain_list_resets_split_dns() {
        let runner = Arc::new(RecordingRunner::default());
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        link.write(Ipv4Addr::new(100, 127, 255, 53), &Domains::default())
            .expect("write");
        let calls = runner.calls();
        assert_eq!(calls[1].1, strings(&["domain", "latchet0", ""]));
    }

    #[test]
    fn a_failing_command_is_reported() {
        let runner = Arc::new(RecordingRunner::default());
        *runner.failing.lock().expect("runner lock") = true;
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        let error = link
            .write(
                Ipv4Addr::new(100, 127, 255, 53),
                &domains(&[], &["a.internal"]),
            )
            .expect_err("a failing resolvectl must be reported");
        assert!(error.to_string().contains("resolvectl dns failed"));
    }

    #[test]
    fn network_manager_is_used_only_in_dnsmasq_mode_and_gets_routing_domains() {
        let runner = Arc::new(RecordingRunner::default());
        let program = Path::new("/usr/bin/nmcli");
        let daemon = Path::new("/usr/sbin/NetworkManager");
        let set = |nmcli: &str, config: &str| {
            let mut outputs = runner.stdout_for.lock().expect("runner lock");
            outputs.insert(String::from("nmcli"), nmcli.to_owned());
            outputs.insert(String::from("NetworkManager"), config.to_owned());
        };
        let detect = || {
            NetworkManagerLink::detect_with(
                program,
                daemon,
                "latchet0",
                runner.clone() as Arc<dyn CommandRunner>,
            )
        };
        set("not running\n", "[main]\ndns=dnsmasq\n");
        assert!(detect().is_none(), "NetworkManager is not running");
        // The default mode merges every server into the resolver file, where
        // the answerer would see every query of the machine.
        set("running\n", "[main]\nplugins=ifupdown\n");
        assert!(detect().is_none(), "default mode must not be used");
        set("running\n", "[main]\ndns=default\n");
        assert!(detect().is_none(), "default mode must not be used");
        set("running\n", "[main]\ndns=dnsmasq\n");
        let link = detect().expect("dnsmasq mode");
        let before = runner.calls().len();
        link.write(
            Ipv4Addr::new(100, 127, 255, 53),
            &domains(
                &["latchet.internal"],
                &["latchet.internal", "api.example.com"],
            ),
        )
        .expect("write");
        link.revert().expect("revert");
        let calls = runner.calls();
        // No priority: a negative one would make the answerer the machine's
        // only server.
        assert_eq!(
            calls[before].1,
            strings(&[
                "device",
                "modify",
                "latchet0",
                "ipv4.dns",
                "100.127.255.53",
                "ipv4.dns-search",
                "~latchet.internal,~api.example.com,latchet.internal",
            ])
        );
        assert_eq!(
            calls[before + 1].1,
            strings(&[
                "device",
                "modify",
                "latchet0",
                "ipv4.dns",
                "",
                "ipv4.dns-search",
                "",
            ])
        );
    }

    #[test]
    fn openresolv_gets_an_interface_entry_and_loses_it_again() {
        let runner = Arc::new(RecordingRunner::default());
        *runner.stdout.lock().expect("runner lock") = String::from("resolvconf (Debian)\n");
        let program = Path::new("/sbin/resolvconf");
        assert!(OpenresolvLink::detect_with(
            program,
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>
        )
        .is_none());
        *runner.stdout.lock().expect("runner lock") = String::from("openresolv 3.13.2\n");
        let link = OpenresolvLink::detect_with(
            program,
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        )
        .expect("openresolv");
        link.write(
            Ipv4Addr::new(100, 127, 255, 53),
            &domains(&["latchet.internal"], &["latchet.internal"]),
        )
        .expect("write");
        link.revert().expect("revert");
        let calls = runner.calls();
        assert_eq!(calls[2].1, strings(&["-a", "latchet0.latchet"]));
        assert_eq!(calls[3].1, strings(&["-d", "latchet0.latchet"]));
        assert_eq!(
            runner.inputs.lock().expect("runner lock").clone(),
            vec![String::from(
                "nameserver 100.127.255.53\nsearch latchet.internal\n"
            )]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_noted_openresolv_entry_is_deleted_after_a_killed_run() {
        let dir = temporary("openresolv-leftover");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let runner = Arc::new(RecordingRunner::default());
        *runner.stdout.lock().expect("runner lock") = String::from("openresolv 3.13.2\n");
        let program = Path::new("/sbin/resolvconf");
        let run = || runner.clone() as Arc<dyn CommandRunner>;
        OpenresolvLink::detect_with(program, "latchet0", run())
            .expect("openresolv")
            .recorded_in(Some(&dir))
            .write(Ipv4Addr::new(100, 127, 255, 53), &domains(&[], &[]))
            .expect("write");

        assert!(remove_recorded_entry(program, &dir, run()).expect("remove"));
        let calls = runner.calls();
        assert_eq!(
            calls.last().expect("a call").1,
            strings(&["-d", "latchet0.latchet"])
        );
        assert!(!dir.join(OPENRESOLV_RECORD).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn openwrt_dnsmasq_entries_of_a_killed_run_are_removed_without_a_new_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temporary("dnsmasq-stale");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (release, uci) = (dir.join("openwrt_release"), dir.join("uci"));
        std::fs::write(&release, "DISTRIB_ID='OpenWrt'\n").expect("release");
        std::fs::write(&uci, "#!/bin/sh\n").expect("uci");
        std::fs::set_permissions(&uci, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let recording = Arc::new(RecordingRunner::default());
        *recording.stdout.lock().expect("runner lock") =
            String::from("/latchet.internal/198.19.255.53 /other.internal/100.127.255.53");
        let runner = recording.clone() as Arc<dyn CommandRunner>;
        let link = DnsmasqLink::detect_with(&release, &uci, &release, runner).expect("openwrt");

        assert!(link
            .remove_stale(Ipv4Addr::new(198, 19, 255, 53))
            .expect("remove"));
        let deleted: Vec<String> = recording
            .calls()
            .into_iter()
            .filter(|(_, args)| args.first().is_some_and(|arg| arg == "del_list"))
            .map(|(_, args)| args[1].clone())
            .collect();
        assert_eq!(
            deleted,
            ["dhcp.@dnsmasq[0].server=/latchet.internal/198.19.255.53"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run killed on one block leaves entries at that block's answerer; the
    /// next run on another block removes them for its own domains, leaves the
    /// entries of another daemon alone, and reverts only what it wrote.
    #[cfg(unix)]
    #[test]
    fn openwrt_dnsmasq_cleans_up_entries_of_another_block() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temporary("dnsmasq-blocks");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (release, uci, init) = (
            dir.join("openwrt_release"),
            dir.join("uci"),
            dir.join("dnsmasq"),
        );
        std::fs::write(&release, "DISTRIB_ID='OpenWrt'\n").expect("release");
        std::fs::write(&init, "#!/bin/sh\n").expect("init");
        std::fs::write(&uci, "#!/bin/sh\n").expect("uci");
        std::fs::set_permissions(&uci, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let recording = Arc::new(RecordingRunner::default());
        *recording.stdout.lock().expect("runner lock") = String::from(
            "/latchet.internal/198.19.255.53 /other.internal/100.127.255.53 /lan/203.0.113.1",
        );
        let link = DnsmasqLink::detect_with(
            &release,
            &uci,
            &init,
            recording.clone() as Arc<dyn CommandRunner>,
        )
        .expect("openwrt");
        let deleted = |from: usize| -> Vec<String> {
            recording.calls()[from..]
                .iter()
                .filter(|(_, args)| args.first().is_some_and(|arg| arg == "del_list"))
                .map(|(_, args)| args[1].clone())
                .collect()
        };
        let ours = domains(&["latchet.internal"], &["latchet.internal"]);
        link.write(Ipv4Addr::new(198, 18, 255, 53), &ours)
            .expect("write");
        assert_eq!(
            deleted(0),
            vec![String::from(
                "dhcp.@dnsmasq[0].server=/latchet.internal/198.19.255.53"
            )]
        );
        *recording.stdout.lock().expect("runner lock") = String::from(
            "/latchet.internal/198.18.255.53 /other.internal/100.127.255.53 /lan/203.0.113.1",
        );
        let before = recording.calls().len();
        link.revert().expect("revert");
        assert_eq!(
            deleted(before),
            vec![String::from(
                "dhcp.@dnsmasq[0].server=/latchet.internal/198.18.255.53"
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Execute bits exist on Unix only, where these tools live.
    #[cfg(unix)]
    #[test]
    fn openwrt_dnsmasq_forwards_the_domains_and_cleans_up_after_itself() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temporary("dnsmasq");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let release = dir.join("openwrt_release");
        let uci = dir.join("uci");
        let init = dir.join("dnsmasq");
        let runner: Arc<dyn CommandRunner> = Arc::new(RecordingRunner::default());
        assert!(
            DnsmasqLink::detect_with(&release, &uci, &init, Arc::clone(&runner)).is_none(),
            "a machine without the OpenWrt files is not OpenWrt"
        );
        std::fs::write(&release, "DISTRIB_ID='OpenWrt'\n").expect("release");
        std::fs::write(&init, "#!/bin/sh\n").expect("init");
        std::fs::write(&uci, "#!/bin/sh\n").expect("uci");
        std::fs::set_permissions(&uci, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let recording = Arc::new(RecordingRunner::default());
        // A leftover entry of a killed daemon is listed by uci and removed first.
        *recording.stdout.lock().expect("runner lock") =
            String::from("/old.example.com/100.127.255.53 /lan/203.0.113.1");
        let link = DnsmasqLink::detect_with(
            &release,
            &uci,
            &init,
            recording.clone() as Arc<dyn CommandRunner>,
        )
        .expect("openwrt");
        let address = Ipv4Addr::new(100, 127, 255, 53);
        link.write(
            address,
            &domains(
                &["latchet.internal"],
                &["latchet.internal", "api.example.com"],
            ),
        )
        .expect("write");
        let calls = recording.calls();
        let uci_args: Vec<Vec<String>> = calls
            .iter()
            .filter(|(program, _)| program.ends_with("/uci"))
            .map(|(_, args)| args.clone())
            .collect();
        assert_eq!(
            uci_args[0],
            strings(&["-q", "get", "dhcp.@dnsmasq[0].server"])
        );
        assert_eq!(
            uci_args[1],
            strings(&[
                "del_list",
                "dhcp.@dnsmasq[0].server=/old.example.com/100.127.255.53"
            ])
        );
        assert_eq!(
            uci_args[2],
            strings(&[
                "add_list",
                "dhcp.@dnsmasq[0].server=/latchet.internal/100.127.255.53"
            ])
        );
        assert_eq!(
            uci_args[3],
            strings(&[
                "add_list",
                "dhcp.@dnsmasq[0].server=/api.example.com/100.127.255.53"
            ])
        );
        assert_eq!(uci_args[4], strings(&["commit", "dhcp"]));
        assert!(calls.last().is_some_and(
            |(program, args)| program.ends_with("/dnsmasq") && args == &strings(&["reload"])
        ));
        // The same list again changes nothing.
        let before = recording.calls().len();
        assert!(!link
            .write(
                address,
                &domains(
                    &["latchet.internal"],
                    &["latchet.internal", "api.example.com"]
                ),
            )
            .expect("again"));
        assert_eq!(recording.calls().len(), before);
        // Reverting removes what was added, and the router's own entry stays.
        *recording.stdout.lock().expect("runner lock") = String::new();
        link.revert().expect("revert");
        let calls = recording.calls();
        let deleted: Vec<&Vec<String>> = calls[before..]
            .iter()
            .filter(|(_, args)| args.first().is_some_and(|arg| arg == "del_list"))
            .map(|(_, args)| args)
            .collect();
        assert_eq!(deleted.len(), 2);
        assert!(deleted
            .iter()
            .all(|args| args[1].ends_with("/100.127.255.53")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverting_removes_the_link_configuration() {
        let runner = Arc::new(RecordingRunner::default());
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        link.revert().expect("revert");
        assert_eq!(
            runner.calls(),
            vec![(String::from("resolvectl"), strings(&["revert", "latchet0"]))]
        );
    }

    /// Another link that routes the same domain is named, ours and links of
    /// other domains are not, and nothing is changed on any of them.
    #[test]
    fn a_link_that_routes_the_same_domain_is_named() {
        let runner = Arc::new(RecordingRunner::default());
        *runner.stdout.lock().expect("runner lock") = String::from(
            "Global:\nLink 2 (eth0): ~.\nLink 5 (corp0): ~latchet.internal corp.example\nLink 7 (latchet0): ~latchet.internal latchet.internal\nLink 9 (wg0): ~other.example\n",
        );
        let link = ResolvedLink::new(
            "resolvectl",
            "latchet0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        let found = link.conflicts(&domains(&["latchet.internal"], &["latchet.internal"]));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].place, "link corp0");
        assert!(found[0].todo.contains("latchet.internal"), "{found:?}");
        // Only a read: no command changes a link.
        assert_eq!(
            runner.calls(),
            vec![(String::from("resolvectl"), strings(&["domain"]))]
        );
    }

    /// A resolver file of another program for the suffix is not replaced and
    /// is named; the reverse-zone file next to it is still ours, and stopping
    /// removes only that one.
    #[test]
    fn a_foreign_suffix_file_is_kept_while_the_reverse_zone_file_is_written() {
        let dir = resolver_dir("suffix");
        std::fs::create_dir_all(&dir).expect("dir");
        let foreign = "nameserver 10.0.0.53\n";
        std::fs::write(dir.join("latchet.internal"), foreign).expect("foreign");
        let routed = Domains {
            search: vec![String::from("latchet.internal")],
            route: vec![
                String::from("latchet.internal"),
                String::from("127.100.in-addr.arpa"),
            ],
        };
        let files = ResolverDir::new(&dir);
        files
            .write(Ipv4Addr::new(100, 127, 255, 53), &routed)
            .expect("write");
        assert_eq!(
            std::fs::read_to_string(dir.join("latchet.internal")).expect("foreign"),
            foreign
        );
        let reverse = std::fs::read_to_string(dir.join("127.100.in-addr.arpa")).expect("reverse");
        assert!(files.is_marked(&reverse), "{reverse}");
        let found = files.conflicts(&routed);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].place.ends_with("latchet.internal"), "{found:?}");
        files.revert().expect("revert");
        assert!(!dir.join("127.100.in-addr.arpa").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("latchet.internal")).expect("foreign"),
            foreign
        );
        // Our own file is not a conflict.
        let _ = std::fs::remove_file(dir.join("latchet.internal"));
        files
            .write(Ipv4Addr::new(100, 127, 255, 53), &routed)
            .expect("write");
        assert!(files.conflicts(&routed).is_empty());
        files.revert().expect("revert");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
