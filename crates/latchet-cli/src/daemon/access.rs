//! How applications on this host reach the network: the TUN bridge, or the
//! local proxy when TUN mode cannot run.
//!
//! A daemon asked for TUN mode stays online whatever the host does to it. When
//! something takes the local address block while the bridge runs, the bridge
//! is rebuilt on the next free block; the blocks given up are not chosen again
//! until the daemon restarts, so it moves at most three times. When no block is
//! left, or the device cannot be created at all, the bridge stays off and the
//! local proxy carries the applications instead, on loopback only. A device
//! that goes away while the bridge runs, removed by hand or by a driver, ends
//! TUN mode the same way. The `tun` preference is never changed here: the next
//! start tries TUN mode again.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use latchet_core::local_proxy::LocalProxy;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_tun::{Blocked, LocalBlock};

use super::view::{AccessView, EventView, LocalDnsView, LocalProxyView, TunView};
use super::EventBus;
use crate::sys::local_dns::LocalDns;
use crate::sys::tun_bridge::{self, Bridge, Fallback, StartError, TunSettings};
use crate::tun_check::SharedChecks;
use crate::tun_guard::BlockMove;
use crate::tun_names::LocalNames;
use latchet_tun::networks::{ExitUse, Networks};

/// Where the local proxy listens when TUN mode falls back and none was
/// configured.
const DEFAULT_PROXY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7378);

/// What status, doctor and the commands read about access, kept current by
/// the task that owns the bridge and the proxy.
#[derive(Default)]
pub struct Access {
    now: Mutex<AccessNow>,
}

#[derive(Default)]
struct AccessNow {
    tun: Option<TunView>,
    checks: Option<SharedChecks>,
    names: Option<Arc<LocalNames>>,
    moves: Vec<String>,
    view: AccessView,
    local_proxy: LocalProxyView,
    state_dir: Option<std::path::PathBuf>,
    system_proxy_active: bool,
}

impl Access {
    fn now(&self) -> std::sync::MutexGuard<'_, AccessNow> {
        self.now
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The name of the TUN device, while the bridge runs; reads no file.
    pub fn tun_device(&self) -> Option<String> {
        self.now().tun.as_ref().map(|tun| tun.device.clone())
    }

    /// The TUN view with the conflict checks as they are now, while the bridge
    /// runs.
    pub fn tun_view(&self) -> Option<TunView> {
        self.tun_view_with(&crate::sys::resolver::libc_reaches_resolved_now)
    }

    /// `tun_view`, with the libc recheck's I/O taken from `reaches_resolved`
    /// so a test can stand in for the real file reads.
    fn tun_view_with(&self, reaches_resolved: &dyn Fn() -> bool) -> Option<TunView> {
        // Everything held under the lock is copied out before `recheck_libc`
        // runs: that reads files under `/etc`, and doing so while other
        // callers (a status or doctor request, the task that owns the
        // bridge) wait on this same mutex would stall them on disk I/O that
        // has nothing to do with the state they want.
        let (mut view, has_ipv6, moves) = {
            let now = self.now();
            let mut view = now.tun.clone()?;
            if let Some(checks) = &now.checks {
                if let Ok(checks) = checks.lock() {
                    view.checks = checks.clone();
                }
            }
            let has_ipv6 = now.names.as_ref().is_none_or(|names| names.has_ipv6());
            (view, has_ipv6, now.moves.clone())
        };
        view.recheck_libc(reaches_resolved);
        view.settle_dns();
        // IPv6 can be taken off the device while the bridge runs.
        if !has_ipv6 {
            view.ip6_prefix = None;
        }
        view.moves = moves;
        Some(view)
    }

    /// The peer names and their local addresses, while the bridge runs.
    pub fn names(&self) -> Option<Arc<LocalNames>> {
        self.now().names.clone()
    }

    /// How applications reach the network now.
    pub fn view(&self) -> AccessView {
        self.now().view.clone()
    }

    /// The local proxy, when it runs.
    pub fn local_proxy(&self) -> LocalProxyView {
        self.now().local_proxy.clone()
    }

    /// True when TUN mode was asked for, whether or not it runs.
    pub fn wants_tun(&self) -> bool {
        self.now().view.wanted == "tun"
    }

    /// True when no TUN device is there or on its way.
    pub fn has_no_device(&self) -> bool {
        let now = self.now();
        now.view.wanted != "tun" || now.view.reason_code.is_some()
    }

    /// Restores any system proxy setting Latchet applied for this run.
    ///
    /// Idempotent: once called (for example before `latchet down` replies),
    /// a later `shut_down` call is a no-op.
    pub async fn restore_system_proxy(&self) {
        let (dir, should_restore) = {
            let mut now = self.now();
            let active = now.system_proxy_active;
            now.system_proxy_active = false;
            (now.state_dir.clone(), active)
        };
        if should_restore {
            let _ = tokio::task::spawn_blocking(move || {
                crate::sys::system_proxy::restore(dir.as_deref());
            })
            .await;
        }
    }
}

/// The task that owns the bridge and the proxy, and how to stop it.
pub struct AccessTask {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl AccessTask {
    /// Stops the bridge and the proxy and waits until the bridge cleaned up.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// How often, and how many times, setting the system proxy is tried again while
/// no desktop is there: two minutes after a login.
const DESKTOP_RETRY: std::time::Duration = std::time::Duration::from_secs(5);
const DESKTOP_RETRIES: u32 = 24;

/// Sets the system proxy. The flag says that there is something to restore.
async fn apply_system_proxy(
    state_dir: Option<std::path::PathBuf>,
    pac_url: &str,
) -> Option<(crate::sys::system_proxy::SystemProxyOutcome, bool)> {
    let pac = pac_url.to_owned();
    let (outcome, backup) = tokio::task::spawn_blocking(move || {
        crate::sys::system_proxy::apply(state_dir.as_deref(), &pac)
    })
    .await
    .ok()?;
    if matches!(
        outcome,
        crate::sys::system_proxy::SystemProxyOutcome::Conflict { .. }
            | crate::sys::system_proxy::SystemProxyOutcome::Failed { .. }
    ) {
        warn!("{}", outcome.summary_line(pac_url));
    }
    let active = backup.is_some() || outcome.is_active();
    Some((outcome, active))
}

/// Owns the bridge and the proxy.
struct Runner {
    networks: Arc<Networks>,
    tun: Option<TunSettings>,
    shared: Arc<Access>,
    bus: Arc<EventBus>,
    json: bool,
    bridge: Option<Bridge>,
    given_up: Vec<Blocked>,
    proxy: Option<LocalProxy>,
    proxy_dns: Option<LocalDns>,
    /// The proxy's address is served by the bridge's answerer, which goes away
    /// with the bridge.
    proxy_dns_on_bridge: Option<SocketAddrV4>,
    state_dir: Option<std::path::PathBuf>,
    /// Tries left at setting the system proxy while the desktop is not up yet.
    proxy_retries: u32,
}

/// Starts TUN mode when it is asked for and the local proxy when it is
/// configured or TUN mode cannot run, then keeps both current.
///
/// Fails only when the configured local proxy cannot start; TUN mode that
/// cannot start falls back to the local proxy instead.
pub async fn start(
    networks: Arc<Networks>,
    tun: Option<TunSettings>,
    proxy_address: Option<SocketAddr>,
    state_dir: Option<std::path::PathBuf>,
    bus: Arc<EventBus>,
    json: bool,
) -> Result<(Arc<Access>, AccessTask), ErrorObject> {
    let shared = Arc::new(Access::default());
    {
        let mut now = shared.now();
        now.view.wanted = String::from(match (&tun, proxy_address) {
            (Some(_), _) => "tun",
            (None, Some(_)) => "local-proxy",
            (None, None) => "none",
        });
        now.view.mode = String::from("none");
        now.state_dir = state_dir.clone();
    }
    let mut runner = Runner {
        networks,
        tun,
        shared: Arc::clone(&shared),
        bus,
        json,
        bridge: None,
        given_up: Vec::new(),
        proxy: None,
        proxy_dns: None,
        proxy_dns_on_bridge: None,
        proxy_retries: 0,
        state_dir,
    };
    let mut failed = None;
    if let Some(settings) = runner.tun.clone() {
        match tun_bridge::start(Arc::clone(&runner.networks), &settings, &[]).await {
            Ok(bridge) => {
                let moved = bridge.moved();
                runner.attach(bridge, moved);
            }
            Err(error) => failed = Some(error),
        }
    }
    if let Some(address) = proxy_address {
        let shared_dns = runner
            .tun
            .as_ref()
            .and_then(|settings| settings.dns.local_proxy)
            .filter(|_| runner.bridge.is_some());
        if let Err(error) = runner.start_proxy(address, shared_dns).await {
            runner.shut_down().await;
            return Err(error);
        }
    }
    if let Some(error) = failed {
        runner.fall_back(&error).await;
    }
    if runner.proxy.is_none() {
        let dir = runner.state_dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
            crate::sys::system_proxy::restore_stale(dir.as_deref());
        })
        .await;
    }
    runner.refresh_mode();
    let (stop, stop_rx) = watch::channel(false);
    let task = tokio::spawn(runner.run(stop_rx));
    Ok((shared, AccessTask { stop, task }))
}

impl Runner {
    async fn run(mut self, mut stop: watch::Receiver<bool>) {
        loop {
            let lost = self.bridge.as_ref().map(Bridge::lost);
            let ended = self.bridge.as_ref().map(Bridge::ended);
            tokio::select! {
                reason = block_lost(lost) => self.move_block(reason).await,
                () = bridge_ended(ended) => self.device_lost().await,
                () = tokio::time::sleep(DESKTOP_RETRY), if self.proxy_retries > 0 => {
                    self.retry_system_proxy().await;
                }
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
            }
        }
        self.shut_down().await;
    }

    async fn shut_down(&mut self) {
        self.shared.restore_system_proxy().await;
        self.proxy = None;
        self.proxy_dns = None;
        if let Some(bridge) = self.bridge.take() {
            bridge.shutdown().await;
        }
        if let Some(settings) = &self.tun {
            remove_stale_files(&EditedFiles::system(), settings.state_dir.as_deref());
        }
    }

    /// Takes a started bridge: status shows it and the move that led to it,
    /// if there was one.
    fn attach(&mut self, bridge: Bridge, moved: Option<BlockMove>) {
        let view = bridge.view().clone();
        if self.json {
            println!(
                "{}",
                json!({ "event": "tun", "device": view.device, "local_block": view.local_block, "hosts_file": view.hosts_file, "mode": view.mode })
            );
        } else {
            println!(
                "{} runs the TUN device {} for the local addresses {} in {} mode (hosts file {})",
                latchet_proto::naming::PRODUCT_NAME,
                view.device,
                view.local_block,
                view.mode,
                view.hosts_file
            );
        }
        {
            let mut now = self.shared.now();
            now.tun = Some(view);
            now.checks = Some(bridge.checks());
            now.names = Some(bridge.names());
        }
        if let Some(moved) = moved {
            self.announce_move(&moved);
        }
        self.bridge = Some(bridge);
    }

    /// Says which block the addresses are on now: `local_block_moved` when a
    /// block that was in use had to be left, `local_block_chosen` when the
    /// first choice of a node without an earlier block was not the preferred
    /// one, where nothing moved.
    fn announce_move(&self, made: &BlockMove) {
        let text = made.text();
        self.shared.now().moves.push(text.clone());
        self.event(if made.first_choice { "chosen" } else { "moved" }, &text);
        if self.json {
            println!("{}", block_event(made));
        } else {
            println!("{text}");
        }
    }

    fn event(&self, result: &str, message: &str) {
        self.bus.push(EventView {
            seq: 0,
            ts: super::unix_now(),
            kind: String::from("tun"),
            node: None,
            name: None,
            proto: String::new(),
            port: None,
            result: result.to_owned(),
            direction: None,
            ingress: None,
            source: None,
            message: Some(message.to_owned()),
            network: None,
        });
    }

    /// Takes the bridge out of status and stops it.
    async fn detach(&mut self) -> Option<latchet_tun::LocalBlock> {
        let bridge = self.bridge.take()?;
        let block = bridge.block();
        {
            let mut now = self.shared.now();
            now.tun = None;
            now.checks = None;
            now.names = None;
        }
        bridge.shutdown().await;
        Some(block)
    }

    /// The bridge stopped by itself, because its device went away: the local
    /// proxy carries the applications. The device is not created again in
    /// this run; whoever removed it meant it to be gone.
    async fn device_lost(&mut self) {
        if self.detach().await.is_none() {
            return;
        }
        let error = ErrorObject::new(
            ErrorCode::IoError,
            "The TUN device went away while the daemon ran.",
        )
        .with_hint("Restart the daemon to use TUN mode again.");
        self.fall_back(&StartError::Failed(error)).await;
        self.refresh_mode();
    }

    /// Something took the block the bridge runs on: the bridge is rebuilt on
    /// the next free block, or TUN mode falls back to the local proxy.
    async fn move_block(&mut self, reason: String) {
        let Some(from) = self.detach().await else {
            return;
        };
        let Some(settings) = self.tun.clone() else {
            return;
        };
        // The exit node has names there, so the other block of that range is
        // none to move to. The one that was in use comes last, see [move_made].
        let clash = settings.exit.names().proxy_range().borrow().is_some();
        for block in LocalBlock::candidates() {
            if clash && block != from && block.is_in_proxy_range() {
                self.given_up.push(Blocked {
                    block,
                    reason: reason.clone(),
                });
            }
        }
        self.given_up.push(Blocked {
            block: from,
            reason,
        });
        match tun_bridge::start(Arc::clone(&self.networks), &settings, &self.given_up).await {
            Ok(bridge) => {
                // Built here, not read from the new bridge: what it knows of
                // the old block comes from the saved preferences, which are
                // missing when the node keeps no state or could not write them.
                let moved = move_made(&self.given_up, bridge.block());
                self.attach(bridge, moved);
            }
            Err(error) => self.fall_back(&error).await,
        }
        self.refresh_mode();
    }

    /// TUN mode cannot run: the local proxy carries the applications.
    async fn fall_back(&mut self, error: &StartError) {
        // Without the device no address is behind it, and no exit node carries
        // the traffic that the routes of other networks may then have.
        latchet_core::routes::set_own_block(None);
        self.networks.set_exit_use(ExitUse::Off);
        let fallback = error.fallback();
        let reason = fallback_reason(error);
        let blocked = match error {
            StartError::NoFreeBlock(blocked) => blocked
                .iter()
                .map(|blocked| format!("{}: {}", blocked.block, blocked.reason))
                .collect(),
            StartError::Failed(_) => Vec::new(),
        };
        let hint = Some(fallback_hint(error, &blocked));
        if let Some(settings) = &self.tun {
            remove_stale_resolver(settings).await;
        }
        warn!(
            reason_code = fallback.code(),
            %reason,
            hint = hint.as_deref().unwrap_or(""),
            "TUN mode is off; the local proxy carries the applications"
        );
        if let Some(listen) = self.proxy_dns_on_bridge.take() {
            // The bridge answered the proxy's DNS; now the proxy answers it.
            let started =
                match crate::sys::local_dns::start(Arc::clone(&self.networks), listen).await {
                    Ok(dns) => {
                        self.proxy_dns = dns;
                        self.proxy_dns.is_some()
                    }
                    Err(error) => {
                        warn!(error = %error.message, "the local proxy's DNS could not be started");
                        false
                    }
                };
            self.shared.now().local_proxy.dns = dns_after_bridge(listen, started);
        }
        if self.proxy.is_none() {
            let started = match self.start_proxy(SocketAddr::V4(DEFAULT_PROXY), None).await {
                Ok(()) => Ok(()),
                Err(error) => {
                    info!(error = %error.message, "the default local proxy address is taken; a free port is used");
                    match free_port(Ipv4Addr::LOCALHOST) {
                        Some(port) => {
                            self.start_proxy(
                                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
                                None,
                            )
                            .await
                        }
                        None => Err(error),
                    }
                }
            };
            if let Err(error) = started {
                warn!(error = %error.message, "the local proxy could not be started either");
            }
        }
        {
            let mut now = self.shared.now();
            now.view.reason_code = Some(fallback.code().to_owned());
            now.view.reason = Some(reason);
            now.view.blocked = blocked;
            now.view.hint = hint;
        }
        self.refresh_mode();
        let line = self
            .shared
            .view()
            .fallback_line()
            .unwrap_or_else(|| String::from("TUN is off."));
        self.event("local_proxy", &line);
        if self.json {
            let view = self.shared.view();
            println!(
                "{}",
                json!({
                    "event": "tun_off",
                    "reason_code": view.reason_code,
                    "reason": view.reason,
                    "hint": view.hint,
                    "local_proxy": view.local_proxy,
                })
            );
        } else {
            println!("{line}");
            if let Some(hint) = self.shared.view().hint.filter(|hint| !hint.is_empty()) {
                println!("hint: {hint}");
            }
        }
    }

    async fn start_proxy(
        &mut self,
        address: SocketAddr,
        dns_on_bridge: Option<SocketAddrV4>,
    ) -> Result<(), ErrorObject> {
        let (proxy, dns, mut view) =
            super::start_local_proxy(&self.networks, address, dns_on_bridge.is_some()).await?;
        let pac_url = view
            .endpoints
            .get("pac")
            .cloned()
            .unwrap_or_else(|| format!("http://{}/latchet/proxy.pac", proxy.addr()));
        let mut applied_or_pending = false;
        self.proxy_retries = 0;
        if let Some((outcome, active)) = apply_system_proxy(self.state_dir.clone(), &pac_url).await
        {
            applied_or_pending = active;
            if matches!(&outcome, crate::sys::system_proxy::SystemProxyOutcome::Unsupported { reason } if reason == crate::sys::system_proxy::NO_DESKTOP)
            {
                self.proxy_retries = DESKTOP_RETRIES;
            }
            view.system_proxy = Some(outcome);
        }
        self.proxy = Some(proxy);
        self.proxy_dns = dns;
        self.proxy_dns_on_bridge = dns_on_bridge;
        {
            let mut now = self.shared.now();
            now.system_proxy_active = applied_or_pending;
            now.local_proxy = view;
        }
        Ok(())
    }

    /// A service of the user can start before the desktop it runs in.
    async fn retry_system_proxy(&mut self) {
        self.proxy_retries -= 1;
        let Some(pac_url) = self.shared.now().local_proxy.endpoints.get("pac").cloned() else {
            return;
        };
        let Some((outcome, active)) = apply_system_proxy(self.state_dir.clone(), &pac_url).await
        else {
            return;
        };
        if matches!(
            outcome,
            crate::sys::system_proxy::SystemProxyOutcome::Unsupported { .. }
        ) {
            return;
        }
        self.proxy_retries = 0;
        let mut now = self.shared.now();
        now.system_proxy_active = active;
        now.local_proxy.system_proxy = Some(outcome);
    }

    fn refresh_mode(&self) {
        let mut now = self.shared.now();
        now.view.local_proxy = now.local_proxy.address.clone();
        now.view.mode = String::from(if self.bridge.is_some() {
            "tun"
        } else if self.proxy.is_some() {
            "local-proxy"
        } else {
            "none"
        });
        if self.bridge.is_some() {
            now.view.reason_code = None;
            now.view.reason = None;
            now.view.blocked = Vec::new();
            now.view.hint = None;
        }
    }
}

/// The files a TUN run edits, so a test can point them elsewhere.
struct EditedFiles {
    hosts: std::path::PathBuf,
    resolv_conf: std::path::PathBuf,
}

impl EditedFiles {
    fn system() -> Self {
        Self {
            hosts: crate::sys::tun::default_hosts_path(),
            resolv_conf: std::path::PathBuf::from(crate::tun::RESOLV_PATH),
        }
    }
}

/// The tag of this node in the files it shares with other daemons. A node
/// without a state directory shares its tag with every other such node, one of
/// which may be running, so it has no leftovers it could tell apart.
fn own_tag(state_dir: Option<&std::path::Path>) -> Option<String> {
    let directory = state_dir?;
    Some(crate::tun::instance_tag(
        &latchet_core::state::StateLocation::directory(directory.to_path_buf()),
    ))
}

/// Removes what a killed TUN run of this node left in the hosts file and the
/// resolver file, with or without TUN mode now.
///
/// Called as soon as the daemon holds its state directory, before anything
/// resolves a name: a leftover in the resolver file sends the whole host's
/// DNS to an answerer that is gone, and the control plane's name would not
/// resolve. Holding the state directory is what makes the leftovers of this
/// tag this node's own.
///
/// It also removes the routing rules the run noted in the state directory:
/// they would keep sending the old block's traffic around other tools'
/// tables, and a start that picks another block never replaces them.
///
/// It also removes the per-domain resolver settings such a run left (macOS
/// resolver files, Windows NRPT rules), whatever the mode now: the network's
/// domain would otherwise keep going to an answerer that is gone, and a start
/// that uses TUN without DNS, or fails before its bridge is up, never replaces
/// them. A TUN run with DNS writes its own settings afterwards.
pub async fn remove_leftovers(state_dir: &std::path::Path) {
    remove_stale_files(&EditedFiles::system(), Some(state_dir));
    // Now, not when the local proxy starts: a node that fails to start would
    // leave browsers pointed at a port nobody owns.
    {
        let dir = state_dir.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            crate::sys::system_proxy::restore_stale(Some(&dir));
        })
        .await;
    }
    {
        let state_dir = state_dir.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            crate::tun::remove_recorded_rules(&state_dir, &crate::tun::SystemRunner)
        })
        .await;
    }
    let Some(tag) = own_tag(Some(state_dir)) else {
        return;
    };
    let state_dir = state_dir.to_path_buf();
    match tokio::task::spawn_blocking(move || {
        let openresolv = crate::sys::resolver::remove_stale_openresolv(&state_dir)?;
        let own = crate::sys::resolver::remove_stale_own_at_start(&tag, &state_dir)?;
        Ok::<_, std::io::Error>(openresolv || own)
    })
    .await
    {
        Ok(Ok(true)) => info!("removed the resolver settings an earlier run left behind"),
        Ok(Ok(false)) | Err(_) => {}
        Ok(Err(error)) => {
            warn!(%error, "the resolver settings an earlier run left behind could not be removed")
        }
    }
}

/// Removes what a run of this node that was killed before it could clean up
/// left in the hosts file and the resolver file, so the names stop pointing at
/// addresses nothing answers and the host's name servers come back. The
/// resolver file is restored from the backup this node kept of it, whatever
/// `--dns` says now, unless the file was rewritten since. Also run after a
/// stop that fell back to the local proxy.
fn remove_stale_files(files: &EditedFiles, state_dir: Option<&std::path::Path>) {
    let Some(tag) = own_tag(state_dir) else {
        return;
    };
    let hosts = &files.hosts;
    match crate::tun::HostsBlock::new(hosts.clone())
        .with_instance(&tag)
        .remove()
    {
        Ok(true) => {
            info!(hosts = %hosts.display(), "removed the host names an earlier run left behind")
        }
        Ok(false) => {}
        Err(error) => {
            warn!(hosts = %hosts.display(), %error, "the host names an earlier run left behind could not be removed")
        }
    }
    let resolv = &files.resolv_conf;
    match crate::tun::ResolvBlock::new(resolv.clone())
        .with_instance(&tag)
        .remove()
    {
        Ok(true) => {
            info!(file = %resolv.display(), "restored the resolver file an earlier run left changed")
        }
        Ok(false) => {}
        Err(error) => {
            warn!(file = %resolv.display(), %error, "the resolver file an earlier run left changed could not be restored")
        }
    }
}

/// Removes the per-domain resolver settings of this node that a killed run
/// left behind, where the system keeps them outside a file this process edits
/// directly. Run when TUN mode falls back: a bridge that starts replaces them.
async fn remove_stale_resolver(settings: &TunSettings) {
    let Some(tag) = own_tag(settings.state_dir.as_deref()) else {
        return;
    };
    match tokio::task::spawn_blocking(move || crate::sys::resolver::remove_stale_own(&tag)).await {
        Ok(Ok(true)) => info!("removed the resolver settings an earlier run left behind"),
        Ok(Ok(false)) => {}
        Ok(Err(error)) => {
            warn!(%error, "the resolver settings an earlier run left behind could not be removed")
        }
        Err(_) => {}
    }
}

/// A port of `ip` that is free for TCP and UDP now. The proxy takes it a
/// moment later; another program that grabs it in between makes the start
/// fail like any taken port.
fn free_port(ip: Ipv4Addr) -> Option<u16> {
    // Windows hands out ephemeral ports in sequence, and blocks of them can be
    // taken or reserved for the other protocol only. Letting TCP and UDP pick
    // in turn gets past such a block, which either one alone would walk through.
    let any = SocketAddrV4::new(ip, 0);
    for _ in 0..64 {
        let tcp = std::net::TcpListener::bind(any).ok()?;
        let port = tcp.local_addr().ok()?.port();
        if std::net::UdpSocket::bind(SocketAddrV4::new(ip, port)).is_ok() {
            return Some(port);
        }
        let udp = std::net::UdpSocket::bind(any).ok()?;
        let port = udp.local_addr().ok()?.port();
        if std::net::TcpListener::bind(SocketAddrV4::new(ip, port)).is_ok() {
            return Some(port);
        }
    }
    None
}

/// The proxy address with its port chosen now when it asks for any port.
///
/// The TUN answerer serves DNS over UDP on the proxy's address while the proxy
/// listens on TCP there; a port the system picked for each socket would
/// differ between the two, and the DNS address status shows would be wrong.
pub fn fixed_proxy_address(address: Option<SocketAddr>) -> Option<SocketAddr> {
    match address {
        Some(SocketAddr::V4(v4)) if v4.port() == 0 => free_port(*v4.ip())
            .map(|port| SocketAddr::V4(SocketAddrV4::new(*v4.ip(), port)))
            .or(address),
        other => other,
    }
}

/// The move to `to` after the block given up last, with the reason it was
/// given up for.
fn move_made(given_up: &[Blocked], to: latchet_tun::LocalBlock) -> Option<BlockMove> {
    let last = given_up.last()?;
    Some(BlockMove {
        from: last.block,
        to,
        reason: last.reason.clone(),
        first_choice: false,
    })
}

/// Waits until the bridge stopped by itself; never returns without a bridge.
async fn bridge_ended(ended: Option<watch::Receiver<bool>>) {
    match ended {
        Some(ended) => tun_bridge::wait_ended(ended).await,
        None => std::future::pending().await,
    }
}

/// Waits until the bridge's block is taken; never returns without a bridge.
async fn block_lost(lost: Option<watch::Receiver<Option<String>>>) -> String {
    let Some(mut lost) = lost else {
        return std::future::pending().await;
    };
    loop {
        if let Some(reason) = lost.borrow_and_update().clone() {
            return reason;
        }
        if lost.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// The reason TUN mode is off, as one clause.
fn fallback_reason(error: &StartError) -> String {
    match error.fallback() {
        Fallback::NoFreeBlock => {
            String::from("every local address block TUN mode can use is taken on this host")
        }
        Fallback::NoPermission => String::from("this process may not create a TUN device"),
        Fallback::DeviceFailed => match error {
            StartError::Failed(error) => error.message.trim_end_matches('.').to_owned(),
            StartError::NoFreeBlock(_) => String::new(),
        },
    }
}

/// What the user can do about TUN mode being off, for this system; status
/// and doctor show the same. The local proxy already carries the
/// applications, so the hint is about getting TUN mode back, never about
/// starting without it.
fn fallback_hint(error: &StartError, blocked: &[String]) -> String {
    match error.fallback() {
        Fallback::NoPermission => crate::sys::tun::fallback_permission_hint(),
        Fallback::NoFreeBlock => format!(
            "Stop the program that takes one of these blocks, or remove its route or interface: {}.",
            blocked.join("; ")
        ),
        Fallback::DeviceFailed => match error {
            StartError::Failed(error) if !error.hint.is_empty() => error.hint.clone(),
            _ => String::from(crate::sys::tun::FALLBACK_DEVICE_HINT),
        },
    }
}

/// The proxy's DNS once the bridge that answered it is gone: the proxy's own
/// answerer when it started, else nothing, never the bridge's mapped answers.
fn dns_after_bridge(listen: SocketAddrV4, started: bool) -> Option<LocalDnsView> {
    started.then(|| placeholder_dns(listen))
}

fn placeholder_dns(listen: SocketAddrV4) -> LocalDnsView {
    LocalDnsView {
        address: listen.to_string(),
        answers: String::from("placeholder"),
        placeholder: Some(latchet_proto::naming::LOCAL_PROXY_PLACEHOLDER_ADDR.to_string()),
    }
}

/// The `latchet up --json` line for a block change.
fn block_event(made: &BlockMove) -> serde_json::Value {
    let text = made.text();
    if made.first_choice {
        json!({ "event": "local_block_chosen", "to": made.to.to_string(), "message": text })
    } else {
        json!({ "event": "local_block_moved", "from": made.from.to_string(), "to": made.to.to_string(), "message": text })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A first choice that is not the preferred block reads `local_block_chosen`
    /// (no `from`); a block given up reads `local_block_moved`.
    #[test]
    fn the_json_line_says_chosen_or_moved() {
        let [first, second, ..] = latchet_tun::LocalBlock::candidates()[..] else {
            panic!("two candidates");
        };
        let mut made = BlockMove {
            from: first,
            to: second,
            reason: String::from("Tailscale uses 100.64.0.0/10"),
            first_choice: true,
        };
        let line = block_event(&made);
        assert_eq!(line["event"], "local_block_chosen");
        assert_eq!(line["to"], second.to_string());
        assert!(line.get("from").is_none());
        assert_eq!(line["message"], made.text());
        made.first_choice = false;
        let line = block_event(&made);
        assert_eq!(line["event"], "local_block_moved");
        assert_eq!(line["from"], first.to_string());
        assert_eq!(line["to"], second.to_string());
    }

    /// A proxy asked for on any port gets one port for TCP and UDP alike.
    #[test]
    fn a_proxy_on_any_port_gets_one_fixed_port() {
        let any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let fixed = fixed_proxy_address(Some(any)).expect("address");
        assert_eq!(fixed.ip(), any.ip());
        assert_ne!(fixed.port(), 0);
        let given = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7378));
        assert_eq!(fixed_proxy_address(Some(given)), Some(given));
        assert_eq!(fixed_proxy_address(None), None);
    }

    /// Once IPv6 comes off the device, status stops showing its prefix.
    #[test]
    fn the_ipv6_prefix_leaves_the_view_when_ipv6_is_taken_off() {
        let block = latchet_tun::LocalBlock::candidates()[0];
        let names = Arc::new(LocalNames::new(
            block,
            [0; 16],
            &latchet_core::state::StateLocation::Memory,
            true,
        ));
        let access = Access::default();
        {
            let mut now = access.now();
            now.tun = Some(TunView {
                device: String::from("latchet0"),
                local_block: block.to_string(),
                dns_address: block.dns().to_string(),
                ip6_prefix: Some(String::from("fd88:833a:6602::/48")),
                hosts_file: String::from("/etc/hosts"),
                mode: String::from("system-stack"),
                dns: String::from("hosts"),
                dns_listen: None,
                checks: Default::default(),
                moves: Vec::new(),
            });
            now.names = Some(Arc::clone(&names));
        }
        let shown = access.tun_view().expect("view").ip6_prefix;
        assert_eq!(shown.as_deref(), Some("fd88:833a:6602::/48"));
        names.withdraw_ipv6();
        assert_eq!(access.tun_view().expect("view").ip6_prefix, None);
    }

    /// `tun_view` must not still hold the `Access` lock while the libc
    /// recheck runs: a slow stand-in for it is blocked until this test says
    /// so, and meanwhile the lock has to be free for another caller.
    #[test]
    fn tun_view_releases_the_lock_before_the_libc_recheck_runs() {
        let block = latchet_tun::LocalBlock::candidates()[0];
        let access = Arc::new(Access::default());
        {
            let mut now = access.now();
            now.tun = Some(TunView {
                device: String::from("latchet0"),
                local_block: block.to_string(),
                dns_address: block.dns().to_string(),
                ip6_prefix: None,
                hosts_file: String::from("/etc/hosts"),
                mode: String::from("system-stack"),
                dns: String::from("systemd-resolved"),
                dns_listen: None,
                checks: Default::default(),
                moves: Vec::new(),
            });
        }

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release_in_closure = Arc::clone(&release);
        let access_in_thread = Arc::clone(&access);
        let handle = std::thread::spawn(move || {
            access_in_thread.tun_view_with(&move || {
                entered_tx.send(()).unwrap();
                let (lock, cvar) = &*release_in_closure;
                let mut done = lock.lock().unwrap();
                while !*done {
                    done = cvar.wait(done).unwrap();
                }
                true
            })
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the recheck started");
        // The recheck is still blocked in the spawned thread, so if the lock
        // were held across it, a try_lock from here would keep failing.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        let freed = loop {
            if access.now.try_lock().is_ok() {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::yield_now();
        };
        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let view = handle.join().unwrap();
        assert!(
            freed,
            "tun_view held the Access lock across the libc recheck"
        );
        assert!(view.is_some());
    }

    #[test]
    fn a_move_while_running_names_the_block_given_up_and_why_without_saved_state() {
        let all = latchet_tun::LocalBlock::candidates();
        let mut given_up = Vec::new();
        assert_eq!(move_made(&given_up, all[1]), None);
        given_up.push(Blocked {
            block: all[0],
            reason: String::from("eth1 routes it"),
        });
        let first = move_made(&given_up, all[1]).expect("first move");
        assert_eq!((first.from, first.to), (all[0], all[1]));
        assert_eq!(first.reason, "eth1 routes it");
        given_up.push(Blocked {
            block: all[1],
            reason: String::from("tun7 owns an address in it"),
        });
        let second = move_made(&given_up, all[2]).expect("second move");
        assert_eq!((second.from, second.to), (all[1], all[2]));
        assert_eq!(
            second.text(),
            format!(
                "Local addresses moved from {} to {} because tun7 owns an address in it.",
                all[1], all[2]
            )
        );
    }

    #[test]
    fn each_start_failure_has_its_reason_code() {
        let blocked = StartError::NoFreeBlock(Vec::new());
        assert_eq!(blocked.fallback().code(), "no_free_block");
        let denied = StartError::Failed(ErrorObject::new(
            ErrorCode::PermissionDenied,
            "Starting TUN mode needs permission to create the TUN device: Operation not permitted.",
        ));
        assert_eq!(denied.fallback().code(), "no_permission");
        let missing = StartError::Failed(ErrorObject::new(
            ErrorCode::IoError,
            "The TUN device could not be created: No such file or directory (os error 2).",
        ));
        assert_eq!(missing.fallback().code(), "device_failed");
        assert_eq!(
            fallback_reason(&missing),
            "The TUN device could not be created: No such file or directory (os error 2)"
        );
    }

    #[test]
    fn the_fallback_line_names_the_reason_and_the_proxy() {
        let view = AccessView {
            mode: String::from("local-proxy"),
            wanted: String::from("tun"),
            reason_code: Some(String::from("no_permission")),
            reason: Some(String::from("this process may not create a TUN device")),
            local_proxy: Some(String::from("127.0.0.1:7378")),
            ..AccessView::default()
        };
        assert_eq!(
            view.fallback_line().as_deref(),
            Some("TUN is off: this process may not create a TUN device. Apps reach the network through the local proxy at 127.0.0.1:7378.")
        );
        let running = AccessView {
            mode: String::from("tun"),
            wanted: String::from("tun"),
            ..AccessView::default()
        };
        assert_eq!(running.fallback_line(), None);
    }

    #[test]
    fn the_proxy_dns_is_not_shown_as_mapped_after_the_bridge_is_gone() {
        let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7378);
        assert_eq!(dns_after_bridge(listen, false), None);
        let started = dns_after_bridge(listen, true).expect("the proxy answers");
        assert_eq!(started.answers, "placeholder");
        assert_eq!(started.address, "127.0.0.1:7378");
    }

    #[test]
    fn a_lost_device_is_a_device_failure() {
        let error = StartError::Failed(ErrorObject::new(
            ErrorCode::IoError,
            "The TUN device went away while the daemon ran.",
        ));
        assert_eq!(error.fallback().code(), "device_failed");
        assert_eq!(
            fallback_reason(&error),
            "The TUN device went away while the daemon ran"
        );
    }

    #[test]
    fn the_hint_is_about_getting_tun_mode_back_not_about_leaving_it_off() {
        let denied = StartError::Failed(
            ErrorObject::new(
                ErrorCode::PermissionDenied,
                "Starting TUN mode needs permission to create the TUN device: Operation not permitted.",
            )
            .with_hint(
                "Run the command as root, or start the daemon without --tun to use the library API instead.",
            ),
        );
        let hint = fallback_hint(&denied, &[]);
        assert!(!hint.contains("without --tun"), "{hint}");
        assert_eq!(hint, crate::sys::tun::fallback_permission_hint());
        // Only this system's way, as doctor shows it.
        for other in ["Linux", "macOS", "Windows"] {
            assert!(!hint.contains(other), "{hint}");
        }
        let blocked = vec![String::from("100.127.0.0/16: tun9 routes it")];
        assert!(
            fallback_hint(&StartError::NoFreeBlock(Vec::new()), &blocked)
                .ends_with("100.127.0.0/16: tun9 routes it.")
        );
        let lost = StartError::Failed(
            ErrorObject::new(
                ErrorCode::IoError,
                "The TUN device went away while the daemon ran.",
            )
            .with_hint("Restart the daemon to use TUN mode again."),
        );
        assert_eq!(
            fallback_hint(&lost, &[]),
            "Restart the daemon to use TUN mode again."
        );
    }

    #[test]
    fn the_names_a_killed_run_left_are_removed_and_no_others() {
        use std::net::IpAddr;
        let dir = std::env::temp_dir().join(format!("latchet-access-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ours = dir.join("ours");
        let theirs = dir.join("theirs");
        std::fs::create_dir_all(&ours).expect("state directory");
        std::fs::create_dir_all(&theirs).expect("state directory");
        let files = EditedFiles {
            hosts: dir.join("hosts"),
            resolv_conf: dir.join("resolv.conf"),
        };
        let hosts = &files.hosts;
        std::fs::write(hosts, "127.0.0.1 localhost\n").expect("hosts file");
        let tag = |path: &std::path::Path| {
            crate::tun::instance_tag(&latchet_core::state::StateLocation::directory(
                path.to_path_buf(),
            ))
        };
        for (state, name) in [(&ours, "b.example"), (&theirs, "c.example")] {
            crate::tun::HostsBlock::new(hosts.clone())
                .with_instance(tag(state))
                .write(&[(IpAddr::from([100, 127, 64, 9]), String::from(name))])
                .expect("hosts block");
        }
        remove_stale_files(&files, None);
        let text = std::fs::read_to_string(hosts).expect("hosts file");
        assert!(text.contains("b.example") && text.contains("c.example"));
        remove_stale_files(&files, Some(&ours));
        let text = std::fs::read_to_string(hosts).expect("hosts file");
        assert!(!text.contains("b.example"), "{text}");
        assert!(text.contains("c.example"), "{text}");
        assert!(text.starts_with("127.0.0.1 localhost\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A killed run with `--dns=resolv-conf` leaves the host's name servers
    /// behind the answerer that is gone. The next run of the same node puts
    /// the original file back from its backup, whatever `--dns` it is given;
    /// a block another daemon wrote stays.
    #[test]
    fn the_resolver_file_a_killed_run_left_is_restored_and_no_other() {
        let dir =
            std::env::temp_dir().join(format!("latchet-access-resolv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ours = dir.join("ours");
        let theirs = dir.join("theirs");
        std::fs::create_dir_all(&ours).expect("state directory");
        std::fs::create_dir_all(&theirs).expect("state directory");
        let tag = |path: &std::path::Path| {
            crate::tun::instance_tag(&latchet_core::state::StateLocation::directory(
                path.to_path_buf(),
            ))
        };
        let original = "nameserver 192.0.2.53\nsearch lan\n";
        let domains = latchet_tun::dns::Domains {
            search: vec![String::from("corp.example")],
            route: vec![String::from("corp.example")],
        };
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        let files = |name: &str| EditedFiles {
            hosts: dir.join(format!("hosts-{name}")),
            resolv_conf: dir.join(format!("resolv-{name}.conf")),
        };

        // This node's leftover: restored byte for byte, backup gone.
        let mine = files("mine");
        std::fs::write(&mine.resolv_conf, original).expect("resolver file");
        let block =
            crate::tun::ResolvBlock::new(mine.resolv_conf.clone()).with_instance(tag(&ours));
        assert!(block.write(answerer, &domains).expect("written"));
        assert_ne!(
            std::fs::read_to_string(&mine.resolv_conf).expect("resolver file"),
            original
        );
        remove_stale_files(&mine, None);
        assert!(block.backup_path().exists(), "no state directory, no tag");
        remove_stale_files(&mine, Some(&ours));
        assert_eq!(
            std::fs::read_to_string(&mine.resolv_conf).expect("resolver file"),
            original
        );
        assert!(!block.backup_path().exists());

        // Another daemon's block is not ours to restore.
        let other = files("other");
        std::fs::write(&other.resolv_conf, original).expect("resolver file");
        let foreign =
            crate::tun::ResolvBlock::new(other.resolv_conf.clone()).with_instance(tag(&theirs));
        assert!(foreign.write(answerer, &domains).expect("written"));
        let written = std::fs::read(&other.resolv_conf).expect("resolver file");
        remove_stale_files(&other, Some(&ours));
        assert_eq!(
            std::fs::read(&other.resolv_conf).expect("resolver file"),
            written
        );
        assert!(foreign.backup_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_default_proxy_is_loopback_only() {
        assert!(DEFAULT_PROXY.ip().is_loopback());
        assert_eq!(
            DEFAULT_PROXY.to_string(),
            crate::config::DEFAULT_LOCAL_PROXY
        );
    }
}
