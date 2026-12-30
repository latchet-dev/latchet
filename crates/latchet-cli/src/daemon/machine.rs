//! The settings of the device: what `latchet set` changes and `latchet status`
//! shows about them.

use super::*;

/// How long an OS route probe result for a TUN device stays reusable.
const ROUTE_PROBE_TTL: std::time::Duration = std::time::Duration::from_secs(2);

type RouteProbeResult = ((Vec<String>, bool), Option<String>);

/// Short-TTL single-flight cache for the blocking OS route probes run by
/// `Machine::exit_node_view`, keyed by TUN device name.
#[derive(Default)]
pub(super) struct RouteProbeCache {
    state: Mutex<RouteProbeState>,
}

#[derive(Default)]
struct RouteProbeState {
    generation: u64,
    cached: Option<CachedRouteProbe>,
    in_flight: Option<InFlightRouteProbe>,
}

struct CachedRouteProbe {
    device: String,
    result: RouteProbeResult,
    recorded_at: std::time::Instant,
}

struct InFlightRouteProbe {
    device: String,
    generation: u64,
    rx: watch::Receiver<Option<RouteProbeResult>>,
}

enum ProbeRole {
    Wait(watch::Receiver<Option<RouteProbeResult>>),
    Lead {
        generation: u64,
        tx: watch::Sender<Option<RouteProbeResult>>,
    },
}

struct InFlightGuard<'a> {
    state: &'a Mutex<RouteProbeState>,
    generation: u64,
    tx: Option<watch::Sender<Option<RouteProbeResult>>>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state
                .in_flight
                .as_ref()
                .is_some_and(|flight| flight.generation == self.generation)
            {
                state.in_flight = None;
            }
        }
    }
}

impl RouteProbeCache {
    pub(super) async fn get_or_probe<F>(
        &self,
        device: String,
        ttl: std::time::Duration,
        probe: F,
    ) -> RouteProbeResult
    where
        F: FnOnce(String) -> RouteProbeResult + Send + 'static,
    {
        loop {
            let role = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(cached) = &state.cached {
                    if cached.device == device && cached.recorded_at.elapsed() < ttl {
                        return cached.result.clone();
                    }
                }
                if let Some(in_flight) = &state.in_flight {
                    if in_flight.device == device {
                        ProbeRole::Wait(in_flight.rx.clone())
                    } else {
                        state.generation = state.generation.wrapping_add(1);
                        let generation = state.generation;
                        let (tx, rx) = watch::channel(None);
                        state.in_flight = Some(InFlightRouteProbe {
                            device: device.clone(),
                            generation,
                            rx,
                        });
                        ProbeRole::Lead { generation, tx }
                    }
                } else {
                    state.generation = state.generation.wrapping_add(1);
                    let generation = state.generation;
                    let (tx, rx) = watch::channel(None);
                    state.in_flight = Some(InFlightRouteProbe {
                        device: device.clone(),
                        generation,
                        rx,
                    });
                    ProbeRole::Lead { generation, tx }
                }
            };

            match role {
                ProbeRole::Wait(mut rx) => {
                    if let Some(result) = rx.borrow().clone() {
                        return result;
                    }
                    if rx.changed().await.is_ok() {
                        if let Some(result) = rx.borrow().clone() {
                            return result;
                        }
                    }
                    // The leader was cancelled before producing a result; retry.
                }
                ProbeRole::Lead { generation, tx } => {
                    let mut guard = InFlightGuard {
                        state: &self.state,
                        generation,
                        tx: Some(tx),
                    };
                    let probe_device = device.clone();
                    let join = tokio::task::spawn_blocking(move || probe(probe_device)).await;
                    let (result, cacheable) = match join {
                        Ok(result) => (result, true),
                        Err(_) => (RouteProbeResult::default(), false),
                    };
                    {
                        let mut state = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if state.generation == generation {
                            if cacheable {
                                state.cached = Some(CachedRouteProbe {
                                    device,
                                    result: result.clone(),
                                    recorded_at: std::time::Instant::now(),
                                });
                            }
                            if state
                                .in_flight
                                .as_ref()
                                .is_some_and(|flight| flight.generation == generation)
                            {
                                state.in_flight = None;
                            }
                        }
                    }
                    if let Some(tx) = guard.tx.take() {
                        let _ = tx.send(Some(result.clone()));
                    }
                    return result;
                }
            }
        }
    }

    /// Drops any cached result and detaches any in-flight probe so the next
    /// caller queries fresh OS routing state immediately.
    pub(super) fn invalidate(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.cached = None;
        state.in_flight = None;
    }
}

fn probe_exit_routes(device: String) -> RouteProbeResult {
    let taken = tun_bridge::exit::taken_elsewhere(&device, |address| {
        crate::sys::host_net::route_get(address).ok().flatten()
    });
    let ipv6_leak = crate::sys::host_net::public_ipv6_egress(&device)
        .ok()
        .flatten();
    (taken, ipv6_leak)
}

impl Machine {
    /// Stops this run of the daemon once the answer to the request is out.
    pub(super) fn stop_soon(&self) {
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SHUTDOWN_GRACE).await;
            let _ = shutdown.send(true);
        });
    }

    /// The saved settings, what declares them, and the last failed change.
    ///
    /// `first` is the first network: only it has the router role. `units` are
    /// the connected networks, which all share the relay setting.
    pub(super) fn settings_view(
        &self,
        first: Option<&DaemonState>,
        units: &[DaemonState],
    ) -> Result<settings::SettingsView, ErrorObject> {
        let saved = self.saved_preferences()?;
        let declared = self.declared.lock().expect("declared settings");
        let exit_mode = self.exit.mode();
        let exit_node_peer = self.exit_mode_peer_label(&exit_mode, units);
        Ok(settings::SettingsView {
            router: first.is_some_and(|first| first.inner.node.is_router()),
            tun: self.access.wants_tun(),
            exit_node: exit_mode.is_enabled(),
            exit_node_mode: Some(exit_mode.label().to_owned()),
            exit_node_peer,
            gateway: declared.iter().any(|name| name == "gateway") || saved.gateway,
            local_proxy: self.access.local_proxy().address.clone(),
            relay: units
                .iter()
                .any(|unit| unit.inner.node.peer_relay_offer_host()),
            declared: declared.clone(),
            error: self.setting_error.lock().expect("setting error").clone(),
        })
    }

    fn exit_mode_peer_label(
        &self,
        mode: &tun_bridge::exit::ExitMode,
        units: &[DaemonState],
    ) -> Option<String> {
        match mode {
            tun_bridge::exit::ExitMode::Pinned(key) => units
                .iter()
                .find_map(|unit| {
                    unit.inner.node.netmap().and_then(|map| {
                        map.peers
                            .iter()
                            .find(|peer| peer.key == *key)
                            .map(|peer| peer.name.as_str().to_owned())
                    })
                })
                .or_else(|| Some(key.to_hex())),
            tun_bridge::exit::ExitMode::PinnedName(name) => Some(name.clone()),
            tun_bridge::exit::ExitMode::Off | tun_bridge::exit::ExitMode::Auto => None,
        }
    }

    pub(super) fn saved_preferences(
        &self,
    ) -> Result<latchet_core::state::NodePreferences, ErrorObject> {
        if !self.persist {
            return Ok(latchet_core::state::NodePreferences::default());
        }
        latchet_core::state::load_preferences(&StateLocation::directory(self.state_dir.clone()))
    }

    /// Saves one setting. The router switches at once; the others start the
    /// node again in this process, which `restart` tells the command line.
    pub(super) fn set_setting(
        &self,
        change: settings::Change,
        first: Option<&DaemonState>,
        units: &[DaemonState],
    ) -> Result<Value, ErrorObject> {
        let declared = self.declared.lock().expect("declared settings");
        if declared.iter().any(|name| name == change.name()) {
            return Err(settings::declared_error(change.name()));
        }
        if let settings::Change::Router(on) = change {
            role_of(first)?.inner.node.set_router(on)?;
            *self.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        if let settings::Change::Relay(on) = change {
            if self.persist {
                let before = self.saved_preferences()?;
                let after = change.clone().applied_to(before);
                if after != before {
                    let location = StateLocation::directory(self.state_dir.clone());
                    latchet_core::state::save_preferences(&location, &after)?;
                }
            }
            for unit in units {
                unit.inner.peer_relay_host.set_local_enabled(on);
                unit.inner.node.set_peer_relay_offer_host(on);
            }
            *self.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        if !self.persist {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A temporary node keeps no settings, so latchet set cannot change this one.",
            )
            .with_hint("Start the node with the option instead, for example latchet up --tun."));
        }
        let before = self.saved_preferences()?;
        let after = change.clone().applied_to(before);
        // Saved as on but not running: start again to try the device once more.
        let require_tun = change == settings::Change::Tun(true) && self.access.view().mode != "tun";
        if after == before && !require_tun {
            *self.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        let location = StateLocation::directory(self.state_dir.clone());
        latchet_core::state::save_preferences(&location, &after)?;
        *self.restart.lock().expect("restart") = Some(Restart {
            previous: Some(before),
            require_tun,
        });
        *self.setting_error.lock().expect("setting error") = None;
        self.stop_soon();
        value(json!({ "name": change.name(), "restart": true }))
    }

    /// Switches the exit node on the running node.
    /// `further` says that it is not the first network's, which is saved with
    /// the list of networks and not in the settings.
    pub(super) async fn set_exit_node(
        &self,
        target: settings::ExitNodeArg,
        mode: tun_bridge::exit::ExitMode,
        pref: latchet_core::state::ExitNodePreference,
        further: bool,
    ) -> Result<Value, ErrorObject> {
        let change = settings::Change::ExitNode(target);
        // A start option says that an exit node is used, not whose.
        if !mode.is_enabled() {
            self.refuse_declared(&change)?;
        }
        if mode.is_enabled() {
            self.prepare_exit_node()?;
        }
        self.apply_exit_node(mode, pref, further).await?;
        *self.setting_error.lock().expect("setting error") = None;
        value(json!({ "name": change.name(), "restart": false }))
    }

    /// Does what has to work before the exit node can be switched on.
    pub(super) fn prepare_exit_node(&self) -> Result<(), ErrorObject> {
        self.check_exit_node()?;
        mark_for_exit()
    }

    fn refuse_declared(&self, change: &settings::Change) -> Result<(), ErrorObject> {
        if self
            .declared
            .lock()
            .expect("declared settings")
            .iter()
            .any(|name| name == change.name())
        {
            return Err(settings::declared_error(change.name()));
        }
        Ok(())
    }

    /// Whether this machine can use an exit node at all.
    fn check_exit_node(&self) -> Result<(), ErrorObject> {
        settings::exit_node_supported()?;
        if self.access.wants_tun() {
            return Ok(());
        }
        Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "exit-node needs TUN mode, which is off: the traffic goes to the exit node through the TUN device.",
        )
        .with_hint("Run latchet set tun on, then latchet set exit-node on."))
    }

    /// Stops using the exit node of a network the device is not in any more.
    pub(super) async fn switch_exit_off(&self) {
        if let Err(error) = self
            .apply_exit_node(
                tun_bridge::exit::ExitMode::Off,
                latchet_core::state::ExitNodePreference::Off,
                false,
            )
            .await
        {
            // The next start finds the network gone and saves it then.
            tracing::warn!(error = %error.message, "that the exit node is off could not be saved");
            let bridge_runs = self.access.view().mode == "tun";
            self.exit
                .set(tun_bridge::exit::ExitMode::Off, bridge_runs)
                .await;
            self.route_probe_cache.invalidate();
        }
    }

    async fn apply_exit_node(
        &self,
        mode: tun_bridge::exit::ExitMode,
        pref: latchet_core::state::ExitNodePreference,
        further: bool,
    ) -> Result<(), ErrorObject> {
        if self.persist {
            let mut after = self.saved_preferences()?;
            if further && mode.is_enabled() {
                after.set_exit_node_preference(latchet_core::state::ExitNodePreference::Off);
            } else {
                after.set_exit_node_preference(pref);
            }
            let location = StateLocation::directory(self.state_dir.clone());
            latchet_core::state::save_preferences(&location, &after)?;
        }
        let bridge_runs = self.access.view().mode == "tun";
        self.exit.set(mode, bridge_runs).await;
        self.route_probe_cache.invalidate();
        Ok(())
    }

    /// The exit node part of status. While the routing is in place the system
    /// is asked where it sends traffic, because another program can take it
    /// at any time. `through` is the network whose exit nodes are used.
    pub(super) async fn exit_node_view(&self, through: Option<&DaemonState>) -> ExitNodeView {
        let routes = through
            .map(|unit| route_views(&unit.inner.node))
            .unwrap_or_default();
        self.exit_node_view_with(through, &routes, probe_exit_routes)
            .await
    }

    async fn exit_node_view_with<F>(
        &self,
        through: Option<&DaemonState>,
        routes: &[view::RouteView],
        probe: F,
    ) -> ExitNodeView
    where
        F: FnOnce(String) -> RouteProbeResult + Send + 'static,
    {
        let mode = self.exit.mode();
        let wanted = mode.is_enabled();
        let mut outcome = self.exit.outcome();
        let is_lost = |unit: &DaemonState| {
            let state = unit.inner.node.status().state;
            matches!(
                state,
                latchet_core::node::ConnectionState::Reconnecting { .. }
            )
        };
        if outcome.installed
            && outcome.problem.is_none()
            && through.is_some_and(is_lost)
            && latchet_core::egress::is_proxy_local()
        {
            outcome.problem = Some(String::from(tun_bridge::exit::PROXY_BEHIND_EXIT));
        }
        let pinned_name =
            self.exit_mode_peer_label(&mode, through.map(std::slice::from_ref).unwrap_or_default());
        let tun = self.access.tun_view();
        let fake_ip = tun.as_ref().is_some_and(|tun| tun.checks.fake_ip);
        let device = tun
            .map(|tun| tun.device)
            .filter(|_| wanted && outcome.installed);
        let (taken, ipv6_leak) = match device {
            Some(device) => {
                self.route_probe_cache
                    .get_or_probe(device, ROUTE_PROBE_TTL, probe)
                    .await
            }
            None => Default::default(),
        };
        view::exit_node_view(
            &mode,
            pinned_name.as_deref(),
            &self.access.view(),
            &outcome,
            &taken,
            fake_ip,
            ipv6_leak.as_deref(),
            routes,
        )
    }
}

/// The first network, for the role only it has.
fn role_of(first: Option<&DaemonState>) -> Result<&DaemonState, ErrorObject> {
    first.ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::ControlUnavailable,
            "Only the network this device joined first can have this role, and it is not connected.",
        )
        .with_hint("Try again once it is connected. If the device left that network, no other one can have the role: run latchet logout --all, then join again.")
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;

    fn test_tun_view(device: &str) -> view::TunView {
        let block = latchet_tun::LocalBlock::candidates()[0];
        view::TunView {
            device: device.to_owned(),
            local_block: block.to_string(),
            dns_address: block.dns().to_string(),
            ip6_prefix: None,
            hosts_file: String::from("/etc/hosts"),
            mode: String::from("system-stack"),
            dns: String::from("hosts"),
            dns_listen: None,
            checks: Default::default(),
            moves: Vec::new(),
        }
    }

    fn test_exit_routes() -> Vec<view::RouteView> {
        vec![view::RouteView {
            name: String::from("exit"),
            via: String::from("exit-gw"),
            targets: vec![String::from("0.0.0.0/0")],
            ports: Vec::new(),
            router_enabled: true,
            routers: vec![view::RouterView {
                name: String::from("exit-gw"),
                key: None,
                state: String::from("in_use"),
            }],
        }]
    }

    fn test_machine(device: &str) -> Arc<Machine> {
        let access = Arc::new(access::Access::default());
        access.set_tun_for_test(Some(test_tun_view(device)));
        let exit = Arc::new(tun_bridge::exit::ExitSwitch::new(
            tun_bridge::exit::ExitMode::Auto,
        ));
        exit.set_outcome_for_test(tun_bridge::exit::ExitOutcome {
            wanted: true,
            installed: true,
            problem: None,
        });
        let (shutdown, _rx) = watch::channel(false);
        Arc::new(Machine {
            state_dir: std::env::temp_dir(),
            socket_address: String::new(),
            started_unix: 0,
            bus: Arc::new(EventBus::default()),
            access,
            exit,
            route_probe_cache: RouteProbeCache::default(),
            persist: false,
            forward_bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            declared: Mutex::new(Vec::new()),
            restart: Mutex::new(None),
            setting_error: Mutex::new(None),
            shutdown,
        })
    }

    #[tokio::test]
    async fn exit_node_view_deduplicates_concurrent_probes_within_ttl() {
        let machine = test_machine("latchet0");
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(std::sync::Barrier::new(2));

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let machine = Arc::clone(&machine);
            let calls = Arc::clone(&calls);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let routes = test_exit_routes();
            tasks.spawn(async move {
                machine
                    .exit_node_view_with(None, &routes, move |device| {
                        assert_eq!(device, "latchet0");
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        entered.notify_waiters();
                        if n == 0 {
                            release.wait();
                        }
                        (
                            (vec![String::from("utun9")], false),
                            Some(String::from("en0")),
                        )
                    })
                    .await
            });
        }

        // Wait until the single blocking probe has started, give sibling tasks
        // time to join the in-flight watch channel, then release the probe.
        entered.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.wait();

        let mut views = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            views.push(joined.expect("exit_node_view task"));
        }

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(views.len(), 8);
        for view in &views {
            assert_eq!(view.state, views[0].state);
            assert_eq!(view.reason, views[0].reason);
            assert!(
                view.reason.as_deref().unwrap_or_default().contains("utun9")
                    || view.reason.as_deref().unwrap_or_default().contains("en0"),
                "expected probe result in exit_node_view reason: {:?}",
                view.reason
            );
        }

        // A follow-up call within the TTL window also reuses the cached probe.
        let calls_follow_up = Arc::clone(&calls);
        let routes = test_exit_routes();
        let follow_up = machine
            .exit_node_view_with(None, &routes, move |_| {
                calls_follow_up.fetch_add(1, Ordering::SeqCst);
                ((vec![String::from("unexpected")], true), None)
            })
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(follow_up.reason, views[0].reason);
    }

    #[tokio::test]
    async fn apply_exit_node_and_switch_exit_off_invalidate_probe_cache() {
        let machine = test_machine("latchet0");
        let routes = test_exit_routes();
        let calls = Arc::new(AtomicUsize::new(0));

        let run_probe = |calls: &Arc<AtomicUsize>, iface: &'static str| {
            let calls = Arc::clone(calls);
            move |_device: String| {
                calls.fetch_add(1, Ordering::SeqCst);
                ((vec![iface.to_owned()], false), None)
            }
        };

        let first = machine
            .exit_node_view_with(None, &routes, run_probe(&calls, "vpn0"))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(first.reason.as_deref().unwrap_or_default().contains("vpn0"));

        // Cached within TTL.
        let cached = machine
            .exit_node_view_with(None, &routes, run_probe(&calls, "vpn1"))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cached.reason, first.reason);

        // `apply_exit_node` clears the cache immediately.
        machine
            .apply_exit_node(
                tun_bridge::exit::ExitMode::Auto,
                latchet_core::state::ExitNodePreference::Auto,
                false,
            )
            .await
            .expect("apply_exit_node succeeds");
        let after_apply = machine
            .exit_node_view_with(None, &routes, run_probe(&calls, "vpn1"))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(after_apply
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("vpn1"));

        // `switch_exit_off` also clears the cache immediately.
        machine
            .exit
            .set_outcome_for_test(tun_bridge::exit::ExitOutcome {
                wanted: false,
                installed: false,
                problem: None,
            });
        machine.switch_exit_off().await;
        machine
            .exit
            .set_outcome_for_test(tun_bridge::exit::ExitOutcome {
                wanted: true,
                installed: true,
                problem: None,
            });
        machine
            .exit
            .set(tun_bridge::exit::ExitMode::Auto, true)
            .await;
        let after_off = machine
            .exit_node_view_with(None, &routes, run_probe(&calls, "vpn2"))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(after_off
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("vpn2"));
    }

    #[tokio::test]
    async fn route_probe_cache_keys_by_device_expires_after_ttl_and_recovers_on_cancel() {
        let cache = Arc::new(RouteProbeCache::default());
        let calls = Arc::new(AtomicUsize::new(0));

        // Different device names do not share cache entries.
        let c1 = Arc::clone(&calls);
        let r1 = cache
            .get_or_probe(String::from("tun0"), ROUTE_PROBE_TTL, move |dev| {
                c1.fetch_add(1, Ordering::SeqCst);
                ((vec![dev], false), None)
            })
            .await;
        let c2 = Arc::clone(&calls);
        let r2 = cache
            .get_or_probe(String::from("tun1"), ROUTE_PROBE_TTL, move |dev| {
                c2.fetch_add(1, Ordering::SeqCst);
                ((vec![dev], false), None)
            })
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(r1.0 .0, vec!["tun0"]);
        assert_eq!(r2.0 .0, vec!["tun1"]);

        // Expired TTL triggers a fresh probe.
        let c3 = Arc::clone(&calls);
        let r3 = cache
            .get_or_probe(String::from("tun1"), Duration::ZERO, move |_| {
                c3.fetch_add(1, Ordering::SeqCst);
                ((vec![String::from("fresh")], false), None)
            })
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(r3.0 .0, vec!["fresh"]);

        // If the leader future is dropped while in-flight, a waiter retries and succeeds.
        cache.invalidate();
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_leader = Arc::clone(&entered);
        let leader_cache = Arc::clone(&cache);
        let leader = tokio::spawn(async move {
            leader_cache
                .get_or_probe(String::from("tun2"), ROUTE_PROBE_TTL, move |_| {
                    entered_leader.notify_waiters();
                    std::thread::sleep(Duration::from_millis(80));
                    ((vec![String::from("leader")], false), None)
                })
                .await
        });
        entered.notified().await;

        let waiter_cache = Arc::clone(&cache);
        let waiter = tokio::spawn(async move {
            waiter_cache
                .get_or_probe(String::from("tun2"), ROUTE_PROBE_TTL, move |_| {
                    ((vec![String::from("waiter-took-over")], false), None)
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();

        let recovered = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must not hang after leader abort")
            .expect("waiter task succeeded");
        assert_eq!(recovered.0 .0, vec!["waiter-took-over"]);
    }

    #[tokio::test]
    async fn multi_network_status_and_doctor_cut_probes_from_n_and_n_plus_1_to_1() {
        use crate::daemon::protocol::{self, Method};
        use crate::daemon::server::{serve, Handler, HandlerFuture};
        use crate::network_report;
        use crate::sys::socket::Listener;

        const NETWORK_COUNT: usize = 8;
        const PROBE_DELAY: Duration = Duration::from_millis(20);

        struct InstrumentedDaemon {
            machine: Arc<Machine>,
            use_cache: bool,
            probes: Arc<AtomicUsize>,
        }

        impl Handler for InstrumentedDaemon {
            fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
                let machine = Arc::clone(&self.machine);
                let use_cache = self.use_cache;
                let probes = Arc::clone(&self.probes);
                Box::pin(async move {
                    match method {
                        Method::Networks => {
                            let list: Vec<Value> = (0..NETWORK_COUNT)
                                .map(|i| {
                                    json!({
                                        "id": format!("net-{i}"),
                                        "suffix": format!("net-{i}"),
                                        "running": true,
                                    })
                                })
                                .collect();
                            Ok(Value::Array(list))
                        }
                        Method::Status | Method::Doctor => {
                            let routes = test_exit_routes();
                            let view = if use_cache {
                                machine
                                    .exit_node_view_with(None, &routes, move |_| {
                                        probes.fetch_add(1, Ordering::SeqCst);
                                        std::thread::sleep(PROBE_DELAY);
                                        ((Vec::new(), false), None)
                                    })
                                    .await
                            } else {
                                tokio::task::spawn_blocking(move || {
                                    probes.fetch_add(1, Ordering::SeqCst);
                                    std::thread::sleep(PROBE_DELAY);
                                })
                                .await
                                .expect("baseline probe");
                                view::exit_node_view(
                                    &tun_bridge::exit::ExitMode::Auto,
                                    None,
                                    &machine.access.view(),
                                    &machine.exit.outcome(),
                                    &(Vec::new(), false),
                                    false,
                                    None,
                                    &[],
                                )
                            };
                            Ok(json!({ "exit_state": view.state }))
                        }
                        other => Err(ErrorObject::new(
                            ErrorCode::Unsupported,
                            format!("unexpected method {other:?}"),
                        )),
                    }
                })
            }
        }

        async fn run_scenario(
            tag: &str,
            use_cache: bool,
            parallel_cli: bool,
            include_doctor: bool,
        ) -> (usize, Duration) {
            let dir = std::env::temp_dir().join(format!("l-bm-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create bench dir");

            let probes = Arc::new(AtomicUsize::new(0));
            let handler = Arc::new(InstrumentedDaemon {
                machine: test_machine("latchet0"),
                use_cache,
                probes: Arc::clone(&probes),
            });
            let listener = Listener::bind(&dir).expect("bind socket");
            let (shutdown, rx) = watch::channel(false);
            let server = tokio::spawn(serve(listener, handler, rx));

            let started = Instant::now();
            if include_doctor {
                let _: Value = protocol::call_typed_once(&dir, Method::Doctor, json!({}))
                    .await
                    .expect("doctor succeeds");
            }
            if parallel_cli {
                let asked: network_report::Asked<Value> =
                    network_report::ask(&dir, Method::Status, None)
                        .await
                        .expect("parallel ask succeeds");
                assert!(
                    matches!(asked, network_report::Asked::Several(v) if v.len() == NETWORK_COUNT)
                );
            } else {
                let networks = network_report::list(&dir).await.expect("list succeeds");
                for net in networks {
                    let _: Value = protocol::call_typed_once(
                        &dir,
                        Method::Status,
                        network_report::for_network(json!({}), Some(&net.network.id)),
                    )
                    .await
                    .expect("serial status succeeds");
                }
            }
            let elapsed = started.elapsed();

            let _ = shutdown.send(true);
            let _ = server.await;
            let _ = std::fs::remove_dir_all(&dir);
            (probes.load(Ordering::SeqCst), elapsed)
        }

        let (base_status_probes, base_status_elapsed) =
            run_scenario("bs", false, false, false).await;
        let (patched_status_probes, patched_status_elapsed) =
            run_scenario("ps", true, true, false).await;

        let (base_doctor_probes, base_doctor_elapsed) =
            run_scenario("bd", false, false, true).await;
        let (patched_doctor_probes, patched_doctor_elapsed) =
            run_scenario("pd", true, true, true).await;

        eprintln!(
            "status ({NETWORK_COUNT} networks): baseline={base_status_probes} probes in {base_status_elapsed:?}, patched={patched_status_probes} probes in {patched_status_elapsed:?}"
        );
        eprintln!(
            "doctor ({NETWORK_COUNT} networks): baseline={base_doctor_probes} probes in {base_doctor_elapsed:?}, patched={patched_doctor_probes} probes in {patched_doctor_elapsed:?}"
        );

        assert_eq!(base_status_probes, NETWORK_COUNT);
        assert_eq!(patched_status_probes, 1);
        assert_eq!(base_doctor_probes, NETWORK_COUNT + 1);
        assert_eq!(patched_doctor_probes, 1);
        assert!(
            patched_status_elapsed < base_status_elapsed,
            "patched status ({patched_status_elapsed:?}) should be faster than baseline ({base_status_elapsed:?})"
        );
        assert!(
            patched_doctor_elapsed < base_doctor_elapsed,
            "patched doctor ({patched_doctor_elapsed:?}) should be faster than baseline ({base_doctor_elapsed:?})"
        );
    }
}
