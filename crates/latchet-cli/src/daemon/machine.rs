//! The settings of the device: what `latchet set` changes and `latchet status`
//! shows about them.

use latchet_proto::identity::NodeId;
use latchet_tun::exit_names::Standing;

use super::exit_dns::{failure_hint, failure_text};
use super::*;

/// How long a server may take to answer a check with the exit node on.
const CHECK_WAIT: Duration = Duration::from_secs(5);
/// How often the check is repeated: changing the routes can cost a packet.
const CHECK_TRIES: usize = 2;

/// Whether a new connection of the daemon still reaches one of these servers.
/// Open ones say nothing for a while after the way out of this machine closed.
async fn reaches_any(controls: &[SocketAddr]) -> bool {
    if controls.is_empty() {
        return false;
    }
    for _ in 0..CHECK_TRIES {
        // Bound to the transport's card, a server behind another one would look
        // lost although the open connection to it goes on.
        let attempt = latchet_core::egress::connect_as_control(controls.to_vec());
        if let Ok(Ok(_)) = tokio::time::timeout(CHECK_WAIT, attempt).await {
            return true;
        }
    }
    false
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
                unit.set_relay(on);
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
        // With one network the start needs the server, so a restart now would
        // end the connections that still work and leave no daemon.
        let joined = latchet_tun::joined::is_joined(&self.state_dir) == Some(true);
        if !joined && first.is_some_and(|first| !first.inner.node.status().state.is_registered()) {
            return Err(ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!("{} needs the node to start again, which needs the server. The server cannot be reached, so nothing changed.", change.name()),
            )
            .with_hint("Run latchet status, and try again once it says registered."));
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
    /// the list of networks and not in the settings. `controls` are the
    /// servers that the networks are connected to.
    pub(super) async fn set_exit_node(
        &self,
        target: settings::ExitNodeArg,
        mode: tun_bridge::exit::ExitMode,
        pref: latchet_core::state::ExitNodePreference,
        further: bool,
        controls: Vec<SocketAddr>,
        node: Option<Node>,
    ) -> Result<Value, ErrorObject> {
        let change = settings::Change::ExitNode(target);
        // A start option says that an exit node is used, not whose.
        if !mode.is_enabled() {
            self.refuse_declared(&change)?;
        }
        if mode.is_enabled() {
            self.prepare_exit_node()?;
        }
        let newly_on = mode.is_enabled() && !self.exit.outcome().installed;
        // Only what works before can show that the exit node broke it.
        let can_check = newly_on && reaches_any(&controls).await;
        let picked = mode.watch_value();
        if mode.is_enabled() {
            self.exit.names().forget();
        }
        self.apply_exit_node(mode, pref, further).await?;
        if can_check && self.exit.outcome().installed && !reaches_any(&controls).await {
            tracing::warn!(
                ?controls,
                "no new connection left this machine with the exit node on; switching it off again"
            );
            self.switch_exit_off().await;
            return Err(ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "With the exit node on, Latchet itself could not reach its server any more, so the exit node was switched off again. This machine's traffic goes out directly, as before.",
            )
            .with_hint("Another VPN, a firewall or a virtual machine program may change how this machine sends its traffic. Stop it and try again."));
        }
        if self.exit.outcome().installed {
            // Also for a change of the exit node: the command line shows who
            // looks up names right after this.
            let standing = self.exit.names().decided(picked).await;
            if let (true, Standing::Failing(exit, failure)) = (newly_on, standing) {
                let map = node.and_then(|node| node.netmap());
                let exit = peer_name(map.as_deref(), exit);
                self.switch_exit_off().await;
                return Err(ErrorObject::new(
                    ErrorCode::ServiceUnavailable,
                    format!("With the exit node on, no name could be looked up, so the exit node was switched off again: {exit} {}. This machine's traffic goes out directly, as before.", failure_text(failure)),
                )
                .with_hint(format!("{}, and try again.", failure_hint(&exit, failure))));
            }
        }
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
        Ok(())
    }

    /// The interface public IPv6 traffic leaves through instead of the TUN device.
    pub(super) async fn ipv6_leak(&self) -> Option<String> {
        let device = self.access.tun_view()?.device;
        let leak = move || crate::sys::host_net::public_ipv6_egress(&device);
        tokio::task::spawn_blocking(leak).await.ok()?.ok()?
    }

    /// The exit node part of status. While the routing is in place the system
    /// is asked where it sends traffic, because another program can take it
    /// at any time. `through` is the network whose exit nodes are used.
    pub(super) async fn exit_node_view(&self, through: Option<&DaemonState>) -> ExitNodeView {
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
        let map = through.and_then(|unit| unit.inner.node.netmap());
        let routes = through
            .map(|unit| route_views(&unit.inner.node))
            .unwrap_or_default();
        let names_taken = self.exit.names().is_taken();
        let standing = self.exit.names().standing();
        let (taken, ipv6_leak, servers, others) = match device {
            Some(device) => tokio::task::spawn_blocking(move || {
                let taken = tun_bridge::exit::taken_elsewhere(&device, |address| {
                    crate::sys::host_net::route_get(address).ok().flatten()
                });
                let ipv6_leak = crate::sys::host_net::public_ipv6_egress(&device)
                    .ok()
                    .flatten();
                let others = match names_taken {
                    true => crate::sys::resolver::other_links_now(&device),
                    false => Vec::new(),
                };
                let servers = super::exit_dns::own_servers(&device);
                (taken, ipv6_leak, servers, others)
            })
            .await
            .unwrap_or_default(),
            None => Default::default(),
        };
        let mut view = view::exit_node_view(
            &mode,
            pinned_name.as_deref(),
            &self.access.view(),
            &outcome,
            &taken,
            // The DNS server that gave such an answer is not asked any more.
            fake_ip && !names_taken,
            ipv6_leak.as_deref(),
            &routes,
        );
        if wanted && outcome.installed {
            let router = view.router.as_deref().unwrap_or("the exit node");
            let own = super::exit_dns::own_servers_view(
                router,
                &servers,
                map.as_deref(),
                mode.watch_value(),
            );
            let name_of = |key| peer_name(map.as_deref(), key);
            view.dns = Some(super::exit_dns::standing_view(
                standing, name_of, &others, own,
            ));
        }
        view
    }
}

/// The name of a peer, or its short key when the map does not have it.
fn peer_name(map: Option<&latchet_proto::netmap::Netmap>, key: NodeId) -> String {
    map.and_then(|map| map.peers.iter().find(|peer| peer.key == key))
        .map_or_else(|| key.short(), |peer| peer.name.as_str().to_owned())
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
