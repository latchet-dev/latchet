//! The settings of the device: what `latchet set` changes and `latchet status`
//! shows about them.

use super::*;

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
        Ok(settings::SettingsView {
            router: first.is_some_and(|first| first.inner.node.is_router()),
            tun: self.access.wants_tun(),
            exit_node: self.exit.wanted(),
            gateway: declared.iter().any(|name| name == "gateway") || saved.gateway,
            local_proxy: self.access.local_proxy().address.clone(),
            relay: units
                .iter()
                .any(|unit| unit.inner.node.peer_relay_offer_host()),
            declared: declared.clone(),
            error: self.setting_error.lock().expect("setting error").clone(),
        })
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
                let after = change.applied_to(before);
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
        let after = change.applied_to(before);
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

    /// Switches the exit node on the running node: no connection is closed.
    /// `further` says that it is not the first network's, which is saved with
    /// the list of networks and not in the settings.
    pub(super) async fn set_exit_node(
        &self,
        on: bool,
        further: bool,
    ) -> Result<Value, ErrorObject> {
        let change = settings::Change::ExitNode(on);
        // A start option says that an exit node is used, not whose.
        if !on {
            self.refuse_declared(change)?;
        }
        if on {
            self.prepare_exit_node()?;
        }
        self.apply_exit_node(on, further).await?;
        *self.setting_error.lock().expect("setting error") = None;
        value(json!({ "name": change.name(), "restart": false }))
    }

    /// Does what has to work before the exit node can be switched on.
    pub(super) fn prepare_exit_node(&self) -> Result<(), ErrorObject> {
        self.check_exit_node()?;
        mark_for_exit()
    }

    fn refuse_declared(&self, change: settings::Change) -> Result<(), ErrorObject> {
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
        if let Err(error) = self.apply_exit_node(false, false).await {
            // The next start finds the network gone and saves it then.
            tracing::warn!(error = %error.message, "that the exit node is off could not be saved");
            let bridge_runs = self.access.view().mode == "tun";
            self.exit.set(false, bridge_runs).await;
        }
    }

    async fn apply_exit_node(&self, on: bool, further: bool) -> Result<(), ErrorObject> {
        if self.persist {
            let after =
                settings::Change::ExitNode(on && !further).applied_to(self.saved_preferences()?);
            let location = StateLocation::directory(self.state_dir.clone());
            latchet_core::state::save_preferences(&location, &after)?;
        }
        let bridge_runs = self.access.view().mode == "tun";
        self.exit.set(on, bridge_runs).await;
        Ok(())
    }

    /// The exit node part of status. While the routing is in place the system
    /// is asked where it sends traffic, because another program can take it
    /// at any time. `through` is the network whose exit nodes are used.
    pub(super) async fn exit_node_view(&self, through: Option<&DaemonState>) -> ExitNodeView {
        let wanted = self.exit.wanted();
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
        let tun = self.access.tun_view();
        let fake_ip = tun.as_ref().is_some_and(|tun| tun.checks.fake_ip);
        let device = tun
            .map(|tun| tun.device)
            .filter(|_| wanted && outcome.installed);
        let (taken, ipv6_leak) = match device {
            Some(device) => tokio::task::spawn_blocking(move || {
                let taken = tun_bridge::exit::taken_elsewhere(&device, |address| {
                    crate::sys::host_net::route_get(address).ok().flatten()
                });
                let ipv6_leak = crate::sys::host_net::public_ipv6_egress(&device)
                    .ok()
                    .flatten();
                (taken, ipv6_leak)
            })
            .await
            .unwrap_or_default(),
            None => Default::default(),
        };
        view::exit_node_view(
            wanted,
            &self.access.view(),
            &outcome,
            &taken,
            fake_ip,
            ipv6_leak.as_deref(),
            &through
                .map(|unit| route_views(&unit.inner.node))
                .unwrap_or_default(),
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
