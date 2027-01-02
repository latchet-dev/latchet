//! The networks one daemon runs: which of them a request is for, and how a
//! network is joined, started again and left while the others keep running.

use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::*;
use crate::daemon::view::{InactiveView, JoinedView, NetworkStateView, NetworkView};
use latchet_core::node::ConnectionState;
use latchet_tun::joined::{self, Further, Joined, NO_EXIT};

/// How the first network is started: only it has roles on this machine and the
/// ports a config file declares.
pub(super) struct First {
    pub config: NodeConfig,
    pub desired: DeclarativeConfig,
    pub config_file: Option<PathBuf>,
    pub static_config: DeclarativeConfig,
    pub file_hash: Option<[u8; 32]>,
}

/// Every network the device is in.
#[derive(Clone)]
pub(super) struct Host {
    inner: Arc<HostInner>,
}

struct HostInner {
    machine: Arc<Machine>,
    networks: Arc<Networks>,
    first: First,
    /// The device can be in one network only: a temporary node, or one whose
    /// state is kept elsewhere.
    single: bool,
    /// In the order they were joined.
    entries: Mutex<Vec<Entry>>,
    /// The networks the server ended the membership in, and what status says.
    removed: Mutex<Vec<(NetworkId, String)>>,
    /// Held while the set of networks or the node of one changes.
    changing: tokio::sync::Mutex<()>,
    ended: mpsc::Sender<Ended>,
    shutdown: watch::Receiver<bool>,
}

/// The server ended the membership in a network.
pub(super) struct Ended {
    pub network: NetworkId,
    pub error: ErrorObject,
}

/// A network and where its files are.
#[derive(Clone)]
struct Place {
    id: NetworkId,
    path: PathBuf,
    /// The first network, whose files are in the state directory itself.
    root: bool,
}

struct Entry {
    place: Place,
    unit: Option<Unit>,
    /// Why the last start failed.
    error: Option<ErrorObject>,
    supervisor: Option<Supervisor>,
}

/// A running node and the tasks that belong to it.
struct Unit {
    state: DaemonState,
    _tasks: Tasks,
}

/// Tasks that end with their owner.
#[derive(Default)]
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Starts the node of one network and tries again until it runs.
struct Supervisor {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Supervisor {
    async fn end(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinParams {
    /// The join key.
    token: String,
    /// The node name to ask for.
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaveParams {
    /// The network, by id or suffix.
    network: String,
    /// Forget the network here even when its server cannot be told.
    #[serde(default)]
    forget: bool,
}

/// The networks a start finds in the state directory.
pub(super) struct Found {
    places: Vec<Place>,
    pub(super) exit: Option<NetworkId>,
    /// The exit node of a further network is in use.
    pub(super) exit_on: bool,
    /// Pinned exit router key when a specific exit node is chosen on a further network.
    pub(super) exit_peer: Option<latchet_proto::identity::NodeId>,
}

/// Most things of one network a status names as not working here. A server can
/// ask for thousands, and one answer has a largest size.
const MAX_INACTIVE: usize = 100;

/// Most removed networks a status remembers.
const MAX_REMOVED: usize = 16;

impl Found {
    #[cfg(test)]
    pub(super) fn for_exit_test(
        exit: Option<NetworkId>,
        exit_on: bool,
        exit_peer: Option<latchet_proto::identity::NodeId>,
    ) -> Self {
        Self {
            places: Vec::new(),
            exit,
            exit_on,
            exit_peer,
        }
    }

    /// Reads them, or none when the device is in at most one network.
    ///
    /// A listed network without a registration was being left when the daemon
    /// stopped, so it is taken off the list. When the exit node was used
    /// through a network that is gone, it is switched off: another network
    /// never gets the traffic of this machine without being asked for.
    pub(super) fn load(state_dir: &Path) -> Result<Option<Self>, ErrorObject> {
        let mut list = Joined::load(state_dir)?;
        let count = list.networks.len();
        let mut gone = Vec::new();
        list.networks.retain(|further| {
            let path = further.path(state_dir);
            // Only a file that is certainly gone counts: the key goes with it.
            let there = match std::fs::symlink_metadata(path.join(naming::STATE_FILE)) {
                Ok(_) => true,
                Err(error) => error.kind() != std::io::ErrorKind::NotFound,
            };
            if !there {
                gone.push(path);
            }
            there
        });
        let root = StateLocation::directory(state_dir.to_path_buf());
        let first = latchet_core::state::load(&root)?;
        // An older release does not know the list, and the device may have
        // joined a network of it once more. The new membership counts. Off the
        // list, the earlier one is what a join that was cut short leaves: it is
        // not used, and the next logout ends it on the server as well.
        if let Some(saved) = &first {
            list.networks
                .retain(|further| further.id != saved.network.id);
        }
        // Cleared before the list says that no exit node is used, so a setting
        // that is on was made afterwards, and is about the first network: by an
        // earlier release, or by a change that was cut short.
        // The same goes for a network that is the first one by now.
        let is_first = |saved: &latchet_core::state::NodeState| list.exit == Some(saved.network.id);
        if first.as_ref().is_some_and(is_first) || list.exit == Some(NO_EXIT) && first.is_some() {
            let chosen = latchet_core::state::load_preferences(&root)?.exit_node;
            if chosen {
                list.exit = None;
                list.exit_peer = None;
                list.save(state_dir)?;
            }
        }
        let exit_left = match list.exit {
            Some(id) => !list.networks.iter().any(|further| further.id == id),
            None => first.is_none(),
        };
        let exit_on = list.exit_on() && !exit_left;
        if exit_left && count > 0 {
            let on = list.exit_on() || latchet_core::state::load_preferences(&root)?.exit_node;
            if on {
                tracing::warn!("the network whose exit node was used is gone, so none is used now; choose one with latchet set exit-node on --network NAME");
            }
            save_exit_off(state_dir)?;
            list.exit = Some(NO_EXIT);
            list.exit_peer = None;
        }
        if list.networks.len() != count {
            list.save(state_dir)?;
            for path in gone {
                joined::remove_dir(&path)?;
            }
        }
        for dir in joined::further_dirs(state_dir) {
            if !list
                .networks
                .iter()
                .any(|further| further.path(state_dir) == dir)
            {
                tracing::warn!(
                    dir = %dir.display(),
                    "this directory is left from a join that was cut short and is not used"
                );
            }
        }
        if list.networks.is_empty() {
            return Ok(None);
        }
        let mut places = Vec::new();
        if let Some(saved) = first {
            places.push(Place {
                id: saved.network.id,
                path: state_dir.to_path_buf(),
                root: true,
            });
        }
        places.extend(list.networks.iter().map(|further| Place {
            id: further.id,
            path: further.path(state_dir),
            root: false,
        }));
        Ok(Some(Self {
            places,
            exit: list.exit,
            exit_on,
            exit_peer: if exit_on { list.exit_peer } else { None },
        }))
    }

    /// The networks as the shared parts see them, all of them away.
    pub(super) fn networks(&self) -> Arc<Networks> {
        let members = self
            .places
            .iter()
            .map(|place| place.member(None, true))
            .collect();
        Networks::new(members, self.exit)
    }
}

impl Place {
    fn member(&self, node: Option<Node>, persist: bool) -> Member {
        Member::new(
            node,
            self.id,
            latchet_tun::joined::control_host(&self.path).as_deref(),
            persist.then_some(self.path.as_path()),
        )
    }
}

/// What a start hands to the host.
pub(super) struct Setup {
    pub machine: Arc<Machine>,
    pub networks: Arc<Networks>,
    pub first: First,
    pub single: bool,
    pub ended: mpsc::Sender<Ended>,
    pub shutdown: watch::Receiver<bool>,
}

impl Host {
    fn new(setup: Setup, entries: Vec<Entry>) -> Self {
        Self {
            inner: Arc::new(HostInner {
                machine: setup.machine,
                networks: setup.networks,
                first: setup.first,
                single: setup.single,
                entries: Mutex::new(entries),
                removed: Mutex::default(),
                changing: tokio::sync::Mutex::default(),
                ended: setup.ended,
                shutdown: setup.shutdown,
            }),
        }
    }

    /// The host of a device in one network, whose node runs already.
    pub(super) fn with_first(setup: Setup, state: DaemonState) -> Self {
        let place = Place {
            id: state.inner.network,
            path: state.inner.state_dir.clone(),
            root: true,
        };
        let host = Self::new(setup, Vec::new());
        let unit = host.unit(state, &place, None);
        host.entries().push(Entry {
            place,
            unit: Some(unit),
            error: None,
            supervisor: None,
        });
        host
    }

    /// The host of a device in several networks. Each starts on its own, so
    /// one that cannot be reached does not hold up the others.
    pub(super) fn with_found(setup: Setup, found: Found) -> Self {
        let entries = found
            .places
            .into_iter()
            .map(|place| Entry {
                place,
                unit: None,
                error: None,
                supervisor: None,
            })
            .collect();
        let host = Self::new(setup, entries);
        let places = host.places();
        if !host.inner.first.desired.is_empty() && !places.iter().any(|place| place.root) {
            tracing::warn!(
                "the ports, forwards and the router role from the config file, the environment or the command line belong to the network joined first, which this device has left; they are not used (`latchet logout --all`, then joining again, makes the next network the first one)"
            );
        }
        for place in places {
            host.supervise(&place);
        }
        host
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<Entry>> {
        self.inner.entries.lock().expect("networks")
    }

    fn places(&self) -> Vec<Place> {
        self.entries()
            .iter()
            .map(|entry| entry.place.clone())
            .collect()
    }

    /// The tasks a running node needs beside it. `restore` brings back what
    /// was saved or declared first; without it that is done already.
    fn unit(
        &self,
        state: DaemonState,
        place: &Place,
        restore: Option<Arc<DeclarativeConfig>>,
    ) -> Unit {
        let shutdown = &self.inner.shutdown;
        // Taken before the tasks that wait for it exist.
        let restoring = restore.map(|declared| {
            let turn = Arc::clone(&state.inner.restoring).try_lock_owned();
            (declared, turn, state.clone(), place.id)
        });
        let mut tasks = vec![
            spawn_event_pump(
                &state.inner.node,
                place.id,
                Arc::clone(&self.inner.machine.bus),
                self.inner.ended.clone(),
            ),
            spawn_saved_forwards(state.clone(), shutdown.clone()),
        ];
        let first = &self.inner.first;
        if place.root && (first.config_file.is_some() || !first.desired.forwards.is_empty()) {
            tasks.push(spawn_config_reconciler(
                state.clone(),
                first.config_file.clone(),
                first.static_config.clone(),
                first.file_hash,
                first.desired.clone(),
                {
                    let host = Arc::downgrade(&self.inner);
                    move |on| {
                        let Some(inner) = host.upgrade() else { return };
                        for unit in (Host { inner }).units() {
                            unit.set_relay(on);
                        }
                    }
                },
                shutdown.clone(),
            ));
        }
        if let Some((declared, turn, state, network)) = restoring {
            tasks.push(tokio::spawn(async move {
                let _turn = turn;
                state.restore_all(&declared, network).await;
            }));
        }
        Unit {
            state,
            _tasks: Tasks(tasks),
        }
    }

    fn node_config(&self, place: &Place) -> NodeConfig {
        let first = &self.inner.first.config;
        if place.root {
            return first.clone();
        }
        let mut config =
            NodeConfig::new(StateLocation::directory(place.path.clone())).with_daemon(true);
        config.hostname = first.hostname.clone();
        config.data_plane_thread = first.data_plane_thread;
        config
    }

    fn supervise(&self, place: &Place) {
        let (stop, stopped) = watch::channel(false);
        let host = self.clone();
        let place = place.clone();
        let id = place.id;
        let task = tokio::spawn(async move { host.keep_starting(&place, stopped).await });
        let supervisor = Supervisor { stop, task };
        if let Some(entry) = self.entries().iter_mut().find(|entry| entry.place.id == id) {
            entry.supervisor = Some(supervisor);
        }
    }

    async fn keep_starting(&self, place: &Place, mut stop: watch::Receiver<bool>) {
        let mut attempt = 0;
        loop {
            let started = tokio::select! {
                _ = stop.changed() => return,
                started = Node::start(self.node_config(place).with_network(place.id)) => started,
            };
            match started {
                Ok(node) => {
                    let changing = tokio::select! {
                        _ = stop.changed() => {
                            let _ = node.shutdown().await;
                            return;
                        }
                        changing = self.inner.changing.lock() => changing,
                    };
                    self.open(place, node);
                    drop(changing);
                    return;
                }
                Err(error) => {
                    if attempt == 0 {
                        tracing::warn!(network = %place.id, error = %error.message, "a network is not connected yet; trying again");
                    }
                    let ended = has_ended(&error);
                    if let Some(entry) = self
                        .entries()
                        .iter_mut()
                        .find(|entry| entry.place.id == place.id)
                    {
                        entry.error = Some(error.clone());
                    }
                    if ended {
                        let network = place.id;
                        let _ = self.inner.ended.send(Ended { network, error }).await;
                        return;
                    }
                }
            }
            let delay = control_wait_delay(attempt);
            attempt = attempt.saturating_add(1);
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// Puts a started node to work. What was saved or declared for it comes up
    /// beside it: each port waits for the server of this network, and the
    /// other networks must not wait with it.
    fn open(&self, place: &Place, node: Node) {
        let machine = &self.inner.machine;
        let declared = match place.root {
            true => self.inner.first.desired.clone(),
            false => DeclarativeConfig::default(),
        };
        // As the running ones do: the file or a command may have changed it.
        let running = self.first_running_relay();
        let relay = running
            .or(self.inner.first.desired.relay)
            .unwrap_or_else(|| {
                machine
                    .saved_preferences()
                    .is_ok_and(|saved| saved.relay_enabled())
            });
        let networks = Arc::clone(&self.inner.networks);
        networks.add(place.member(Some(node.clone()), true));
        let pinned_exit = (networks.current().exit_network() == Some(place.id))
            .then(|| machine.exit.mode().watch_value())
            .flatten();
        node.set_pinned_exit(pinned_exit);
        let state = DaemonState::new(
            node,
            place.id,
            relay,
            place.path.clone(),
            false,
            Arc::clone(machine),
            networks,
        );
        // Known before a command can add to it.
        if let Err(error) = state.load_saved() {
            tracing::warn!(network = %place.id, error = %error.message, "the saved ports of this network are not used");
        }
        let unit = self.unit(state, place, Some(Arc::new(declared)));
        let mut entries = self.entries();
        match entries.iter_mut().find(|entry| entry.place.id == place.id) {
            Some(entry) => {
                entry.unit = Some(unit);
                entry.error = None;
            }
            None => entries.push(Entry {
                place: place.clone(),
                unit: Some(unit),
                error: None,
                supervisor: None,
            }),
        }
    }

    /// Joins a further network with a join key.
    async fn join(&self, params: JoinParams) -> Result<Value, ErrorObject> {
        if self.inner.single {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "This node was started in a way that allows one network only.",
            )
            .with_hint("A temporary node, a node that keeps its state in a Kubernetes Secret and a cross-organization connector are each in one network."));
        }
        let credential = JoinCredential::parse(params.token.trim()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidJoinToken,
                "The join key could not be read.",
            )
        })?;
        let name = params
            .name
            .map(|name| {
                NodeName::parse(&name).map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::InvalidName,
                        format!("{name} is not a valid node name."),
                    )
                })
            })
            .transpose()?;
        let _changing = self.inner.changing.lock().await;
        // The networks whose server has another key now. A join key for the same
        // server is meant to join that network again, not to add one.
        let changed: Vec<Place> = self
            .entries()
            .iter()
            .filter(|entry| {
                let state = entry
                    .unit
                    .as_ref()
                    .map(|unit| unit.state.inner.node.status().state);
                let code = match &state {
                    Some(ConnectionState::Failed(error)) => Some(error.code),
                    Some(ConnectionState::Reconnecting { code, .. }) => *code,
                    Some(_) => None,
                    None => entry.error.as_ref().map(|error| error.code),
                };
                code == Some(ErrorCode::ServerKeyChanged)
            })
            .map(|entry| entry.place.clone())
            .collect();
        let mut shutdown = self.inner.shutdown.clone();
        let credential = match credential {
            // Only its full form says which server it is for.
            JoinCredential::Short(key) if !changed.is_empty() => {
                let proxy = latchet_core::proxy::ProxySettings::from_environment(None, None);
                let proxy = proxy.ok().flatten();
                let token = tokio::select! {
                    _ = shutdown.wait_for(|stop| *stop) => {
                        return Err(ErrorObject::from_code(ErrorCode::NotRunning))
                    }
                    token = latchet_core::discovery::resolve(&key, proxy.as_ref()) => token?,
                };
                JoinCredential::Token(Box::new(token))
            }
            credential => credential,
        };
        let other_key = changed.into_iter().find(|place| match &credential {
            JoinCredential::Token(token) => is_server_of(token, &place.path),
            JoinCredential::Short(_) => false,
        });
        if let Some(place) = other_key {
            let network = self.label(&place);
            return Err(ErrorObject::new(
                ErrorCode::ServerKeyChanged,
                format!("This device is still in {network}, whose server has another key now."),
            )
            .with_hint(format!(
                "If the server was set up again, leave it with latchet logout --network {network} --force, then join again. A Wi-Fi or company network that inspects connections causes this too: try another one first."
            )));
        }
        let root = self.inner.machine.state_dir.clone();
        let mut list = Joined::load(&root)?;
        let (dir, path) = list.new_dir(&root)?;
        let mut config = self
            .node_config(&Place {
                id: NetworkId::from_bytes([0; 16]),
                path: path.clone(),
                root: false,
            })
            .with_join(credential);
        config.name = name;
        let started = tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => Err(ErrorObject::from_code(ErrorCode::NotRunning)),
            started = Node::start(config) => started,
        };
        let node = match started {
            Ok(node) => node,
            Err(error) => {
                undo_join(&path).await;
                return Err(error);
            }
        };
        let Some(network) = node.network() else {
            let _ = node.logout().await;
            joined::remove_dir(&path)?;
            return Err(ErrorObject::from_code(ErrorCode::Internal));
        };
        if self.places().iter().any(|place| place.id == network.id) {
            // The key tells its network only once it is used, and a node cannot
            // delete its own entry on the server.
            let name = node.name();
            let _ = node.logout().await;
            joined::remove_dir(&path)?;
            let hint = match name {
                Some(name) => format!(
                    "Use a join key of another network. This key added a second entry, {name}, to {}: remove it there if it is still listed.",
                    network.suffix
                ),
                None => "Use a join key of another network.".to_owned(),
            };
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("This device is already in the network {}.", network.suffix),
            )
            .with_hint(hint));
        }
        // Without it the next start would take the network for one that was
        // being left.
        if let Err(error) = std::fs::symlink_metadata(path.join(naming::STATE_FILE)) {
            let _ = node.logout().await;
            joined::remove_dir(&path)?;
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "The identity in {} could not be saved: {error}.",
                    path.display()
                ),
            ));
        }
        // An entry that could not be taken off when the device left.
        list.networks.retain(|further| further.id != network.id);
        list.networks.push(Further {
            id: network.id,
            dir,
        });
        if let Err(error) = list.save(&root) {
            let _ = node.logout().await;
            joined::remove_dir(&path)?;
            return Err(error);
        }
        let place = Place {
            id: network.id,
            path,
            root: false,
        };
        let name = node.name().map(|name| name.as_str().to_owned());
        let key = node.node_id().to_hex();
        self.open(&place, node.clone());
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => {}
            () = settled(&node) => {}
        }
        value(JoinedView {
            network: NetworkView {
                id: network.id.to_string(),
                suffix: network.suffix,
            },
            node: key,
            name,
        })
    }

    /// Leaves one network. The others keep their connections.
    async fn leave(&self, params: LeaveParams) -> Result<Value, ErrorObject> {
        let id = self.find(&params.network)?;
        let changing = self.inner.changing.lock().await;
        // Stopped meanwhile, which empties the list of networks.
        if *self.inner.shutdown.borrow() {
            return Err(ErrorObject::from_code(ErrorCode::NotRunning));
        }
        let places = self.places();
        let Some(place) = places.iter().find(|place| place.id == id).cloned() else {
            return Err(unknown_network(&params.network));
        };
        let unit = self.unit_of(id);
        if let (Some(unit), false) = (&unit, params.forget) {
            // Asked while it is not connected, the node would stop and still
            // be registered.
            if !unit.inner.node.status().state.is_registered() {
                return Err(cannot_tell_server(&place));
            }
        }
        if places.len() == 1 {
            return match self.stop(true, params.forget, Some(changing)).await {
                Err(error) if error.code == ErrorCode::NotFound => {
                    value(json!({ "stopped": true, "logged_out": true, "removed": true }))
                }
                stopped => stopped,
            };
        }
        self.stop_starting(id).await;
        let told = match &unit {
            Some(unit) => unit.inner.node.logout().await,
            None => log_out_saved(&place.path).await,
        };
        let removed = match told {
            Ok(()) => false,
            Err(error) if error.code == ErrorCode::NotFound => true,
            Err(error) if params.forget => {
                tracing::warn!(network = %id, error = %error.message, "the server was not told that this device left");
                false
            }
            Err(error) => {
                // The node stopped to log out. It is still a member.
                self.set_away(&place);
                self.supervise(&place);
                return Err(still_in(error, &self.label(&place)));
            }
        };
        self.forget(&place).await?;
        value(json!({ "network": id.to_string(), "left": true, "removed": removed }))
    }

    /// Takes a network out whose membership is over and gives up what it had
    /// on this device.
    async fn forget(&self, place: &Place) -> Result<(), ErrorObject> {
        let machine = &self.inner.machine;
        // Never handed to the exit node of another network: the user did not
        // pick that one.
        if self.inner.networks.current().exit_network() == Some(place.id) && machine.exit.wanted() {
            machine.switch_exit_off().await;
            for unit in self.units() {
                unit.inner.node.set_pinned_exit(None);
            }
            // The routes can take longer than that waits. Whoever moves up in
            // the order is not the exit network until then either.
            self.inner.networks.set_exit(Some(NO_EXIT));
            self.follow_exit();
        }
        let entry = {
            let mut entries = self.entries();
            let index = entries.iter().position(|entry| entry.place.id == place.id);
            index.map(|index| entries.remove(index))
        };
        self.inner.networks.remove(place.id);
        let mut node_id = None;
        if let Some(unit) = entry.and_then(|entry| entry.unit) {
            let node = unit.state.inner.node.clone();
            drop(unit);
            let _ = node.shutdown().await;
            node_id = Some(node.node_id());
        }
        if !place.root {
            return self.unlist(place);
        }
        let location = StateLocation::directory(place.path.clone());
        // Another process can have joined again in this directory.
        let saved = latchet_core::state::load(&location)?.map(|saved| saved.node_id);
        if saved.is_some() && node_id.is_some() && saved != node_id {
            return Ok(());
        }
        latchet_core::state::clear_registration(&location)
    }

    /// Takes a further network off the list, then removes its files.
    fn unlist(&self, place: &Place) -> Result<(), ErrorObject> {
        unlist(&self.inner.machine.state_dir, place)
    }

    fn set_away(&self, place: &Place) {
        let unit = self
            .entries()
            .iter_mut()
            .find(|entry| entry.place.id == place.id)
            .and_then(|entry| entry.unit.take());
        drop(unit);
        self.inner.networks.add(place.member(None, true));
    }

    async fn stop_starting(&self, id: NetworkId) {
        let supervisor = self
            .entries()
            .iter_mut()
            .find(|entry| entry.place.id == id)
            .and_then(|entry| entry.supervisor.take());
        if let Some(supervisor) = supervisor {
            supervisor.end().await;
        }
    }

    /// Handles a membership the server ended. True when it was the last one,
    /// which ends the daemon.
    pub(super) async fn network_ended(&self, ended: &Ended) -> bool {
        let _changing = self.inner.changing.lock().await;
        let places = self.places();
        let Some(place) = places.iter().find(|place| place.id == ended.network) else {
            return false;
        };
        if places.len() == 1 {
            return true;
        }
        let message = format!(
            "{} This device is no longer in {}.",
            removal_message(&ended.error),
            self.label(place)
        );
        tracing::warn!("{message}");
        self.note_removed(place.id, &message);
        self.inner.machine.bus.push(EventView {
            seq: 0,
            ts: unix_now(),
            kind: String::from("network"),
            node: None,
            name: None,
            proto: String::new(),
            port: None,
            result: String::from("removed"),
            direction: None,
            ingress: None,
            source: None,
            message: Some(message),
            network: Some(place.id.to_string()),
        });
        self.stop_starting(place.id).await;
        if let Err(error) = self.forget(place).await {
            tracing::warn!(network = %place.id, error = %error.message, "the files of a network this device was removed from could not be removed");
        }
        false
    }

    fn note_removed(&self, network: NetworkId, message: &str) {
        let mut removed = self.inner.removed.lock().expect("removed networks");
        removed.retain(|(id, _)| *id != network);
        if removed.len() >= MAX_REMOVED {
            removed.remove(0);
        }
        let message = format!("{message} To join it again, use a new join key.");
        removed.push((network, message));
    }

    /// The networks noted as removed that have not been joined again. They are
    /// about the device, so only the status of its first network has them.
    fn removed(&self, named: Option<&str>) -> Result<Vec<String>, ErrorObject> {
        let places = self.places();
        let id = named.map(|text| self.find(text)).transpose()?;
        if id.is_some_and(|id| places.first().is_some_and(|first| first.id != id)) {
            return Ok(Vec::new());
        }
        let removed = self.inner.removed.lock().expect("removed networks");
        Ok(removed
            .iter()
            .filter(|(id, _)| places.iter().all(|place| place.id != *id))
            .map(|(_, message)| message.clone())
            .collect())
    }

    /// Clears the identity of the last network, whose membership is over. The
    /// settings of the device stay for the next one.
    fn clear_last(&self) -> Result<(), ErrorObject> {
        let Some(place) = self.places().pop() else {
            return Ok(());
        };
        let location = StateLocation::directory(place.path.clone());
        if !place.root {
            return self.unlist(&place);
        }
        let node = match self.unit_of(place.id) {
            Some(unit) => Some(unit.inner.node.node_id()),
            None => latchet_core::state::load(&location)?.map(|saved| saved.node_id),
        };
        if let Some(node) = node {
            latchet_core::state::clear_identity_if_matches(&location, node)?;
        }
        Ok(())
    }

    /// Stops every node. `ended` says that the last membership is over, which
    /// clears its identity once the node does not use it any more.
    pub(super) async fn shutdown(&self, ended: bool) {
        let _changing = self.inner.changing.lock().await;
        for place in self.places() {
            self.stop_starting(place.id).await;
        }
        let mut stopping = JoinSet::new();
        for unit in self.units() {
            stopping.spawn(async move {
                let _ = unit.inner.node.shutdown().await;
            });
        }
        while stopping.join_next().await.is_some() {}
        if ended {
            if let Err(error) = self.clear_last() {
                tracing::warn!(error = %error.message, "the old identity could not be removed");
            }
        }
        // The tasks of a unit hold the unit, and with it its ports.
        let entries = std::mem::take(&mut *self.entries());
        drop(entries);
    }

    async fn down(&self, params: DownParams) -> Result<Value, ErrorObject> {
        if !params.logout || params.all {
            return self.stop(params.logout, false, None).await;
        }
        // Once more here: a network may have been joined since the command
        // line looked, and it is not left by accident.
        let changing = self.inner.changing.lock().await;
        let places = self.places();
        if places.len() > 1 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "This device is in several networks.",
            )
            .with_hint(
                "Run latchet logout --network NAME to leave one, or latchet logout --all to leave every one.",
            ));
        }
        self.stop(true, false, Some(changing)).await
    }

    /// Stops the daemon. `forget` drops what is saved here even when a server
    /// cannot be told. `changing` is the turn of a caller that has it: a join
    /// that waits for it must not get in between and be logged out as well.
    async fn stop(
        &self,
        logout: bool,
        forget: bool,
        changing: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) -> Result<Value, ErrorObject> {
        let machine = &self.inner.machine;
        let _changing = match changing {
            None if logout => Some(self.inner.changing.lock().await),
            changing => changing,
        };
        // Its turn came after the networks were given up: nothing here says
        // any more which servers to tell.
        if logout && *self.inner.shutdown.borrow() {
            return Err(ErrorObject::from_code(ErrorCode::NotRunning));
        }
        let mut result = if logout {
            self.log_out_of_all().await
        } else {
            Ok(())
        };
        if let (Err(error), true) = (&result, forget) {
            if error.code != ErrorCode::NotFound {
                tracing::warn!(error = %error.message, "the server was not told that this device left");
                result = self.forget_all();
            }
        }
        // The only network is away and its server cannot be told: the device is
        // still in it, and stopping would not change that.
        let places = self.places();
        if let ([place], Err(error)) = (places.as_slice(), &result) {
            if error.code != ErrorCode::NotFound && self.unit_of(place.id).is_none() {
                self.supervise(place);
                return Err(error.clone());
            }
        }
        // Restore any system proxy before replying so callers (and browsers)
        // observe the restored state immediately when `latchet down` returns.
        machine.access.restore_system_proxy().await;
        machine.stop_soon();
        result?;
        // Say so explicitly: an ephemeral node logging out leaves an older
        // persistent registration in the same directory, which must stay.
        value(json!({ "stopped": true, "logged_out": logout }))
    }

    fn forget_all(&self) -> Result<(), ErrorObject> {
        // What an ephemeral node finds in the directory is not its own.
        if !self.inner.machine.persist {
            return Ok(());
        }
        for place in self.places().iter().filter(|place| !place.root) {
            self.unlist(place)?;
        }
        for dir in cut_short(&self.inner.machine.state_dir)? {
            joined::remove_dir(&dir)?;
        }
        clear_device(&self.inner.machine.state_dir)
    }

    async fn log_out_of_all(&self) -> Result<(), ErrorObject> {
        let told = self.log_out_of_listed().await;
        let left = match &told {
            Ok(()) => true,
            Err(error) => error.code == ErrorCode::NotFound,
        };
        // What an ephemeral node finds in the directory is not its own.
        if left && self.inner.machine.persist {
            log_out_of_cut_short(&self.inner.machine.state_dir).await?;
        }
        told
    }

    async fn log_out_of_listed(&self) -> Result<(), ErrorObject> {
        let root = self.inner.machine.state_dir.clone();
        let places = self.places();
        if let ([place], Some(unit)) = (places.as_slice(), self.first_unit()) {
            if place.root {
                let told = unit.inner.node.logout().await;
                // The files may hold another node than an ephemeral one.
                return told.map_err(|error| match self.inner.machine.persist {
                    true => still_in(error, &self.label(place)),
                    false => error,
                });
            }
        }
        let mut leaving = JoinSet::new();
        for place in places {
            self.stop_starting(place.id).await;
            let unit = self.unit_of(place.id);
            leaving.spawn(async move {
                let told = match unit {
                    Some(unit) => unit.inner.node.logout().await,
                    None => log_out_saved(&place.path).await,
                };
                (place, told)
            });
        }
        let (mut gone, mut failed) = (None, None);
        while let Some(done) = leaving.join_next().await {
            let Ok((place, told)) = done else { continue };
            match told {
                Ok(()) => {}
                Err(error) if error.code == ErrorCode::NotFound => gone = Some(error),
                Err(error) => {
                    failed = Some(still_in(error, &self.label(&place)));
                    continue;
                }
            }
            if !place.root {
                if let Err(error) = self.unlist(&place) {
                    failed = Some(error);
                }
            }
        }
        if let Some(error) = failed {
            return Err(error);
        }
        // The settings of the device go with its last network.
        clear_device(&root)?;
        gone.map_or(Ok(()), Err)
    }

    // --- which network a request is for --------------------------------------

    fn unit_of(&self, id: NetworkId) -> Option<DaemonState> {
        self.entries()
            .iter()
            .find(|entry| entry.place.id == id)
            .and_then(|entry| entry.unit.as_ref())
            .map(|unit| unit.state.clone())
    }

    /// Whether the running networks relay for other nodes.
    fn first_running_relay(&self) -> Option<bool> {
        let units = self.units();
        let first = units.first()?;
        Some(first.inner.node.peer_relay_offer_host())
    }

    fn units(&self) -> Vec<DaemonState> {
        self.entries()
            .iter()
            .filter_map(|entry| entry.unit.as_ref())
            .map(|unit| unit.state.clone())
            .collect()
    }

    /// The network whose files are in the state directory: the roles of this
    /// machine are its.
    fn root_unit(&self) -> Option<DaemonState> {
        self.entries()
            .iter()
            .find(|entry| entry.place.root)
            .and_then(|entry| entry.unit.as_ref())
            .map(|unit| unit.state.clone())
    }

    fn first_unit(&self) -> Option<DaemonState> {
        self.entries()
            .first()
            .and_then(|entry| entry.unit.as_ref())
            .map(|unit| unit.state.clone())
    }

    fn suffix(&self, place: &Place) -> Option<String> {
        if let Some(network) = self
            .unit_of(place.id)
            .and_then(|unit| unit.inner.node.network())
        {
            return Some(network.suffix);
        }
        saved_suffix(&place.path)
    }

    /// What people know the network by.
    fn label(&self, place: &Place) -> String {
        self.suffix(place).unwrap_or_else(|| place.id.to_string())
    }

    /// The network an id or a suffix names.
    fn find(&self, text: &str) -> Result<NetworkId, ErrorObject> {
        find_place(&self.places(), text, |place| self.suffix(place))
    }

    /// The network a target node is in: the owner of a full name, or the one
    /// that has the key. A short name is a node of the first network.
    fn network_of_target(&self, target: &str) -> Option<NetworkId> {
        if target.contains('.') {
            let view = self.inner.networks.current();
            let index = view.ownership().network_of_name(target)?;
            return view.networks().nth(index);
        }
        if !matches!(Target::from(target), Target::Key(_)) {
            return None;
        }
        self.units()
            .into_iter()
            .find(|unit| unit.inner.node.resolve(&Target::from(target)).is_ok())
            .map(|unit| unit.inner.network)
    }

    /// The network of one request: the one it names, the one its target is in,
    /// or the first. An error when that network is not connected: another one
    /// never answers for it.
    fn choose(
        &self,
        method: Method,
        named: Option<&str>,
        params: &Value,
    ) -> Result<DaemonState, ErrorObject> {
        let id = match named {
            Some(text) => self.find(text)?,
            None => {
                let target = match method {
                    Method::Ping
                    | Method::DialCheck
                    | Method::Dial
                    | Method::Forward
                    | Method::ForwardPorts
                    | Method::ForwardVia => params["node"].as_str(),
                    Method::RequestAccess => params["target"].as_str(),
                    _ => None,
                };
                let place = |entry: &Entry| entry.place.id;
                let first = self.entries().first().map(place);
                match method {
                    // One network keeps the wording it had for every name.
                    _ if self.entries().len() == 1 => first,
                    Method::Unforward => self.network_of_forward(params).or(first),
                    Method::PolicyExplain => self.network_of_policy_explain(params).or(first),
                    _ => target
                        .and_then(|target| self.network_of_target(target))
                        .or(first),
                }
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotRunning))?
            }
        };
        self.unit_of(id).ok_or_else(|| {
            let (label, error) = {
                let place = self.places().into_iter().find(|place| place.id == id);
                let error = self
                    .entries()
                    .iter()
                    .find(|entry| entry.place.id == id)
                    .and_then(|entry| entry.error.clone());
                (place.map(|place| self.label(&place)), error)
            };
            let label = label.unwrap_or_else(|| id.to_string());
            let why = error.map_or(String::new(), |error| format!(" {}", error.message));
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!("The network {label} is not connected.{why}"),
            )
            .with_hint("It connects on its own as soon as its server answers. latchet status shows every network.")
        })
    }

    /// The network named by a qualified `src` or `dst` in `policy_explain`.
    fn network_of_policy_explain(&self, params: &Value) -> Option<NetworkId> {
        params["src"]
            .as_str()
            .and_then(|src| self.network_of_target(src))
            .or_else(|| {
                params["dst"]
                    .as_str()
                    .and_then(|dst| self.network_of_target(dst))
            })
    }

    /// The network whose forward uses the local port or socket of a request.
    fn network_of_forward(&self, params: &Value) -> Option<NetworkId> {
        let params: UnforwardParams = decode(params.clone()).ok()?;
        let bind = self.inner.machine.forward_bind;
        let locals: Vec<String> = match &params.unix {
            Some(path) => vec![path.clone()],
            None => params.locals(bind),
        };
        self.units()
            .into_iter()
            .find(|unit| {
                let publications = unit.inner.publications.lock().expect("publications");
                locals.iter().any(|local| {
                    publications
                        .existing_forward(local, params.udp, params.unix.is_some())
                        .is_some()
                        || publications.saved().has_forward(
                            local,
                            params.udp,
                            params.unix.is_some(),
                        )
                })
            })
            .map(|unit| unit.inner.network)
    }

    // --- answers -------------------------------------------------------------

    async fn execute(&self, method: Method, mut params: Value) -> Result<Value, ErrorObject> {
        if method == Method::Leave {
            return self.leave(decode(params)?).await;
        }
        let named = match params
            .as_object_mut()
            .and_then(|params| params.remove("network"))
        {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "The network must be an id or a suffix.",
                ))
            }
        };
        let whole_device = matches!(
            method,
            Method::Networks | Method::Join | Method::Settings | Method::LocalProxy | Method::Down
        );
        if let (true, Some(_)) = (whole_device, &named) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "This request is about the whole device, not about one network.",
            ));
        }
        let machine = &self.inner.machine;
        match method {
            Method::Networks => value(self.networks_view()),
            Method::Join => self.join(decode(params)?).await,
            Method::Events => {
                let params: EventsParams = decode(params)?;
                let filter = named
                    .as_deref()
                    .map(|text| self.find(text).map(|id| id.to_string()))
                    .transpose()?;
                let mut events =
                    machine
                        .bus
                        .query(params.after, params.limit as usize, filter.as_deref());
                if self.entries().len() == 1 {
                    for event in &mut events.events {
                        event.network = None;
                    }
                }
                value(events)
            }
            Method::Settings => {
                value(machine.settings_view(self.root_unit().as_ref(), &self.units())?)
            }
            Method::LocalProxy => value(machine.access.local_proxy()),
            Method::Down => self.down(decode(params)?).await,
            Method::ExitNodes => {
                let unit = self.choose(method, named.as_deref(), &params)?;
                let is_exit_network =
                    self.inner.networks.current().exit_network() == Some(unit.inner.network);
                let (mode, outcome) = if is_exit_network {
                    (machine.exit.mode(), machine.exit.outcome())
                } else {
                    (
                        tun_bridge::exit::ExitMode::Off,
                        tun_bridge::exit::ExitOutcome::default(),
                    )
                };
                let mut list = view::exit_node_list_view(&unit.inner.node, &mode, &outcome);
                if outcome.installed {
                    list.ipv6_leak = machine.ipv6_leak().await;
                }
                value(list)
            }
            Method::Set => self.set(&decode(params)?, named.as_deref()).await,
            Method::Status => {
                let mut status = match self.away(named.as_deref())? {
                    Some(place) => self.away_status(&place).status("connecting"),
                    None => self.choose(method, named.as_deref(), &params)?.status(),
                };
                self.complete_status(&mut status, named.as_deref())?;
                status.settings = machine
                    .settings_view(self.root_unit().as_ref(), &self.units())
                    .ok();
                status.exit_node = Some(self.exit_node_view().await);
                value(status)
            }
            Method::Doctor => {
                let exit_node = self.exit_node_view().await;
                let mut snapshot = match self.away(named.as_deref())? {
                    Some(place) => self.away_status(&place).snapshot("connecting"),
                    None => self.choose(method, named.as_deref(), &params)?.doctor(),
                };
                self.complete_status(&mut snapshot.status, named.as_deref())?;
                // Sockets keep the mark after the exit node was switched off,
                // when no rule looks at it any more.
                if !exit_node.enabled {
                    snapshot.bypass_mark = snapshot
                        .bypass_mark
                        .filter(|mark| *mark != tun_bridge::EXIT_MARK);
                }
                snapshot.bypass_interface = latchet_core::egress::transport_interface();
                snapshot.status.exit_node = Some(exit_node);
                value(snapshot)
            }
            _ => {
                let unit = self.choose(method, named.as_deref(), &params)?;
                let mut answer = unit.execute(method, params).await?;
                if (changes_ports(method)
                    || matches!(method, Method::PolicyExplain | Method::PolicyDraftCheck))
                    && self.entries().len() > 1
                {
                    self.name_network(&unit, &mut answer);
                }
                Ok(answer)
            }
        }
    }

    /// Says in every entry of an answer which network it is about.
    fn name_network(&self, unit: &DaemonState, answer: &mut Value) {
        let Some(network) = unit.inner.node.network() else {
            return;
        };
        let network = json!(NetworkView {
            id: network.id.to_string(),
            suffix: network.suffix,
        });
        let entries = match answer {
            Value::Array(entries) => entries.iter_mut().collect(),
            one => vec![one],
        };
        for entry in entries.into_iter().filter_map(Value::as_object_mut) {
            entry.insert(String::from("network"), network.clone());
        }
    }

    /// The network a status is asked for, when it is not connected.
    fn away(&self, named: Option<&str>) -> Result<Option<Place>, ErrorObject> {
        let id = named.map(|text| self.find(text)).transpose()?;
        Ok(self
            .entries()
            .iter()
            .find(|entry| id.is_none_or(|id| entry.place.id == id))
            .filter(|entry| entry.unit.is_none())
            .map(|entry| entry.place.clone()))
    }

    fn away_status(&self, place: &Place) -> WaitingStatus {
        let machine = &self.inner.machine;
        let waiting = WaitingStatus::new(
            place.path.clone(),
            machine.socket_address.clone(),
            machine.started_unix,
            machine.shutdown.clone(),
        );
        let error = self
            .entries()
            .iter()
            .find(|entry| entry.place.id == place.id)
            .and_then(|entry| entry.error.clone());
        waiting.set_last_error(error);
        let location = StateLocation::directory(place.path.clone());
        if let Ok(Some(saved)) = latchet_core::state::load(&location) {
            waiting
                .set_control_target(Some(saved.control.clone()), Some(saved.server_key.to_hex()));
        }
        waiting
    }

    /// Adds what a network that is not connected is known by from its files.
    fn complete_status(
        &self,
        status: &mut StatusView,
        named: Option<&str>,
    ) -> Result<(), ErrorObject> {
        status.inactive = self.inactive(named)?;
        status.removed = self.removed(named)?;
        let Some(place) = self.away(named)? else {
            // The device was given its view when it started. The networks may
            // have changed since, and each has a prefix of its own.
            let own = status.ip6.as_deref().map(str::parse::<std::net::Ipv6Addr>);
            let shown = status.tun.as_mut().and_then(|tun| tun.ip6_prefix.as_mut());
            if let (Some(Ok(own)), Some(shown)) = (own, shown) {
                let mut octets = own.octets();
                octets[6..].fill(0);
                *shown = format!("{}/48", std::net::Ipv6Addr::from(octets));
            }
            return Ok(());
        };
        let location = StateLocation::directory(place.path.clone());
        if let Ok(Some(saved)) = latchet_core::state::load(&location) {
            status.node = saved.node_id.to_hex();
            status.name = Some(saved.name.as_str().to_owned());
            status.network = Some(NetworkView {
                id: saved.network.id.to_string(),
                suffix: saved.network.suffix,
            });
        }
        status.saved = saved::SavedPublications::load(&place.path).unwrap_or_default();
        status.tun = self.inner.machine.access.tun_view();
        status.access = self.inner.machine.access.view();
        Ok(())
    }

    /// What the network of a status has that does not work on this device,
    /// while the device is in several.
    fn inactive(&self, named: Option<&str>) -> Result<Vec<InactiveView>, ErrorObject> {
        use latchet_tun::ownership::{Claim, Why};
        let places = self.places();
        if places.len() < 2 {
            return Ok(Vec::new());
        }
        let id = named.map(|text| self.find(text)).transpose()?;
        let view = self.inner.networks.current();
        let ids: Vec<NetworkId> = view.networks().collect();
        let wanted = id.or(ids.first().copied());
        let owner = |index: Option<usize>| {
            let id = ids.get(index?)?;
            let place = places.iter().find(|place| place.id == *id)?;
            Some(self.label(place))
        };
        let refused = view.ownership().refused().iter();
        let mut refused = refused.filter(|refused| ids.get(refused.network).copied() == wanted);
        let mut inactive: Vec<InactiveView> = refused
            .by_ref()
            .take(MAX_INACTIVE)
            .map(|refused| {
                let (kind, value) = match &refused.claim {
                    Claim::Suffix(suffix) => ("suffix", suffix.clone()),
                    Claim::Name(name) => ("name", name.clone()),
                    Claim::Route(cidr) => ("route", cidr.to_string()),
                    Claim::Ipv6 => ("ipv6", String::new()),
                };
                InactiveView {
                    kind: kind.to_owned(),
                    value,
                    owner: owner(refused.owner),
                    reason: refused.why.map(|why| match why {
                        Why::Exit => String::from("exit"),
                        Why::Limit => String::from("limit"),
                    }),
                }
            })
            .collect();
        let more = refused.count();
        if more > 0 {
            inactive.push(InactiveView {
                kind: String::from("more"),
                value: more.to_string(),
                owner: None,
                reason: None,
            });
        }
        Ok(inactive)
    }

    async fn exit_node_view(&self) -> ExitNodeView {
        let through = self
            .inner
            .networks
            .current()
            .exit_network()
            .and_then(|id| self.unit_of(id));
        // Off, it says what switching it on would use.
        let next = || {
            self.first_unit()
                .filter(|_| !self.inner.machine.exit.wanted())
        };
        let through = through.or_else(next);
        self.inner.machine.exit_node_view(through.as_ref()).await
    }

    fn networks_view(&self) -> Vec<NetworkStateView> {
        let view = self.inner.networks.current();
        let exit = view
            .exit_network()
            .filter(|_| self.inner.machine.exit.wanted());
        self.places()
            .iter()
            .map(|place| {
                let entry = self
                    .entries()
                    .iter()
                    .find(|entry| entry.place.id == place.id)
                    .map(|entry| (entry.unit.is_some(), entry.error.clone()));
                let (running, error) = entry.unwrap_or_default();
                NetworkStateView {
                    network: NetworkView {
                        id: place.id.to_string(),
                        suffix: self.suffix(place).unwrap_or_default(),
                    },
                    running,
                    exit: exit == Some(place.id),
                    error,
                }
            })
            .collect()
    }

    async fn set(
        &self,
        params: &settings::SetParams,
        named: Option<&str>,
    ) -> Result<Value, ErrorObject> {
        let machine = &self.inner.machine;
        let change = settings::Change::parse(params)?;
        let settings::Change::ExitNode(target) = change else {
            if named.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{} is not set for one network.", change.name()),
                )
                .with_hint("Only exit-node takes a network: the one whose exit node is used."));
            }
            return machine.set_setting(change, self.root_unit().as_ref(), &self.units());
        };
        if !target.is_enabled() {
            // Refused, the exit node stays on, and so does the choice of it.
            let off = machine
                .set_exit_node(
                    target,
                    tun_bridge::exit::ExitMode::Off,
                    latchet_core::state::ExitNodePreference::Off,
                    false,
                    Vec::new(),
                    None,
                )
                .await?;
            for unit in self.units() {
                unit.inner.node.set_pinned_exit(None);
            }
            self.follow_exit();
            if !self.inner.single {
                let _changing = self.inner.changing.lock().await;
                // Another request can have switched it on meanwhile.
                if !machine.exit.wanted() {
                    Joined::forget_exit(&machine.state_dir)?;
                }
            }
            return Ok(off);
        }
        let _changing = self.inner.changing.lock().await;
        if *self.inner.shutdown.borrow() {
            return Err(ErrorObject::from_code(ErrorCode::NotRunning));
        }
        let places = self.places();
        let id = match named {
            Some(text) => Some(self.find(text)?),
            None => places.first().map(|place| place.id),
        };
        let (mode, pref, pinned_key) = match &target {
            settings::ExitNodeArg::Off => unreachable!("handled above"),
            settings::ExitNodeArg::Auto => (
                tun_bridge::exit::ExitMode::Auto,
                latchet_core::state::ExitNodePreference::Auto,
                None,
            ),
            settings::ExitNodeArg::Peer(raw) => {
                let unit = match id {
                    Some(net_id) => match self.unit_of(net_id) {
                        Some(unit) => Some(unit),
                        None => {
                            let label = places
                                .iter()
                                .find(|place| place.id == net_id)
                                .map(|place| self.label(place))
                                .unwrap_or_else(|| net_id.to_string());
                            return Err(ErrorObject::new(
                                ErrorCode::ControlUnavailable,
                                format!("The network {label} is not connected."),
                            )
                            .with_hint("It connects on its own as soon as its server answers. latchet status shows every network."));
                        }
                    },
                    None => self.first_unit(),
                };
                let Some(map) = unit.and_then(|u| u.inner.node.netmap()) else {
                    return Err(ErrorObject::new(
                        ErrorCode::ControlUnavailable,
                        "The node has not received a network map yet, so peer names cannot be resolved.",
                    )
                    .with_hint("Wait until latchet status shows registered, then try again."));
                };
                let (key, _name) = tun_bridge::exit::resolve_exit_router(&map, raw)?;
                (
                    tun_bridge::exit::ExitMode::Pinned(key),
                    latchet_core::state::ExitNodePreference::Pinned(key),
                    Some(key),
                )
            }
        };
        // All that can refuse, before anything of the choice is kept.
        machine.prepare_exit_node()?;
        let through = places
            .iter()
            .find(|place| Some(place.id) == id)
            .filter(|place| !place.root)
            .map(|place| place.id);
        let through_peer = through.and(pinned_key);
        let mut before = None;
        if !self.inner.single {
            let mut list = Joined::load(&machine.state_dir)?;
            if list.exit != through || list.exit_peer != through_peer {
                before = Some(list.clone());
                list.exit = through;
                list.exit_peer = through_peer;
            }
            // Written in the order in which a crash in between leaves one of
            // the two exit nodes on, never none.
            if through.is_some() && before.is_some() {
                list.save(&machine.state_dir)?;
            }
        }
        let exit_before = self.inner.networks.current().exit_network();
        let controls = self.open_controls();
        self.inner.networks.set_exit(id);
        let unit = id.map_or_else(|| self.first_unit(), |id| self.unit_of(id));
        let node = unit.map(|unit| unit.inner.node.clone());
        let on = machine
            .set_exit_node(target, mode, pref, through.is_some(), controls, node)
            .await;
        if on.is_err() {
            self.inner.networks.set_exit(exit_before.or(Some(NO_EXIT)));
        } else {
            for unit in self.units() {
                if id.is_none() || Some(unit.inner.network) == id {
                    unit.inner.node.set_pinned_exit(pinned_key);
                } else {
                    unit.inner.node.set_pinned_exit(None);
                }
            }
        }
        self.follow_exit();
        if let Some(mut list) = before {
            if through.is_none() && on.is_ok() {
                list.exit = None;
                list.exit_peer = None;
                list.save(&machine.state_dir)?;
            } else if through.is_some() && on.is_err() {
                list.save(&machine.state_dir)?;
            }
        }
        if on.is_err() && !self.inner.single && !machine.exit.wanted() {
            Joined::forget_exit(&machine.state_dir)?;
        }
        on
    }

    /// The servers the networks are connected to without a proxy or another
    /// network.
    fn open_controls(&self) -> Vec<SocketAddr> {
        use latchet_core::egress;
        let units = self.units();
        let open = units.iter().filter_map(|unit| {
            let node = &unit.inner.node;
            let location = StateLocation::directory(node.state_dir()?.to_path_buf());
            let saved = latchet_core::state::load(&location).ok()??;
            let at = egress::connected_control(saved.node_id)?;
            let endpoint = saved.control_reached.unwrap_or(saved.control);
            let endpoint = latchet_proto::identity::ControlEndpoint::parse(&endpoint).ok()?;
            let address = SocketAddr::new(at, endpoint.port());
            (!egress::is_proxied(endpoint.host()) && !egress::is_carried(address))
                .then_some(address)
        });
        open.collect()
    }

    fn follow_exit(&self) {
        let exit = &self.inner.machine.exit;
        let outcome = exit.outcome();
        // Once the bridge acted on the switch, its result counts. Without a
        // device no exit node carries anything, however the switch is.
        let used = !self.inner.machine.access.has_no_device();
        let on = used && exit.wanted() && (!outcome.wanted || outcome.installed);
        self.inner.networks.set_exit_use(exit.exit_use(on));
    }

    pub(super) fn print_started(&self, json_output: bool) {
        if let Some(first) = self.first_unit() {
            return print_started(&first, json_output);
        }
        let machine = &self.inner.machine;
        if json_output {
            println!(
                "{}",
                json!({ "event": "started", "networks": self.networks_view() })
            );
            return;
        }
        println!(
            "{} is running on {}; state in {}",
            naming::PRODUCT_NAME,
            machine.socket_address,
            machine.state_dir.display()
        );
        let names: Vec<String> = self
            .places()
            .iter()
            .map(|place| self.label(place))
            .collect();
        println!("Connecting to {}.", names.join(", "));
    }
}

impl Host {
    async fn execute_stream(
        &self,
        method: Method,
        mut params: Value,
    ) -> Result<(Value, BoxedStream), ErrorObject> {
        let named = match params
            .as_object_mut()
            .and_then(|params| params.remove("network"))
        {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(text),
            Some(_) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "The network must be an id or a suffix.",
                ))
            }
        };
        match method {
            Method::Dial => {
                let state = self.choose(method, named.as_deref(), &params)?;
                let params: DialParams = decode(params)?;
                state.dial_stream(params).await
            }
            other => Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!(
                    "The daemon does not support streaming for {}.",
                    other.as_str()
                ),
            )),
        }
    }
}

impl Handler for Host {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        let host = self.clone();
        Box::pin(async move { host.execute(method, params).await })
    }

    fn handle_stream(&self, method: Method, params: Value) -> StreamHandlerFuture {
        let host = self.clone();
        Box::pin(async move { host.execute_stream(method, params).await })
    }
}

/// Whether the server says that this node is not a member any more.
pub(super) fn has_ended(error: &ErrorObject) -> bool {
    matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
}

fn changes_ports(method: Method) -> bool {
    matches!(
        method,
        Method::Expose
            | Method::ExposePorts
            | Method::ExposeAll
            | Method::Unexpose
            | Method::Forward
            | Method::ForwardPorts
            | Method::ForwardVia
            | Method::Unforward
    )
}

/// Logs out of every network of a device whose daemon does not run. True when
/// a server had removed the node already.
pub(crate) async fn log_out_offline(state_dir: &Path) -> Result<bool, ErrorObject> {
    let removed = log_out_of_listed_offline(state_dir).await?;
    log_out_of_cut_short(state_dir).await?;
    Ok(removed)
}

async fn log_out_of_listed_offline(state_dir: &Path) -> Result<bool, ErrorObject> {
    let Some(found) = Found::load(state_dir)? else {
        return match log_out_saved(state_dir).await {
            Err(error) if error.code == ErrorCode::NotFound => Ok(true),
            Err(error) => Err(match saved_suffix(state_dir) {
                Some(suffix) => still_in(error, &suffix),
                None => error,
            }),
            Ok(()) => Ok(false),
        };
    };
    let (mut removed, mut failed) = (false, None);
    for place in &found.places {
        match log_out_saved(&place.path).await {
            Ok(()) => {}
            Err(error) if error.code == ErrorCode::NotFound => removed = true,
            Err(error) => {
                let label = saved_suffix(&place.path).unwrap_or_else(|| place.id.to_string());
                failed = Some(still_in(error, &label));
                continue;
            }
        }
        if !place.root {
            if let Err(error) = unlist(state_dir, place) {
                failed = Some(error);
            }
        }
    }
    match failed {
        Some(error) => Err(error),
        None => {
            clear_device(state_dir)?;
            Ok(removed)
        }
    }
}

fn saved_suffix(dir: &Path) -> Option<String> {
    let saved = latchet_core::state::load(&StateLocation::directory(dir.to_path_buf()));
    saved.ok().flatten().map(|saved| saved.network.suffix)
}

/// Waits for a network that was just joined to be connected for good.
///
/// Its server can lie in a route of another network, which leaves it out only
/// now. That ends the connection once, and the next request with it.
async fn settled(node: &Node) {
    let carried = || {
        let servers = latchet_core::egress::proven_controls(node.node_id());
        let mut servers = servers.into_iter();
        servers.any(|at| latchet_core::egress::is_carried((at, 443).into()))
    };
    let steady = async {
        while carried() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // The node looks at its connection four times a second.
        tokio::time::sleep(Duration::from_millis(300)).await;
        while node.status().state != ConnectionState::Registered {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    if carried() {
        let _ = tokio::time::timeout(Duration::from_secs(3), steady).await;
    }
}

/// Whether a join key is for the server of the network saved in a directory.
///
/// Only the endpoint that proved the key of the network counts. The others are
/// what the server says, and it can name the server of another network.
fn is_server_of(token: &latchet_proto::identity::JoinToken, dir: &Path) -> bool {
    let saved = latchet_core::state::load(&StateLocation::directory(dir.to_path_buf()));
    let reached = saved.ok().flatten().and_then(|saved| {
        let reached = saved.control_reached.as_ref().unwrap_or(&saved.control);
        latchet_proto::identity::ControlEndpoint::parse(reached).ok()
    });
    // What cannot be read may be that network.
    reached.is_none_or(|reached| token.endpoints().contains(&reached))
}

/// Says how to leave a network whose server cannot be told.
fn still_in(error: ErrorObject, network: &str) -> ErrorObject {
    if error.code == ErrorCode::NotFound {
        return error;
    }
    let hint = format!(
        "{} To leave without telling the server, run latchet logout --network {network} --force.",
        error.hint
    );
    error.with_hint(hint)
}

/// Leaves one network while no daemon runs, without telling its server. True
/// when the device is in no other.
pub(crate) fn forget_offline(state_dir: &Path, network: &str) -> Result<bool, ErrorObject> {
    let places = match Found::load(state_dir)? {
        Some(found) => found.places,
        None => {
            let root = StateLocation::directory(state_dir.to_path_buf());
            let saved = latchet_core::state::load(&root)?;
            let only = saved.map(|saved| Place {
                id: saved.network.id,
                path: state_dir.to_path_buf(),
                root: true,
            });
            only.into_iter().collect()
        }
    };
    let id = find_place(&places, network, |place| saved_suffix(&place.path))?;
    let Some(place) = places.iter().find(|place| place.id == id) else {
        return Err(unknown_network(network));
    };
    let last = places.len() == 1;
    if place.root && !last {
        let mut list = Joined::load(state_dir)?;
        // Without an entry the exit node is that of the first network, and the
        // next one in its place was not chosen.
        if list.exit.is_none() {
            save_exit_off(state_dir)?;
            list.exit = Some(NO_EXIT);
            list.exit_peer = None;
            list.save(state_dir)?;
        }
    }
    if !place.root {
        unlist(state_dir, place)?;
    }
    if last {
        for dir in cut_short(state_dir)? {
            joined::remove_dir(&dir)?;
        }
    }
    if place.root || last {
        clear_device(state_dir)?;
    }
    Ok(last)
}

/// Takes a further network off the list, then removes its files. The exit
/// node goes off first when it is used through that network: without the entry
/// the setting would mean the first network.
fn unlist(state_dir: &Path, place: &Place) -> Result<(), ErrorObject> {
    let mut list = Joined::load(state_dir)?;
    list.networks.retain(|further| further.id != place.id);
    if list.exit == Some(place.id) {
        save_exit_off(state_dir)?;
        list.exit = Some(NO_EXIT);
        list.exit_peer = None;
    }
    list.save(state_dir)?;
    if list.networks.is_empty() && !state_dir.join(naming::STATE_FILE).is_file() {
        // It was the last one, and the next can be any.
        let settings = StateLocation::directory(state_dir.to_path_buf());
        latchet_core::state::forget_network_roles(&settings)?;
    }
    joined::remove_dir(&place.path)
}

fn save_exit_off(state_dir: &Path) -> Result<(), ErrorObject> {
    let location = StateLocation::directory(state_dir.to_path_buf());
    let mut saved = latchet_core::state::load_preferences(&location)?;
    if !saved.exit_node && saved.exit_node_peer.is_none() {
        return Ok(());
    }
    saved.exit_node = false;
    saved.exit_node_peer = None;
    latchet_core::state::save_preferences(&location, &saved)
}

/// Removes the identity and the settings of a device that is in no network.
fn clear_device(state_dir: &Path) -> Result<(), ErrorObject> {
    latchet_core::state::clear_registration(&StateLocation::directory(state_dir.to_path_buf()))
}

/// The directories of joins that were cut short, which no list has.
fn cut_short(state_dir: &Path) -> Result<Vec<PathBuf>, ErrorObject> {
    let list = Joined::load(state_dir)?;
    let mut dirs = joined::further_dirs(state_dir);
    dirs.retain(|dir| {
        !list
            .networks
            .iter()
            .any(|further| further.path(state_dir) == *dir)
    });
    Ok(dirs)
}

/// Logs out the nodes of joins that were cut short. Nothing uses them, so a
/// server that cannot be told does not hold up the device.
async fn log_out_of_cut_short(state_dir: &Path) -> Result<(), ErrorObject> {
    for dir in cut_short(state_dir)? {
        undo_join(&dir).await;
    }
    Ok(())
}

/// Logs out a network whose node does not run.
async fn log_out_saved(dir: &Path) -> Result<(), ErrorObject> {
    use latchet_core::control::SavedLogout;
    match latchet_core::control::logout_saved(&StateLocation::directory(dir.to_path_buf())).await? {
        SavedLogout::Nothing | SavedLogout::LoggedOut => Ok(()),
        SavedLogout::Removed => Err(ErrorObject::from_code(ErrorCode::NotFound)),
    }
}

/// Cleans up after a join that failed. One that failed late can have
/// registered the node already.
async fn undo_join(path: &Path) {
    let told = log_out_saved(path).await;
    if let Err(error) = &told {
        if error.code != ErrorCode::NotFound {
            tracing::warn!(error = %error.message, "the server was not told that a join was given up");
        }
    }
    if let Err(error) = joined::remove_dir(path) {
        tracing::warn!(error = %error.message, "the files of a join that failed could not be removed");
    }
}

fn find_place(
    places: &[Place],
    text: &str,
    suffix_of: impl Fn(&Place) -> Option<String>,
) -> Result<NetworkId, ErrorObject> {
    // An id is exact to the letter case, a suffix is not.
    let by_id = NetworkId::parse(text.trim()).ok();
    if let Some(place) = places.iter().find(|place| by_id == Some(place.id)) {
        return Ok(place.id);
    }
    let wanted = text.trim().trim_matches('.').to_ascii_lowercase();
    let mut named = places.iter().filter(|place| {
        suffix_of(place).is_some_and(|suffix| suffix.eq_ignore_ascii_case(&wanted))
    });
    match (named.next(), named.next()) {
        (Some(place), None) => Ok(place.id),
        // One of them may have taken the name of the other just now, so none
        // is guessed.
        (Some(_), Some(_)) => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Several networks of this device have the name {wanted}."),
        )
        .with_hint("Give the network id, which latchet status shows.")),
        (None, _) => Err(unknown_network(text)),
    }
}

fn unknown_network(text: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::NotFound,
        format!("This device is in no network {text}."),
    )
    .with_hint("latchet status shows the id and the suffix of every network.")
}

fn cannot_tell_server(place: &Place) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        format!(
            "The server of the network {} cannot be reached, so it cannot be told that this device leaves.",
            place.id
        ),
    )
    .with_hint("Try again when the network is connected.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server of a join that was cut short may be gone for good.
    #[tokio::test]
    async fn a_join_that_was_cut_short_does_not_keep_a_device_from_leaving() {
        let root = std::env::temp_dir().join(format!("latchet-host-{}", std::process::id()));
        let left = root.join("networks/2");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::write(left.join(naming::STATE_FILE), "{").unwrap();
        assert_eq!(cut_short(&root).unwrap(), std::slice::from_ref(&left));
        assert!(!log_out_offline(&root).await.unwrap());
        assert!(!left.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The way out of a network whose server is gone, with no daemon running.
    #[tokio::test]
    async fn a_network_without_a_server_can_be_left_while_nothing_runs() {
        let root = std::env::temp_dir().join(format!("latchet-forget-{}", std::process::id()));
        let further = Further {
            id: NetworkId::from_bytes([2; 16]),
            dir: String::from("2"),
        };
        let dir = further.path(&root);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(naming::STATE_FILE), "{").unwrap();
        let id = further.id.to_string();
        let mut list = Joined::default();
        list.networks.push(further);
        list.save(&root).unwrap();
        // Its server cannot be told, and the answer says what to do.
        let error = log_out_offline(&root).await.unwrap_err();
        assert!(error.hint.contains(&format!("--network {id} --force")));
        assert!(forget_offline(&root, "other").is_err() && dir.exists());
        // The key of a join that was cut short goes with the last network.
        let cut = root.join("networks/9");
        std::fs::create_dir_all(&cut).unwrap();
        std::fs::write(cut.join(naming::STATE_FILE), "{}").unwrap();
        assert!(forget_offline(&root, &id).unwrap() && !cut.exists());
        assert!(!dir.exists() && !root.join(naming::NETWORKS_FILE).exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// What this machine did for the networks it was in is not for the next one.
    #[test]
    fn the_roles_end_with_the_last_network() {
        let root = std::env::temp_dir().join(format!("latchet-roles-{}", std::process::id()));
        let mut list = Joined::default();
        let mut places = Vec::new();
        for id in [2u8, 3] {
            let further = Further {
                id: NetworkId::from_bytes([id; 16]),
                dir: id.to_string(),
            };
            let path = further.path(&root);
            std::fs::create_dir_all(&path).unwrap();
            places.push(Place {
                id: further.id,
                path,
                root: false,
            });
            list.networks.push(further);
        }
        list.save(&root).unwrap();
        let location = StateLocation::directory(root.clone());
        let mut saved = latchet_core::state::load_preferences(&location).unwrap();
        (saved.gateway, saved.tun) = (true, true);
        latchet_core::state::save_preferences(&location, &saved).unwrap();
        for (place, gateway) in places.iter().zip([true, false]) {
            unlist(&root, place).unwrap();
            let saved = latchet_core::state::load_preferences(&location).unwrap();
            assert_eq!((saved.gateway, saved.tun), (gateway, true));
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A release that knows one network only reads the settings alone, and
    /// would take the exit node of the first network.
    #[test]
    fn the_exit_of_a_further_network_is_not_in_the_settings() {
        let root = std::env::temp_dir().join(format!("latchet-exit-{}", std::process::id()));
        let further = Further {
            id: NetworkId::from_bytes([2; 16]),
            dir: String::from("2"),
        };
        let dir = further.path(&root);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(naming::STATE_FILE), "{}").unwrap();
        let mut list = Joined::default();
        let peer_key = latchet_proto::identity::NodeId::from_bytes([0x55; 32]);
        list.exit = Some(further.id);
        list.exit_peer = Some(peer_key);
        list.networks.push(further);
        list.save(&root).unwrap();
        let found = Found::load(&root).unwrap().unwrap();
        assert!(
            found.exit_on
                && found.exit == Some(NetworkId::from_bytes([2; 16]))
                && found.exit_peer == Some(peer_key)
        );
        let location = StateLocation::directory(root.clone());
        let saved = latchet_core::state::load_preferences(&location).unwrap();
        assert!(!saved.exit_node && saved.exit_node_peer.is_none());

        Joined::forget_exit(&root).unwrap();
        let cleared = Found::load(&root).unwrap().unwrap();
        assert!(!cleared.exit_on && cleared.exit_peer.is_none());

        // Once that network is left, no start option makes another one's exit
        // node take its place.
        let mut list = Joined::load(&root).unwrap();
        let other = Further {
            id: NetworkId::from_bytes([3; 16]),
            dir: String::from("3"),
        };
        std::fs::create_dir_all(other.path(&root)).unwrap();
        std::fs::write(other.path(&root).join(naming::STATE_FILE), "{}").unwrap();
        list.exit = Some(NetworkId::from_bytes([2; 16]));
        list.exit_peer = Some(peer_key);
        list.networks.push(other);
        list.save(&root).unwrap();
        let place = Place {
            id: NetworkId::from_bytes([2; 16]),
            path: dir,
            root: false,
        };
        unlist(&root, &place).unwrap();
        for _ in 0..2 {
            let found = Found::load(&root).unwrap().unwrap();
            assert!(!found.exit_on && found.exit == Some(NO_EXIT) && found.exit_peer.is_none());
        }
        let after_unlist = Joined::load(&root).unwrap();
        assert_eq!(after_unlist.exit, Some(NO_EXIT));
        assert_eq!(after_unlist.exit_peer, None);

        // An earlier release switches on the exit node of the first network
        // and leaves the list alone.
        let map = latchet_tun::dns::block_fixture().2;
        let state = json!({
            "version": 1,
            "node_id": map.self_node.key,
            "name": map.self_node.name,
            "control": "one.example:443",
            "server_key": map.self_node.key,
            "network": map.network,
        });
        std::fs::write(root.join(naming::STATE_FILE), state.to_string()).unwrap();
        let mut saved = latchet_core::state::load_preferences(&location).unwrap();
        saved.exit_node = true;
        latchet_core::state::save_preferences(&location, &saved).unwrap();
        for _ in 0..2 {
            assert_eq!(Found::load(&root).unwrap().unwrap().exit, None);
        }
        // The network of the list can be the first one by now.
        let mut list = Joined::load(&root).unwrap();
        list.exit = Some(map.network.id);
        list.save(&root).unwrap();
        assert_eq!(Found::load(&root).unwrap().unwrap().exit, None);
        let saved = latchet_core::state::load_preferences(&location).unwrap();
        assert!(saved.exit_node);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A server with another key only stands in the way of its own join keys.
    #[test]
    fn a_join_key_belongs_to_a_network_by_its_server() {
        let root = std::env::temp_dir().join(format!("latchet-server-of-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let token = |endpoint: &str| {
            latchet_proto::identity::JoinToken::new(
                latchet_proto::identity::ControlEndpoint::parse(endpoint).unwrap(),
                latchet_proto::identity::NodeId::from_bytes([3; 32]),
                latchet_proto::identity::JoinSecret::parse(&"a".repeat(16)).unwrap(),
            )
        };
        let own = token("control.example:443");
        assert!(is_server_of(&own, &root), "nothing can be read there");
        let state = json!({
            "version": latchet_core::state::STATE_VERSION,
            "node_id": "11".repeat(32),
            "name": "laptop",
            "network": { "id": NetworkId::from_bytes([2; 16]), "suffix": "alpha-fox" },
            "server_key": "22".repeat(32),
            "control": "control.example:443",
        });
        std::fs::write(root.join(naming::STATE_FILE), state.to_string()).unwrap();
        assert!(is_server_of(&own, &root));
        // The server names another one as its backup.
        let mut listed = state.clone();
        listed["control_fallbacks"] = json!(["other.example:443"]);
        std::fs::write(root.join(naming::STATE_FILE), listed.to_string()).unwrap();
        assert!(is_server_of(&own, &root));
        assert!(!is_server_of(&token("other.example:443"), &root));
        for other in ["other.example:443", "control.example:8443"] {
            assert!(!is_server_of(&token(other), &root), "{other}");
        }
        // Joined at an address the server does not list.
        let mut state = state;
        state["control_reached"] = json!("other.example:443");
        std::fs::write(root.join(naming::STATE_FILE), state.to_string()).unwrap();
        assert!(is_server_of(&token("other.example:443"), &root));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An older release may have joined a network of the list once more.
    #[test]
    fn a_network_that_was_joined_again_is_left_as_a_whole() {
        let root = std::env::temp_dir().join(format!("latchet-again-{}", std::process::id()));
        let mut list = Joined::default();
        for number in [2u8, 3] {
            let further = Further {
                id: NetworkId::from_bytes([number; 16]),
                dir: number.to_string(),
            };
            std::fs::create_dir_all(further.path(&root)).unwrap();
            std::fs::write(further.path(&root).join(naming::STATE_FILE), "{}").unwrap();
            list.networks.push(further);
        }
        list.save(&root).unwrap();
        let state = json!({
            "version": latchet_core::state::STATE_VERSION,
            "node_id": "11".repeat(32),
            "name": "laptop",
            "network": { "id": NetworkId::from_bytes([2; 16]), "suffix": "alpha-fox" },
            "server_key": "22".repeat(32),
            "control": "https://control.example",
        });
        std::fs::write(root.join(naming::STATE_FILE), state.to_string()).unwrap();
        let found = Found::load(&root).unwrap().unwrap();
        assert_eq!(found.places.len(), 2);
        assert_eq!(Joined::load(&root).unwrap().networks.len(), 1);
        assert_eq!(cut_short(&root).unwrap(), [root.join("networks/2")]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn find_place_resolves_network_by_id_or_suffix() {
        let first_id = NetworkId::from_bytes([1; 16]);
        let second_id = NetworkId::from_bytes([2; 16]);
        let places = vec![
            Place {
                id: first_id,
                path: PathBuf::from("/tmp/n1"),
                root: true,
            },
            Place {
                id: second_id,
                path: PathBuf::from("/tmp/n2"),
                root: false,
            },
        ];
        let suffix_of = |place: &Place| {
            if place.id == first_id {
                Some(String::from("prod"))
            } else {
                Some(String::from("staging"))
            }
        };
        assert_eq!(
            find_place(&places, "staging", suffix_of).unwrap(),
            second_id
        );
        assert_eq!(
            find_place(&places, &second_id.to_string(), suffix_of).unwrap(),
            second_id
        );
        assert_eq!(
            find_place(&places, "unknown", suffix_of).unwrap_err().code,
            ErrorCode::NotFound
        );
    }
}
