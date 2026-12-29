// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! A control plane that serves two networks, for sharing a node between them.
//!
//! The open-source server has one network. The end to end test and the network
//! lab fixture (`lab/evil-server`) both include this file, so they cannot drift.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_control::netmap::{
    foreign_name, network_label, push_map, push_with_shared, ActiveShare, ForeignNode,
    MapCredentials, MapInputs, NetmapContext, NodeRecord, NodeSource, ReceiverRelays,
    ReceiverState, SharedNode, SharedView,
};
use latchet_control::{Config, ControlServer, Handler, NetmapPush, NetmapRequest};
use latchet_core::tls::{Identity, NodeKey};
use latchet_policy::{compile, CompiledPolicy, NodeInfo};
use latchet_proto::control::{
    MintChildKeyParams, MintChildKeyResult, RegisterParams, RegisterResult, ReportEventsParams,
    SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinSecret, NetworkId, NodeId, NodeName};
use latchet_proto::netmap::{
    Endpoint, Network, Offers, Relay, RelayId, RelayTicket, RelayTicketPayload, Service,
};
use latchet_proto::policy::{AllowList, PolicyDocument};
use latchet_proto::sign::relay_ticket_signing_input;
use ring::signature::Ed25519KeyPair;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const CONTROL_SEED: [u8; 32] = [0x71; 32];
/// The network that owns the shared node, and the one it is shared with.
pub const X: usize = 0;
pub const Y: usize = 1;
pub const SUFFIXES: [&str; 2] = ["acme.latchet.test", "lab.latchet.test"];

pub fn network_id(net: usize) -> NetworkId {
    NetworkId::from_bytes([0x40 + net as u8; 16])
}

fn unix_now() -> u64 {
    latchet_server::state::unix_now()
}

#[derive(Clone)]
pub struct Member {
    pub net: usize,
    pub id: NodeId,
    pub name: NodeName,
    endpoints: Vec<Endpoint>,
    pub home_relay: Option<RelayId>,
    services: Vec<Service>,
    offers: Offers,
}

impl NodeSource for Member {
    fn netmap_node(&self) -> NodeRecord<'_> {
        NodeRecord {
            id: self.id,
            name: &self.name,
            tags: &[],
            expires_at: None,
            endpoints: &self.endpoints,
            home_relay: self.home_relay.as_ref(),
            services: &self.services,
            online: true,
            paused: false,
            offers: &self.offers,
        }
    }
}

enum Row {
    Own(Member),
    Foreign(ForeignNode),
}

impl NodeSource for Row {
    fn netmap_node(&self) -> NodeRecord<'_> {
        match self {
            Row::Own(node) => node.netmap_node(),
            Row::Foreign(node) => node.netmap_node(),
        }
    }
}

pub struct State {
    pub members: Vec<Member>,
    relays: [Vec<Relay>; 2],
    /// The shared node of `X` and the ports `Y` may use.
    pub share: Option<(NodeId, AllowList)>,
    /// Nodes that declared that they understand foreign peers.
    pub accepts: HashSet<NodeId>,
    /// Every call that said a node does not understand them.
    pub withdrawn: Vec<NodeId>,
    pub ticket_secs: u64,
    /// A shorter lifetime for the ticket of the shared node alone, so that its
    /// expiry is not confused with the receiver's ticket running out.
    pub shared_ticket_secs: Option<u64>,
    /// The nodes of `Y` the policy lets reach the shared node; empty means all.
    pub allowed: Vec<String>,
    /// False hides node addresses, so every session starts on a relay.
    pub addresses: bool,
    /// Ignores what nodes report, so that a reconnect changes no version.
    pub frozen: bool,
}

pub struct Control {
    pub state: Mutex<State>,
    pub versions: [watch::Sender<u64>; 2],
    leads: Mutex<HashMap<NodeId, watch::Sender<u64>>>,
    ticket_key: Ed25519KeyPair,
}

/// One network's node table and policy, as a snapshot would hold them.
struct Side {
    network: Network,
    relays: Vec<Relay>,
    rows: Vec<Row>,
    index: HashMap<NodeId, usize>,
    compiled: CompiledPolicy,
    version: u64,
}

impl Side {
    fn context(&self) -> NetmapContext<'_, Row> {
        NetmapContext::new(
            &self.rows,
            &self.index,
            MapInputs {
                relays: &self.relays,
                network: &self.network,
                compiled: &self.compiled,
                version: self.version,
                now: unix_now(),
                lock: None,
                names: &[],
            },
        )
    }
}

impl Control {
    pub fn new(relays: [Vec<Relay>; 2]) -> Self {
        Self {
            state: Mutex::new(State {
                members: Vec::new(),
                relays,
                share: None,
                accepts: HashSet::new(),
                withdrawn: Vec::new(),
                ticket_secs: 3600,
                shared_ticket_secs: None,
                allowed: Vec::new(),
                addresses: true,
                frozen: false,
            }),
            versions: [watch::channel(1).0, watch::channel(1).0],
            leads: Mutex::new(HashMap::new()),
            ticket_key: Ed25519KeyPair::from_seed_unchecked(&CONTROL_SEED).unwrap(),
        }
    }

    pub fn lead(&self, node: NodeId) -> watch::Sender<u64> {
        self.leads
            .lock()
            .unwrap()
            .entry(node)
            .or_insert_with(|| watch::channel(0).0)
            .clone()
    }

    pub fn bump(&self, net: usize) {
        self.versions[net].send_modify(|version| *version += 1);
    }

    /// Changes the share and tells both sides: every node of `Y`, and in `X`
    /// only the shared node.
    pub fn share(&self, node: NodeId, ports: &[&str]) {
        self.state.lock().unwrap().share =
            (!ports.is_empty()).then(|| (node, serde_json::from_value(json!(ports)).unwrap()));
        self.bump(Y);
        self.lead(node).send_modify(|lead| *lead += 1);
    }

    fn change(&self, key: NodeKey, change: impl FnOnce(&mut Member)) {
        let mut state = self.state.lock().unwrap();
        if state.frozen {
            return;
        }
        let shared = state.share.as_ref().map(|(node, _)| *node);
        let member = state
            .members
            .iter_mut()
            .find(|member| *member.id.as_bytes() == key)
            .unwrap();
        change(member);
        let (net, id) = (member.net, member.id);
        drop(state);
        self.bump(net);
        // A change on one side of a share reaches the other.
        match shared {
            Some(node) if net == Y => self.lead(node).send_modify(|lead| *lead += 1),
            Some(node) if node == id => self.bump(Y),
            _ => {}
        }
    }

    /// `stored` is what the share keeps for the receiving network.
    fn side(&self, state: &State, net: usize, stored: &ReceiverState) -> Side {
        let mut rows: Vec<Row> = Vec::new();
        let mut infos = Vec::new();
        for member in state.members.iter().filter(|member| member.net == net) {
            let mut member = member.clone();
            if !state.addresses {
                member.endpoints.clear();
            }
            infos.push(NodeInfo::new(member.id, member.name.clone(), Vec::new()));
            rows.push(Row::Own(member));
        }
        let mut rules =
            vec![json!({"src": ["*"], "dst": ["*"], "ports": ["tcp:1-65535", "udp:1-65535"]})];
        if net == Y {
            if let Some((node, scope)) = active_share(state) {
                let label = network_label(SUFFIXES[X]);
                let name = foreign_name(&node.name, label, |_| false);
                // Only names that registered: a rule cannot name a node
                // that does not exist yet.
                let sources: Vec<String> = if state.allowed.is_empty() {
                    vec!["*".to_owned()]
                } else {
                    state
                        .members
                        .iter()
                        .filter(|member| member.net == Y)
                        .filter(|member| state.allowed.iter().any(|a| a == member.name.as_str()))
                        .map(|member| format!("node:{}", member.name.as_str()))
                        .collect()
                };
                if !sources.is_empty() {
                    rules.push(json!({
                        "src": sources, "dst": [format!("shared:{name}")],
                        "ports": ["tcp:1-65535", "udp:1-65535"]
                    }));
                }
                infos.push(NodeInfo::foreign(node.id, name.clone(), scope.clone()));
                let mut record = node.clone();
                if !state.addresses {
                    record.endpoints.clear();
                }
                if stored.active {
                    rows.push(Row::Foreign(ForeignNode::new(
                        record.netmap_node(),
                        name,
                        scope,
                        stored.home_relay.clone(),
                    )));
                }
            }
        }
        let policy: PolicyDocument = serde_json::from_value(
            json!({"rules": rules, "tests": [], "endpoints": [], "routes": []}),
        )
        .unwrap();
        Side {
            network: Network {
                id: network_id(net),
                suffix: SUFFIXES[net].to_owned(),
            },
            relays: state.relays[net].clone(),
            index: rows
                .iter()
                .enumerate()
                .map(|(position, row)| (row.netmap_node().id, position))
                .collect(),
            rows,
            compiled: compile(&policy, &infos, unix_now()).unwrap(),
            version: *self.versions[net].borrow(),
        }
    }

    fn map(
        &self,
        net: usize,
        node: NodeId,
        request: &NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let state = self.state.lock().unwrap();
        let lead = *self.lead(node).borrow();
        // The hosted service stores the state with the share; here it is
        // computed again each time.
        let view = self.view(&state);
        let stored = view.receivers.first().cloned().unwrap_or_default();
        let side = self.side(&state, net, &stored);
        let version = side.version + lead;
        if !request.first_map && !request.force_full && version <= request.last_version {
            return Ok(None);
        }
        let shared = request.shared_peers
            && active_share(&state).is_some_and(|(member, _)| member.id == node);
        let lifetime = state
            .shared_ticket_secs
            .filter(|_| shared)
            .unwrap_or(state.ticket_secs);
        let mut ticket = RelayTicketPayload::new(node, side.network.id, unix_now() + lifetime);
        if shared && stored.active {
            ticket = ticket.shared_into(vec![network_id(Y)]);
        }
        let ticket = ticket.encode().unwrap();
        let signature = self.ticket_key.sign(&relay_ticket_signing_input(&ticket));
        let credentials = MapCredentials {
            relay_ticket: RelayTicket::from_raw(&ticket, signature.as_ref().try_into().unwrap()),
            server_key_next: None,
            route_standby: request.route_standby,
        };
        let mut own = side.context().build(node, credentials)?;
        if shared {
            return Ok(Some(push_with_shared(own, &view, version)?.push));
        }
        own.version = version;
        push_map(&own).map(Some)
    }

    /// What the share adds to the map of the shared node.
    fn view(&self, state: &State) -> SharedView {
        let Some((node, _)) = active_share(state) else {
            return SharedView::default();
        };
        let own = self.side(state, X, &ReceiverState::default());
        let other = self.side(state, Y, &ReceiverState::default());
        SharedView::new(
            &SharedNode {
                network: &own.network.id,
                relays: &own.relays,
                home_relay: node.home_relay.as_ref(),
                own_peers: own.rows.len() - 1,
            },
            |name| own.rows.iter().any(|row| row.netmap_node().name == name),
            vec![ActiveShare {
                label: network_label(SUFFIXES[Y]),
                relays: receiver(&other.relays),
                sources: other.context().shared_sources(node.id, |id| {
                    let position = state.members.iter().position(|member| member.id == id);
                    position.unwrap() as u64
                }),
            }],
        )
    }
}

fn receiver(relays: &[Relay]) -> ReceiverRelays<'_> {
    ReceiverRelays {
        relays,
        dedicated: &|_| false,
        supports: &|_| true,
    }
}

/// The shared node and its scope, once the node can be shared.
fn active_share(state: &State) -> Option<(&Member, &AllowList)> {
    let (node, scope) = state.share.as_ref()?;
    let member = state.members.iter().find(|member| member.id == *node)?;
    state.accepts.contains(node).then_some((member, scope))
}

impl Handler for Control {
    async fn is_current_node(&self, key: NodeKey) -> bool {
        let state = self.state.lock().unwrap();
        state
            .members
            .iter()
            .any(|member| *member.id.as_bytes() == key)
    }

    async fn register(
        &self,
        key: NodeKey,
        params: RegisterParams,
        _peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        let id = NodeId::from_bytes(key);
        let mut state = self.state.lock().unwrap();
        let known = state.members.iter().find(|member| member.id == id).cloned();
        let member = match known {
            // A reconnect changes nothing here, versions included.
            Some(member) => member,
            None => {
                let secret = params
                    .join_secret
                    .ok_or_else(|| ErrorObject::from_code(ErrorCode::JoinSecretRequired))?;
                let net = (0..2)
                    .find(|net| secret == join_secret(*net))
                    .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
                let member = Member {
                    net,
                    id,
                    name: params.name.unwrap(),
                    endpoints: Vec::new(),
                    home_relay: None,
                    services: Vec::new(),
                    offers: Offers::default(),
                };
                state.members.push(member.clone());
                drop(state);
                self.bump(net);
                member
            }
        };
        Ok(RegisterResult {
            name: member.name,
            tags: Vec::new(),
            network: Network {
                id: network_id(member.net),
                suffix: SUFFIXES[member.net].to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        })
    }

    async fn set_endpoints(
        &self,
        key: NodeKey,
        params: SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        self.change(key, |member| {
            member.endpoints = params.candidates;
            member.home_relay = params.home_relay;
        });
        Ok(())
    }

    async fn set_services(
        &self,
        key: NodeKey,
        params: SetServicesParams,
    ) -> Result<(), ErrorObject> {
        self.change(key, |member| member.services = params.services);
        Ok(())
    }

    async fn report_events(
        &self,
        _key: NodeKey,
        _params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn logout(&self, _key: NodeKey) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn mint_child_key(
        &self,
        _key: NodeKey,
        _params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        Err(ErrorObject::from_code(ErrorCode::DelegationDenied))
    }

    async fn set_shared_peers(&self, key: NodeKey, accepts: bool) -> Result<(), ErrorObject> {
        let id = NodeId::from_bytes(key);
        let mut state = self.state.lock().unwrap();
        if accepts {
            state.accepts.insert(id);
        } else {
            state.accepts.remove(&id);
            state.withdrawn.push(id);
        }
        Ok(())
    }

    fn subscribe_node(&self, _network: &NetworkId, key: NodeKey) -> Option<watch::Receiver<u64>> {
        Some(self.lead(NodeId::from_bytes(key)).subscribe())
    }

    fn subscribe(&self, network: &NetworkId) -> watch::Receiver<u64> {
        self.versions[usize::from(*network == network_id(Y))].subscribe()
    }

    async fn netmap_for(
        &self,
        network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        self.map(
            usize::from(*network == network_id(Y)),
            NodeId::from_bytes(key),
            &request,
        )
    }

    async fn disconnected(&self, _key: NodeKey, _counted: bool) {}
}

pub fn join_secret(net: usize) -> JoinSecret {
    // Unpadded base64url of 32 bytes; the first character tells them apart.
    JoinSecret::parse(&format!("{}{}", ["X", "Y"][net], "A".repeat(42))).unwrap()
}

pub fn control_identity() -> Arc<Identity> {
    Arc::new(Identity::from_seed(&CONTROL_SEED).unwrap())
}

/// Serves the control listener on a runtime of its own. Shutting that runtime
/// down is an outage: a server that only stops accepting keeps the sessions it
/// has. The state stays in `control`, so serving again is a restart.
pub async fn serve(
    control: Arc<Control>,
    address: SocketAddr,
) -> (tokio::runtime::Runtime, SocketAddr) {
    let listener = loop {
        match TcpListener::bind(address).await {
            Ok(listener) => break listener,
            // The runtime before this one is still closing its socket.
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    let address = listener.local_addr().unwrap();
    let server = Arc::new(ControlServer::new(
        control_identity,
        control,
        Config::default(),
    ));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let listener = listener.into_std().unwrap();
    runtime.spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        let (_running, shutdown) = watch::channel(false);
        let _ = server.serve(listener, shutdown).await;
    });
    (runtime, address)
}
