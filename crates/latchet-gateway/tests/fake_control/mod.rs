//! A control channel that speaks just enough for the gateway's nodes to start,
//! so that what happens to a running child node can be tested without a
//! control plane.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use latchet_core::state::{self, NodeState, StateLocation};
use latchet_core::tls::{peer_key_from_certificate, Identity, NodeKey, PeerFilter};
use latchet_proto::control::{
    encode_frame, FrameDecoder, Method, PushEvent, RegisterResult, Request, Response,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{ControlEndpoint, NetworkId, NodeId, NodeName};
use latchet_proto::netmap::{Netmap, Network, RelayTicket, RelayTicketPayload, SelfNode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const SEED: [u8; 32] = [7; 32];

#[derive(Debug)]
struct Anyone;

impl PeerFilter for Anyone {
    fn allows(&self, _: &NodeKey) -> bool {
        true
    }
}

#[derive(Default)]
struct Behaviour {
    /// Seed of the key the server presents.
    seed: [u8; 32],
    refuse: Option<ErrorCode>,
    /// Registrations get no answer.
    hold: bool,
    /// Connections accepted so far.
    attempts: usize,
    /// The name each node key is registered under.
    names: HashMap<NodeId, String>,
    /// How many renames the network map has seen.
    renames: u64,
    /// Connections that are registered now, by node key.
    live: HashMap<NodeId, usize>,
}

pub struct FakeControl {
    address: SocketAddr,
    behaviour: Arc<Mutex<Behaviour>>,
    drop_all: watch::Sender<u64>,
}

fn network() -> Network {
    Network {
        id: NetworkId::parse(NETWORK_ID).unwrap(),
        suffix: "latchet.internal".to_owned(),
    }
}

fn server_keys(seed: &[u8; 32]) -> (Ed25519KeyPair, NodeId) {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    let id = NodeId::from_slice(pair.public_key().as_ref()).unwrap();
    (pair, id)
}

fn registration(name: &str) -> RegisterResult {
    RegisterResult {
        name: NodeName::parse(name).unwrap(),
        tags: Vec::new(),
        network: network(),
        expires_at: None,
        notice: None,
        control_endpoints: None,
        network_name: None,
        latest_version: None,
    }
}

fn map(node: NodeId, name: &str) -> Netmap {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let id = network().id;
    let payload = serde_json::to_vec(&RelayTicketPayload::new(node, id, now + 3600)).unwrap();
    let signature = server_keys(&SEED)
        .0
        .sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
    let signature: [u8; 64] = signature.as_ref().try_into().unwrap();
    Netmap {
        version: 1,
        network: network(),
        self_node: SelfNode {
            key: node,
            name: NodeName::parse(name).unwrap(),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&id, &node),
        },
        peers: Vec::new(),
        relays: Vec::new(),
        relay_ticket: RelayTicket::from_raw(&payload, &signature),
        endpoints: Vec::new(),
        server_time: now,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

async fn send(writer: &mut (impl AsyncWrite + Unpin), payload: Vec<u8>) -> std::io::Result<()> {
    writer.write_all(&encode_frame(&payload).unwrap()).await?;
    writer.flush().await
}

async fn serve(stream: TcpStream, behaviour: Arc<Mutex<Behaviour>>) -> std::io::Result<()> {
    let identity = Identity::from_seed(&behaviour.lock().unwrap().seed).unwrap();
    let config = latchet_core::tls::server_config_control(&identity, Arc::new(Anyone)).unwrap();
    let mut tls = TlsAcceptor::from(Arc::new(config)).accept(stream).await?;
    let certificate = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    let node = NodeId::from_bytes(peer_key_from_certificate(&certificate).unwrap());
    let mut decoder = FrameDecoder::new();
    let mut registered = None;
    let result = async {
        loop {
            while let Some(payload) = decoder.next_frame().unwrap() {
                let request = Request::decode(&payload).unwrap();
                let (name, refuse) = {
                    let behaviour = behaviour.lock().unwrap();
                    let name = behaviour.names.get(&node).cloned();
                    (
                        name.unwrap_or_else(|| "gateway".to_owned()),
                        behaviour.refuse,
                    )
                };
                match request.method {
                    Method::Register => {
                        if behaviour.lock().unwrap().hold {
                            continue;
                        }
                        if let Some(code) = refuse {
                            let error = ErrorObject::from_code(code);
                            let response = Response::err(request.id, error);
                            return send(&mut tls, response.encode().unwrap()).await;
                        }
                        *behaviour.lock().unwrap().live.entry(node).or_default() += 1;
                        registered = Some(node);
                        let response = Response::ok_with(request.id, &registration(&name)).unwrap();
                        send(&mut tls, response.encode().unwrap()).await?;
                    }
                    method => {
                        let response = Response::ok(request.id);
                        send(&mut tls, response.encode().unwrap()).await?;
                        if method == Method::WatchNetmap {
                            let mut netmap = map(node, &name);
                            netmap.version += behaviour.lock().unwrap().renames;
                            let push = PushEvent::Netmap(Box::new(netmap));
                            send(&mut tls, push.encode().unwrap()).await?;
                        }
                        if method == Method::Logout {
                            return Ok(());
                        }
                    }
                }
            }
            let mut buffer = [0u8; 4096];
            let read = tls.read(&mut buffer).await?;
            if read == 0 {
                return Ok(());
            }
            decoder.push(&buffer[..read]).unwrap();
        }
    }
    .await;
    if let Some(node) = registered {
        if let Some(count) = behaviour.lock().unwrap().live.get_mut(&node) {
            *count -= 1;
        }
    }
    result
}

impl FakeControl {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let behaviour = Arc::new(Mutex::new(Behaviour {
            seed: SEED,
            ..Behaviour::default()
        }));
        let drop_all = watch::Sender::new(0);
        let (shared, dropped) = (behaviour.clone(), drop_all.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let behaviour = shared.clone();
                behaviour.lock().unwrap().attempts += 1;
                let mut dropped = dropped.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = serve(stream, behaviour.clone()) => {}
                        _ = dropped.changed() => {
                            behaviour.lock().unwrap().live.clear();
                        }
                    }
                });
            }
        });
        Self {
            address,
            behaviour,
            drop_all,
        }
    }

    /// Writes what a node that has joined leaves in `directory`; the server
    /// registers it under `name`.
    pub fn member(&self, directory: &Path, name: &str) -> NodeId {
        let location = StateLocation::directory(directory);
        latchet_core::sys::create_private_dir(directory).unwrap();
        let identity = state::load_or_create_identity(&location).unwrap();
        let node = NodeId::from_bytes(identity.node_key());
        let endpoint =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", self.address.port())).unwrap();
        let saved = NodeState::from_registration(
            node,
            server_keys(&SEED).1,
            &registration(name),
            &[endpoint],
        );
        state::save(&location, &saved).unwrap();
        let mut behaviour = self.behaviour.lock().unwrap();
        behaviour.names.insert(node, name.to_owned());
        node
    }

    /// Renames a member; it learns that with its next network map.
    pub fn rename(&self, node: NodeId, name: &str) {
        let mut behaviour = self.behaviour.lock().unwrap();
        behaviour.names.insert(node, name.to_owned());
        behaviour.renames += 1;
    }

    pub fn live(&self, node: NodeId) -> usize {
        let behaviour = self.behaviour.lock().unwrap();
        behaviour.live.get(&node).copied().unwrap_or(0)
    }

    /// Answers every registration from now on with `refuse`, or accepts it.
    pub fn refuse(&self, refuse: Option<ErrorCode>) {
        self.behaviour.lock().unwrap().refuse = refuse;
    }

    /// Leaves every registration from now on unanswered.
    pub fn hold(&self) {
        self.behaviour.lock().unwrap().hold = true;
    }

    pub fn attempts(&self) -> usize {
        self.behaviour.lock().unwrap().attempts
    }

    /// Presents another server key from now on, or its own again.
    pub fn change_key(&self, changed: bool) {
        self.behaviour.lock().unwrap().seed = if changed { [8; 32] } else { SEED };
    }

    pub fn drop_connections(&self) {
        self.drop_all.send_modify(|generation| *generation += 1);
    }
}
