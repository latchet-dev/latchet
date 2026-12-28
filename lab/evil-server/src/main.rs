// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//! Fixture control plane for network lock and relay audience tests.
//!
//! This process speaks the real TLS control protocol, presents a key the test
//! joins with, and then serves crafted network maps. A locked node must reject
//! or ignore each of them; the lab scenario checks its log and its behaviour.
//!
//! Subcommands:
//!   token  --network-key FILE --seed FILE --endpoint HOST:PORT [--tags a,b]
//!          prints a locked join key that pins this process as the server
//!   serve  --listen ADDR --seed FILE --network-key FILE --attack NAME
//!   public-key --seed FILE
//!   token  --seed FILE --endpoint HOST:PORT
//!   serve  --listen ADDR --seed FILE --relay-map FILE [--audience POOL,POOL]
//!   serve  --listen ADDR --seed FILE --attack newer-protocol
//!          answers every register as a control plane one protocol version
//!          ahead of this build would, with the error the product builds
//!   serve  --listen ADDR --seed FILE --attack no-alpn
//!          completes TLS without selecting the control ALPN
//!   serve  --listen ADDR --seed FILE --relay-map FILE --attack storm
//!          pushes without end; STORM_AT names its relays and peers, see `storm.rs`
//!   register-probe --input TOKEN_FILE --protocol N --release VERSION [--alpn no]
//!          sends one register to the control plane the token names, as a
//!          node of that protocol and release would (with a member this build
//!          does not know), and prints the answer as one JSON line
//!
//! `share-serve`, `share-ctl` and `share-key` run a control plane with two
//! networks for node sharing; see `sharing.rs`.
//!
//! The seed file is the raw 32 byte ed25519 seed of the control-plane key; the
//! same file makes the token and the server key agree.

mod evil_peer_relay;
mod sharing;
mod storm;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use latchet_core::tls::{self, PeerFilter};
use latchet_proto::control::{
    encode_frame, FrameDecoder, Method, PushEvent, RegisterParams, RegisterResult, Request,
    Response, SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, LockMaterial, NetworkId, NodeId, NodeName, Tag,
};
use latchet_proto::lock::{MemberDeclaration, SignedPolicy, GRANT_ID_LEN, SIGNATURE_LEN};
use latchet_proto::netmap::{
    Endpoint, MultihopOffer, Netmap, Network, Peer, PeerLock, Relay, RelayId, RelayTicket,
    RelayTicketPayload, SelfNode, ServerKeyNext, Service,
};
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routing_table::RoutingTable;
use latchet_proto::sign::routing_table_signing_input;
use latchet_server::keys::ServerKey;
use latchet_server::lock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// The network id the fake network claims.
const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
/// The suffix the fake network claims.
const NETWORK_SUFFIX: &str = "latchet.internal";
/// The release the `newer-protocol` control plane claims to run.
const NEWER_RELEASE: &str = "99.0.0";

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let Some(command) = args.get(1) else {
        return Err(usage());
    };
    // The sharing commands take their own arguments.
    match command.as_str() {
        "share-key" => {
            println!("{}", sharing::server_key());
            return Ok(());
        }
        "share-serve" | "share-ctl" => {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            return match command.as_str() {
                "share-serve" => runtime.block_on(sharing::run(&args[2..])),
                _ => runtime.block_on(sharing::command(&args[2..])),
            };
        }
        _ => {}
    }
    let options = Options::parse(&args[2..])?;
    match command.as_str() {
        "token" => token(&options),
        "public-key" => {
            let key = ServerKey::from_seed(&read_seed(&options.seed)?)
                .map_err(|error| error.to_string())?;
            println!("{}", key.node_id().to_hex());
            Ok(())
        }
        "serve" => {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(serve(options))
        }
        "sign-routing-table" => sign_routing_table(&options),
        "register-probe" => {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(register_probe(&options))
        }
        "evil-peer-relay" => {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
            runtime.block_on(evil_peer_relay::run(
                &options.input,
                options.name.as_deref(),
                &options.attack,
                &options.endpoint,
            ))
        }
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: latchet-evil-server token|serve|public-key|sign-routing-table|register-probe|evil-peer-relay|share-serve|share-ctl|share-key ..."
        .to_owned()
}

struct Options {
    network_key: PathBuf,
    seed: PathBuf,
    endpoint: String,
    listen: String,
    attack: String,
    tags: Vec<String>,
    name: Option<String>,
    relay_map: Option<PathBuf>,
    audience: Option<Vec<String>>,
    multihop_fixture: Option<PathBuf>,
    input: PathBuf,
    output: PathBuf,
    protocol: u64,
    release: String,
    alpn: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self {
            network_key: PathBuf::new(),
            seed: PathBuf::new(),
            endpoint: String::new(),
            listen: String::new(),
            attack: "none".to_owned(),
            tags: vec!["app".to_owned()],
            name: None,
            relay_map: None,
            audience: None,
            multihop_fixture: None,
            input: PathBuf::new(),
            output: PathBuf::new(),
            protocol: u64::from(latchet_proto::naming::PROTOCOL_VERSION),
            release: latchet_proto::naming::PRODUCT_VERSION.to_owned(),
            alpn: true,
        };
        let mut index = 0;
        while index < args.len() {
            let key = args[index].as_str();
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("{key} needs a value"))?;
            match key {
                "--network-key" => options.network_key = PathBuf::from(value),
                "--seed" => options.seed = PathBuf::from(value),
                "--endpoint" => options.endpoint = value.clone(),
                "--listen" => options.listen = value.clone(),
                "--attack" => options.attack = value.clone(),
                "--tags" => {
                    options.tags = value
                        .split(',')
                        .map(str::trim)
                        .filter(|tag| !tag.is_empty())
                        .map(str::to_owned)
                        .collect()
                }
                "--name" => options.name = Some(value.clone()),
                "--relay-map" => options.relay_map = Some(PathBuf::from(value)),
                "--audience" => {
                    options.audience = Some(value.split(',').map(str::to_owned).collect());
                }
                "--multihop-fixture" => options.multihop_fixture = Some(PathBuf::from(value)),
                "--input" => options.input = PathBuf::from(value),
                "--output" => options.output = PathBuf::from(value),
                "--protocol" => {
                    options.protocol = value
                        .parse()
                        .map_err(|_| format!("{value} is not a protocol number"))?;
                }
                "--release" => options.release = value.clone(),
                "--alpn" => options.alpn = value != "no",
                other => return Err(format!("unknown option {other}")),
            }
            index += 2;
        }
        Ok(options)
    }
}

fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|error| format!("seed file: {error}"))?;
    bytes
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the seed file must hold at least 32 bytes".to_owned())
}

/// Prints a join key that pins this process as the control plane.
fn token(options: &Options) -> Result<(), String> {
    let seed = read_seed(&options.seed)?;
    let server_key = ServerKey::from_seed(&seed).map_err(|error| error.to_string())?;
    let endpoint = ControlEndpoint::parse(&options.endpoint).map_err(|error| error.to_string())?;
    let mut secret_bytes = [0u8; 32];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut secret_bytes)
        .map_err(|_| "random".to_owned())?;
    let secret = JoinSecret::parse(&latchet_proto::b64::encode(&secret_bytes))
        .map_err(|error| error.to_string())?;
    if options.network_key.as_os_str().is_empty() {
        println!(
            "{}",
            JoinToken::new(endpoint, server_key.node_id(), secret).encode()
        );
        return Ok(());
    }
    let mut tags = Vec::new();
    for text in &options.tags {
        tags.push(Tag::parse(text).map_err(|error| error.to_string())?);
    }
    let fixed_name = options
        .name
        .as_deref()
        .map(|text| NodeName::parse(text).map_err(|error| error.to_string()))
        .transpose()?;
    let new_grant = lock::new_grant(&options.network_key, tags, false, None, 1, 1, fixed_name)
        .map_err(|error| error.message.clone())?;
    let network_key = lock::load_network_key_public(&options.network_key)
        .map_err(|error| error.message.clone())?;
    let token = JoinToken::new_locked(
        endpoint,
        server_key.node_id(),
        secret,
        LockMaterial {
            network_key,
            grant: new_grant.grant,
            grant_signature: new_grant.grant_signature,
            admission_key: new_grant.admission_key,
        },
    );
    println!("{}", token.encode());
    Ok(())
}

/// Issues pool-scoped or legacy tickets for the same relay set.
struct RelayPoolFixture {
    relays: Vec<Relay>,
    audience: Option<Vec<String>>,
}

impl RelayPoolFixture {
    fn map(&self, node: NodeId, server_key: &ServerKey, now: u64) -> Result<Netmap, String> {
        let net = NetworkId::parse(NETWORK_ID).map_err(|error| error.to_string())?;
        let mut ticket = RelayTicketPayload::new(node, net, now + 600);
        ticket.aud.clone_from(&self.audience);
        let payload = serde_json::to_vec(&ticket).map_err(|error| error.to_string())?;
        let sig = server_key.sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
        Ok(Netmap {
            version: 1,
            network: Network {
                id: net,
                suffix: NETWORK_SUFFIX.to_owned(),
            },
            self_node: SelfNode {
                key: node,
                name: NodeName::parse("node").map_err(|error| error.to_string())?,
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&net, &node),
            },
            peers: Vec::new(),
            relays: self.relays.clone(),
            relay_ticket: RelayTicket::from_raw(&payload, &sig),
            endpoints: Vec::new(),
            server_time: now,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        })
    }
}

/// Accepts the node's control connection and serves crafted maps.
async fn serve(options: Options) -> Result<(), String> {
    let seed = read_seed(&options.seed)?;
    let server_key = Arc::new(ServerKey::from_seed(&seed).map_err(|error| error.to_string())?);
    let address: SocketAddr = options
        .listen
        .parse()
        .map_err(|_| format!("{} is not an address:port", options.listen))?;
    let mut tls = tls::server_config_control(&server_key.identity(), Arc::new(AcceptAny))
        .map_err(|error| error.to_string())?;
    if options.attack == "no-alpn" {
        tls.alpn_protocols.clear();
    }
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let relay_fixture = if let Some(path) = options.relay_map {
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        let relays = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        Some(Arc::new(RelayPoolFixture {
            relays,
            audience: options.audience,
        }))
    } else {
        None
    };
    if options.attack == "storm" {
        tokio::spawn(storm::Storm::stall(storm::address()?));
    }
    let listener = TcpListener::bind(address)
        .await
        .map_err(|error| format!("bind {address}: {error}"))?;
    let multihop_hub = if let Some(path) = options.multihop_fixture.clone() {
        let hub = Arc::new(MultihopHub::load(&path)?);
        let poller = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                ticker.tick().await;
                let _ = poller.reload_if_changed(&path);
            }
        });
        Some(hub)
    } else {
        None
    };
    eprintln!(
        "evil-server: {} attack={} server_key={}",
        address,
        options.attack,
        server_key.node_id().short()
    );
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let acceptor = acceptor.clone();
        let server_key = Arc::clone(&server_key);
        let network_key = options.network_key.clone();
        let attack = options.attack.clone();
        let relay_fixture = relay_fixture.clone();
        let multihop_hub = multihop_hub.clone();
        tokio::spawn(async move {
            if let Ok(stream) = acceptor.accept(stream).await {
                if let Some(hub) = multihop_hub {
                    if let Err(error) = connection_multihop(stream, server_key, hub).await {
                        eprintln!("evil-server multihop error: {error}");
                    }
                } else {
                    let _ =
                        connection(stream, server_key, network_key, attack, relay_fixture).await;
                }
            }
        });
    }
}

#[derive(Clone)]
struct MultihopFixture {
    relays: Vec<Relay>,
    offers: Vec<MultihopOffer>,
    mh: bool,
    cp: Option<u8>,
}

impl MultihopFixture {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|error| format!("fixture json: {error}"))?;
        let relays_val = value
            .get("relays")
            .ok_or_else(|| "fixture missing relays".to_owned())?
            .clone();
        let mut relays: Vec<Relay> =
            serde_json::from_value(relays_val).map_err(|error| format!("relays: {error}"))?;
        relays.sort_by(|a, b| a.id.cmp(&b.id));
        let offers_val = value
            .get("offers")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        let mut offers: Vec<MultihopOffer> =
            serde_json::from_value(offers_val).map_err(|error| format!("offers: {error}"))?;
        offers.sort_by_key(|offer| (offer.entry, offer.exit));
        let mh = value.get("mh").and_then(|v| v.as_bool()).unwrap_or(false);
        let cp = value
            .get("cp")
            .and_then(|v| v.as_u64())
            .map(|n| u8::try_from(n).map_err(|_| "cp out of range".to_owned()))
            .transpose()?;
        Ok(Self {
            relays,
            offers,
            mh,
            cp,
        })
    }
}

struct RegisteredNode {
    conn_gen: u64,
    name: NodeName,
    serial: u8,
    endpoints: Vec<Endpoint>,
    home_relay: Option<RelayId>,
    services: Vec<Service>,
}

struct MultihopHub {
    raw: Mutex<Vec<u8>>,
    fixture: RwLock<MultihopFixture>,
    nodes: Mutex<BTreeMap<NodeId, RegisteredNode>>,
    next_ip: AtomicU64,
    conn_seq: AtomicU64,
    version: AtomicU64,
    notify: watch::Sender<u64>,
}

impl MultihopHub {
    fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|error| format!("read fixture: {error}"))?;
        let fixture = MultihopFixture::parse(&bytes)?;
        let (notify, _) = watch::channel(1);
        Ok(Self {
            raw: Mutex::new(bytes),
            fixture: RwLock::new(fixture),
            nodes: Mutex::new(BTreeMap::new()),
            next_ip: AtomicU64::new(10),
            conn_seq: AtomicU64::new(1),
            version: AtomicU64::new(1),
            notify,
        })
    }

    fn reload_if_changed(&self, path: &Path) -> Result<(), String> {
        let Ok(bytes) = std::fs::read(path) else {
            return Ok(());
        };
        {
            let prev = self.raw.lock().expect("fixture raw");
            if *prev == bytes {
                return Ok(());
            }
        }
        let next = match MultihopFixture::parse(&bytes) {
            Ok(parsed) => parsed,
            Err(error) => {
                eprintln!("evil-server fixture parse error: {error}");
                return Ok(());
            }
        };
        eprintln!(
            "evil-server reloaded fixture mh={} offers={}",
            next.mh,
            next.offers.len()
        );
        *self.raw.lock().expect("fixture raw") = bytes;
        *self.fixture.write().expect("fixture") = next;
        self.bump();
        Ok(())
    }

    fn next_conn_gen(&self) -> u64 {
        self.conn_seq.fetch_add(1, Ordering::Relaxed)
    }

    fn bump(&self) {
        let v = self.version.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.notify.send(v);
    }

    fn current_version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn subscribe(&self) -> watch::Receiver<u64> {
        self.notify.subscribe()
    }

    fn register(
        &self,
        node: NodeId,
        conn_gen: u64,
        params: RegisterParams,
    ) -> Result<RegisterResult, String> {
        let network_id = NetworkId::parse(NETWORK_ID).map_err(|error| error.to_string())?;
        let mut nodes = self.nodes.lock().expect("nodes");
        let serial = if let Some(existing) = nodes.get(&node) {
            existing.serial
        } else {
            (self.next_ip.fetch_add(1, Ordering::Relaxed) % 240 + 10) as u8
        };
        let requested_name = params
            .name
            .unwrap_or_else(|| NodeName::parse(&format!("node-{serial}")).expect("name"));
        let name = if nodes
            .iter()
            .any(|(other_id, other)| *other_id != node && other.name == requested_name)
        {
            NodeName::parse(&format!("{}-{}", requested_name.as_str(), serial))
                .map_err(|error| error.to_string())?
        } else {
            requested_name
        };
        let entry = RegisteredNode {
            conn_gen,
            name: name.clone(),
            serial,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
        };
        nodes.insert(node, entry);
        drop(nodes);
        self.bump();
        Ok(RegisterResult {
            name,
            tags: vec![Tag::parse("app").map_err(|error| error.to_string())?],
            network: Network {
                id: network_id,
                suffix: NETWORK_SUFFIX.to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        })
    }

    fn set_endpoints(&self, node: NodeId, mut params: SetEndpointsParams) -> Result<(), String> {
        params.validate().map_err(|error| error.message)?;
        params
            .candidates
            .sort_by_key(|endpoint| (endpoint.kind.rank(), endpoint.addr));
        params
            .candidates
            .dedup_by_key(|endpoint| (endpoint.kind.rank(), endpoint.addr));
        let mut nodes = self.nodes.lock().expect("nodes");
        if let Some(entry) = nodes.get_mut(&node) {
            entry.endpoints = params.candidates;
            entry.home_relay = params.home_relay;
        }
        drop(nodes);
        self.bump();
        Ok(())
    }

    fn set_services(&self, node: NodeId, mut params: SetServicesParams) -> Result<(), String> {
        params.validate().map_err(|error| error.message)?;
        params
            .services
            .sort_by_key(|service| (service.proto, service.port));
        params
            .services
            .dedup_by_key(|service| (service.proto, service.port));
        let mut nodes = self.nodes.lock().expect("nodes");
        if let Some(entry) = nodes.get_mut(&node) {
            entry.services = params.services;
        }
        drop(nodes);
        self.bump();
        Ok(())
    }

    fn disconnect(&self, node: NodeId, conn_gen: u64) {
        let mut nodes = self.nodes.lock().expect("nodes");
        let remove = nodes
            .get(&node)
            .is_some_and(|entry| entry.conn_gen == conn_gen);
        if remove {
            nodes.remove(&node);
            drop(nodes);
            self.bump();
        }
    }

    fn build_map(&self, node: NodeId, server_key: &ServerKey, now: u64) -> Result<Netmap, String> {
        let net = NetworkId::parse(NETWORK_ID).map_err(|error| error.to_string())?;
        let fixture = self.fixture.read().expect("fixture").clone();
        let allow = AllowList::canonicalise(vec![PortSpec::Any]);
        let nodes = self.nodes.lock().expect("nodes");
        let self_rec = nodes
            .get(&node)
            .ok_or_else(|| "node is not registered".to_owned())?;
        let mut ticket = RelayTicketPayload::new(node, net, now + 3600);
        if fixture.mh {
            ticket.mh = Some(true);
            ticket.cp = fixture.cp;
        }
        let payload = serde_json::to_vec(&ticket).map_err(|error| error.to_string())?;
        let sig = server_key.sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
        let mut peers: Vec<Peer> = nodes
            .iter()
            .filter(|(id, _)| **id != node)
            .map(|(id, rec)| Peer {
                key: *id,
                name: rec.name.clone(),
                ip6: latchet_proto::names::node_ip6(&net, id),
                tags: vec![Tag::parse("app").expect("tag")],
                online: true,
                paused: false,
                endpoints: rec.endpoints.clone(),
                home_relay: rec.home_relay.clone(),
                services: rec.services.clone(),
                allow_in: allow.clone(),
                allow_out: allow.clone(),
                lock: None,
                offers: Default::default(),
                shared: false,
            })
            .collect();
        peers.sort_by(|left, right| {
            left.name
                .as_str()
                .as_bytes()
                .cmp(right.name.as_str().as_bytes())
        });
        let multihop_offers = if fixture.mh && !fixture.offers.is_empty() {
            Some(fixture.offers)
        } else {
            None
        };
        let map = Netmap {
            version: self.current_version(),
            network: Network {
                id: net,
                suffix: NETWORK_SUFFIX.to_owned(),
            },
            self_node: SelfNode {
                key: node,
                name: self_rec.name.clone(),
                tags: vec![Tag::parse("app").expect("tag")],
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&net, &node),
            },
            peers,
            relays: fixture.relays,
            relay_ticket: RelayTicket::from_raw(&payload, &sig),
            endpoints: Vec::new(),
            server_time: now,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers,
        };
        map.validate().map_err(|error| error.to_string())?;
        Ok(map)
    }
}

async fn connection_multihop(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    server_key: Arc<ServerKey>,
    hub: Arc<MultihopHub>,
) -> Result<(), String> {
    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|list| list.first())
        .ok_or_else(|| "the node presented no certificate".to_owned())?;
    let node = NodeId::from_bytes(
        tls::peer_key_from_certificate(certificate.as_ref()).map_err(|error| error.to_string())?,
    );
    let conn_gen = hub.next_conn_gen();
    let result =
        connection_multihop_inner(stream, node, conn_gen, server_key, Arc::clone(&hub)).await;
    hub.disconnect(node, conn_gen);
    result
}

async fn connection_multihop_inner(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    node: NodeId,
    conn_gen: u64,
    server_key: Arc<ServerKey>,
    hub: Arc<MultihopHub>,
) -> Result<(), String> {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);
    let mut watch_rx = hub.subscribe();
    let mut watching = false;
    let mut last_pushed_version = 0u64;
    loop {
        if watching {
            let current_version = hub.current_version();
            if current_version > last_pushed_version {
                let now = latchet_server::state::unix_now();
                let map = hub.build_map(node, &server_key, now)?;
                let payload = PushEvent::Netmap(Box::new(map))
                    .encode()
                    .map_err(|error| error.to_string())?;
                let frame = encode_frame(&payload).map_err(|error| error.to_string())?;
                write_half
                    .write_all(&frame)
                    .await
                    .map_err(|error| error.to_string())?;
                write_half
                    .flush()
                    .await
                    .map_err(|error| error.to_string())?;
                last_pushed_version = current_version;
            }
        }
        tokio::select! {
            frame_res = reader.next_frame() => {
                let Some(payload) = frame_res? else {
                    break;
                };
                let Ok(request) = Request::decode(&payload) else {
                    continue;
                };
                let id = request.id;
                match request.method {
                    Method::Register => {
                        let params: RegisterParams =
                            request.decode_params().map_err(|error| error.message)?;
                        let result = hub.register(node, conn_gen, params)?;
                        let response = Response::ok_with(id, &result)
                            .map_err(|error| error.to_string())?;
                        write_response(&mut write_half, response).await?;
                    }
                    Method::WatchNetmap => {
                        write_response(&mut write_half, Response::ok(id)).await?;
                        watching = true;
                        let _ = watch_rx.borrow_and_update();
                    }
                    Method::SetEndpoints => {
                        let params: SetEndpointsParams =
                            request.decode_params().map_err(|error| error.message)?;
                        hub.set_endpoints(node, params)?;
                        write_response(&mut write_half, Response::ok(id)).await?;
                    }
                    Method::SetServices => {
                        let params: SetServicesParams =
                            request.decode_params().map_err(|error| error.message)?;
                        hub.set_services(node, params)?;
                        write_response(&mut write_half, Response::ok(id)).await?;
                    }
                    Method::NetmapResync => {
                        write_response(&mut write_half, Response::ok(id)).await?;
                        last_pushed_version = 0;
                    }
                    Method::Logout => {
                        write_response(&mut write_half, Response::ok(id)).await?;
                        break;
                    }
                    _ => {
                        write_response(&mut write_half, Response::ok(id)).await?;
                    }
                }
            }
            changed = watch_rx.changed(), if watching => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Validates and signs a relay routing table file with the regional server key.
fn sign_routing_table(options: &Options) -> Result<(), String> {
    let seed = read_seed(&options.seed)?;
    let server_key = ServerKey::from_seed(&seed).map_err(|error| error.to_string())?;
    let raw = std::fs::read(&options.input).map_err(|error| format!("input: {error}"))?;
    let mut table = RoutingTable::decode_payload(&raw).map_err(|error| error.to_string())?;
    table.canonicalize();
    let payload = table.encode_payload().map_err(|error| error.to_string())?;
    let sig = server_key.sign(&routing_table_signing_input(&payload));
    let mut signed = Vec::with_capacity(payload.len() + SIGNATURE_LEN);
    signed.extend_from_slice(&payload);
    signed.extend_from_slice(&sig);
    std::fs::write(&options.output, &signed).map_err(|error| format!("output: {error}"))?;
    Ok(())
}

/// Sends one `register` as a node of the given protocol and release, and
/// prints what the control plane answered.
async fn register_probe(options: &Options) -> Result<(), String> {
    let text =
        std::fs::read_to_string(&options.input).map_err(|error| format!("token: {error}"))?;
    let token = JoinToken::parse(text.trim()).map_err(|error| error.to_string())?;
    let endpoint = token.endpoint();
    let identity = latchet_core::tls::Identity::generate().map_err(|error| error.to_string())?;
    let mut config = tls::client_config_control(&identity, *token.server_key().as_bytes())
        .map_err(|error| error.to_string())?;
    if !options.alpn {
        config.alpn_protocols.clear();
    }
    let stream = tokio::net::TcpStream::connect((endpoint.host(), endpoint.port()))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(tls::SERVER_NAME)
        .map_err(|error| error.to_string())?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| format!("handshake: {error}"))?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);
    let params = serde_json::json!({
        "join_secret": token.secret().as_str(),
        "hostname": "probe",
        "os": "linux",
        "arch": "x86_64",
        "version": options.release,
        "protocol": options.protocol,
        "a_member_this_build_does_not_know": true,
    });
    let request = serde_json::json!({"id": 1, "method": "register", "params": params});
    let frame = encode_frame(&serde_json::to_vec(&request).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    write_half
        .write_all(&frame)
        .await
        .map_err(|error| format!("write: {error}"))?;
    let deadline = std::time::Duration::from_secs(15);
    let first = tokio::time::timeout(deadline, reader.next_frame())
        .await
        .map_err(|_| "no answer within 15 seconds".to_owned())?;
    let answer = match first {
        Ok(Some(bytes)) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|error| format!("answer: {error}"))?,
        Ok(None) | Err(_) => serde_json::Value::Null,
    };
    // After an answer the connection must end without another frame.
    let closed_after = if answer.is_null() {
        true
    } else {
        matches!(
            tokio::time::timeout(deadline, reader.next_frame()).await,
            Ok(Ok(None)) | Ok(Err(_))
        )
    };
    println!(
        "{}",
        serde_json::json!({"answer": answer, "closed_after": closed_after})
    );
    Ok(())
}

/// One node's control connection.
async fn connection(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    server_key: Arc<ServerKey>,
    network_key: PathBuf,
    attack: String,
    relay_fixture: Option<Arc<RelayPoolFixture>>,
) -> Result<(), String> {
    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|list| list.first())
        .ok_or_else(|| "the node presented no certificate".to_owned())?;
    let node = NodeId::from_bytes(
        tls::peer_key_from_certificate(certificate.as_ref()).map_err(|error| error.to_string())?,
    );
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);
    while let Some(payload) = reader.next_frame().await? {
        let Ok(request) = Request::decode(&payload) else {
            continue;
        };
        let id = request.id;
        match request.method {
            Method::Register if attack == "newer-protocol" => {
                // A control plane one protocol version ahead answers with the
                // error the product builds for an older node, then closes.
                let node_protocol = request
                    .params
                    .get("protocol")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|value| u16::try_from(value).ok());
                let node_version = request
                    .params
                    .get("version")
                    .and_then(serde_json::Value::as_str);
                // A staging-style control plane names its own download and
                // documentation sites.
                let sites = latchet_proto::control::Sites::new(
                    std::env::var("LATCHET_DOWNLOAD_URL").ok().as_deref(),
                    std::env::var("LATCHET_DOCS_URL").ok().as_deref(),
                )?;
                let error = latchet_proto::control::protocol_mismatch_with(
                    node_protocol,
                    node_version,
                    latchet_proto::naming::PROTOCOL_VERSION + 1,
                    NEWER_RELEASE,
                    &sites,
                );
                write_response(&mut write_half, Response::err(id, error)).await?;
                return Ok(());
            }
            Method::Register => {
                let result = RegisterResult {
                    name: NodeName::parse("node").map_err(|error| error.to_string())?,
                    tags: Vec::new(),
                    network: Network {
                        id: NetworkId::parse(NETWORK_ID).map_err(|e| e.to_string())?,
                        suffix: NETWORK_SUFFIX.to_owned(),
                    },
                    expires_at: None,
                    notice: None,
                    control_endpoints: None,
                    network_name: None,
                    latest_version: None,
                };
                let response = Response::ok_with(id, &result).map_err(|error| error.to_string())?;
                write_response(&mut write_half, response).await?;
            }
            Method::WatchNetmap => {
                write_response(&mut write_half, Response::ok(id)).await?;
                let now = latchet_server::state::unix_now();
                let maps = if let Some(fixture) = &relay_fixture {
                    vec![fixture.map(node, &server_key, now)?]
                } else if attack == "forged-ip6" && network_key.as_os_str().is_empty() {
                    vec![forged_ip6_map(node, &server_key, now)?]
                } else {
                    build_maps(&attack, node, &server_key, &network_key, now)
                        .map_err(|error| error.message.clone())?
                };
                if attack == "storm" {
                    let base = maps.into_iter().next().ok_or("no map")?;
                    return serve_storm(reader, write_half, base).await;
                }
                for map in maps {
                    let payload = PushEvent::Netmap(Box::new(map))
                        .encode()
                        .map_err(|error| error.to_string())?;
                    let frame = encode_frame(&payload).map_err(|error| error.to_string())?;
                    write_half
                        .write_all(&frame)
                        .await
                        .map_err(|error| error.to_string())?;
                    write_half.flush().await.map_err(|e| e.to_string())?;
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
            }
            _ => {
                write_response(&mut write_half, Response::ok(id)).await?;
            }
        }
    }
    Ok(())
}

/// Pushes without end and answers what the node asks meanwhile.
async fn serve_storm<R: tokio::io::AsyncRead + Unpin>(
    mut reader: FrameReader<R>,
    mut write_half: tokio::io::WriteHalf<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
    base: Netmap,
) -> Result<(), String> {
    let mut storm = storm::Storm::new(base, storm::address()?);
    loop {
        tokio::select! {
            biased;
            frame = reader.next_frame() => {
                let Some(frame) = frame? else { return Ok(()) };
                if let Ok(request) = Request::decode(&frame) {
                    write_response(&mut write_half, Response::ok(request.id)).await?;
                }
            }
            () = std::future::ready(()) => {
                let payload = storm.next()?.encode().map_err(|error| error.to_string())?;
                let frame = encode_frame(&payload).map_err(|error| error.to_string())?;
                write_half
                    .write_all(&frame)
                    .await
                    .map_err(|error| error.to_string())?;
            }
        }
    }
}

async fn write_response(
    write_half: &mut tokio::io::WriteHalf<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
    response: Response,
) -> Result<(), String> {
    let payload = response.encode().map_err(|error| error.to_string())?;
    let frame = encode_frame(&payload).map_err(|error| error.to_string())?;
    write_half
        .write_all(&frame)
        .await
        .map_err(|error| error.to_string())?;
    write_half.flush().await.map_err(|e| e.to_string())
}

/// Frames read from the node.
struct FrameReader<R> {
    reader: R,
    decoder: FrameDecoder,
}

impl<R: tokio::io::AsyncRead + Unpin> FrameReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            decoder: FrameDecoder::new(),
        }
    }

    async fn next_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(frame) = self.decoder.next_frame().map_err(|e| e.to_string())? {
                return Ok(Some(frame));
            }
            let mut buffer = [0u8; 8192];
            let read = self
                .reader
                .read(&mut buffer)
                .await
                .map_err(|error| error.to_string())?;
            if read == 0 {
                return Ok(None);
            }
            self.decoder
                .push(&buffer[..read])
                .map_err(|error| error.to_string())?;
        }
    }
}

/// A client-certificate filter that accepts every node.
#[derive(Debug)]
struct AcceptAny;

impl PeerFilter for AcceptAny {
    fn allows(&self, _key: &latchet_core::tls::NodeKey) -> bool {
        true
    }
}

/// A rotation announcement signed by a key the node does not pin.
///
/// The server key in the map is the one the node trusts; this announcement is
/// signed by a different ed25519 key, so a node that verifies it must ignore the
/// member instead of recording a next key.
fn forged_next_key(attack: &str, now: u64) -> Result<Option<ServerKeyNext>, String> {
    if attack != "forged-next-key" {
        return Ok(None);
    }
    use ring::signature::Ed25519KeyPair;
    let seed = [0x5au8; 32];
    let forged = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|error| error.to_string())?;
    let next = NodeId::from_bytes([0x77u8; 32]);
    let at = now.saturating_add(3600);
    let input = ServerKeyNext::signing_input(next, at);
    let signature = forged.sign(&input);
    Ok(Some(ServerKeyNext {
        key: next,
        at,
        sig: signature
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    }))
}

fn peer_with_proof(
    network_key: &Path,
    name: &str,
    tags: &[&str],
    grant_tags: &[&str],
    id_byte: u8,
) -> Result<Peer, ErrorObject> {
    peer_with_fixed_proof(network_key, name, tags, grant_tags, id_byte, None)
}

/// The same peer, with a grant that fixes a name of the caller's choosing.
///
/// The fixed name need not match the declaration's name: that mismatch is the
/// attack the node has to catch.
fn peer_with_fixed_proof(
    network_key: &Path,
    name: &str,
    tags: &[&str],
    grant_tags: &[&str],
    id_byte: u8,
    fixed: Option<&str>,
) -> Result<Peer, ErrorObject> {
    let mut parsed = Vec::new();
    for tag in grant_tags {
        parsed.push(Tag::parse(tag).map_err(|_| internal("tag"))?);
    }
    let fixed_name = fixed
        .map(|text| NodeName::parse(text).map_err(|_| internal("name")))
        .transpose()?;
    let new_grant = lock::new_grant(network_key, parsed, false, None, 1, 1, fixed_name)?;
    let peer_key = NodeId::from_bytes([id_byte; 32]);
    let declaration = MemberDeclaration {
        node_key: peer_key,
        grant_id: new_grant.grant.id,
        name: NodeName::parse(name).map_err(|_| internal("name"))?,
        issued_at: 1_760_000_000,
        member_until: None,
    };
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(&new_grant.admission_key)
        .map_err(|_| internal("admission key"))?;
    let signature = pair.sign(&declaration.sign_bytes());
    let mut signature_bytes = [0u8; SIGNATURE_LEN];
    signature_bytes.copy_from_slice(signature.as_ref());
    let proof = PeerLock::new(
        &new_grant.grant.encode_signed(&new_grant.grant_signature),
        &declaration.encode_signed(&signature_bytes),
    );
    let mut tags: Vec<Tag> = tags
        .iter()
        .map(|tag| Tag::parse(tag).map_err(|_| internal("tag")))
        .collect::<Result<_, _>>()?;
    tags.sort();
    Ok(Peer {
        key: peer_key,
        name: NodeName::parse(name).map_err(|_| internal("name"))?,
        ip6: latchet_proto::names::node_ip6(
            &NetworkId::parse(NETWORK_ID).map_err(|_| internal("network"))?,
            &peer_key,
        ),
        tags,
        online: true,
        paused: false,
        endpoints: Vec::<Endpoint>::new(),
        home_relay: None,
        services: Vec::new(),
        allow_in: latchet_proto::policy::AllowList::empty(),
        allow_out: latchet_proto::policy::AllowList::empty(),
        lock: Some(proof),
        offers: Default::default(),
        shared: false,
    })
}

/// The policy document served for one attack.
///
/// The name-rewriting attacks need a selector that matches the name the map
/// claims for the renamed peer, because the question is whether the node
/// resolves that selector from the map's name or from the signed one.
fn policy_document(attack: &str) -> Vec<u8> {
    match attack {
        "name-rewrite-policy" => {
            br#"{"rules":[{"src":["tag:app"],"dst":["node:target"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}"#.to_vec()
        }
        "name-rewrite-route" => {
            br#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"r","via":"node:connector","targets":["10.0.0.0/8"],"ports":["tcp:8080"],"src":["tag:app"]}]}"#.to_vec()
        }
        "name-rewrite-ingress" => {
            let wan = std::env::var("LAB_NET_WAN").unwrap_or_else(|_| "172.30.0".to_string());
            format!(
                r#"{{"rules":[],"tests":[],"endpoints":[{{"name":"web","gateway":"node:node","listen":"tcp:8443","target":"node:web","port":"tcp:8000","allow_cidrs":["{wan}.0/24"]}}],"routes":[]}}"#
            )
            .into_bytes()
        }
        "own-name-steal" => {
            // The rule names this node by name; only the peer that stole that
            // name is on the other side of it.
            br#"{"rules":[{"src":["node:node"],"dst":["tag:svc"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}"#.to_vec()
        }
        "duplicate-name" => {
            // The name two members signed is the selector's destination.
            br#"{"rules":[{"src":["tag:app"],"dst":["node:db"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}"#.to_vec()
        }
        _ => {
            br#"{"rules":[{"src":["tag:app"],"dst":["tag:svc"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}"#.to_vec()
        }
    }
}

fn signed_policy(
    network_key: &Path,
    version: u64,
    revoked: Vec<NodeId>,
    document: &[u8],
) -> Result<String, ErrorObject> {
    let policy = SignedPolicy {
        version,
        policy_bytes: document.to_vec(),
        revoked_grants: Vec::<[u8; GRANT_ID_LEN]>::new(),
        revoked_nodes: revoked,
        not_after: None,
        revoked_before: 0,
    };
    let signature = lock::sign_policy(network_key, &policy)?;
    lock::encode_signed_policy(&policy, &signature)
}

fn build_maps(
    attack: &str,
    node: NodeId,
    server_key: &ServerKey,
    network_key: &Path,
    now: u64,
) -> Result<Vec<Netmap>, ErrorObject> {
    let network_id = NetworkId::parse(NETWORK_ID).map_err(|_| internal("network id"))?;
    let mut maps = Vec::new();
    let mut version = 2u64;
    let document = policy_document(attack);
    // The first map is the baseline every attack starts from.
    let policy = match attack {
        "bad-policy" => {
            // Signed by a key that is not the network key: generate a throwaway
            // key and sign with it through a temporary file.
            let _wrong = lock::generate_network_key(
                network_id,
                &std::env::temp_dir().join("evil-wrong-net.key"),
            )?;
            let path = std::env::temp_dir().join("evil-wrong-net.key");
            signed_policy(&path, 5, Vec::new(), &document)?
        }
        "old-policy" => signed_policy(network_key, 5, Vec::new(), &document)?,
        "hidden-revocations" => {
            // A policy with a revocation that is then replayed with the list
            // cleared: the bytes no longer match the signature.
            let revoked = vec![NodeId::from_bytes([0x77; 32])];
            let signature = lock::sign_policy(
                network_key,
                &SignedPolicy {
                    version: 5,
                    policy_bytes: document.clone(),
                    revoked_grants: Vec::new(),
                    revoked_nodes: revoked,
                    not_after: None,
                    revoked_before: 0,
                },
            )?;
            let mut bytes = latchet_proto::lock::SignedPolicy {
                version: 5,
                policy_bytes: document.clone(),
                revoked_grants: Vec::new(),
                revoked_nodes: Vec::new(),
                not_after: None,
                revoked_before: 0,
            }
            .encode_signed(&signature)
            .map_err(|_| internal("encode"))?;
            // The object now claims no revocations under the old signature.
            let _ = &mut bytes;
            latchet_proto::b64::encode(&bytes)
        }
        _ => signed_policy(network_key, 5, Vec::new(), &document)?,
    };
    let mut peers: Vec<Peer> = Vec::new();
    match attack {
        "none" | "changed-tags" => {
            let peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            peers.push(if attack == "changed-tags" {
                let mut peer = peer;
                peer.tags = vec![Tag::parse("admin").map_err(|_| internal("tag"))?];
                peer
            } else {
                peer
            });
        }
        "no-proof" => {
            let mut peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            peer.lock = None;
            peers.push(peer);
        }
        "bad-signature" => {
            let mut peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            if let Some(proof) = &peer.lock {
                let mut grant = proof.grant_bytes().map_err(|_| internal("grant"))?;
                let last = grant.len() - 1;
                grant[last] ^= 0xff;
                peer.lock = Some(PeerLock::new(
                    &grant,
                    &proof.member_bytes().map_err(|_| internal("member"))?,
                ));
            }
            peers.push(peer);
        }
        "name-redirect" => {
            // A legitimate peer the policy allows and a legitimate peer it does
            // not; the map points the allowed name at the disallowed one.
            let allowed = peer_with_proof(network_key, "aa", &["svc"], &["svc"], 0x22)?;
            let disallowed = peer_with_proof(network_key, "db", &["other"], &["other"], 0x23)?;
            peers.push(allowed);
            peers.push(disallowed);
        }
        "proof-transplant" => {
            // The genuine proof of a legitimate member, published on a key the
            // attacker holds: the declaration still names the member's key.
            let mut peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            peer.key = NodeId::from_bytes([0x66; 32]);
            // The map must stay well formed, or the node rejects it before the
            // proof check this attack is about: the address follows the new key.
            peer.ip6 = latchet_proto::names::node_ip6(&network_id, &peer.key);
            peers.push(peer);
        }
        "name-rewrite-policy" => {
            // The declaration signs "db"; the map claims the name "target",
            // which is the node: selector the served policy matches.
            let mut peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            peer.name = NodeName::parse("target").map_err(|_| internal("name"))?;
            peers.push(peer);
        }
        "name-rewrite-route" => {
            // The declaration signs "connector", the name the route's via uses.
            let mut peer = peer_with_proof(network_key, "connector", &["svc"], &["svc"], 0x22)?;
            peer.name = NodeName::parse("evilvia").map_err(|_| internal("name"))?;
            peers.push(peer);
        }
        "name-rewrite-ingress" => {
            // The declaration signs "web", the ingress target the policy names.
            let mut peer = peer_with_proof(network_key, "web", &["svc"], &["svc"], 0x22)?;
            peer.name = NodeName::parse("evilweb").map_err(|_| internal("name"))?;
            peers.push(peer);
        }
        "fixed-name-other" => {
            // A second fixed-name grant, for another name, whose holder signed
            // "db": a join key holder working with the server to take a name
            // the policy uses. The chain must fail on the fixed-name check.
            let peer =
                peer_with_fixed_proof(network_key, "db", &["svc"], &["svc"], 0x22, Some("admin"))?;
            peers.push(peer);
        }
        "own-name-steal" => {
            // A peer whose declaration signed this node's own name. The map is
            // valid (peer names are unique among themselves), so only the
            // duplicate-name rule can stop a selector that names the node from
            // reaching the impostor.
            let peer = peer_with_proof(network_key, "node", &["svc"], &["svc"], 0x22)?;
            peers.push(peer);
        }
        "duplicate-name" => {
            // Two members of an unfixed grant that both signed "db", both
            // served in one map under the name they signed. The map itself is
            // then not a valid map, so the node rejects it whole and keeps the
            // last verified one: a name two members signed resolves to nothing.
            let real = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            let shadow = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x33)?;
            peers.push(real);
            peers.push(shadow);
        }
        _ => {
            let peer = peer_with_proof(network_key, "db", &["svc"], &["svc"], 0x22)?;
            peers.push(peer);
        }
    }
    peers.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
    let map = |version: u64, policy: Option<String>| -> Result<Netmap, ErrorObject> {
        Ok(Netmap {
            version,
            network: Network {
                id: network_id,
                suffix: NETWORK_SUFFIX.to_owned(),
            },
            self_node: SelfNode {
                key: node,
                // Every lock lock scenario starts its nodes as "node"; the
                // self-rename attack is the one case that claims another name.
                name: NodeName::parse(if attack == "self-rename" {
                    "other"
                } else {
                    "node"
                })
                .map_err(|_| internal("name"))?,
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&network_id, &node),
            },
            peers: peers.clone(),
            relays: Vec::new(),
            relay_ticket: server_key
                .relay_ticket(
                    node,
                    network_id,
                    now,
                    latchet_server::keys::TICKET_LIFETIME_SECS,
                )
                .map_err(|_| internal("ticket"))?,
            endpoints: Vec::new(),
            server_time: now,
            // A rotation announcement the pinned server key did not sign: the
            // node must ignore the member, still apply the map and never record
            // a next key from it.
            server_key_next: forged_next_key(attack, now).map_err(|message| internal(&message))?,
            lock_policy: policy,
            names: None,
            multihop_offers: None,
        })
    };
    let first = map(version, Some(policy))?;
    maps.push(first);
    if attack == "old-policy" {
        version += 1;
        let replay = signed_policy(network_key, 4, Vec::new(), &document)?;
        maps.push(map(version, Some(replay))?);
    }
    if attack == "unsigned-policy" {
        // The first map carried a policy; this one arrives without one.
        maps.clear();
        version += 1;
        let mut unsigned = map(version, None)?;
        unsigned.lock_policy = None;
        maps.push(unsigned);
    }
    Ok(maps)
}

fn internal(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, format!("evil server: {message}"))
}

/// Builds a map with forged IPv6 overlay addresses that do not match the
/// SHA-256 derivation for either self or peer.
fn forged_ip6_map(node: NodeId, server_key: &ServerKey, now: u64) -> Result<Netmap, String> {
    let network_id = NetworkId::parse(NETWORK_ID).map_err(|error| error.to_string())?;
    let peer_key = NodeId::from_bytes([0x22; 32]);
    let real_self = latchet_proto::names::node_ip6(&network_id, &node);
    let mut forged_self_octets = real_self.octets();
    forged_self_octets[15] ^= 0xff;
    let forged_self = std::net::Ipv6Addr::from(forged_self_octets);
    let real_peer = latchet_proto::names::node_ip6(&network_id, &peer_key);
    let mut forged_peer_octets = real_peer.octets();
    forged_peer_octets[15] ^= 0xff;
    let forged_peer = std::net::Ipv6Addr::from(forged_peer_octets);
    Ok(Netmap {
        version: 2,
        network: Network {
            id: network_id,
            suffix: NETWORK_SUFFIX.to_owned(),
        },
        self_node: SelfNode {
            key: node,
            name: NodeName::parse("node").map_err(|error| error.to_string())?,
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: forged_self,
        },
        peers: vec![Peer {
            key: peer_key,
            name: NodeName::parse("db").map_err(|error| error.to_string())?,
            ip6: forged_peer,
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::<Endpoint>::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: latchet_proto::policy::AllowList::empty(),
            allow_out: latchet_proto::policy::AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared: false,
        }],
        relays: Vec::new(),
        relay_ticket: server_key
            .relay_ticket(
                node,
                network_id,
                now,
                latchet_server::keys::TICKET_LIFETIME_SECS,
            )
            .map_err(|error| error.to_string())?,
        endpoints: Vec::new(),
        server_time: now,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    })
}
