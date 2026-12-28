// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//! `--attack storm`: a control plane that never stops pushing.
//!
//! Every map has other relays, peers, routes and custom names than the one
//! before. Between the maps come map errors with a long text, peer relay lists
//! and hole punches. `lab/scenarios/hostile-server.sh` checks that a device in
//! this network and in an ordinary one keeps the ordinary one working and does
//! not grow without end.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use latchet_proto::control::{PeerRelayPunchEvent, PeerRelayPunchKind, PeerRelaysEvent, PushEvent};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{Endpoint, EndpointKind, Netmap, Peer, Relay, RelayId};
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{RouteOut, RouteTarget};

const RELAYS: usize = 16;
const PEERS: usize = 64;
const ROUTES: usize = 32;

/// Pushes made from one map, each different from all before.
pub struct Storm {
    base: Netmap,
    /// Where the relays and peers of the maps are said to be.
    at: SocketAddr,
    step: u64,
}

impl Storm {
    pub fn new(base: Netmap, at: SocketAddr) -> Self {
        Self { base, at, step: 0 }
    }

    /// Accepts connections as a relay would and says nothing on them.
    pub async fn stall(at: SocketAddr) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, at.port())).await?;
        let mut kept = Vec::new();
        loop {
            kept.push(listener.accept().await?.0);
        }
    }

    pub fn next(&mut self) -> Result<PushEvent, String> {
        self.step += 1;
        match self.step % 8 {
            1 => self.map().map(|map| PushEvent::Netmap(Box::new(map))),
            2 => Ok(PushEvent::PeerRelays(Box::new(PeerRelaysEvent {
                version: self.step,
                host_allowed: self.step % 16 == 2,
                relays: Vec::new(),
            }))),
            3 => Ok(PushEvent::PeerRelayPunch(Box::new(PeerRelayPunchEvent {
                kind: PeerRelayPunchKind::Punch,
                node: self.key(1),
                relay: self.base.self_node.key,
                nonce: Some(format!("{:032x}", self.step)),
                addrs: Some(vec![self.address()?]),
            }))),
            _ => Ok(PushEvent::MapError {
                error: ErrorObject::new(
                    ErrorCode::Internal,
                    format!("{} {}", self.step, "x".repeat(3500)),
                ),
            }),
        }
    }

    fn address(&self) -> Result<EndpointAddr, String> {
        EndpointAddr::from_socket_addr(self.at).ok_or_else(|| String::from("port"))
    }

    fn key(&self, number: usize) -> NodeId {
        let mut bytes = [0x5a; 32];
        bytes[..8].copy_from_slice(&self.step.to_be_bytes());
        bytes[8..16].copy_from_slice(&(number as u64).to_be_bytes());
        NodeId::from_bytes(bytes)
    }

    fn map(&self) -> Result<Netmap, String> {
        let step = self.step;
        let text = |error: &dyn std::fmt::Display| error.to_string();
        let every_port = PortSpec::parse("*").map_err(|e| text(&e))?;
        let every_port = AllowList::canonicalise(vec![every_port]);
        let mut map = self.base.clone();
        map.version = step + 1;
        for number in 0..RELAYS {
            map.relays.push(Relay {
                id: RelayId::parse(&format!("r{number:02}")).map_err(|e| text(&e))?,
                key: self.key(number),
                udp: vec![self.address()?],
                tcp: vec![self.address()?],
                region: format!("region-{step}"),
                shared: false,
            });
        }
        for number in 0..PEERS {
            let key = self.key(100 + number);
            map.peers.push(Peer {
                key,
                name: NodeName::parse(&format!("p{number:03}-{step}")).map_err(|e| text(&e))?,
                ip6: latchet_proto::names::node_ip6(&map.network.id, &key),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints: vec![Endpoint {
                    kind: EndpointKind::Host,
                    addr: self.address()?,
                }],
                home_relay: Some(map.relays[number % RELAYS].id.clone()),
                services: Vec::new(),
                allow_in: every_port.clone(),
                allow_out: every_port.clone(),
                lock: None,
                offers: Default::default(),
                shared: false,
            });
        }
        let mut routes = Vec::new();
        for number in 0..ROUTES {
            let other = (step as usize + number) % 200;
            let mut targets = vec![
                RouteTarget::parse(&format!("10.{other}.{number}.0/24")).map_err(|e| text(&e))?,
                RouteTarget::parse(&format!("*.w{other}-{number}.example"))
                    .map_err(|e| text(&e))?,
            ];
            targets.sort();
            routes.push(RouteOut {
                name: format!("route{number:03}"),
                via: map.peers[number].key,
                targets,
                ports: every_port.clone(),
                standby: Vec::new(),
            });
        }
        map.self_node.routes_out = Some(routes);
        // The node would only refuse it, and nothing would be tested.
        map.validate().map_err(|error| text(&error))?;
        Ok(map)
    }
}

/// The address of the relays and peers, from the environment.
pub fn address() -> Result<SocketAddr, String> {
    let text = std::env::var("STORM_AT").map_err(|_| String::from("STORM_AT is not set"))?;
    let at: SocketAddr = text.parse().map_err(|_| format!("{text} is no address"))?;
    match at.ip() {
        IpAddr::V4(_) => Ok(at),
        IpAddr::V6(_) => Err(String::from("STORM_AT has to be an IPv4 address")),
    }
}
