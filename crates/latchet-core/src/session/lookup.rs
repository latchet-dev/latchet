//! Name lookups through an exit node.
//!
//! The node that uses an exit node asks it for the addresses of a name, and the
//! exit node asks its own system resolver. Addresses travel, not DNS messages,
//! so neither side parses a DNS message that the other one wrote.

use latchet_proto::routes::is_default_route;
use latchet_proto::session::{
    LookupName, LookupReply, LOOKUP_TYPE_A, MAX_LOOKUP_REPLY_LEN, STREAM_ERROR_UNKNOWN_STREAM_TYPE,
};

use super::*;

/// The connection an exit node answered on.
#[derive(Debug, Clone, Default)]
pub struct AnsweredOn {
    state: Weak<ConnectionState>,
    old: bool,
}

impl AnsweredOn {
    /// True once that connection is gone. What the exit node could not do then
    /// it may be able to do now: an upgrade ends its connections.
    pub fn is_over(&self) -> bool {
        self.state
            .upgrade()
            .is_none_or(|state| state.closed.load(Ordering::Acquire))
    }

    /// True when the exit node does not know the request, so its version is an
    /// older one.
    pub fn is_old(&self) -> bool {
        self.old
    }
}

impl SessionLayer {
    /// The exit node that new connections to public addresses use now: the
    /// `chosen` one, or else the first that can take a request.
    pub fn exit_router(&self, chosen: Option<NodeId>) -> Option<NodeId> {
        chosen.or_else(|| {
            let order = self.inner.order_routers(self.inner.exit_routers());
            order.first().copied()
        })
    }

    /// Asks an exit node for the IPv4 addresses of a name and waits `within`.
    ///
    /// Only that one is asked. Another exit node is another way out: it may
    /// have different addresses for the name, and those need not work through
    /// the one that carries the data. An error means that it gave no answer.
    pub async fn exit_lookup(
        &self,
        router: NodeId,
        name: LookupName,
        within: Duration,
    ) -> Result<(LookupReply, AnsweredOn), SessionError> {
        let inner = &self.inner;
        let answer = match tokio::time::timeout(within, inner.lookup_via(router, name)).await {
            Ok(Err(error)) if router_failure(&error) => {
                inner.exit_failed(router);
                Err(error)
            }
            Ok(answer) => answer,
            Err(_) => {
                let inner = Arc::clone(inner);
                (inner.spawner())(Box::pin(async move { inner.check_exit(router).await }));
                Err(SessionError::Timeout)
            }
        };
        answer.map(|(reply, old, state)| {
            let state = Arc::downgrade(&state);
            (reply, AnsweredOn { state, old })
        })
    }
}

impl Inner {
    /// The routers of the exit routes this node may use, in the network's order.
    fn exit_routers(&self) -> Vec<NodeId> {
        let map = self.netmap.current();
        let routes = map
            .as_ref()
            .and_then(|map| map.self_node.routes_out.as_deref())
            .unwrap_or_default();
        let mut routers = Vec::new();
        for route in routes.iter().filter(|route| is_default_route(route)) {
            for router in route.routers() {
                if !routers.contains(&router) {
                    routers.push(router);
                }
            }
        }
        routers
    }

    /// Moves an exit node that failed behind the others, as a failed data
    /// connection does. One without others is not remembered: nothing would
    /// ever ask whether it is back.
    fn exit_failed(&self, router: NodeId) {
        if self.exit_routers().len() > 1 {
            self.router_failed(router);
        }
    }

    /// Finds out whether an exit node that left a lookup unanswered is gone or
    /// only its name server. Without this a program that waits for a name never
    /// opens the connection that would show it. The session of a node that is
    /// gone is dropped, so the next request dials again.
    async fn check_exit(self: &Arc<Self>, router: NodeId) {
        let key = *router.as_bytes();
        let Some((conn, state)) = self.live_connection(&key) else {
            self.exit_failed(router);
            return;
        };
        let received = datagrams_received(&conn);
        let answer = ping(&conn);
        tokio::pin!(answer);
        // A path that changes is silent for some seconds, and the downloads on
        // it go on after that. So new connections move on soon, and the session
        // is given as long as one that leaves another request unanswered.
        let whole = Duration::from_secs(DIAL_STATUS_REUSED_TIMEOUT_SECS);
        for wait in [VIA_ATTEMPT_TIMEOUT, whole - VIA_ATTEMPT_TIMEOUT] {
            let answered = tokio::time::timeout(wait, &mut answer).await;
            if matches!(answered, Ok(Ok(()))) || datagrams_received(&conn) != received {
                return;
            }
            self.exit_failed(router);
            if answered.is_ok() {
                break;
            }
        }
        self.forget_connection(key, Some(&state));
    }

    /// Opens the stream itself instead of through [Inner::open_dial], which
    /// drops the whole connection when one answer is late: every download
    /// through the exit node would break because its name server is slow.
    async fn lookup_via(
        self: &Arc<Self>,
        router: NodeId,
        name: LookupName,
    ) -> Result<(LookupReply, bool, Arc<ConnectionState>), SessionError> {
        if !self.exit_routers().contains(&router) {
            return Err(SessionError::Denied);
        }
        let (conn, state, _dial_guard) = self.connection(*router.as_bytes()).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|_| SessionError::Unreachable)?;
        let header = StreamHeader::Lookup {
            record: LOOKUP_TYPE_A,
            name,
        };
        // A node that does not know the stream type stops reading at once; its
        // answer below tells more than the failed write.
        let _ = send.write_all(&header.encode()).await;
        let _ = send.finish();
        let refused = |status| Ok(LookupReply::Refused { status });
        let mut old = false;
        let reply = match recv.read_to_end(MAX_LOOKUP_REPLY_LEN).await {
            Ok(raw) => LookupReply::decode(&raw)
                .map_err(|_| SessionError::Protocol("malformed answer to a name lookup")),
            Err(quinn::ReadToEndError::TooLong) => {
                Err(SessionError::Protocol("malformed answer to a name lookup"))
            }
            Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
                old = code == VarInt::from_u32(STREAM_ERROR_UNKNOWN_STREAM_TYPE);
                refused(match old {
                    true => StreamStatus::Unsupported,
                    false => StreamStatus::PolicyDenied,
                })
            }
            Err(_) => Err(SessionError::Unreachable),
        }?;
        Ok((reply, old, state))
    }
}

#[cfg(feature = "daemon")]
pub(super) use served::Served;

/// The exit node's side.
#[cfg(feature = "daemon")]
mod served {
    use latchet_proto::limits::{
        LOOKUP_TIMEOUT_SECS, MAX_LOOKUPS, MAX_LOOKUPS_PER_SOURCE, MAX_LOOKUP_ADDRESSES,
        MAX_PENDING_LOOKUPS, MAX_PENDING_LOOKUPS_PER_SOURCE,
    };
    use latchet_proto::routes::{is_exit_route, is_private_target, public_addresses};

    use super::*;

    /// The lookups of other nodes that this node holds.
    pub(in crate::session) struct Served {
        sources: Mutex<HashMap<NodeKey, Source>>,
        pending: Arc<Semaphore>,
        pub(super) running: Arc<Semaphore>,
    }

    /// The places of one source node.
    #[derive(Clone)]
    struct Source {
        pending: Arc<Semaphore>,
        running: Arc<Semaphore>,
    }

    impl Default for Served {
        fn default() -> Self {
            Self {
                sources: Mutex::default(),
                pending: Arc::new(Semaphore::new(MAX_PENDING_LOOKUPS)),
                running: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            }
        }
    }

    impl Served {
        fn source(&self, peer: NodeKey) -> Source {
            let mut sources = lock(&self.sources);
            // Nobody else holds the places of a source without a lookup.
            sources.retain(|key, source| {
                *key == peer
                    || Arc::strong_count(&source.pending) > 1
                    || Arc::strong_count(&source.running) > 1
            });
            let source = sources.entry(peer).or_insert_with(|| Source {
                pending: Arc::new(Semaphore::new(MAX_PENDING_LOOKUPS_PER_SOURCE)),
                running: Arc::new(Semaphore::new(MAX_LOOKUPS_PER_SOURCE)),
            });
            source.clone()
        }
    }

    impl Inner {
        /// Answers one name lookup of another node.
        ///
        /// No name is logged: what somebody else looks up is not this machine's
        /// business.
        pub(in crate::session) async fn accept_lookup(
            &self,
            peer: NodeKey,
            record: u16,
            name: LookupName,
            mut send: SendStream,
        ) {
            let reply = self.look_up_for(peer, record, &name).await;
            let reply = reply.unwrap_or_else(|status| {
                debug!(peer = %ShortPeer(&peer), status = status.as_byte(), "a name lookup was not answered");
                LookupReply::Refused { status }
            });
            if let Ok(encoded) = reply.encode() {
                if answer(&mut send, &encoded).await {
                    let _ = send.finish();
                }
            }
        }

        async fn look_up_for(
            &self,
            peer: NodeKey,
            record: u16,
            name: &LookupName,
        ) -> Result<LookupReply, StreamStatus> {
            let asking = NodeId::from_bytes(peer);
            self.check_asking(asking)?;
            // The resolver of a node that uses an exit node itself asks that
            // one. Two that use each other would ask in a circle.
            if record != LOOKUP_TYPE_A || crate::egress::exit_in_use() {
                return Err(StreamStatus::Unsupported);
            }
            if !name.is_public() {
                return Ok(LookupReply::NoSuchName);
            }
            let source = self.lookups.source(peer);
            let _pending = (source.pending.try_acquire_owned().ok())
                .zip(Arc::clone(&self.lookups.pending).try_acquire_owned().ok())
                .ok_or(StreamStatus::TargetUnreachable)?;
            // With a dot at the end the system does not try the search domains
            // of this machine.
            let name = format!("{}.", name.as_str());
            let running = Arc::clone(&self.lookups.running);
            let lookup = async {
                // The own places first: a source that waits for them holds none
                // that another one could use.
                let own = source.running.acquire_owned().await.ok()?;
                let all = running.acquire_owned().await.ok()?;
                let lookup = tokio::task::spawn_blocking(move || {
                    // The thread stays busy until the system gives up, also when
                    // nobody waits for it any more.
                    let _places = (own, all);
                    system_lookup(&name)
                });
                lookup.await.ok()?.ok()
            };
            let found = tokio::time::timeout(Duration::from_secs(LOOKUP_TIMEOUT_SECS), lookup)
                .await
                .ok()
                .flatten()
                .ok_or(StreamStatus::TargetUnreachable)?;
            // Again: the lookup took time, and the routes may have changed.
            self.check_asking(asking)?;
            let routes = self.routes_in();
            let routed = |ip| {
                routes.iter().any(|route| {
                    route.src.contains(&asking) && is_private_target(&route.targets, ip)
                })
            };
            let mut public = public_addresses(&found, crate::routes::own_block(), routed);
            public.truncate(MAX_LOOKUP_ADDRESSES);
            // The same answer for a name without an address as for none at all,
            // or the difference would show which internal names exist.
            Ok(if public.is_empty() {
                LookupReply::NoSuchName
            } else {
                LookupReply::Found(public)
            })
        }

        fn check_asking(&self, source: NodeId) -> Result<(), StreamStatus> {
            if !self.router_enabled.load(Ordering::Acquire) {
                return Err(StreamStatus::PortNotPublished);
            }
            match self.may_look_up(source) {
                true => Ok(()),
                false => Err(StreamStatus::PolicyDenied),
            }
        }

        /// Whether an exit route lets the node use this one as its exit node.
        /// The ports of the route do not matter: one that allows only web
        /// traffic needs the names of the web sites too.
        fn may_look_up(&self, source: NodeId) -> bool {
            #[cfg(feature = "cross-org")]
            if read(&self.cross_org).is_some() {
                return false;
            }
            if self.router_ranges.get().is_some() {
                return false;
            }
            self.netmap.current().is_some_and(|map| {
                let routes = map.self_node.routes_in.as_deref().unwrap_or_default();
                routes
                    .iter()
                    .any(|route| route.src.contains(&source) && is_exit_route(&route.targets))
            })
        }
    }

    #[cfg(not(test))]
    use crate::sys::lookup_ipv4 as system_lookup;

    /// A resolver with fixed names, which no machine the tests run on has to
    /// reach.
    #[cfg(test)]
    fn system_lookup(name: &str) -> io::Result<Vec<Ipv4Addr>> {
        let public = Ipv4Addr::new(192, 0, 2, 7);
        match name {
            "public.example." => Ok(vec![public]),
            "mixed.example." => Ok(vec![Ipv4Addr::new(10, 0, 0, 1), public]),
            "private.example." => Ok(vec![Ipv4Addr::new(10, 0, 0, 2)]),
            "fake-ip.example." => Ok(vec![Ipv4Addr::new(198, 18, 0, 9)]),
            // Only a question that should not have been asked gets here.
            "db.corp.internal." | "nas." => Ok(vec![public]),
            "broken.example." => Err(io::Error::from(io::ErrorKind::TimedOut)),
            "silent.example." => {
                std::thread::sleep(Duration::from_secs(LOOKUP_TIMEOUT_SECS + 2));
                Ok(vec![public])
            }
            "slow.example." => {
                std::thread::sleep(Duration::from_secs(1));
                Ok(vec![public])
            }
            _ => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests;
