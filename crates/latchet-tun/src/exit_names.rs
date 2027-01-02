//! Public names while an exit node carries this machine's traffic.
//!
//! The exit node looks them up, so that the local network does not see which
//! sites this machine opens and the addresses fit the way the traffic leaves.
//! The system is only told to send every name here once that exit node is known
//! to answer: one of an older version cannot, and then this machine keeps
//! asking its own DNS servers.

use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use latchet_core::node::Node;
use latchet_core::session::AnsweredOn;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::NodeId;
use latchet_proto::routes::{is_private_target, public_addresses};
use latchet_proto::session::{LookupName, LookupReply, StreamStatus};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;

use crate::block::{LocalBlock, FAKE_IP_RANGE};
use crate::dns::{parse_query, public_answer, public_question, Public, Responder};
use crate::networks::Networks;

/// How long a program waits for a name.
const WAIT: Duration = Duration::from_secs(4);
/// Most lookups this machine has in progress at the exit node; as many as the
/// exit node runs for one source.
const AT_ONCE: usize = latchet_proto::limits::MAX_LOOKUPS_PER_SOURCE;
/// Most questions in progress or waiting for one of those places.
const QUEUED: usize = 1024;
/// How often the exit node in use is looked at.
const CHECK_PERIOD: Duration = Duration::from_secs(10);
/// Most exit nodes whose answer is remembered.
const MAX_EXITS: usize = 64;
/// What a new exit node is asked first.
const KNOWN_NAME: &str = "example.com";
/// Names of the home network. A phone has no other resolver for them.
const HOME: [&str; 3] = ["lan", "home.arpa", "localdomain"];

/// Who looks up the public names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Standing {
    /// No exit node carries the traffic, or it was not asked yet.
    #[default]
    Undecided,
    /// This machine's own DNS servers.
    Own(Why),
    /// This exit node.
    Exit(NodeId),
    /// Nobody: this exit node should, and does not answer.
    Failing(NodeId, Failure),
}

/// Why this machine still asks its own DNS servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The network of the exit node has not connected since the start.
    Away,
    /// The system cannot send every name here.
    System,
    /// No exit node is approved for this machine.
    NoExit,
    /// This exit node does not know how.
    Old(NodeId),
    /// This exit node knows how and does not offer it.
    NotOffered(NodeId),
}

/// What is wrong with the lookups of an exit node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// It gives no answer.
    Unreachable,
    /// Its own DNS server gives it none.
    Resolver,
    /// It has no approved exit route for this machine.
    NotAllowed,
    /// It does not forward traffic.
    RouterOff,
    /// It looked names up before and its version does not know how.
    Withdrawn,
    /// It looked names up before and now uses an exit node itself.
    UsesExit,
}

impl Failure {
    fn of(status: StreamStatus) -> Self {
        match status {
            StreamStatus::PolicyDenied => Failure::NotAllowed,
            StreamStatus::PortNotPublished => Failure::RouterOff,
            _ => Failure::Resolver,
        }
    }
}

/// How the system is told to send every name to the answerer. Both calls can
/// take a while and run outside the packet loop.
pub trait SystemNames: Send + Sync {
    /// Whether it can send every name here and programs really ask it.
    fn can_send_all(&self) -> bool;
    /// Starts or stops sending every name here.
    fn send_all(&self, every: bool) -> io::Result<()>;
}

/// Whether an exit node looks up names, as far as it has said.
enum Offer {
    Yes,
    /// Not on this connection. A newer version comes with another one.
    No(AnsweredOn),
}

/// Why this machine keeps its own DNS servers with an exit node that said no.
fn why(exit: NodeId, on: &AnsweredOn) -> Why {
    match on.is_old() {
        true => Why::Old(exit),
        false => Why::NotOffered(exit),
    }
}

/// What an exit node said to a lookup.
enum Heard {
    /// The addresses of the name, as the exit node sent them.
    Found(Vec<Ipv4Addr>),
    /// It does not know the question.
    Unsupported(AnsweredOn),
    Failed(Failure),
}

#[derive(Default)]
struct State {
    /// What was heard from each exit node, oldest first.
    offers: Vec<(NodeId, Offer)>,
    /// The node that asks, and the exit node the user chose.
    asker: Option<(Node, Option<NodeId>)>,
    /// A lookup failed since the exit node was last looked at.
    doubtful: bool,
}

impl State {
    fn offer(&self, exit: NodeId) -> Option<&Offer> {
        let known = self.offers.iter().find(|(key, _)| *key == exit);
        known.map(|(_, offer)| offer)
    }

    fn remember(&mut self, exit: NodeId, offer: Offer) {
        self.offers.retain(|(key, _)| *key != exit);
        if self.offers.len() == MAX_EXITS {
            self.offers.remove(0);
        }
        self.offers.push((exit, offer));
    }

    /// Who looks up names, from what an exit node said last.
    fn judge(&mut self, exit: NodeId, heard: &Heard) -> Standing {
        match heard {
            Heard::Found(_) => {
                if !matches!(self.offer(exit), Some(Offer::Yes)) {
                    self.remember(exit, Offer::Yes);
                }
                self.doubtful = false;
                Standing::Exit(exit)
            }
            // Going back to the own DNS servers now would show them names
            // without a word.
            Heard::Unsupported(on) if matches!(self.offer(exit), Some(Offer::Yes)) => {
                let failure = match on.is_old() {
                    true => Failure::Withdrawn,
                    false => Failure::UsesExit,
                };
                Standing::Failing(exit, failure)
            }
            Heard::Unsupported(on) => {
                self.remember(exit, Offer::No(on.clone()));
                Standing::Own(why(exit, on))
            }
            Heard::Failed(failure) => match self.offer(exit) {
                // An old one that cannot be reached now is still an old one.
                Some(Offer::No(on)) => Standing::Own(why(exit, on)),
                _ => Standing::Failing(exit, *failure),
            },
        }
    }
}

/// An answer that is still on its way.
pub type Later = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

/// What happens to a question while the exit node looks up names.
pub enum Reply {
    /// The answer, or none for a question that gets none.
    Now(Option<Vec<u8>>),
    /// It comes from the exit node.
    Later(Later),
}

/// Who looks up public names, and the lookups in progress.
pub struct ExitNames {
    /// The names of the home network go to the system's own resolver.
    leave_home: bool,
    /// The routing of the exit node is in place.
    in_use: watch::Sender<bool>,
    /// Every name comes here.
    taken: AtomicBool,
    /// Held while the system is told. The packet loop does not wait for it.
    telling: Mutex<()>,
    state: Mutex<State>,
    standing: watch::Sender<Standing>,
    /// Wakes [ExitNames::follow] when a lookup failed.
    look: Notify,
    places: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    /// What sends the names here. Without one they come by themselves.
    system: Mutex<Option<Arc<dyn SystemNames>>>,
    /// An address of the proxy range came from the exit node.
    proxy_range: watch::Sender<Option<Ipv4Addr>>,
}

impl std::fmt::Debug for ExitNames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExitNames")
            .field("standing", &*self.standing.borrow())
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl ExitNames {
    /// Nobody decided anything yet. `leave_home` is for a host that hands the
    /// questions refused here to the network it is in.
    pub fn new(leave_home: bool) -> Arc<Self> {
        Arc::new(Self {
            leave_home,
            in_use: watch::Sender::new(false),
            taken: AtomicBool::new(false),
            telling: Mutex::default(),
            state: Mutex::default(),
            standing: watch::Sender::default(),
            look: Notify::new(),
            places: Arc::new(Semaphore::new(AT_ONCE)),
            queue: Arc::new(Semaphore::new(QUEUED)),
            system: Mutex::default(),
            proxy_range: watch::Sender::default(),
        })
    }

    /// Who looks up names now.
    pub fn standing(&self) -> Standing {
        *self.standing.borrow()
    }

    /// Forgets what the exit nodes said. For when the user switches one on:
    /// one that was put back to an older version would fail for ever.
    pub fn forget(&self) {
        lock(&self.state).offers.clear();
        self.look.notify_one();
    }

    /// Waits until that is decided, for the exit node the user picked if there
    /// is one. It takes as long as one lookup.
    pub async fn decided(&self, chosen: Option<NodeId>) -> Standing {
        let mut standing = self.standing.subscribe();
        let decided = standing.wait_for(|now| match now {
            Standing::Undecided => false,
            Standing::Exit(exit)
            | Standing::Failing(exit, _)
            | Standing::Own(Why::Old(exit) | Why::NotOffered(exit)) => {
                chosen.is_none_or(|chosen| chosen == *exit)
            }
            Standing::Own(_) => true,
        });
        let _ = tokio::time::timeout(2 * WAIT, decided).await;
        self.standing()
    }

    /// An address of `198.18.0.0/15` that came from the exit node, where this
    /// machine has its own addresses too.
    pub fn proxy_range(&self) -> watch::Receiver<Option<Ipv4Addr>> {
        self.proxy_range.subscribe()
    }

    /// Whether every name comes here now.
    pub fn is_taken(&self) -> bool {
        self.taken.load(Ordering::Acquire)
    }

    /// The routing of the exit node is in place.
    pub fn routed(&self) {
        self.in_use
            .send_if_modified(|now| !std::mem::replace(now, true));
    }

    /// Names what sends the names of this system here.
    pub fn connect(&self, system: Arc<dyn SystemNames>) {
        *lock(&self.system) = Some(system);
    }

    fn system(&self) -> Option<Arc<dyn SystemNames>> {
        lock(&self.system).clone()
    }

    /// Gives the names back before the routing goes. In the other order the
    /// machine would ask an answerer that reaches nobody.
    pub fn give_back(&self) {
        self.in_use
            .send_if_modified(|now| std::mem::replace(now, false));
        self.set_taken(false);
        self.standing.send_replace(Standing::Undecided);
    }

    fn tell(&self, every: bool) -> bool {
        match self
            .system()
            .map_or(Ok(()), |system| system.send_all(every))
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, every, "the system resolver could not be switched for the exit node");
                false
            }
        }
    }

    /// Takes or gives back the names, and says whether that worked. Nothing is
    /// taken once the routing goes.
    fn set_taken(&self, every: bool) -> bool {
        let _telling = lock(&self.telling);
        let every = every && *self.in_use.borrow();
        if self.is_taken() == every {
            return true;
        }
        // The answerer comes first, or it would refuse the first questions.
        if every {
            self.taken.store(true, Ordering::Release);
        }
        let told = self.tell(every);
        // A system that still sends every name here still gets answers.
        self.taken.store(every == told, Ordering::Release);
        told
    }

    /// Follows the networks and the exit node for as long as the device runs.
    /// `chosen` is the exit node the user picked.
    pub async fn follow(
        self: Arc<Self>,
        networks: Arc<Networks>,
        mut chosen: watch::Receiver<Option<NodeId>>,
    ) {
        let mut in_use = self.in_use.subscribe();
        let mut applied = networks.applied();
        loop {
            in_use.mark_unchanged();
            applied.mark_unchanged();
            let pick = *chosen.borrow_and_update();
            if *in_use.borrow() {
                let node = networks.current().exit_node();
                let standing = self.look(node, pick).await;
                let every = matches!(standing, Standing::Exit(_) | Standing::Failing(..));
                let standing = match self.switch(every).await {
                    false if every => Standing::Own(Why::System),
                    _ => standing,
                };
                // Given back meanwhile: then nothing is decided.
                if *self.in_use.borrow() {
                    self.standing.send_replace(standing);
                }
            } else if self.is_taken() {
                // The system refused to take them back before.
                self.switch(false).await;
            }
            tokio::select! {
                changed = in_use.changed() => if changed.is_err() { return },
                changed = applied.changed() => if changed.is_err() { return },
                changed = chosen.changed() => if changed.is_err() { return },
                () = self.look.notified() => {}
                () = tokio::time::sleep(CHECK_PERIOD) => {}
            }
        }
    }

    /// [ExitNames::set_taken] outside the packet loop.
    async fn switch(self: &Arc<Self>, every: bool) -> bool {
        let names = Arc::clone(self);
        let set = tokio::task::spawn_blocking(move || names.set_taken(every));
        set.await.unwrap_or(false)
    }

    /// Finds out who looks up names now. An exit node is asked when it is new,
    /// after a lookup failed, and again after one that did not offer it
    /// connected anew.
    async fn look(&self, node: Option<Node>, chosen: Option<NodeId>) -> Standing {
        // Only the DNS servers of this machine can find a control server that
        // moved, so they stay until it has answered once.
        let Some(node) = node else {
            return Standing::Own(Why::Away);
        };
        if let Some(system) = self.system() {
            let can = tokio::task::spawn_blocking(move || system.can_send_all()).await;
            if !can.unwrap_or(false) {
                return Standing::Own(Why::System);
            }
        }
        let exit = node.exit_router(chosen);
        lock(&self.state).asker = Some((node.clone(), chosen));
        let Some(exit) = exit else {
            // The own DNS servers do not get the names back without a word
            // when the route of the exit node in use is withdrawn.
            return match self.standing() {
                Standing::Exit(exit) | Standing::Failing(exit, _) => {
                    Standing::Failing(exit, Failure::NotAllowed)
                }
                _ => Standing::Own(Why::NoExit),
            };
        };
        {
            let state = lock(&self.state);
            match state.offer(exit) {
                // Only a new version changes the first answer; the setting
                // behind the other one can change at any time.
                Some(Offer::No(on)) if on.is_old() && !on.is_over() => {
                    return Standing::Own(why(exit, on));
                }
                Some(Offer::Yes) if !state.doubtful => return Standing::Exit(exit),
                _ => {}
            }
        }
        let name = LookupName::parse(KNOWN_NAME).expect("a valid name");
        let heard = match ask(&node, exit, name, WAIT).await {
            // Some systems say so when none of their DNS servers answers.
            Heard::Found(found) if found.is_empty() => Heard::Failed(Failure::Resolver),
            heard => heard,
        };
        lock(&self.state).judge(exit, &heard)
    }

    /// What to do with a question that reached the answerer, or none while the
    /// exit node does not look up names.
    pub fn reply(
        self: &Arc<Self>,
        responder: &Responder,
        message: &[u8],
        now_ms: u64,
    ) -> Option<Reply> {
        if !self.is_taken() {
            return None;
        }
        let query = match parse_query(message) {
            Ok(query) if !responder.owns(&query.name) => query,
            _ => return Some(Reply::Now(responder.packet_answer(message, now_ms))),
        };
        if self.leave_home && is_home(&query.name) {
            return None;
        }
        let name = match public_question(&query) {
            Public::Answer(answer) => return Some(Reply::Now(answer)),
            Public::Ask(name) => name,
        };
        let Ok(queued) = Arc::clone(&self.queue).try_acquire_owned() else {
            return Some(Reply::Now(public_answer(&query, None)));
        };
        let block = responder.records().block();
        let names = Arc::clone(self);
        Some(Reply::Later(Box::pin(async move {
            let _queued = queued;
            let found = names.find(name, block).await;
            public_answer(&query, found.as_deref())
        })))
    }

    /// The addresses of a public name that this machine may use, or none when
    /// the lookup failed.
    async fn find(&self, name: LookupName, block: Option<LocalBlock>) -> Option<Vec<Ipv4Addr>> {
        let deadline = Instant::now() + WAIT;
        let place = tokio::time::timeout_at(deadline, self.places.acquire()).await;
        let _place = place.ok()?.ok()?;
        let (node, chosen) = lock(&self.state).asker.clone()?;
        let exit = node.exit_router(chosen)?;
        let left = deadline.saturating_duration_since(Instant::now());
        let heard = ask(&node, exit, name, left).await;
        let found = self.hear(exit, heard)?;
        // Before the filter drops it: this machine moves out of that range.
        if let Some(address) = in_both_ranges(&found, block) {
            self.proxy_range.send_replace(Some(address));
        }
        let map = node.netmap();
        let routes = map
            .as_ref()
            .and_then(|map| map.self_node.routes_out.as_deref())
            .unwrap_or_default();
        // Through this exit node only, or it could point a web site at a
        // network that another node leads to.
        let routed = |ip| {
            routes
                .iter()
                .any(|route| route.served_by(exit) && is_private_target(&route.targets, ip))
        };
        let own = block.map(|block| block.cidr());
        Some(public_addresses(&found, own, routed))
    }

    /// Takes note of what a lookup for a program showed.
    fn hear(&self, exit: NodeId, heard: Heard) -> Option<Vec<Ipv4Addr>> {
        let mut state = lock(&self.state);
        match heard {
            Heard::Found(found) => {
                // A name that was found does not yet clear a doubt: the exit
                // node can have it from its cache.
                if !state.doubtful && state.offer(exit).is_none() {
                    state.remember(exit, Offer::Yes);
                }
                Some(found)
            }
            // One name can fail because of its own servers, so what status
            // says changes only when a well-known one fails as well.
            other => {
                let news = !std::mem::replace(&mut state.doubtful, true);
                if let Heard::Unsupported(_) = other {
                    state.judge(exit, &other);
                }
                drop(state);
                if news {
                    self.look.notify_one();
                }
                None
            }
        }
    }
}

/// An address of the proxy range while the machine's own block is in it too.
fn in_both_ranges(found: &[Ipv4Addr], own: Option<LocalBlock>) -> Option<Ipv4Addr> {
    own.filter(LocalBlock::is_in_proxy_range)?;
    let mut found = found.iter().copied();
    found.find(|address| FAKE_IP_RANGE.contains(*address))
}

fn is_home(name: &str) -> bool {
    HOME.iter().any(|home| {
        name.strip_suffix(home)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

async fn ask(node: &Node, exit: NodeId, name: LookupName, within: Duration) -> Heard {
    match node.exit_lookup(exit, name, within).await {
        Ok((LookupReply::Found(found), _)) => Heard::Found(found),
        Ok((LookupReply::NoSuchName, _)) => Heard::Found(Vec::new()),
        Ok((LookupReply::Refused { status }, on)) => match status {
            StreamStatus::Unsupported => Heard::Unsupported(on),
            status => Heard::Failed(Failure::of(status)),
        },
        Err(error) if error.code == ErrorCode::PolicyDenied => Heard::Failed(Failure::NotAllowed),
        Err(_) => Heard::Failed(Failure::Unreachable),
    }
}

#[cfg(test)]
mod tests;
