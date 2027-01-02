use super::*;
use crate::dns::{block_fixture, Records};

fn exit(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

/// An exit node of an older version, on a connection that is over by now.
fn old() -> Heard {
    Heard::Unsupported(AnsweredOn::default())
}

fn found() -> Heard {
    Heard::Found(vec![Ipv4Addr::new(192, 0, 2, 1)])
}

#[test]
fn the_exit_node_decides_who_looks_up_names() {
    let judge = |before: Option<Heard>, heard: Heard| {
        let mut state = State::default();
        if let Some(before) = before {
            state.judge(exit(1), &before);
        }
        state.judge(exit(1), &heard)
    };
    let unsupported = Standing::Own(Why::NotOffered(exit(1)));
    let silent = || Heard::Failed(Failure::Unreachable);
    assert_eq!(judge(None, found()), Standing::Exit(exit(1)));
    // A name that does not exist is an answer too.
    assert_eq!(
        judge(None, Heard::Found(Vec::new())),
        Standing::Exit(exit(1))
    );
    assert_eq!(judge(None, old()), unsupported);
    // Names must not go back to the local network without a word.
    assert_eq!(
        judge(Some(found()), old()),
        Standing::Failing(exit(1), Failure::UsesExit)
    );
    for failure in [Failure::Unreachable, Failure::Resolver, Failure::NotAllowed] {
        let failing = Standing::Failing(exit(1), failure);
        assert_eq!(judge(None, Heard::Failed(failure)), failing);
        assert_eq!(judge(Some(found()), Heard::Failed(failure)), failing);
    }
    // An old exit node that restarts leaves names as they were, and a newer
    // version on it is used.
    assert_eq!(judge(Some(old()), silent()), unsupported);
    assert_eq!(judge(Some(old()), found()), Standing::Exit(exit(1)));
}

#[tokio::test]
async fn a_picked_exit_node_is_waited_for() {
    let names = ExitNames::new(false);
    names.standing.send_replace(Standing::Exit(exit(1)));
    assert_eq!(names.decided(None).await, Standing::Exit(exit(1)));
    let (standing, ()) = tokio::join!(names.decided(Some(exit(2))), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        names.standing.send_replace(Standing::Exit(exit(2)));
    });
    assert_eq!(standing, Standing::Exit(exit(2)));
}

#[test]
fn only_so_many_exit_nodes_are_remembered() {
    let mut state = State::default();
    for byte in 0..=MAX_EXITS as u8 {
        state.judge(exit(byte), &found());
    }
    assert_eq!(state.offers.len(), MAX_EXITS);
    assert!(state.offer(exit(0)).is_none() && state.offer(exit(1)).is_some());
}

/// What the system was told, in order.
#[derive(Default)]
struct Recorder {
    told: Mutex<Vec<bool>>,
    refuses: AtomicBool,
}

impl SystemNames for Recorder {
    fn can_send_all(&self) -> bool {
        true
    }

    fn send_all(&self, every: bool) -> io::Result<()> {
        lock(&self.told).push(every);
        match self.refuses.load(Ordering::Acquire) {
            true => Err(io::Error::other("refused")),
            false => Ok(()),
        }
    }
}

#[test]
fn names_are_taken_only_while_the_routing_is_in_place() {
    let names = ExitNames::new(false);
    let system = Arc::new(Recorder::default());
    names.connect(Arc::<Recorder>::clone(&system));
    // The routing went while the exit node was still being asked.
    names.routed();
    names.give_back();
    assert!(names.set_taken(true));
    assert!(!names.is_taken());
    assert!(lock(&system.told).is_empty());

    names.routed();
    assert!(names.set_taken(true) && names.is_taken());
    names.give_back();
    assert!(!names.is_taken());
    assert_eq!(*lock(&system.told), [true, false]);

    // What the system does counts, not what it was asked to do.
    names.routed();
    system.refuses.store(true, Ordering::Release);
    assert!(!names.set_taken(true) && !names.is_taken());
    system.refuses.store(false, Ordering::Release);
    assert!(names.set_taken(true));
    system.refuses.store(true, Ordering::Release);
    names.give_back();
    assert!(names.is_taken(), "it still sends every name here");
}

/// A query message with one question.
fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut message = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message
}

fn responder() -> Responder {
    let (block, pinned, map) = block_fixture();
    let mut responder = Responder::for_block(block, 16, 60_000);
    responder.set_records(Records::from_block(&map, block, &pinned));
    responder
}

#[tokio::test]
async fn only_addresses_of_public_names_are_asked_for() {
    const NXDOMAIN: u8 = 3;
    const NOTIMP: u8 = 4;
    const SERVFAIL: u8 = 2;
    let responder = responder();
    let names = ExitNames::new(false);
    let ask = |name: &str, kind: u16| names.reply(&responder, &query(name, kind), 0);
    assert!(ask("example.com", 1).is_none(), "nothing is taken yet");
    names.routed();
    names.set_taken(true);
    let now = |name: &str, kind: u16| match ask(name, kind) {
        Some(Reply::Now(Some(reply))) => (reply[3] & 15, reply[7]),
        _ => panic!("{name} {kind} is answered at once"),
    };
    for kind in [28, 64, 65] {
        assert_eq!(now("example.com", kind), (0, 0), "no record of type {kind}");
    }
    for kind in [15, 16, 33, 2, 255] {
        assert_eq!(now("example.com", kind), (NOTIMP, 0), "type {kind}");
    }
    assert_eq!(now("4.3.2.1.in-addr.arpa", 12), (NXDOMAIN, 0));
    for name in ["nas", "printer.local", "host.other.internal", "10.1.2.3"] {
        for kind in [1, 28] {
            assert_eq!(now(name, kind), (NXDOMAIN, 0), "{name}");
        }
    }
    // The names of the networks are answered here, as always.
    let own = block_fixture().2;
    let peer = own.peers[0].name.with_suffix(&own.network.suffix);
    assert_eq!(now(&peer, 1), (0, 1));

    // Without an exit node to ask, the program learns that it failed.
    for name in ["example.com", "my_bucket.example.com", "nas.lan"] {
        let Some(Reply::Later(later)) = ask(name, 1) else {
            panic!("{name} is asked for");
        };
        let reply = later.await.expect("a reply");
        assert_eq!((reply[3] & 15, reply[7]), (SERVFAIL, 0), "{name}");
    }
}

#[test]
fn a_phone_asks_its_own_network_for_the_names_of_the_home() {
    let responder = responder();
    let names = ExitNames::new(true);
    names.routed();
    names.set_taken(true);
    let ask = |name: &str| names.reply(&responder, &query(name, 1), 0);
    for name in ["nas.lan", "nas.home.arpa", "localhost.localdomain", "lan"] {
        assert!(ask(name).is_none(), "{name}");
    }
    for name in ["wlan.example", "nas.local", "example.com"] {
        assert!(ask(name).is_some(), "{name}");
    }
}

#[tokio::test]
async fn more_questions_than_can_wait_fail_at_once() {
    let responder = responder();
    let names = ExitNames::new(false);
    names.routed();
    names.set_taken(true);
    let ask = || names.reply(&responder, &query("example.com", 1), 0);
    let waiting: Vec<_> = (0..QUEUED).map(|_| ask()).collect();
    assert!(waiting
        .iter()
        .all(|reply| matches!(reply, Some(Reply::Later(_)))));
    let Some(Reply::Now(Some(reply))) = ask() else {
        panic!("the queue is full");
    };
    assert_eq!(reply[3] & 15, 2);
    drop(waiting);
    assert!(matches!(ask(), Some(Reply::Later(_))));
}

#[test]
fn an_address_of_the_proxy_range_matters_only_to_a_block_in_it() {
    let (inside, outside): (Vec<_>, Vec<_>) = LocalBlock::candidates()
        .into_iter()
        .partition(LocalBlock::is_in_proxy_range);
    assert_eq!((inside.len(), outside.len()), (2, 2));
    let (inside, outside) = (Some(inside[0]), Some(outside[0]));
    let proxied = Ipv4Addr::new(198, 19, 3, 4);
    let public = Ipv4Addr::new(192, 0, 2, 1);
    assert_eq!(in_both_ranges(&[public, proxied], inside), Some(proxied));
    assert_eq!(in_both_ranges(&[public], inside), None);
    assert_eq!(in_both_ranges(&[proxied], outside), None);
    assert_eq!(in_both_ranges(&[proxied], None), None);
}

/// An answer with the longest name and the most addresses still fits.
#[test]
fn the_largest_answer_fits_one_message() {
    let name = [&"a".repeat(63)[..]; 4].join(".")[..253].to_owned();
    let query = parse_query(&query(&name, 1)).expect("query");
    let most = [Ipv4Addr::new(192, 0, 2, 1); latchet_proto::limits::MAX_LOOKUP_ADDRESSES];
    let reply = public_answer(&query, Some(&most)).expect("fits");
    assert_eq!(usize::from(reply[7]), most.len());
}
