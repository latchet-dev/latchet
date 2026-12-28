//! Measuring how long the NAT keeps an idle UDP mapping.
//!
//! A node in an economy power mode keeps only its relay session alive while
//! idle, and that session must be refreshed before the NAT forgets the
//! mapping, or the relay can no longer reach the node. The interval is half of
//! the measured lifetime, between 15 and 120 seconds, and 25 seconds when no
//! measurement is possible.
//!
//! The measurement never leaves the node's own socket idle. For every delay it
//! opens a spare socket, lets the relay see it twice a few seconds apart (a
//! mapping that has seen answers over more than a moment is what the session
//! socket has too, and some NATs keep such a mapping longer than a fresh one),
//! and then asks the relay, over the authenticated session, for one echo to
//! that spare socket after the delay. The echo arrives only if the spare
//! mapping survived the silence. The shortest delay is a calibration: a relay
//! that does not support the echo, or an address the relay will not echo to,
//! shows up there, and the result is then "not measured" rather than "short".
//!
//! Cost: per delay two HELLOs and one request out and at most three answers
//! in, once per network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{Hello, NatProbe, Nonce, RelayMessage};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
use tokio::time::Instant;

/// The delays measured at once, in seconds, shortest first. The first one is
/// the calibration.
pub const PROBE_DELAYS_SECS: [u16; 5] = [5, 30, 60, 120, 240];
/// Keepalive interval when the lifetime could not be measured.
pub const UNMEASURED_KEEPALIVE: Duration = Duration::from_secs(25);
/// Shortest keepalive interval the measurement may produce.
pub const MIN_KEEPALIVE: Duration = Duration::from_secs(15);
/// Longest keepalive interval the measurement may produce.
pub const MAX_KEEPALIVE: Duration = Duration::from_secs(120);
/// Gap between the two HELLOs that make a spare mapping look like an
/// established one, in seconds.
const WARMUP_GAP: u32 = 3;
/// How long one HELLO waits for its CHALLENGE, in seconds.
const HELLO_TIMEOUT: u32 = 1;
/// HELLOs per step before a spare socket is given up.
const HELLO_ATTEMPTS: usize = 2;
/// How late an echo may be and still count, in seconds.
const ECHO_SLACK: u32 = 3;
/// Largest datagram a spare socket reads; relay answers are far smaller.
const MAX_ANSWER: usize = 128;

/// What one measurement found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Measurement {
    /// The longest delay an idle mapping survived, when measured.
    pub lifetime: Option<Duration>,
    /// How long the relay keeps an idle session, as its echo reported.
    pub session_idle: Option<Duration>,
}

/// The keepalive interval for a measured lifetime.
pub fn keepalive_for(lifetime: Option<Duration>) -> Duration {
    match lifetime {
        None => UNMEASURED_KEEPALIVE,
        Some(lifetime) => (lifetime / 2).clamp(MIN_KEEPALIVE, MAX_KEEPALIVE),
    }
}

/// The lifetime that per-delay outcomes show, shortest delay first.
///
/// The lifetime is the longest delay whose echo arrived with every shorter
/// one: a later echo after a lost earlier one is a lost packet, not a NAT that
/// keeps mappings longer when idle longer. None when the calibration echo did
/// not arrive.
pub fn lifetime_from(outcomes: &[(u16, bool)]) -> Option<Duration> {
    let mut survived = None;
    for &(delay, echoed) in outcomes {
        if !echoed {
            break;
        }
        survived = Some(Duration::from_secs(u64::from(delay)));
    }
    survived
}

/// One spare socket and the request it stands for.
struct Spare {
    delay: u16,
    socket: UdpSocket,
    nonce: Nonce,
    echoed: bool,
    deadline: Instant,
}

/// Measures the NAT mapping lifetime towards one relay address.
///
/// `request` hands a NAT_PROBE to the relay session; it returns false when the
/// session could not take it. The measurement ends early once a delay has
/// passed without its echo, because every longer one can only fail too.
pub async fn measure(
    relay: SocketAddr,
    node: NodeId,
    request: impl Fn(NatProbe) -> bool,
) -> Measurement {
    measure_in(relay, node, Duration::from_secs(1), request).await
}

/// [`measure`] with every local wait counted in `second`, so a test can run
/// the whole sequence in milliseconds. The delays the relay is asked for stay
/// in real seconds.
async fn measure_in(
    relay: SocketAddr,
    node: NodeId,
    second: Duration,
    request: impl Fn(NatProbe) -> bool,
) -> Measurement {
    let mut spares = Vec::with_capacity(PROBE_DELAYS_SECS.len());
    let unspecified = match relay.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    for delay in PROBE_DELAYS_SECS {
        let Ok(socket) = crate::egress::bind_relay_udp(SocketAddr::new(unspecified, 0)).await
        else {
            return Measurement::default();
        };
        let Some(nonce) = random_nonce() else {
            return Measurement::default();
        };
        spares.push((delay, socket, nonce));
    }

    // First sight of every spare socket, then the second one a few seconds
    // later; the second answer gives the address the echo must go to.
    let mut observed = Vec::with_capacity(spares.len());
    for (_, socket, _) in &spares {
        observed.push(hello(socket, relay, node, second * HELLO_TIMEOUT).await);
    }
    tokio::time::sleep(second * WARMUP_GAP).await;
    let mut pending = Vec::with_capacity(spares.len());
    for ((delay, socket, nonce), first) in spares.into_iter().zip(observed) {
        let Some(target) = hello(&socket, relay, node, second * HELLO_TIMEOUT)
            .await
            .or(first)
        else {
            pending.push(None);
            continue;
        };
        let probe = NatProbe {
            nonce,
            delay_secs: delay,
            target,
        };
        if !request(probe) {
            return Measurement::default();
        }
        let deadline = Instant::now() + second * (u32::from(delay) + ECHO_SLACK);
        pending.push(Some(Spare {
            delay,
            socket,
            nonce,
            echoed: false,
            deadline,
        }));
    }

    let mut session_idle = None;
    let mut outcomes = Vec::with_capacity(pending.len());
    for spare in pending {
        let Some(mut spare) = spare else {
            break;
        };
        if let Some(idle) = wait_echo(&mut spare, relay).await {
            session_idle = Some(idle);
        }
        outcomes.push((spare.delay, spare.echoed));
        if !spare.echoed {
            break;
        }
    }
    Measurement {
        lifetime: lifetime_from(&outcomes),
        session_idle,
    }
}

/// Sends one HELLO from a spare socket and returns the address the relay saw.
async fn hello(
    socket: &UdpSocket,
    relay: SocketAddr,
    node: NodeId,
    timeout: Duration,
) -> Option<EndpointAddr> {
    for _ in 0..HELLO_ATTEMPTS {
        let nonce = random_nonce()?;
        let message = RelayMessage::Hello(Hello { nonce, node }).encode().ok()?;
        socket.send_to(&message, relay).await.ok()?;
        let deadline = Instant::now() + timeout;
        let mut buffer = [0u8; MAX_ANSWER];
        loop {
            let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await;
            let Ok(Ok((len, from))) = received else {
                break;
            };
            if from != relay {
                continue;
            }
            if let Ok(RelayMessage::Challenge(challenge)) = RelayMessage::decode(&buffer[..len]) {
                if challenge.nonce == nonce {
                    return Some(challenge.observed_addr);
                }
            }
        }
    }
    None
}

/// Waits for the echo of one spare socket until its deadline. Returns the
/// relay's session idle time when the echo arrived.
async fn wait_echo(spare: &mut Spare, relay: SocketAddr) -> Option<Duration> {
    let mut buffer = [0u8; MAX_ANSWER];
    loop {
        let received =
            tokio::time::timeout_at(spare.deadline, spare.socket.recv_from(&mut buffer)).await;
        let Ok(Ok((len, from))) = received else {
            return None;
        };
        if from != relay {
            continue;
        }
        if let Ok(RelayMessage::NatProbeEcho(echo)) = RelayMessage::decode(&buffer[..len]) {
            if echo.nonce == spare.nonce {
                spare.echoed = true;
                return Some(Duration::from_secs(u64::from(echo.session_idle_secs)));
            }
        }
    }
}

fn random_nonce() -> Option<Nonce> {
    let mut nonce = Nonce::default();
    SystemRandom::new().fill(&mut nonce).ok()?;
    Some(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keepalive_is_half_the_lifetime_within_bounds() {
        assert_eq!(keepalive_for(None), Duration::from_secs(25));
        assert_eq!(keepalive_for(Some(Duration::from_secs(5))), MIN_KEEPALIVE);
        assert_eq!(
            keepalive_for(Some(Duration::from_secs(60))),
            Duration::from_secs(30)
        );
        assert_eq!(
            keepalive_for(Some(Duration::from_secs(120))),
            Duration::from_secs(60)
        );
        assert_eq!(keepalive_for(Some(Duration::from_secs(240))), MAX_KEEPALIVE);
    }

    #[test]
    fn the_lifetime_is_the_longest_delay_survived_with_every_shorter_one() {
        let secs = |value| Some(Duration::from_secs(value));
        assert_eq!(lifetime_from(&[]), None);
        assert_eq!(lifetime_from(&[(5, false)]), None);
        assert_eq!(lifetime_from(&[(5, true), (30, false)]), secs(5));
        assert_eq!(
            lifetime_from(&[(5, true), (30, true), (60, true), (120, false)]),
            secs(60)
        );
        // A lost echo in between ends the run even if a longer one arrived.
        assert_eq!(
            lifetime_from(&[(5, true), (30, false), (60, true)]),
            secs(5)
        );
        assert_eq!(
            lifetime_from(&[(5, true), (30, true), (60, true), (120, true), (240, true)]),
            secs(240)
        );
    }

    /// Every local wait of a test measurement: 20 milliseconds per second.
    const TEST_SECOND: Duration = Duration::from_millis(20);

    /// A relay stand-in on loopback answers HELLOs; the request hook echoes
    /// every probe of at most 60 seconds at once.
    #[tokio::test]
    async fn a_measurement_stops_at_the_first_delay_without_an_echo() {
        use latchet_proto::relay::{Challenge, NatProbeEcho};
        use std::sync::{Arc, Mutex};

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay"));
        let relay_addr = relay.local_addr().expect("address");
        let requests: Arc<Mutex<Vec<NatProbe>>> = Arc::default();
        let answer = {
            let relay = relay.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 256];
                loop {
                    let Ok((len, from)) = relay.recv_from(&mut buffer).await else {
                        return;
                    };
                    if let Ok(RelayMessage::Hello(hello)) = RelayMessage::decode(&buffer[..len]) {
                        let challenge = RelayMessage::Challenge(Challenge {
                            nonce: hello.nonce,
                            cookie: [0; 16],
                            observed_addr: EndpointAddr::from_socket_addr(from).expect("addr"),
                        });
                        let _ = relay.send_to(&challenge.encode().unwrap(), from).await;
                    }
                }
            })
        };
        let recorded = requests.clone();
        let echo_socket = relay.clone();
        let measurement = measure_in(
            relay_addr,
            NodeId::from_bytes([7; 32]),
            TEST_SECOND,
            move |probe| {
                recorded.lock().unwrap().push(probe);
                if probe.delay_secs <= 60 {
                    let socket = echo_socket.clone();
                    tokio::spawn(async move {
                        let echo = RelayMessage::NatProbeEcho(NatProbeEcho {
                            nonce: probe.nonce,
                            session_idle_secs: 60,
                        });
                        let _ = socket
                            .send_to(&echo.encode().unwrap(), probe.target.to_socket_addr())
                            .await;
                    });
                }
                true
            },
        )
        .await;
        answer.abort();
        assert_eq!(
            measurement,
            Measurement {
                lifetime: Some(Duration::from_secs(60)),
                session_idle: Some(Duration::from_secs(60)),
            }
        );
        let delays: Vec<u16> = requests
            .lock()
            .unwrap()
            .iter()
            .map(|probe| probe.delay_secs)
            .collect();
        assert_eq!(delays, PROBE_DELAYS_SECS.to_vec());
    }

    #[tokio::test]
    async fn a_relay_that_never_echoes_leaves_the_lifetime_unmeasured() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let relay_addr = relay.local_addr().expect("address");
        let measurement = measure_in(relay_addr, NodeId::from_bytes([7; 32]), TEST_SECOND, |_| {
            true
        })
        .await;
        assert_eq!(measurement, Measurement::default());
        assert_eq!(keepalive_for(measurement.lifetime), UNMEASURED_KEEPALIVE);
    }
}
