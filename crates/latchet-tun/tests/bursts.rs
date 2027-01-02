//! What both engines lose when several UDP flows burst at once or run at a
//! download's rate, and what a full set of flows costs. In memory, no network.
//!
//! ```text
//! cargo test --release -p latchet-tun --test bursts -- --ignored --nocapture --test-threads=1
//! ```
//!
//! The smaller cases run with the ordinary tests and must lose nothing.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use latchet_proto::policy::Proto;
use latchet_tun::rewrite::{PeerFuture, PeerStream};
use latchet_tun::{
    Config, Event, IpPacketIo, RewriteConfig, RewriteHost, RewriteTarget, RewriteTerminator, Stack,
    UdpAssociation,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
const PAYLOAD: usize = 1350;
const FLOWS: usize = 8;
const BURST: usize = 64;

fn udp(src: SocketAddr, dst: SocketAddr, len: usize) -> Vec<u8> {
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
        unreachable!()
    };
    let total = 28 + len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&s.octets());
    p[16..20].copy_from_slice(&d.octets());
    let sum = !fold(&p[..20], 0);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&((8 + len) as u16).to_be_bytes());
    p
}

fn fold(bytes: &[u8], mut sum: u32) -> u16 {
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn app(flow: usize) -> SocketAddr {
    SocketAddr::from((APP, 30_000 + flow as u16))
}

fn remote(flow: usize) -> SocketAddr {
    SocketAddr::from((REMOTE, 4000 + flow as u16))
}

struct Io {
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
}

impl AsyncRead for Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inbound.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let _ = self.outbound.send(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl IpPacketIo for Io {}

/// The two ends a test drives: the packets of the device and the datagrams of
/// the network, one sender per flow.
struct Rig {
    device: mpsc::UnboundedSender<Vec<u8>>,
    written: mpsc::UnboundedReceiver<Vec<u8>>,
    network: Vec<mpsc::Sender<Vec<u8>>>,
    received: Arc<AtomicUsize>,
}

async fn userspace() -> Rig {
    let (device, inbound) = mpsc::unbounded_channel();
    let (outbound, written) = mpsc::unbounded_channel();
    let stack = Stack::new(Config::new(OVERLAY, 24)).expect("stack");
    let (events, mut queue) = mpsc::channel(1024);
    tokio::spawn(latchet_tun::run(stack, Io { inbound, outbound }, events));
    let received = Arc::new(AtomicUsize::new(0));
    let mut network = Vec::new();
    for flow in 0..FLOWS {
        device
            .send(udp(app(flow), remote(flow), PAYLOAD))
            .expect("device");
        let Some(Event::Udp(mut udp_flow)) = queue.recv().await else {
            panic!("no UDP flow");
        };
        let (to_app, mut from_test) = mpsc::channel::<Vec<u8>>(16);
        network.push(to_app);
        let received = Arc::clone(&received);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    datagram = udp_flow.recv() => match datagram {
                        Some(_) => { received.fetch_add(1, Ordering::Relaxed); }
                        None => break,
                    },
                    Some(payload) = from_test.recv() => {
                        if udp_flow.send(payload).await.is_err() { break; }
                    }
                }
            }
        });
    }
    Rig {
        device,
        written,
        network,
        received,
    }
}

struct Host {
    networks: mpsc::UnboundedSender<(u16, mpsc::Sender<Vec<u8>>)>,
    received: Arc<AtomicUsize>,
}

impl RewriteHost for Host {
    fn resolve(&self, address: IpAddr, _: u16, _: Proto) -> Option<RewriteTarget> {
        Some(RewriteTarget::Address(address))
    }
    fn dial_tcp(&self, _: RewriteTarget, _: u16) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(std::future::pending())
    }
    fn open_udp(&self, _: RewriteTarget, port: u16) -> PeerFuture<UdpAssociation> {
        // As deep as the daemon's own pipes.
        let (to_network, mut sent) = mpsc::channel::<Vec<u8>>(16);
        let (replies, from_network) = mpsc::channel(16);
        let _ = self.networks.send((port, replies));
        let received = Arc::clone(&self.received);
        tokio::spawn(async move {
            while sent.recv().await.is_some() {
                received.fetch_add(1, Ordering::Relaxed);
            }
        });
        Box::pin(async move {
            Ok(UdpAssociation {
                to_network,
                from_network,
            })
        })
    }
}

async fn rewrite() -> Rig {
    let (device, mut inbound) = mpsc::unbounded_channel::<Vec<u8>>();
    let (outbound, written) = mpsc::unbounded_channel();
    let (networks, mut opened) = mpsc::unbounded_channel();
    let received = Arc::new(AtomicUsize::new(0));
    let host = Arc::new(Host {
        networks,
        received: Arc::clone(&received),
    });
    let mut engine = RewriteTerminator::new(
        RewriteConfig::new(Ipv4Addr::new(10, 233, 0, 2)),
        host,
        tokio::runtime::Handle::current(),
    )
    .expect("engine");
    // The loop of the daemon: one packet, one pump.
    tokio::spawn(async move {
        loop {
            tokio::select! {
                packet = inbound.recv() => match packet {
                    Some(packet) => engine.ingest(&packet, latchet_tun::now_ms()),
                    None => break,
                },
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                () = engine.ready() => {}
            }
            engine.poll(latchet_tun::now_ms(), &mut |packet| {
                let _ = outbound.send(packet.to_vec());
            });
            tokio::task::consume_budget().await;
        }
    });
    let mut network = Vec::new();
    for flow in 0..FLOWS {
        device
            .send(udp(app(flow), remote(flow), PAYLOAD))
            .expect("device");
        let (_, replies) = opened.recv().await.expect("association");
        network.push(replies);
    }
    Rig {
        device,
        written,
        network,
        received,
    }
}

/// Between bursts a late round is not made up for, as two at once would be a
/// larger burst than the one measured. A steady rate has to make it up.
fn every(pause: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(pause);
    if pause >= Duration::from_millis(10) {
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }
    tick
}

async fn settle(count: impl Fn() -> usize) -> usize {
    let mut last = count();
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = count();
        if now == last {
            return now;
        }
        last = now;
    }
}

/// Runs `rounds` of `per_flow` datagrams on every flow, both ways at once, one
/// round every `pause`, and returns the datagrams lost in each direction.
async fn run(rig: &mut Rig, rounds: usize, per_flow: usize, pause: Duration) -> (usize, usize) {
    // The datagrams that opened the flows.
    settle(|| rig.received.load(Ordering::Relaxed)).await;
    rig.received.store(0, Ordering::Relaxed);
    let sent = rounds * per_flow * FLOWS;
    let device = rig.device.clone();
    let up = tokio::spawn(async move {
        let mut tick = every(pause);
        for _ in 0..rounds {
            tick.tick().await;
            for _ in 0..per_flow {
                for flow in 0..FLOWS {
                    let _ = device.send(udp(app(flow), remote(flow), PAYLOAD));
                }
            }
        }
    });
    let down: Vec<_> = rig
        .network
        .iter()
        .map(|network| {
            let network = network.clone();
            tokio::spawn(async move {
                let mut tick = every(pause);
                for _ in 0..rounds {
                    tick.tick().await;
                    for _ in 0..per_flow {
                        let _ = network.send(vec![0u8; PAYLOAD]).await;
                    }
                }
            })
        })
        .collect();
    up.await.expect("up");
    for task in down {
        task.await.expect("down");
    }
    let received = Arc::clone(&rig.received);
    let lost_up = sent - settle(|| received.load(Ordering::Relaxed)).await;
    let mut written = 0;
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_millis(500), rig.written.recv()).await
    {
        written += 1;
    }
    (lost_up, sent - written)
}

async fn bursts(rig: &mut Rig, name: &str) -> (usize, usize) {
    let (up, down) = run(rig, 20, BURST, Duration::from_millis(50)).await;
    let sent = 20 * BURST * FLOWS;
    println!("{name} bursts of {BURST} x {PAYLOAD} on {FLOWS} flows: lost {up}/{sent} to the network, {down}/{sent} to the app");
    (up, down)
}

/// 300 Mbit/s each way, spread over the flows, for one second.
async fn steady(rig: &mut Rig, name: &str) {
    let per_ms: usize = 300_000_000 / 8 / PAYLOAD / 1000 + 1;
    let per_flow = 4;
    let pause = Duration::from_micros((per_flow * FLOWS * 1000 / per_ms) as u64);
    let rounds = 1_000_000 / pause.as_micros() as usize;
    let start = Instant::now();
    let (up, down) = run(rig, rounds, per_flow, pause).await;
    let sent = rounds * per_flow * FLOWS;
    println!("{name} steady 300 Mbit/s: lost {up}/{sent} to the network, {down}/{sent} to the app ({:?})", start.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn userspace_bursts_survive() {
    let mut rig = userspace().await;
    assert_eq!(bursts(&mut rig, "userspace").await, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_bursts_survive() {
    let mut rig = rewrite().await;
    assert_eq!(bursts(&mut rig, "rewrite").await, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn measure_steady_rate() {
    steady(&mut userspace().await, "userspace").await;
    steady(&mut rewrite().await, "rewrite").await;
}

/// A browser restoring its session, against the limits of a phone.
#[tokio::test]
async fn six_hundred_connections_are_accepted() {
    let mut stack = Stack::new(Config::new(OVERLAY, 24)).expect("stack");
    let mut accepted = 0;
    // Half a thousand dials in flight at once, then the rest.
    for (from, count) in [(0u16, 512u16), (512, 88)] {
        let mut answers = Vec::new();
        for flow in from..from + count {
            stack.ingest(&tcp(flow, 0x02, 1_000, 0), 0);
            stack.poll(0, &mut |packet| answers.push(packet.to_vec()));
        }
        assert_eq!(answers.len(), usize::from(count), "every SYN is answered");
        for answer in answers {
            assert_eq!(answer[33] & 0x17, 0x12, "SYN-ACK");
            let flow = u16::from_be_bytes([answer[22], answer[23]]) - 40_000;
            let seq = u32::from_be_bytes([answer[24], answer[25], answer[26], answer[27]]);
            stack.ingest(&tcp(flow, 0x10, 1_001, seq.wrapping_add(1)), 0);
            stack.poll(0, &mut |_| {});
            while stack.take_tcp_flow().is_some() {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 600);
}

fn tcp(flow: u16, flags: u8, seq: u32, ack: u32) -> Vec<u8> {
    let mut p = udp(
        SocketAddr::from((APP, 40_000 + flow)),
        SocketAddr::from((REMOTE, 80)),
        12,
    );
    p[9] = 6;
    p[10..12].fill(0);
    let sum = !fold(&p[..20], 0);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32..36].copy_from_slice(&[0x50, flags, 0xff, 0xff]);
    p[36..40].fill(0);
    let pseudo = fold(&p[12..20], 6 + 20);
    let sum = !fold(&p[20..], u32::from(pseudo));
    p[36..38].copy_from_slice(&sum.to_be_bytes());
    p
}
