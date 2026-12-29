//! Memory a connection keeps for streams that have ended.
//!
//! QUIC reuses the receive state of finished streams. If it also kept the list
//! of received chunks at the largest size a stream ever needed, a connection
//! that carries many short streams would grow for as long as it lives. The
//! allocator below counts the bytes that are allocated and not freed, and the
//! test compares them before and after many streams that each receive a burst.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_core::tls::{Identity, OnlyKey, PeerFilter};
use latchet_core::transport::udp::{Config, PeerKey, PeerSocket, Sender};
use latchet_core::transport::{PeerConn, Transport};
use tokio::net::UdpSocket;
use tokio::time::timeout;

static LIVE: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is forwarded to the system allocator unchanged; the
// wrapper only keeps the number of allocated bytes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the pointer came from System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const STEP: Duration = Duration::from_secs(30);
/// Streams that end before the first measurement, so that everything the
/// connection allocates once is already there.
const WARM_UP: usize = 16;
const STREAMS: usize = 200;
/// Separate writes on each stream while its reader is not reading.
const WRITES: usize = 256;

#[derive(Debug)]
struct ToPeer {
    socket: Arc<UdpSocket>,
    destination: SocketAddr,
}

impl Sender for ToPeer {
    fn send(&self, _peer: PeerKey, datagram: &[u8]) {
        // A datagram the kernel does not take is lost, and QUIC recovers.
        let _ = self.socket.try_send_to(datagram, self.destination);
    }
}

fn transport(
    identity: Arc<Identity>,
    udp: Arc<UdpSocket>,
    remote: SocketAddr,
    remote_key: PeerKey,
) -> Transport {
    let socket = PeerSocket::new(
        udp.local_addr().expect("local address"),
        Arc::new(ToPeer {
            socket: udp.clone(),
            destination: remote,
        }),
        Config::default(),
    );
    socket.register_peer(remote_key).expect("register peer");
    let deliver = socket.clone();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, _)) = udp.recv_from(&mut buffer).await {
            deliver.deliver(remote_key, &buffer[..len]);
        }
    });
    let allowed: Arc<dyn PeerFilter> = Arc::new(OnlyKey::new(remote_key));
    Transport::new(identity, socket, allowed).expect("transport")
}

/// One stream whose data arrives in many pieces before anything is read.
async fn burst(from: &PeerConn, to: &PeerConn) {
    let (mut send, mut answer) = from.open_bi().await.expect("open");
    for _ in 0..WRITES {
        send.write_all(&[0x5a; 16]).await.expect("write");
        // Lets the connection send this piece before the next one is written.
        tokio::task::yield_now().await;
    }
    send.finish().expect("finish");
    let (mut back, mut recv) = to.accept_bi().await.expect("accept");
    tokio::time::sleep(Duration::from_millis(2)).await;
    let data = recv.read_to_end(WRITES * 16).await.expect("read");
    assert_eq!(data.len(), WRITES * 16);
    back.finish().expect("finish the answer");
    answer.read_to_end(0).await.expect("the answer ends");
}

#[tokio::test]
async fn finished_streams_do_not_keep_their_receive_buffers() {
    let (a, b) = (
        Arc::new(Identity::generate().expect("identity a")),
        Arc::new(Identity::generate().expect("identity b")),
    );
    let (a_key, b_key) = (a.node_key(), b.node_key());
    let bind = || async { Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind")) };
    let (a_udp, b_udp) = (bind().await, bind().await);
    let (a_addr, b_addr) = (a_udp.local_addr().unwrap(), b_udp.local_addr().unwrap());
    let a = transport(a, a_udp, b_addr, b_key);
    let b = transport(b, b_udp, a_addr, a_key);
    let (from, to) = timeout(STEP, async { tokio::join!(a.connect(b_key), b.accept()) })
        .await
        .expect("connect in time");
    let (from, to) = (from.expect("connect"), to.expect("accept"));

    let live = timeout(STEP, async {
        for _ in 0..WARM_UP {
            burst(&from, &to).await;
        }
        let before = LIVE.load(Ordering::Relaxed);
        for _ in 0..STREAMS {
            burst(&from, &to).await;
        }
        (before, LIVE.load(Ordering::Relaxed))
    })
    .await
    .expect("the streams end in time");
    let per_stream = live.1.saturating_sub(live.0) / STREAMS;
    println!(
        "live bytes before {} after {}, {per_stream} per stream",
        live.0, live.1
    );
    assert!(
        per_stream < 512,
        "each finished stream still holds {per_stream} bytes"
    );
}
