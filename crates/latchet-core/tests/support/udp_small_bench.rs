//! Opt-in release measurement for small datagrams through a direct session.

use super::*;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};

const BURST: usize = 32;
const WARMUP: usize = 8_192;
const PACKETS: usize = 131_072;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in release benchmark; use lab/bench-udp-small.sh"]
async fn throughput() {
    for size in [64, 512] {
        let pair = start_pair(
            NodePlan::new("server", Ipv4Addr::new(100, 64, 0, 1)).allow_in(vec![udp(5000)]),
            NodePlan::new("client", Ipv4Addr::new(100, 64, 0, 2))
                .allow_out(vec![udp(5000)])
                .peer_services(vec![service(Proto::Udp, 5000)]),
        )
        .await;
        let mut listener = pair.a.layer.listen_udp(5000).expect("listen UDP");
        let (send, receive) = timeout(STEP, async {
            let (send, receive) = tokio::join!(
                pair.b.layer.associate_udp(pair.a.id(), 5000),
                listener.accept()
            );
            (send.expect("associate UDP"), receive.expect("accept UDP").0)
        })
        .await
        .expect("open UDP association");

        let mut payload = vec![0; size];
        let mut exchange = async |start: usize, count: usize| {
            for first in (start..start + count).step_by(BURST) {
                for sequence in first..first + BURST {
                    payload[..8].copy_from_slice(&(sequence as u64).to_le_bytes());
                    send.send(&payload).expect("send datagram");
                }
                let mut seen = 0u32;
                for _ in 0..BURST {
                    let packet = receive.recv().await.expect("receive datagram");
                    assert_eq!(packet.len(), size);
                    let sequence = u64::from_le_bytes(packet[..8].try_into().unwrap()) as usize;
                    assert!((first..first + BURST).contains(&sequence));
                    let bit = 1 << (sequence - first);
                    assert_eq!(seen & bit, 0, "duplicate datagram");
                    seen |= bit;
                }
            }
        };
        // Keep the outstanding window bounded and exclude handshake and warmup.
        // Only delivered, distinct datagrams count; a lossy sample fails.
        timeout(STEP, exchange(0, WARMUP))
            .await
            .expect("UDP warmup");
        let start = Instant::now();
        timeout(STEP, exchange(WARMUP, PACKETS))
            .await
            .expect("UDP sample did not deliver all datagrams");
        report("session_udp", size, start);
        drop((send, receive));
        let deadline = Duration::from_millis(200);
        tokio::join!(
            pair.a.layer.shutdown(deadline),
            pair.b.layer.shutdown(deadline)
        );
        for reader in pair.a._readers.iter().chain(&pair.b._readers) {
            reader.abort();
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (send, receive) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut send = send.unwrap();
        send.set_nodelay(true).unwrap();
        let mut receive = receive.unwrap().0;
        let mut received = vec![0; size];
        let mut exchange = async |count: usize| {
            for _ in (0..count).step_by(BURST) {
                let (sent, read) = tokio::join!(
                    async {
                        for _ in 0..BURST {
                            send.write_all(&payload).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    },
                    async {
                        for _ in 0..BURST {
                            receive.read_exact(&mut received).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    },
                );
                sent.expect("write TCP payload");
                read.expect("read TCP payload");
            }
        };
        timeout(STEP, exchange(WARMUP)).await.expect("TCP warmup");
        let start = Instant::now();
        timeout(STEP, exchange(PACKETS)).await.expect("TCP sample");
        report("bare_tcp", size, start);
    }
}

fn report(path: &str, size: usize, start: Instant) {
    let seconds = start.elapsed().as_secs_f64();
    let packets_per_second = PACKETS as f64 / seconds;
    let mbps = packets_per_second * size as f64 * 8.0 / 1_000_000.0;
    println!(
        "udp-small {path} bytes={size} packets={PACKETS} seconds={seconds:.6} pps={packets_per_second:.0} mbps={mbps:.3}"
    );
}
