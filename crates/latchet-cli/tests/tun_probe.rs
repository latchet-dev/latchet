//! End to end probe for the TUN device adapter.
//!
//! This test needs a real TUN device and permission to create network
//! interfaces. It is a normal test, not an ignored one: when the environment
//! does not provide the device it reports that clearly and returns, so the
//! rest of the test suite still passes on machines without /dev/net/tun.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use latchet_cli::sys::tun::{TunConfig, TunDevice};
use latchet_cli::tun::{device_address, RoutePlan, SystemRunner};
use latchet_tun::{Config, Event, Stack};

const NODE_ADDR: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 3);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const PREFIX_LEN: u8 = 24;
const PEER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
const PEER_PORT: u16 = 8000;
const PAYLOAD_BYTES: usize = 64 * 1024;

#[tokio::test]
async fn tcp_roundtrip_through_tun_device() {
    let device = match TunDevice::open(&TunConfig::new(NODE_ADDR, 1500)) {
        Ok(device) => device,
        Err(error) => {
            eprintln!(
                "skipping TUN probe: cannot create a TUN device ({error}). \n\
                 Run it where /dev/net/tun exists and the process has CAP_NET_ADMIN, \n\
                 for example through the project's TUN-enabled development wrapper."
            );
            return;
        }
    };
    eprintln!("TUN probe using interface {}", device.name());
    // The device carries a host address only; the peer gets its own route, as
    // the bridge gives every peer.
    let route = RoutePlan::new(PEER_ADDR, 32, device.name()).expect("route plan");
    route.add(&SystemRunner).expect("peer route");
    device_address(&SystemRunner, device.name(), NODE_ADDR, true).expect("address");

    let stack = Stack::new(Config::new(OVERLAY, PREFIX_LEN)).expect("stack");
    let (events_tx, mut events_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        if let Err(error) = latchet_tun::run(stack, device, events_tx).await {
            eprintln!("stack stopped: {error}");
        }
    });
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            if let Event::Tcp(flow) = event {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = tokio::io::split(flow);
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        }
    });

    let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let exchanged = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || exchange(&payload)),
    )
    .await
    .expect("TUN exchange timed out")
    .expect("client thread panicked")
    .expect("TUN exchange failed");
    assert_eq!(exchanged.len(), expected.len(), "echo length differs");
    assert!(exchanged == expected, "echo payload differs");
}

fn exchange(payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let address = std::net::SocketAddr::from((PEER_ADDR, PEER_PORT));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match TcpStream::connect_timeout(&address, Duration::from_millis(500)) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    };
    stream.set_nodelay(true)?;
    let mut writer = stream.try_clone()?;
    let payload = payload.to_vec();
    let sender = std::thread::spawn(move || -> std::io::Result<()> {
        writer.write_all(&payload)?;
        writer.shutdown(Shutdown::Write)
    });
    let mut received = Vec::new();
    stream.read_to_end(&mut received)?;
    sender
        .join()
        .map_err(|_| std::io::Error::other("sender thread panicked"))??;
    Ok(received)
}
