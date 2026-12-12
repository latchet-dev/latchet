//! The DNS of `--local-proxy` on a machine without a TUN device.
//!
//! A proxy application that decides by IP address needs an answer for a private
//! name, and it must not ask the public DNS for it. This answers those names on
//! the UDP port of the local proxy with one reserved address that nothing
//! routes to (the private network is reached through the proxy, by name), using
//! the answerer of the TUN mode so both agree on which names exist.

use std::net::SocketAddrV4;

use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_tun::dns::{Records, Responder, MAX_MESSAGE};
use tokio::task::JoinHandle;

/// A running answerer. Dropping it stops it.
pub struct LocalDns {
    task: JoinHandle<()>,
}

impl Drop for LocalDns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts the answerer on `listen`.
pub async fn start(node: Node, listen: SocketAddrV4) -> Result<Option<LocalDns>, ErrorObject> {
    let socket = tokio::net::UdpSocket::bind(listen).await.map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The local proxy's DNS cannot listen on UDP {listen}: {error}."),
        )
        .with_hint(
            "Pick another port with --local-proxy=ADDRESS:PORT, or stop the program that uses it.",
        )
    })?;
    let responder = Responder::placeholder(latchet_proto::naming::LOCAL_PROXY_PLACEHOLDER_ADDR);
    Ok(Some(LocalDns {
        task: tokio::spawn(serve(node, socket, responder)),
    }))
}

/// Answers datagrams, following the network map of the node.
///
/// The input is bounded by the answerer itself: a message larger than the
/// classic DNS limit is dropped, and an answer is never larger than that.
async fn serve(node: Node, socket: tokio::net::UdpSocket, mut responder: Responder) {
    let mut buffer = vec![0u8; MAX_MESSAGE + 1];
    let mut version = 0u64;
    loop {
        let (length, source) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            // Windows reports an answer that found no listener as an error of
            // the next receive; the socket itself is fine.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(_) => return,
        };
        if let Some(map) = node.netmap() {
            if map.version != version {
                version = map.version;
                responder.set_records(Records::from_netmap_names(&map));
            }
        }
        if let Some(reply) = responder.answer(&buffer[..length], latchet_tun::now_ms()) {
            let _ = socket.send_to(&reply, source).await;
        }
    }
}
