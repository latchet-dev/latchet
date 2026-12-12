//! The DNS of `--local-proxy` on a machine without a TUN device.
//!
//! A proxy application that decides by IP address needs an answer for a private
//! name, and it must not ask the public DNS for it. This answers those names on
//! the UDP port of the local proxy with one reserved address that nothing
//! routes to (the private network is reached through the proxy, by name), using
//! the answerer of the TUN mode so both agree on which names exist.
//!
//! The answerer is part of the TUN crate, which is not built for Windows; there
//! the proxy and its documents work without this DNS.

use std::net::SocketAddrV4;

use latchet_core::node::Node;
use latchet_proto::errors::ErrorObject;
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

/// Starts the answerer on `listen`, or does nothing where it is not available.
pub async fn start(node: Node, listen: SocketAddrV4) -> Result<Option<LocalDns>, ErrorObject> {
    imp::start(node, listen).await
}

#[cfg(unix)]
mod imp {
    use std::net::SocketAddrV4;

    use latchet_core::node::Node;
    use latchet_proto::errors::{ErrorCode, ErrorObject};
    use latchet_tun::dns::{Records, Responder, MAX_MESSAGE};

    use super::LocalDns;

    pub(super) async fn start(
        node: Node,
        listen: SocketAddrV4,
    ) -> Result<Option<LocalDns>, ErrorObject> {
        let socket = tokio::net::UdpSocket::bind(listen).await.map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The local proxy's DNS cannot listen on UDP {listen}: {error}."),
            )
            .with_hint("Pick another port with --local-proxy=ADDRESS:PORT, or stop the program that uses it.")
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
            let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
                return;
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
}

#[cfg(windows)]
mod imp {
    use std::net::SocketAddrV4;

    use latchet_core::node::Node;
    use latchet_proto::errors::ErrorObject;

    use super::LocalDns;

    pub(super) async fn start(
        _node: Node,
        _listen: SocketAddrV4,
    ) -> Result<Option<LocalDns>, ErrorObject> {
        tracing::warn!(
            "the local proxy's DNS is not available on Windows; the proxy and its documents are"
        );
        Ok(None)
    }
}
