//! The DNS of `--local-proxy` on a machine without a TUN device.
//!
//! A proxy application that decides by IP address needs an answer for a private
//! name, and it must not ask the public DNS for it. This answers those names on
//! the UDP port of the local proxy with one reserved address that nothing
//! routes to (the private network is reached through the proxy, by name), using
//! the answerer of the TUN mode so both agree on which names exist.

use std::net::SocketAddrV4;
use std::sync::Arc;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_tun::dns::{Records, Responder};
use tokio::task::JoinHandle;

use latchet_tun::networks::{Networks, View};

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
pub async fn start(
    networks: Arc<Networks>,
    listen: SocketAddrV4,
) -> Result<Option<LocalDns>, ErrorObject> {
    let socket = tokio::net::UdpSocket::bind(listen).await.map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The local proxy's DNS cannot listen on UDP {listen}: {error}."),
        )
        .with_hint(
            "Pick another loopback port with `latchet set local-proxy 127.0.0.1:PORT` (or `latchet up --local-proxy=127.0.0.1:PORT`), or stop the program that uses it.",
        )
    })?;
    let responder = Responder::placeholder(latchet_proto::naming::LOCAL_PROXY_PLACEHOLDER_ADDR);
    Ok(Some(LocalDns {
        task: tokio::spawn(serve(networks, socket, responder)),
    }))
}

/// The size of the buffer a DNS socket receives into.
///
/// Larger than any message the answerer takes, so an oversized datagram
/// arrives whole and is dropped by the answerer instead of failing the
/// receive: Windows reports a datagram larger than the buffer as an error.
pub(super) const RECEIVE_BUFFER: usize = 4096;

/// Receives the next datagram; `None` once the socket is unusable.
pub(crate) async fn receive(
    socket: &tokio::net::UdpSocket,
    buffer: &mut [u8],
) -> Option<(usize, std::net::SocketAddr)> {
    loop {
        match socket.recv_from(buffer).await {
            Ok(received) => return Some(received),
            Err(error) if passing(&error) => continue,
            Err(_) => return None,
        }
    }
}

/// Windows' "message too long": a datagram larger than the buffer.
const WSAEMSGSIZE: i32 = 10040;

/// True for a receive error that says nothing about the socket, which is
/// still fine; ending the loop on one would let any client switch the
/// answerer off.
///
/// Windows reports an earlier answer that found no listener as an error of
/// the next receive, and a datagram too large for the buffer as one; a
/// signal can interrupt any receive.
fn passing(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::Interrupted
    ) || (cfg!(windows) && error.raw_os_error() == Some(WSAEMSGSIZE))
}

/// Answers datagrams, following the network maps.
///
/// The input is bounded by the answerer itself: a message larger than the
/// classic DNS limit is dropped, and an answer is never larger than that.
async fn serve(networks: Arc<Networks>, socket: tokio::net::UdpSocket, mut responder: Responder) {
    let mut buffer = vec![0u8; RECEIVE_BUFFER];
    let mut answered: Option<Arc<View>> = None;
    loop {
        let Some((length, source)) = receive(&socket, &mut buffer).await else {
            return;
        };
        let view = networks.current();
        if !answered
            .as_ref()
            .is_some_and(|answered| Arc::ptr_eq(answered, &view))
        {
            let records = Records::join(
                view.maps()
                    .map(|(network, map)| (network, Records::from_netmap_names(map)))
                    .collect(),
                view.ownership(),
            );
            let records = records.with_away(view.away_names());
            responder.set_records(records.with_away_short(&view.away_short_names()));
            answered = Some(view);
        }
        if let Some(reply) = responder.answer(&buffer[..length], latchet_tun::now_ms()) {
            let _ = socket.send_to(&reply, source).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_that_leave_the_socket_usable_do_not_end_the_answerer() {
        use std::io::{Error, ErrorKind};
        assert!(passing(&Error::from(ErrorKind::ConnectionReset)));
        assert!(passing(&Error::from(ErrorKind::Interrupted)));
        assert_eq!(
            passing(&Error::from_raw_os_error(WSAEMSGSIZE)),
            cfg!(windows)
        );
        assert!(!passing(&Error::from(ErrorKind::PermissionDenied)));
    }

    /// An oversized datagram is dropped and the next query still answered.
    #[tokio::test]
    async fn an_oversized_datagram_does_not_stop_the_answerer() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = socket.local_addr().expect("address");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        client.send_to(&[0u8; 1400], address).await.expect("send");
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01");
        client.send_to(&query, address).await.expect("send");
        let mut buffer = vec![0u8; RECEIVE_BUFFER];
        let (length, _) = receive(&socket, &mut buffer).await.expect("first");
        assert_eq!(length, 1400, "the whole datagram arrives");
        let (length, _) = receive(&socket, &mut buffer).await.expect("second");
        assert_eq!(&buffer[..length], &query[..]);
    }
}
