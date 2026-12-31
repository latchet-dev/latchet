//! Shared TLS identity, relay fallback TLS configuration, and dual-stack socket
//! binding helpers used by both `latchet-core` and `latchet-relay`.
#![forbid(unsafe_code)]

pub mod socket;
pub mod tls;

mod sys {
    use std::io;

    #[cfg(unix)]
    pub(crate) fn set_reuse_port(socket: &socket2::Socket) -> io::Result<()> {
        socket.set_reuse_port(true)
    }

    #[cfg(not(unix))]
    pub(crate) fn set_reuse_port(_socket: &socket2::Socket) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "reuse port groups are not supported on this platform",
        ))
    }
}
