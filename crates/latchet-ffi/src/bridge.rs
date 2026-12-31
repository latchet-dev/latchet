//! Carrying one network stream over a local socket pair.
//!
//! Nothing is parsed here: the library copies bytes between the stream the SDK
//! gave it and the descriptor the caller holds. A half-close on either side is
//! propagated as a half-close on the other, which is what makes the descriptor
//! behave like an ordinary socket.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::sys::RustEnd;

/// Bridge copy buffer size per direction on memory-first targets.
const MEMORY_FIRST_BRIDGE_BUFFER: usize = 4096;

/// Copies bytes in both directions until both sides are done.
///
/// The first side is the network stream, the second the library's end of the
/// caller's socket pair. When one direction ends the other side's write half is
/// shut down, so the caller sees end of file and its peer sees a FIN.
///
/// The copy stops at the first error, so what the caller wrote goes first: it
/// still leaves when the caller closed the descriptor before reading everything.
pub(crate) async fn run<S>(mut stream: S, mut local: RustEnd) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if latchet_core::sys::MEMORY_FIRST {
        // Halves per-stream resident buffers when many bridged sockets sit idle
        // while keeping mobile single-stream throughput well above target.
        tokio::io::copy_bidirectional_with_sizes(
            &mut local,
            &mut stream,
            MEMORY_FIRST_BRIDGE_BUFFER,
            MEMORY_FIRST_BRIDGE_BUFFER,
        )
        .await?;
    } else {
        tokio::io::copy_bidirectional(&mut local, &mut stream).await?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::fd::FromRawFd;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::run;

    /// The two ends of one pair: the caller's stream and the library's end.
    fn pair() -> (tokio::net::UnixStream, crate::sys::RustEnd) {
        let (descriptor, local) = crate::sys::pair().expect("a socket pair");
        // SAFETY: the descriptor is owned by this test and was just created.
        let stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(descriptor) };
        stream.set_nonblocking(true).expect("nonblocking");
        let stream = tokio::net::UnixStream::from_std(stream).expect("tokio stream");
        (stream, local)
    }

    /// The descriptor the caller receives behaves like a socket: bytes cross in
    /// both directions.
    #[tokio::test]
    async fn a_stream_crosses_the_descriptor_both_ways() {
        let (stream_side, mut app_side) = tokio::io::duplex(64);
        let (mut caller, local) = pair();
        let pump = tokio::spawn(run(stream_side, local));

        caller.write_all(b"ping").await.expect("write to the pair");
        let mut buffer = [0u8; 4];
        app_side
            .read_exact(&mut buffer)
            .await
            .expect("read from the network side");
        assert_eq!(&buffer, b"ping");

        app_side.write_all(b"pong").await.expect("write back");
        caller
            .read_exact(&mut buffer)
            .await
            .expect("read from the pair");
        assert_eq!(&buffer, b"pong");
        pump.abort();
    }

    /// A half-close on the network side reaches the caller as end of file, and
    /// a half-close by the caller reaches the network side as end of file.
    #[tokio::test]
    async fn half_close_propagates_in_both_directions() {
        let (stream_side, mut app_side) = tokio::io::duplex(64);
        let (mut caller, local) = pair();
        let pump = tokio::spawn(run(stream_side, local));

        app_side.write_all(b"last").await.expect("write");
        app_side.shutdown().await.expect("shut the stream down");
        let mut rest = Vec::new();
        caller
            .read_to_end(&mut rest)
            .await
            .expect("read to end of file");
        assert_eq!(rest, b"last");

        caller.write_all(b"final").await.expect("write to the pair");
        caller.shutdown().await.expect("shut the pair down");
        let mut rest = Vec::new();
        app_side
            .read_to_end(&mut rest)
            .await
            .expect("read the network side to end of file");
        assert_eq!(rest, b"final");
        pump.abort();
    }
}
