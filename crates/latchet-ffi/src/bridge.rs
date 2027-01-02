//! Carrying one network stream over a local socket pair.
//!
//! Nothing is parsed here: the library copies bytes between the stream the SDK
//! gave it and the descriptor the caller holds. A half-close on either side is
//! propagated as a half-close on the other, which is what makes the descriptor
//! behave like an ordinary socket.

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::atomic::Ordering;
use std::task::Poll;

use latchet_core::cut;

use crate::sys::RustEnd;

/// Bridge copy buffer size per direction on memory-first targets.
const MEMORY_FIRST_BRIDGE_BUFFER: usize = 4096;

/// Copies bytes in both directions until both sides are done.
///
/// The first side is the network stream, the second the library's end of the
/// caller's socket pair. When one direction ends the other side's write half is
/// shut down, so the caller sees end of file and its peer sees a FIN.
///
/// A caller that closed the descriptor before reading everything still has its
/// own bytes on their way. The copy then goes on until `sent`, which is ready when
/// the network stream has delivered its end or never will.
///
/// Unless the answer was passed on to its end, the library's end marks the
/// stream as broken before its descriptor closes.
pub(crate) async fn run<S>(
    mut stream: S,
    mut local: RustEnd,
    sent: impl Future<Output = ()>,
) -> std::io::Result<()>
where
    S: cut::Carried,
{
    let buffer = if latchet_core::sys::MEMORY_FIRST {
        // Halves per-stream resident buffers when many bridged sockets sit idle
        // while keeping mobile single-stream throughput well above target.
        MEMORY_FIRST_BRIDGE_BUFFER
    } else {
        cut::COPY_BUFFER
    };
    let ending = local.ending();
    let mut copy = pin!(cut::copy(&mut local, &mut stream, buffer));
    let mut sent = pin!(sent);
    poll_fn(|context| {
        if let Poll::Ready(copied) = copy.as_mut().poll(context) {
            return Poll::Ready(copied);
        }
        if ending.left.load(Ordering::Relaxed) {
            return sent.as_mut().poll(context).map(Ok);
        }
        Poll::Pending
    })
    .await
}

#[cfg(all(test, unix))]
mod tests {
    use std::future::{pending, Future};
    use std::os::fd::FromRawFd;
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::sync::oneshot;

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
        let pump = tokio::spawn(run(stream_side, local, pending()));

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
        let pump = tokio::spawn(run(stream_side, local, pending()));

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

    /// A network side that gives `data`, then ends or, when told to, breaks
    /// off, and that refuses whatever is written to it.
    struct Answer {
        data: &'static [u8],
        breaks: Option<oneshot::Receiver<()>>,
    }

    impl AsyncRead for Answer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.data.is_empty() {
                if let Some(breaks) = &mut self.breaks {
                    let _ = std::task::ready!(Pin::new(breaks).poll(cx));
                    return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
                }
            }
            buffer.put_slice(std::mem::take(&mut self.data));
            Poll::Ready(Ok(()))
        }
    }

    impl super::cut::Carried for Answer {}

    impl AsyncWrite for Answer {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// What the caller reads is followed by an end of file either way; the flag
    /// tells a broken answer from a finished one, and is set by the time the end
    /// of file arrives.
    #[tokio::test]
    async fn only_an_answer_that_broke_off_is_marked() {
        for breaks in [false, true] {
            let (mut caller, local) = pair();
            let ending = local.ending();
            let (now, when) = oneshot::channel();
            let pump = tokio::spawn(run(
                Answer {
                    data: b"part",
                    breaks: breaks.then_some(when),
                },
                local,
                pending(),
            ));
            let mut got = [0u8; 4];
            caller.read_exact(&mut got).await.expect("the bytes");
            assert_eq!(&got, b"part");
            let _ = now.send(());
            let mut rest = Vec::new();
            caller.read_to_end(&mut rest).await.expect("end of file");
            assert!(rest.is_empty());
            assert_eq!(ending.broken.load(Ordering::Acquire), breaks);
            pump.abort();
        }
    }

    /// The other direction failing afterwards does not take back an end that
    /// was passed on in order.
    #[tokio::test]
    async fn a_later_failure_does_not_mark_a_finished_answer() {
        let (mut caller, local) = pair();
        let ending = local.ending();
        let pump = tokio::spawn(run(
            Answer {
                data: b"all",
                breaks: None,
            },
            local,
            pending(),
        ));
        let mut got = Vec::new();
        caller.read_to_end(&mut got).await.expect("end of file");
        caller.write_all(b"more").await.expect("write to the pair");
        pump.await.expect("the task").expect_err("nobody takes it");
        assert!(!ending.broken.load(Ordering::Acquire));
    }

    /// A peer can answer early and take no more of the request.
    #[tokio::test]
    async fn an_early_answer_arrives_while_the_caller_still_sends() {
        let (mut caller, local) = pair();
        let ending = local.ending();
        caller.write_all(b"upload").await.expect("write");
        let answer = Answer {
            data: b"denied",
            breaks: None,
        };
        run(answer, local, pending()).await.expect_err("refused");
        let mut got = Vec::new();
        caller.read_to_end(&mut got).await.expect("end of file");
        assert_eq!(got, b"denied");
        assert!(!ending.broken.load(Ordering::Acquire));
    }

    /// The peer reads on only once its answer is out of the way.
    #[tokio::test]
    async fn an_answer_nobody_takes_does_not_hold_up_what_was_sent() {
        let (stream_side, mut peer) = tokio::io::duplex(64);
        let (mut caller, local) = pair();
        let pump = tokio::spawn(run(stream_side, local, pending()));
        caller.write_all(&[7; 1000]).await.expect("write");
        drop(caller);
        let mut got = Vec::new();
        let peer = async {
            peer.write_all(&[7; 100_000]).await.expect("answer");
            peer.read_to_end(&mut got).await.expect("read to the end");
        };
        let limit = std::time::Duration::from_secs(10);
        tokio::time::timeout(limit, peer).await.expect("not stuck");
        assert_eq!(got.len(), 1000);
        pump.abort();
    }

    /// The peer is still answering when the caller closes. What the caller wrote
    /// before arrives whole, whether or not it had read all of the answer.
    #[tokio::test]
    async fn a_caller_that_closes_early_still_sends_everything() {
        for unread in [false, true] {
            let (stream_side, mut peer) = tokio::io::duplex(64);
            let (mut caller, local) = pair();
            let pump = tokio::spawn(run(stream_side, local, pending()));
            let sent = vec![7u8; 100_000];
            caller.write_all(&sent).await.expect("write to the pair");
            if unread {
                peer.write_all(b"unread").await.expect("answer");
                caller.readable().await.expect("the answer is here");
            }
            drop(caller);
            let mut got = vec![0u8; 1000];
            for _ in 0..3 {
                peer.write_all(b"more").await.expect("answer");
                peer.read_exact(&mut got[..100]).await.expect("read");
            }
            got.truncate(300);
            peer.read_to_end(&mut got).await.expect("read to the end");
            assert_eq!(got.len(), sent.len(), "unread {unread}");
            pump.abort();
        }
    }
}
