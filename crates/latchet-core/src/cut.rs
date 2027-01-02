//! Ending a stream that was cut off with an error.
//!
//! An ordinary end of stream says that everything was sent. When one side of a
//! relayed connection breaks off, the other side must not be told that: it would
//! take half a file for the whole. The streams of the network do this when asked
//! with [`crate::session::TcpStream::reset_unless_finished`].

use std::future::{pending, poll_fn};
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{timeout, Instant};

/// Bytes of the copy buffer of each direction.
pub const COPY_BUFFER: usize = 8 * 1024;

/// A broken connection is reset once nothing has moved for this long, and no
/// bytes are known to wait for a reader. The peer needs the time to read what its
/// transport has already acknowledged.
const QUIET: Duration = Duration::from_secs(1);

/// Past this many bytes the wait is longer: a peer that reads slowly says so
/// only once per eighth of its window, which grows with what it reads.
const LARGE: u64 = 320 * 1024;

/// The longest a broken connection is kept, however slow its reader is.
pub const DRAIN_TIME: Duration = Duration::from_secs(120);

/// A local connection that is reset when it is dropped before its write side was
/// shut down, so no exit path, a cancelled task included, can pass a cut-off
/// stream on as a finished one.
#[derive(Debug)]
pub struct LocalStream {
    stream: TcpStream,
    finished: bool,
}

impl LocalStream {
    /// Takes over a connection whose write side is open.
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    /// Makes the drop reset the connection although its write side is shut down.
    pub fn abandon(&mut self) {
        self.finished = false;
    }

    /// Whether the other end has acknowledged everything. Only known once the
    /// write side is shut down.
    pub fn delivered(&self) -> bool {
        crate::sys::delivered(&self.stream)
    }
}

impl Drop for LocalStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.stream.set_zero_linger();
        }
    }
}

impl AsyncRead for LocalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    /// The only place a connection counts as finished: a copy shuts it down
    /// after the other side ended its sending and every byte was written.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        result
    }
}

/// What the other end of a stream has not received of what was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undelivered {
    /// This many bytes.
    Bytes(u64),
    /// Not known: a number that changes while something is on its way.
    Moving(u64),
}

/// A stream that is copied to another one.
pub trait Carried: AsyncRead + AsyncWrite + Unpin + Send {
    /// See [Undelivered].
    fn undelivered(&mut self) -> Undelivered {
        Undelivered::Bytes(0)
    }
}

impl<T: Carried + ?Sized> Carried for &mut T {
    fn undelivered(&mut self) -> Undelivered {
        (**self).undelivered()
    }
}

impl<T: Carried + ?Sized> Carried for Box<T> {
    fn undelivered(&mut self) -> Undelivered {
        (**self).undelivered()
    }
}

impl Carried for DuplexStream {}

impl Carried for TcpStream {
    fn undelivered(&mut self) -> Undelivered {
        crate::sys::undelivered(self)
    }
}

impl Carried for LocalStream {
    fn undelivered(&mut self) -> Undelivered {
        self.stream.undelivered()
    }
}

impl Carried for tokio_rustls::server::TlsStream<TcpStream> {
    fn undelivered(&mut self) -> Undelivered {
        self.get_mut().0.undelivered()
    }
}

/// One direction of a copy.
struct Way {
    buffer: Box<[u8]>,
    /// The part of the buffer that is not written yet.
    left: std::ops::Range<usize>,
    copied: u64,
    flushed: bool,
    /// The source has sent everything.
    ended: bool,
    over: bool,
    /// The side that failed takes nothing any more, whatever its socket says.
    source_lost: bool,
    /// What a write to the target failed with.
    write_error: Option<ErrorKind>,
}

impl Way {
    fn new(buffer: usize) -> Self {
        Self {
            buffer: vec![0; buffer].into_boxed_slice(),
            left: 0..0,
            copied: 0,
            flushed: true,
            ended: false,
            over: false,
            source_lost: false,
            write_error: None,
        }
    }

    /// The write that failed took the error of the connection with it, so the
    /// other direction would read an ordinary end.
    fn took_error(&self) -> bool {
        self.write_error
            .is_some_and(|kind| kind != ErrorKind::BrokenPipe)
    }

    /// Reads only when everything before is written, so an error of the source
    /// never overtakes its data.
    fn poll(
        &mut self,
        from: &mut dyn Carried,
        mut to: &mut dyn Carried,
        from_broke: bool,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.over {
            // What a failed source sent may still wait in a buffer of TLS.
            if !self.flushed {
                let _ = ready!(Pin::new(&mut to).poll_flush(context));
                self.flushed = true;
            }
            return Poll::Ready(Ok(()));
        }
        let result = ready!(self.advance(from, to, from_broke, context));
        self.over = true;
        Poll::Ready(result)
    }

    fn advance(
        &mut self,
        mut from: &mut dyn Carried,
        mut to: &mut dyn Carried,
        from_broke: bool,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            while !self.left.is_empty() {
                let data = &self.buffer[self.left.clone()];
                match ready!(Pin::new(&mut to).poll_write(context, data)) {
                    Ok(0) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                    Ok(count) => {
                        self.left.start += count;
                        self.copied += count as u64;
                        self.flushed = false;
                    }
                    Err(error) => {
                        self.write_error = Some(error.kind());
                        return Poll::Ready(Err(error));
                    }
                }
            }
            if self.ended {
                return Pin::new(&mut to).poll_shutdown(context);
            }
            let mut read = ReadBuf::new(&mut self.buffer);
            match Pin::new(&mut from).poll_read(context, &mut read) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    self.source_lost = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    if !self.flushed {
                        ready!(Pin::new(&mut to).poll_flush(context))?;
                        self.flushed = true;
                    }
                    return Poll::Pending;
                }
            }
            self.left = 0..read.filled().len();
            self.ended = self.left.is_empty();
            if self.ended && from_broke {
                return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
            }
        }
    }
}

/// Two streams that are copied to each other.
///
/// They are trait objects so that the copy is compiled once and not again for
/// every pair of stream types.
struct Pair<'a> {
    first: &'a mut dyn Carried,
    second: &'a mut dyn Carried,
    there: Way,
    back: Way,
}

impl<'a> Pair<'a> {
    fn new(first: &'a mut dyn Carried, second: &'a mut dyn Carried, buffer: usize) -> Self {
        Self {
            first,
            second,
            there: Way::new(buffer),
            back: Way::new(buffer),
        }
    }

    /// Ready when both directions are over, and once for each that fails.
    fn poll(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (first, second) = (&mut *self.first, &mut *self.second);
        let there = self
            .there
            .poll(first, second, self.back.took_error(), context)?;
        let back = self
            .back
            .poll(second, first, self.there.took_error(), context)?;
        if there.is_pending() || back.is_pending() {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn undelivered(&mut self) -> [Undelivered; 2] {
        let first = (!self.there.source_lost && self.back.write_error.is_none())
            .then(|| self.first.undelivered());
        let second = (!self.back.source_lost && self.there.write_error.is_none())
            .then(|| self.second.undelivered());
        [first, second].map(|left| left.unwrap_or(Undelivered::Bytes(0)))
    }
}

/// Copies both ways until both sides are done. An error ends only its own
/// direction: the other one still hands over what there is, whichever side it
/// comes from. With `settle` this then waits for what was written to arrive,
/// because a reset discards what is on its way. [QUIET] says when that is over, at
/// the latest after `limit`.
async fn run(mut pair: Pair<'_>, settle: bool, limit: Duration) -> io::Result<()> {
    let Err(mut error) = poll_fn(|context| pair.poll(context)).await else {
        return Ok(());
    };
    // Nothing more can arrive on a stream whose connection is gone.
    let gone = matches!(
        error.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::NotConnected
    );
    let broke = Instant::now();
    let mut before = None;
    loop {
        let undelivered = if settle {
            pair.undelivered()
        } else {
            [Undelivered::Bytes(0); 2]
        };
        let now = (pair.there.copied, pair.back.copied, undelivered);
        let waits = |left: &Undelivered| matches!(left, Undelivered::Bytes(1..));
        let quiet = before == Some(now) || gone && undelivered == [Undelivered::Bytes(0); 2];
        let over = quiet && !undelivered.iter().any(waits);
        if over || broke.elapsed() >= limit {
            return Err(error);
        }
        before = Some(now);
        let rest = async {
            while let Err(later) = poll_fn(|context| pair.poll(context)).await {
                error = later;
            }
            if settle {
                pending::<()>().await;
            }
        };
        let large = now.0.max(now.1) > LARGE;
        if timeout(QUIET * if large { 3 } else { 1 }, rest)
            .await
            .is_ok()
        {
            return Err(error);
        }
    }
}

/// Copies both ways until both sides are done or one of them broke off and the
/// other has handed over what it had.
pub async fn copy(
    first: &mut dyn Carried,
    second: &mut dyn Carried,
    buffer: usize,
) -> io::Result<()> {
    run(Pair::new(first, second, buffer), false, DRAIN_TIME).await
}

/// Copies both ways until both sides are done, or until what was sent before a
/// break has arrived and the caller can drop the streams to pass the break on.
pub async fn carry(first: &mut dyn Carried, second: &mut dyn Carried) -> io::Result<()> {
    run(Pair::new(first, second, COPY_BUFFER), true, DRAIN_TIME).await
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(3);

    /// A side that gives `data`, and an end once a write failed with `refuses`.
    struct Refusing {
        data: &'static [u8],
        refuses: ErrorKind,
        refused: bool,
    }

    impl Carried for Refusing {}

    impl AsyncRead for Refusing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.data.is_empty() && !self.refused {
                return Poll::Pending;
            }
            buffer.put_slice(std::mem::take(&mut self.data));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Refusing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.refused = true;
            Poll::Ready(Err(self.refuses.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Whichever side is given first. A reset that a failed write reported is
    /// not reported again, and the end that is read instead is none.
    #[tokio::test]
    async fn the_other_direction_goes_on_after_a_refused_write() {
        for swapped in [false, true] {
            for refuses in [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset] {
                let mut side = Refusing {
                    data: b"last words",
                    refuses,
                    refused: false,
                };
                let (mut near, mut far) = duplex(64);
                far.write_all(b"request").await.unwrap();
                let result = if swapped {
                    carry(&mut near, &mut side).await
                } else {
                    carry(&mut side, &mut near).await
                };
                result.expect_err("a write was refused");
                let mut got = [0; 10];
                far.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"last words");
                let end = timeout(Duration::from_millis(50), far.read(&mut got)).await;
                assert_eq!(end.is_ok(), refuses == ErrorKind::BrokenPipe, "{refuses}");
            }
        }
    }

    /// A side that reads nothing and sends nothing ends the wait by being quiet,
    /// one that never stops sending by the limit.
    #[tokio::test]
    async fn a_broken_connection_is_not_kept_for_good() {
        for endless in [false, true] {
            let (mut near, mut far) = duplex(64);
            let mut side = Broken;
            let peer = tokio::spawn(async move {
                if !endless {
                    pending::<()>().await;
                }
                while far.write_all(b"more").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
            let started = Instant::now();
            let pair = Pair::new(&mut side, &mut near, 64);
            timeout(LIMIT * 2, run(pair, true, LIMIT))
                .await
                .expect("a bound")
                .expect_err("broken");
            assert_eq!(started.elapsed() >= LIMIT, endless);
            peer.abort();
        }
    }

    /// Its reads fail and its writes succeed.
    struct Broken;

    impl Carried for Broken {}

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The program reads slowly, and everything is in the socket already when
    /// the stream that it came from is reset.
    #[tokio::test]
    async fn a_slow_reader_gets_everything_before_the_reset() {
        const SIZE: usize = 200 * 1024;
        struct Gone(usize);
        impl Carried for Gone {}
        impl AsyncRead for Gone {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buffer: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.0 == 0 {
                    return Poll::Ready(Err(ErrorKind::ConnectionAborted.into()));
                }
                let count = self.0.min(buffer.remaining());
                buffer.put_slice(&vec![7; count]);
                self.0 -= count;
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for Gone {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(ErrorKind::ConnectionAborted.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(8 * 1024).unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(socket.connect(address), listener.accept());
        let (mut client, accepted) = (client.unwrap(), accepted.unwrap().0);
        let copy =
            tokio::spawn(
                async move { carry(&mut Gone(SIZE), &mut LocalStream::new(accepted)).await },
            );
        let mut got = 0;
        let mut buffer = [0; 4096];
        let end = loop {
            tokio::time::sleep(Duration::from_millis(40)).await;
            match client.read(&mut buffer).await {
                Ok(0) => break Ok(()),
                Ok(count) => got += count,
                Err(error) => break Err(error.kind()),
            }
        };
        assert_eq!((got, end), (SIZE, Err(ErrorKind::ConnectionReset)));
        copy.await.unwrap().unwrap_err();
    }
}
