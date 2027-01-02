//! An asyncio-style reader/writer pair over one network stream.
//!
//! Reading and writing run on separate halves so a reader waiting for data never
//! blocks a writer, which is what an echo loop or an HTTP client needs. Writes
//! are queued into a bounded buffer and flushed by a task; `drain()` waits until
//! the queue has reached the stream, so a fast producer is slowed down instead of
//! growing memory without bound.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use pyo3::exceptions::{PyBufferError, PyEOFError};
use pyo3::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::py_future;
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::local_error;
use crate::types::PeerInfo;

/// Most bytes queued in the writer before the caller has to drain.
const MAX_PENDING_BYTES: usize = 1024 * 1024;
/// Most write commands queued before the caller has to drain.
const MAX_PENDING_WRITES: usize = 64;
/// Most bytes `read(-1)` buffers before it asks the caller to read in chunks.
const MAX_READ_ALL: usize = 16 * 1024 * 1024;

enum WriteCommand {
    Data(Vec<u8>),
    Flush(oneshot::Sender<()>),
    Close(oneshot::Sender<()>),
}

/// The read half and the bytes taken from it that no call has returned yet.
///
/// A read that is cancelled, by a timeout for one, must leave what it already
/// received here, or the next read would start in the middle of the stream.
struct Reader {
    half: ReadHalf<latchet::TcpStream>,
    held: Vec<u8>,
}

impl Reader {
    /// Reads once from the stream into `held`; 0 is the end of the stream.
    async fn fill(&mut self, limit: usize) -> std::io::Result<usize> {
        self.held.reserve(limit.clamp(1, 64 * 1024));
        self.half.read_buf(&mut self.held).await
    }

    /// Takes up to `n` of the held bytes.
    fn take(&mut self, n: usize) -> Vec<u8> {
        let rest = self.held.split_off(n.min(self.held.len()));
        std::mem::replace(&mut self.held, rest)
    }
}

/// State shared by the connection object and its reader and writer views.
pub struct ConnInner {
    reader: tokio::sync::Mutex<Reader>,
    writer: mpsc::Sender<WriteCommand>,
    /// Tracks the send side across the split, so `wait_closed` can wait for
    /// the peer's acknowledgement instead of only for the local flush.
    ack: latchet::SendAck,
    pending: Arc<AtomicUsize>,
    closing: AtomicBool,
    eof: AtomicBool,
    finished: watch::Sender<bool>,
    peer: Option<PeerInfo>,
    port: u16,
}

impl ConnInner {
    fn new(stream: latchet::TcpStream, peer: Option<PeerInfo>, port: u16) -> Self {
        let ack = stream.send_ack();
        let (read_half, write_half) = tokio::io::split(stream);
        let (writer, commands) = mpsc::channel(MAX_PENDING_WRITES);
        let pending = Arc::new(AtomicUsize::new(0));
        // A watch channel never misses the "finished" transition, unlike a
        // notification, so wait_closed cannot hang on a late waiter.
        let (finished, _) = watch::channel(false);
        tokio::spawn(writer_task(
            write_half,
            commands,
            pending.clone(),
            finished.clone(),
        ));
        Self {
            reader: tokio::sync::Mutex::new(Reader {
                half: read_half,
                held: Vec::new(),
            }),
            writer,
            ack,
            pending,
            closing: AtomicBool::new(false),
            eof: AtomicBool::new(false),
            finished,
            peer,
            port,
        }
    }

    /// Queues bytes for the writer task without waiting.
    fn enqueue(&self, data: &[u8]) -> PyResult<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(closed_error("write to a closed connection"));
        }
        // What is already queued decides, not the size of this write: one larger
        // than the buffer could otherwise never be sent.
        if self.pending.fetch_add(data.len(), Ordering::AcqRel) >= MAX_PENDING_BYTES {
            self.pending.fetch_sub(data.len(), Ordering::AcqRel);
            return Err(PyBufferError::new_err(
                "the write buffer for this connection is full; await conn.drain() before writing more",
            ));
        }
        match self.writer.try_send(WriteCommand::Data(data.to_vec())) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.pending.fetch_sub(data.len(), Ordering::AcqRel);
                Err(PyBufferError::new_err(
                    "the writer of this connection is behind; await conn.drain() before writing more",
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.pending.fetch_sub(data.len(), Ordering::AcqRel);
                Err(closed_error("write to a closed connection"))
            }
        }
    }

    async fn flush(&self) -> PyResult<()> {
        let (ack, wait) = oneshot::channel();
        if self.writer.send(WriteCommand::Flush(ack)).await.is_err() {
            return Err(closed_error("flush a closed connection"));
        }
        wait.await.map_err(|_| {
            local_error(
                "io_error",
                "The connection closed before the queued data was written.",
                "Open a new connection.",
            )
        })
    }

    async fn shutdown(&self) {
        if self.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        let (ack, wait) = oneshot::channel();
        if self.writer.send(WriteCommand::Close(ack)).await.is_ok() {
            let _ = wait.await;
        }
    }

    /// Waits until the write side is closed and the peer acknowledged it.
    ///
    /// The local writer finishing only means the bytes reached the transport;
    /// the acknowledgement is what proves the peer received them.
    async fn wait_closed(&self) -> PyResult<()> {
        let mut finished = self.finished.subscribe();
        while !*finished.borrow() {
            if finished.changed().await.is_err() {
                return Ok(());
            }
        }
        self.ack.wait().await.map_err(|error| {
            local_error(
                "io_error",
                format!("the peer did not acknowledge the connection: {error}"),
                "The peer may have stopped reading or gone away; open a new connection.",
            )
        })
    }
}

/// Moves the queued bytes to the stream in the order they were written.
async fn writer_task(
    mut writer: WriteHalf<latchet::TcpStream>,
    mut commands: mpsc::Receiver<WriteCommand>,
    pending: Arc<AtomicUsize>,
    finished: watch::Sender<bool>,
) {
    while let Some(command) = commands.recv().await {
        match command {
            WriteCommand::Data(bytes) => {
                let len = bytes.len();
                let result = writer.write_all(&bytes).await;
                pending.fetch_sub(len, Ordering::AcqRel);
                if result.is_err() {
                    let _ = writer.shutdown().await;
                    break;
                }
            }
            WriteCommand::Flush(ack) => {
                let _ = writer.flush().await;
                let _ = ack.send(());
            }
            WriteCommand::Close(ack) => {
                let _ = writer.shutdown().await;
                let _ = ack.send(());
                break;
            }
        }
    }
    // send_replace updates the stored value even when wait_closed() has not
    // subscribed yet; watch::Sender::send drops updates with zero receivers.
    finished.send_replace(true);
}

/// A connection to a peer: both ends are independent readers and writers.
#[pyclass(module = "latchet._latchet")]
pub struct Conn {
    inner: Arc<ConnInner>,
}

impl Conn {
    /// Wraps a stream the node accepted or opened.
    pub fn new(stream: latchet::TcpStream, peer: Option<PeerInfo>, port: u16) -> Self {
        Self {
            inner: Arc::new(ConnInner::new(stream, peer, port)),
        }
    }
}

#[pymethods]
impl Conn {
    /// The peer at the other end, when the node can name it.
    #[getter]
    pub fn peer(&self) -> Option<PeerInfo> {
        self.inner.peer.clone()
    }

    /// The port that was published (accepted) or dialled (opened).
    #[getter]
    pub fn port(&self) -> u16 {
        self.inner.port
    }

    /// A view with only the read side.
    #[getter]
    pub fn reader(&self, py: Python<'_>) -> PyResult<Py<ConnReader>> {
        Py::new(
            py,
            ConnReader {
                inner: self.inner.clone(),
            },
        )
    }

    /// A view with only the write side.
    #[getter]
    pub fn writer(&self, py: Python<'_>) -> PyResult<Py<ConnWriter>> {
        Py::new(
            py,
            ConnWriter {
                inner: self.inner.clone(),
            },
        )
    }

    /// Read up to `n` bytes, or until the peer closes with `n = -1`.
    ///
    /// Returns `b""` once the peer has closed its side.
    #[pyo3(signature = (n = -1))]
    pub fn read<'py>(&self, py: Python<'py>, n: i64) -> PyResult<Bound<'py, PyAny>> {
        read_impl(self.inner.clone(), py, n)
    }

    /// Read exactly `n` bytes; raises EOFError if the peer closes early.
    pub fn readexactly<'py>(&self, py: Python<'py>, n: usize) -> PyResult<Bound<'py, PyAny>> {
        readexactly_impl(self.inner.clone(), py, n)
    }

    /// Queue the bytes and wait until they have been handed to the stream.
    pub fn write<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        self.inner.enqueue(&data)?;
        let inner = self.inner.clone();
        let len = data.len();
        py_future(py, async move {
            inner.flush().await?;
            Ok(len)
        })
    }

    /// Queue the bytes without waiting; raises BufferError when the buffer is full.
    pub fn write_nowait(&self, data: &[u8]) -> PyResult<usize> {
        self.inner.enqueue(data)?;
        Ok(data.len())
    }

    /// Wait until everything written so far has reached the stream.
    pub fn drain<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.flush().await?;
            Ok(())
        })
    }

    /// Close the write side; the read side keeps working until the peer closes.
    pub fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.shutdown().await;
            Ok(())
        })
    }

    /// Wait until the peer has acknowledged everything written on the write side.
    ///
    /// Closing only queues the FIN; this waits for the peer's transport to
    /// confirm it received your data. It does not wait for the peer's reply —
    /// keep reading until ``b""`` before shutting down the node. Raises an
    /// error when the peer stopped reading first.
    pub fn wait_closed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.wait_closed().await?;
            Ok(())
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "Conn(port={}, peer={:?})",
            self.inner.port,
            self.inner.peer.as_ref().map(|peer| peer.key())
        )
    }
}

fn read_impl<'py>(inner: Arc<ConnInner>, py: Python<'py>, n: i64) -> PyResult<Bound<'py, PyAny>> {
    if n == 0 {
        return py_future(py, async move { Ok(Vec::<u8>::new()) });
    }
    if n < 0 {
        return py_future(py, async move {
            let mut reader = inner.reader.lock().await;
            loop {
                // Checked before reading, so the refused bytes stay readable.
                if reader.held.len() > MAX_READ_ALL {
                    return Err(PyBufferError::new_err(
                        "read(-1) would buffer more than 16 MiB; read the stream in chunks",
                    ));
                }
                let read = reader
                    .fill(64 * 1024)
                    .await
                    .map_err(|error| read_error(&inner.ack, error))?;
                if read == 0 {
                    inner.eof.store(true, Ordering::Release);
                    return Ok(std::mem::take(&mut reader.held));
                }
            }
        });
    }
    let limit = usize::try_from(n).unwrap_or(usize::MAX);
    py_future(py, async move { read_chunk(inner, limit).await })
}

async fn read_chunk(inner: Arc<ConnInner>, limit: usize) -> PyResult<Vec<u8>> {
    let mut reader = inner.reader.lock().await;
    if reader.held.is_empty() {
        // `fill` caps one allocation, so `read(large_n)` cannot OOM before any
        // bytes arrive.
        let read = reader
            .fill(limit)
            .await
            .map_err(|error| read_error(&inner.ack, error))?;
        if read == 0 {
            inner.eof.store(true, Ordering::Release);
        }
    }
    Ok(reader.take(limit))
}

fn readexactly_impl<'py>(
    inner: Arc<ConnInner>,
    py: Python<'py>,
    n: usize,
) -> PyResult<Bound<'py, PyAny>> {
    py_future(py, async move {
        let mut reader = inner.reader.lock().await;
        while reader.held.len() < n {
            let missing = n - reader.held.len();
            let read = reader
                .fill(missing)
                .await
                .map_err(|error| read_error(&inner.ack, error))?;
            if read == 0 {
                inner.eof.store(true, Ordering::Release);
                let filled = std::mem::take(&mut reader.held).len();
                return Err(PyEOFError::new_err(format!(
                    "the peer closed the connection after {filled} of {n} bytes"
                )));
            }
        }
        Ok(reader.take(n))
    })
}

/// A connection that broke off reports why, as the other SDKs do.
fn read_error(ack: &latchet::SendAck, error: std::io::Error) -> PyErr {
    let (code, message, hint) = match ack.error_code() {
        None => return io_error(error),
        Some(latchet::ErrorCode::PolicyDenied) => (
            "policy_denied",
            "The permission for this connection was withdrawn.",
            "Ask an administrator to allow this access in the network policy.",
        ),
        Some(_) => (
            "peer_unreachable",
            "The connection broke off before the peer finished sending.",
            "Treat what arrived as incomplete and connect again.",
        ),
    };
    local_error(code, message, hint)
}

fn io_error(error: std::io::Error) -> PyErr {
    local_error(
        "io_error",
        format!("the connection failed: {error}"),
        "The peer may have gone away; open a new connection.",
    )
}

fn closed_error(action: &str) -> PyErr {
    // The protocol table has no code for a closed stream; a write on one is a
    // local socket operation that failed, so it is reported as io_error.
    local_error(
        "io_error",
        format!("could not {action}: the connection is closed"),
        "Open a new connection instead of reusing a closed one.",
    )
}

/// The read side of a connection.
#[pyclass(module = "latchet._latchet")]
pub struct ConnReader {
    inner: Arc<ConnInner>,
}

#[pymethods]
impl ConnReader {
    /// Read up to `n` bytes, or until the peer closes with `n = -1`.
    #[pyo3(signature = (n = -1))]
    pub fn read<'py>(&self, py: Python<'py>, n: i64) -> PyResult<Bound<'py, PyAny>> {
        read_impl(self.inner.clone(), py, n)
    }

    /// Read exactly `n` bytes; raises EOFError if the peer closes early.
    pub fn readexactly<'py>(&self, py: Python<'py>, n: usize) -> PyResult<Bound<'py, PyAny>> {
        readexactly_impl(self.inner.clone(), py, n)
    }

    /// Whether the peer has closed its side of the stream.
    #[getter]
    pub fn at_eof(&self) -> bool {
        self.inner.eof.load(Ordering::Acquire)
    }
}

/// The write side of a connection.
#[pyclass(module = "latchet._latchet")]
pub struct ConnWriter {
    inner: Arc<ConnInner>,
}

#[pymethods]
impl ConnWriter {
    /// Queue bytes without waiting, like asyncio's StreamWriter.write.
    ///
    /// The buffer is bounded; call `await drain()` when it fills up.
    pub fn write(&self, data: &[u8]) -> PyResult<()> {
        self.inner.enqueue(data)
    }

    /// Queue several byte strings in order.
    pub fn writelines(&self, lines: Vec<Vec<u8>>) -> PyResult<()> {
        for line in lines {
            self.inner.enqueue(&line)?;
        }
        Ok(())
    }

    /// Wait until everything written so far has reached the stream.
    pub fn drain<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.flush().await?;
            Ok(())
        })
    }

    /// Close the write side; the read side keeps working until the peer closes.
    pub fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.shutdown().await;
            Ok(())
        })
    }

    /// Wait until the peer has acknowledged everything written on the write side.
    ///
    /// Closing only queues the FIN; this waits for the peer's transport to
    /// confirm it received your data. It does not wait for the peer's reply —
    /// keep reading until ``b""`` before shutting down the node. Raises an
    /// error when the peer stopped reading first.
    pub fn wait_closed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            inner.wait_closed().await?;
            Ok(())
        })
    }

    /// Whether a close has been started.
    #[getter]
    pub fn is_closing(&self) -> bool {
        self.inner.closing.load(Ordering::Acquire)
    }
}
