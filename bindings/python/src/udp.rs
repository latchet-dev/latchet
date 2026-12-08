//! UDP: published ports, associations and the datagrams they carry.
//!
//! The core hands out a listener whose receive and send both take `&self`, so one
//! Python task can wait for a datagram while another replies on the same port.
//! Loss is the protocol's normal outcome for UDP; only a datagram over the
//! protocol maximum and a reply to a peer without an association are reported as
//! errors, because both are programming mistakes rather than network loss.

use std::sync::{Arc, Mutex};

use latchet::{NodeId, MAX_UDP_PAYLOAD};
use pyo3::exceptions::PyIndexError;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};

use crate::py_future;

use crate::error::{from_error, local_error};
use crate::types::PeerInfo;

/// The largest datagram the protocol carries, in bytes.
pub const MAX_DATAGRAM: usize = MAX_UDP_PAYLOAD;

/// Refuses a payload the protocol cannot carry.
///
/// The Rust SDK drops such a payload because the protocol allows loss; an SDK
/// caller gets the clearer answer, before anything reaches the wire.
fn check_size(len: usize) -> PyResult<()> {
    if len <= MAX_DATAGRAM {
        return Ok(());
    }
    Err(local_error(
        "frame_too_large",
        format!("the datagram is {len} bytes, over the {MAX_DATAGRAM} byte protocol limit"),
        &format!("Send at most {MAX_DATAGRAM} bytes per datagram; the limit is in the protocol reference."),
    ))
}

/// One received datagram, with the peer that sent it.
///
/// Unpacks like the `(data, peer)` pair `recv_from` would return: `data, peer =
/// await listener.recv_from()`.
#[pyclass(module = "latchet._latchet", frozen)]
pub struct UdpDatagram {
    data: Vec<u8>,
    peer: PeerInfo,
}

impl UdpDatagram {
    pub fn new(data: Vec<u8>, peer: PeerInfo) -> Self {
        Self { data, peer }
    }
}

#[pymethods]
impl UdpDatagram {
    /// The payload, at most `latchet.UDP_MAX_PAYLOAD` bytes.
    #[getter]
    pub fn data<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.data)
    }

    /// The peer that sent the datagram.
    #[getter]
    pub fn peer(&self) -> PeerInfo {
        self.peer.clone()
    }

    fn __len__(&self) -> usize {
        2
    }

    fn __getitem__<'py>(&self, py: Python<'py>, index: isize) -> PyResult<Py<PyAny>> {
        match index {
            0 => Ok(PyBytes::new(py, &self.data).into_any().unbind()),
            1 => Ok(Py::new(py, self.peer.clone())?.into_any()),
            _ => Err(PyIndexError::new_err("a datagram has exactly two elements")),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "UdpDatagram(peer={:?}, bytes={})",
            self.peer.name(),
            self.data.len()
        )
    }
}

/// A UDP port published to the network.
#[pyclass(module = "latchet._latchet")]
pub struct UdpListener {
    inner: Mutex<Option<Arc<latchet::UdpListener>>>,
    port: u16,
}

impl UdpListener {
    /// Wraps a published port.
    pub fn new(listener: latchet::UdpListener) -> Self {
        Self {
            port: listener.port(),
            inner: Mutex::new(Some(Arc::new(listener))),
        }
    }

    fn handle(&self) -> PyResult<Arc<latchet::UdpListener>> {
        self.inner
            .lock()
            .map_err(|_| listener_closed())?
            .clone()
            .ok_or_else(listener_closed)
    }
}

#[pymethods]
impl UdpListener {
    /// The published port.
    #[getter]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits for the next datagram from any peer.
    ///
    /// A task may keep waiting here while another task calls `send_to` on the same
    /// listener.
    pub fn recv_from<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let listener = self.handle()?;
        py_future(py, async move {
            let datagram = listener.recv_from().await.map_err(from_error)?;
            Ok(UdpDatagram::new(
                datagram.data,
                PeerInfo::from_peer(&datagram.peer),
            ))
        })
    }

    /// Sends one datagram back to a peer that has an association with this port.
    ///
    /// `peer` is the peer object a receive returned, or its NodeId in hex.
    pub fn send_to<'py>(
        &self,
        py: Python<'py>,
        peer: &Bound<'py, PyAny>,
        data: Vec<u8>,
    ) -> PyResult<Bound<'py, PyAny>> {
        check_size(data.len())?;
        let peer = parse_peer(peer)?;
        let listener = self.handle()?;
        py_future(py, async move {
            listener.send_to(peer, &data).map_err(from_error)?;
            Ok(())
        })
    }

    /// Stops accepting datagrams and releases every association on this port.
    ///
    /// A receive that is already waiting returns a `cancelled` error, and the port
    /// is unpublished once the last reference is gone.
    pub fn close(&self) {
        let taken = self.inner.lock().ok().and_then(|mut guard| guard.take());
        if let Some(listener) = taken {
            listener.close();
        }
    }

    fn __repr__(&self) -> String {
        format!("UdpListener(port={})", self.port)
    }
}

fn listener_closed() -> PyErr {
    local_error(
        "cancelled",
        "the UDP listener was closed",
        "Publish the port again with await node.bind_udp(port).",
    )
}

/// A UDP association this node opened to a peer port.
#[pyclass(module = "latchet._latchet")]
pub struct UdpSocket {
    inner: Mutex<Option<Arc<latchet::UdpSocket>>>,
    peer: Option<PeerInfo>,
    flow_id: u64,
}

impl UdpSocket {
    /// Wraps an association the node opened.
    pub fn new(socket: latchet::UdpSocket, peer: Option<PeerInfo>) -> Self {
        Self {
            flow_id: socket.flow_id(),
            inner: Mutex::new(Some(Arc::new(socket))),
            peer,
        }
    }

    fn handle(&self) -> PyResult<Arc<latchet::UdpSocket>> {
        self.inner
            .lock()
            .map_err(|_| socket_closed())?
            .clone()
            .ok_or_else(socket_closed)
    }
}

#[pymethods]
impl UdpSocket {
    /// The peer behind this association, when the network map can name it.
    #[getter]
    pub fn peer(&self) -> Option<PeerInfo> {
        self.peer.clone()
    }

    /// The flow id this association uses on the wire.
    #[getter]
    pub fn flow_id(&self) -> u64 {
        self.flow_id
    }

    /// Sends one datagram.
    ///
    /// Datagrams are unreliable: a payload that does not fit the path or that the
    /// peer does not receive is lost without an error. A payload over
    /// `latchet.UDP_MAX_PAYLOAD` is refused here, before anything is sent.
    pub fn send<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        check_size(data.len())?;
        let socket = self.handle()?;
        py_future(py, async move {
            socket.send(&data).map_err(from_error)?;
            Ok(())
        })
    }

    /// Waits for the next datagram, or None once the association ended or was
    /// closed.
    pub fn recv<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let socket = self.inner.lock().map_err(|_| socket_closed())?.clone();
        match socket {
            Some(socket) => py_future(py, async move { Ok(socket.recv().await) }),
            None => py_future(py, async move { Ok(None::<Vec<u8>>) }),
        }
    }

    /// Releases the association now.
    pub fn close(&self) {
        let taken = self.inner.lock().ok().and_then(|mut guard| guard.take());
        if let Some(socket) = taken {
            socket.close();
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "UdpSocket(peer={:?}, flow_id={})",
            self.peer.as_ref().map(PeerInfo::key),
            self.flow_id
        )
    }
}

fn socket_closed() -> PyErr {
    local_error(
        "cancelled",
        "the UDP association is closed",
        "Open a new association with await node.dial_udp(target, port).",
    )
}

/// Reads a peer from a `PeerInfo` or from a NodeId in hex.
fn parse_peer(value: &Bound<'_, PyAny>) -> PyResult<NodeId> {
    if let Ok(info) = value.extract::<PyRef<'_, PeerInfo>>() {
        return NodeId::from_hex(info.key()).map_err(|_| invalid_peer());
    }
    if let Ok(text) = value.extract::<String>() {
        return NodeId::from_hex(&text).map_err(|_| invalid_peer());
    }
    Err(invalid_peer())
}

fn invalid_peer() -> PyErr {
    local_error(
        "invalid_argument",
        "the peer must be a PeerInfo or a 64 character hexadecimal NodeId",
        "Pass the peer object a receive returned, or its key.",
    )
}
