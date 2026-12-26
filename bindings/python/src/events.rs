//! The node's event stream as an async iterator.
//!
//! Every event is a plain dictionary with a `kind` key, the same shape the CLI
//! prints with `--json`, so a program can log or forward the events unchanged.

use std::sync::Arc;

use pyo3::exceptions::PyStopAsyncIteration;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::py_future;

use latchet::ConnectionState;
use latchet::NodeEvent;

use crate::types::state_text;

/// What happened, as an async iterator.
///
/// A "path" event uses the same path strings as PeerStatus.path, including
/// "peer-relay:r1" and "peer-relay-chained:r1".
#[pyclass(module = "latchet._latchet")]
pub struct EventStream {
    inner: Arc<tokio::sync::Mutex<Option<latchet::EventStream>>>,
}

impl EventStream {
    /// Wraps the SDK event stream.
    pub fn new(stream: latchet::EventStream) -> Self {
        Self {
            inner: Arc::new(tokio::sync::Mutex::new(Some(stream))),
        }
    }
}

#[pymethods]
impl EventStream {
    fn __aiter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __anext__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner.clone();
        py_future(py, async move {
            let mut guard = inner.lock().await;
            let Some(events) = guard.as_mut() else {
                return Err(PyStopAsyncIteration::new_err(()));
            };
            match events.recv().await {
                Some(event) => Python::attach(|py| event_object(py, event)),
                None => {
                    *guard = None;
                    Err(PyStopAsyncIteration::new_err(()))
                }
            }
        })
    }
}

fn event_object(py: Python<'_>, event: NodeEvent) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    match event {
        NodeEvent::NetmapApplied { version, .. } => {
            dict.set_item("kind", "netmap")?;
            dict.set_item("version", version)?;
        }
        NodeEvent::NetmapRejected(error) => {
            dict.set_item("kind", "netmap_rejected")?;
            dict.set_item("code", error.code.as_str())?;
            dict.set_item("message", &error.message)?;
            dict.set_item("hint", &error.hint)?;
        }
        NodeEvent::Control(state) => {
            dict.set_item("kind", "control")?;
            dict.set_item("state", state_text(&state))?;
            if let ConnectionState::Reconnecting {
                attempt,
                delay_ms,
                code,
                ..
            } = state
            {
                dict.set_item("attempt", attempt)?;
                dict.set_item("delay_ms", delay_ms)?;
                dict.set_item("code", code.map(|code| code.as_str()))?;
            }
            if let ConnectionState::Failed(error) = &state {
                dict.set_item("code", error.code.as_str())?;
                dict.set_item("message", &error.message)?;
            }
        }
        NodeEvent::PathChanged {
            peer,
            path,
            rtt_ms,
            fallback_reason,
            ..
        } => {
            dict.set_item("kind", "path")?;
            dict.set_item("peer", peer.to_hex())?;
            dict.set_item("path", path.map(|path| path.to_string()))?;
            dict.set_item("rtt_ms", rtt_ms)?;
            if let Some(reason) = fallback_reason {
                dict.set_item("fallback_reason", reason.as_str())?;
            }
        }
        NodeEvent::Connection(event) => {
            dict.set_item("kind", "connection")?;
            dict.set_item("peer", event.peer.to_hex())?;
            dict.set_item("proto", event.proto.as_str())?;
            dict.set_item("port", event.port)?;
            dict.set_item("result", event.result.as_str())?;
            dict.set_item("ts", event.ts)?;
        }
        NodeEvent::UdpDrop {
            reason,
            peer,
            port,
            ts,
            ..
        } => {
            dict.set_item("kind", "udp_drop")?;
            dict.set_item("reason", reason.as_str())?;
            dict.set_item("peer", peer.map(|peer| peer.to_hex()))?;
            dict.set_item("port", port)?;
            dict.set_item("ts", ts)?;
        }
        NodeEvent::ShutdownIncomplete {
            undelivered_bytes,
            streams,
            ..
        } => {
            // The node closed connections with data the peer never
            // acknowledged; the bytes are an upper bound on what may be lost.
            dict.set_item("kind", "shutdown_incomplete")?;
            dict.set_item("undelivered_bytes", undelivered_bytes)?;
            dict.set_item("streams", streams)?;
        }
        NodeEvent::Ingress(ingress) => {
            // A public ingress connection is only visible locally: the control
            // plane has no field for the public source address.
            dict.set_item("kind", "ingress")?;
            dict.set_item("ingress", &ingress.ingress)?;
            dict.set_item("source", ingress.source.to_string())?;
            dict.set_item("target", ingress.target.to_hex())?;
            dict.set_item("port", ingress.port)?;
            dict.set_item("result", ingress.result.as_str())?;
            dict.set_item("ts", ingress.ts)?;
        }
        NodeEvent::Lagged { missed, .. } => {
            // The iterator fell behind and the node dropped its oldest events.
            dict.set_item("kind", "lagged")?;
            dict.set_item("missed", missed)?;
        }
        // An event kind this binding does not know yet is still delivered, so
        // a consumer that counts events does not silently lose one.
        _ => {
            dict.set_item("kind", "unknown")?;
        }
    }
    Ok(dict.into_any().unbind())
}
