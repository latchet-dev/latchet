//! The value types the SDK returns to Python.
//!
//! They are read-only snapshots: the node builds a fresh value on every call, so
//! holding one never keeps the node from moving on.

use pyo3::prelude::*;
use pyo3::types::PyDict;

/// An optional string as Python writes it.
pub(crate) fn optional(value: &Option<String>) -> String {
    match value {
        Some(value) => format!("{value:?}"),
        None => String::from("None"),
    }
}

fn py_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

/// What the node knows about one peer.
#[derive(Clone)]
#[pyclass(module = "latchet._latchet", frozen)]
pub struct PeerInfo {
    key: String,
    name: String,
    tags: Vec<String>,
    ip6: String,
    shared: bool,
}

impl PeerInfo {
    /// Converts the SDK's snapshot into the Python value.
    pub fn from_peer(peer: &latchet::PeerInfo) -> Self {
        Self {
            key: peer.key.to_hex(),
            name: peer.name.as_str().to_owned(),
            tags: peer
                .tags
                .iter()
                .map(|tag| tag.as_str().to_owned())
                .collect(),
            ip6: peer.ip6.to_string(),
            shared: peer.shared,
        }
    }
}

#[pymethods]
impl PeerInfo {
    /// The peer's NodeId as 64 lowercase hexadecimal characters.
    #[getter]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The name the network assigned to the peer.
    #[getter]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The tags the peer was admitted with.
    #[getter]
    pub fn tags(&self) -> Vec<String> {
        self.tags.clone()
    }

    /// The peer's network address (IPv6), as text.
    #[getter]
    pub fn ip6(&self) -> &str {
        &self.ip6
    }

    /// True when the peer is a node of another network that this node is shared
    /// with. Check this instead of the name.
    #[getter]
    pub fn shared(&self) -> bool {
        self.shared
    }

    /// The same fields as a plain dictionary, for JSON and for scope state.
    pub fn as_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("key", &self.key)?;
        dict.set_item("name", &self.name)?;
        dict.set_item("tags", self.tags.clone())?;
        dict.set_item("ip6", &self.ip6)?;
        dict.set_item("shared", self.shared)?;
        Ok(dict)
    }

    fn __repr__(&self) -> String {
        format!("PeerInfo(name={:?}, key={:?})", self.name, self.key)
    }

    /// Two peer snapshots are equal when they describe the same node.
    fn __eq__(&self, other: PyRef<'_, PeerInfo>) -> bool {
        self.key == other.key
    }
}

/// A port a peer published to the network.
#[derive(Clone, PartialEq, Eq)]
#[pyclass(module = "latchet._latchet", frozen)]
pub struct PeerService {
    proto: String,
    port: u16,
    available: Option<bool>,
}

impl PeerService {
    pub fn from_service(service: &latchet::PeerService) -> Self {
        Self {
            proto: service.proto.as_str().to_owned(),
            port: service.port,
            available: service.available,
        }
    }
}

#[pymethods]
impl PeerService {
    /// Transport protocol ("tcp" or "udp").
    #[getter]
    pub fn proto(&self) -> &str {
        &self.proto
    }

    /// Published port number, 1..65535.
    #[getter]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the peer's local health probe currently reaches the service, when reported.
    #[getter]
    pub fn available(&self) -> Option<bool> {
        self.available
    }

    fn __repr__(&self) -> String {
        let available = match self.available {
            Some(value) => py_bool(value),
            None => "None",
        };
        format!(
            "PeerService(proto={:?}, port={}, available={available})",
            self.proto, self.port
        )
    }

    fn __eq__(&self, other: PyRef<'_, PeerService>) -> bool {
        self.proto == other.proto && self.port == other.port && self.available == other.available
    }
}

/// One peer in a status snapshot, with its path and round trip time.
#[derive(Clone)]
#[pyclass(module = "latchet._latchet", frozen)]
pub struct PeerStatus {
    peer: PeerInfo,
    online: bool,
    paused: bool,
    path: Option<String>,
    rtt_ms: Option<u32>,
    services: Vec<PeerService>,
}

#[pymethods]
impl PeerStatus {
    /// Identity and attributes of the peer.
    #[getter]
    pub fn peer(&self) -> PeerInfo {
        self.peer.clone()
    }

    /// Whether the peer currently holds a control connection.
    #[getter]
    pub fn online(&self) -> bool {
        self.online
    }

    /// Whether the peer intentionally paused its connections in silent power mode.
    #[getter]
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// The selected path ("direct", "relay:<id>", "relay-tcp:<id>", "peer-relay:<id>", "peer-relay-chained:<id>"), or None.
    #[getter]
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Smoothed round trip time in milliseconds, when one was measured.
    #[getter]
    pub fn rtt_ms(&self) -> Option<u32> {
        self.rtt_ms
    }

    /// Ports the peer published to the network, in netmap order.
    #[getter]
    pub fn services(&self) -> Vec<PeerService> {
        self.services.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "PeerStatus(name={:?}, online={}, paused={}, path={})",
            self.peer.name,
            py_bool(self.online),
            py_bool(self.paused),
            optional(&self.path)
        )
    }
}

/// UDP drop counters since the node started.
#[pyclass(module = "latchet._latchet", frozen, get_all)]
pub struct NodeStats {
    pub udp_reassembly_timeout: u64,
    pub udp_reassembly_limit: u64,
    pub udp_invalid_fragment: u64,
    pub udp_send_dropped: u64,
    pub udp_receive_dropped: u64,
}

impl From<latchet::NodeStats> for NodeStats {
    fn from(stats: latchet::NodeStats) -> Self {
        Self {
            udp_reassembly_timeout: stats.udp_reassembly_timeout,
            udp_reassembly_limit: stats.udp_reassembly_limit,
            udp_invalid_fragment: stats.udp_invalid_fragment,
            udp_send_dropped: stats.udp_send_dropped,
            udp_receive_dropped: stats.udp_receive_dropped,
        }
    }
}

/// A point-in-time snapshot of the node.
#[pyclass(module = "latchet._latchet", frozen)]
pub struct Status {
    state: String,
    node_id: String,
    name: Option<String>,
    renamed_from: Option<String>,
    ip6: Option<String>,
    network_id: Option<String>,
    network_suffix: Option<String>,
    map_version: u64,
    peers: Vec<PeerStatus>,
}

impl Status {
    /// Converts the SDK's snapshot into the Python value.
    pub fn from_status(status: &latchet::Status) -> Self {
        Self {
            state: state_text(&status.state),
            node_id: status.node_id.to_hex(),
            name: status.name.as_ref().map(|name| name.as_str().to_owned()),
            renamed_from: status.renamed_from.clone(),
            ip6: status.ip6.map(|ip| ip.to_string()),
            network_id: status.network.as_ref().map(|network| network.id.clone()),
            network_suffix: status
                .network
                .as_ref()
                .map(|network| network.suffix.clone()),
            map_version: status.map_version,
            peers: status
                .peers
                .iter()
                .map(|peer| PeerStatus {
                    peer: PeerInfo::from_peer(&peer.peer),
                    online: peer.online,
                    paused: peer.paused,
                    path: peer.path.as_ref().map(|path| path.kind.to_string()),
                    rtt_ms: peer.path.as_ref().and_then(|path| path.rtt_ms),
                    services: peer
                        .services
                        .iter()
                        .map(PeerService::from_service)
                        .collect(),
                })
                .collect(),
        }
    }
}

#[pymethods]
impl Status {
    /// The control connection state as text:
    /// "connecting", "registered", "reconnecting", "paused", "failed" or "stopped".
    #[getter]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// This node's NodeId.
    #[getter]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The assigned name, once the node is registered.
    #[getter]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The name asked for, when the network uses another one: the name was
    /// taken, or this node had already joined under another name. Peers reach this node under `name`.
    #[getter]
    pub fn renamed_from(&self) -> Option<&str> {
        self.renamed_from.as_deref()
    }

    /// This node's network address (IPv6), once the node is registered.
    #[getter]
    pub fn ip6(&self) -> Option<&str> {
        self.ip6.as_deref()
    }

    /// The network this node joined, or None before the first map.
    #[getter]
    pub fn network<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        let (Some(id), Some(suffix)) = (&self.network_id, &self.network_suffix) else {
            return Ok(None);
        };
        let dict = PyDict::new(py);
        dict.set_item("id", id)?;
        dict.set_item("suffix", suffix)?;
        Ok(Some(dict))
    }

    /// Version of the network map in force, zero before the first map.
    #[getter]
    pub fn map_version(&self) -> u64 {
        self.map_version
    }

    /// Visible peers, in network map order.
    #[getter]
    pub fn peers(&self) -> Vec<PeerStatus> {
        self.peers.clone()
    }

    fn __repr__(&self) -> String {
        let renamed = self
            .renamed_from
            .as_ref()
            .map(|name| format!(", renamed_from={name:?}"))
            .unwrap_or_default();
        format!(
            "Status(state={:?}, name={}{renamed}, peers={})",
            self.state,
            optional(&self.name),
            self.peers.len()
        )
    }
}

/// The control state as the stable text form the CLI and the docs use.
pub fn state_text(state: &latchet::ConnectionState) -> String {
    state.as_str().to_owned()
}

/// A delegated child join key minted by a parent node.
///
/// The token is a credential: pass it to the child in an environment variable
/// or a secret store, never through a log. `repr()` and `str()` redact `token`.
#[derive(Clone)]
#[pyclass(module = "latchet._latchet", frozen)]
pub struct ChildKey {
    token: String,
    key_id: Option<String>,
    expires_at: Option<u64>,
}

impl ChildKey {
    /// Converts the Rust SDK's minted child key into the Python value.
    pub fn from_child_key(key: latchet::ChildKey) -> Self {
        Self {
            token: key.token,
            key_id: key.key_id,
            expires_at: key.expires_at,
        }
    }
}

#[pymethods]
impl ChildKey {
    /// The complete join key for the child node.
    #[getter]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Parent-scoped identifier for this child key (for example "k42"), for
    /// passing to `revoke_child_key`. `None` when the server omits it.
    #[getter]
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// UNIX timestamp in seconds when the child node expires, or `None`.
    #[getter]
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    fn __repr__(&self) -> String {
        let expires = match self.expires_at {
            Some(ts) => ts.to_string(),
            None => String::from("None"),
        };
        format!(
            "ChildKey(token='<redacted>', key_id={}, expires_at={expires})",
            optional(&self.key_id),
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }

    fn __eq__(&self, other: PyRef<'_, ChildKey>) -> bool {
        self.token == other.token
            && self.key_id == other.key_id
            && self.expires_at == other.expires_at
    }
}
