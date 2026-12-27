//! Thin control-only mTLS 1.3 client for self-hosted delegated key minting.
//!
//! Speaks ALPN `latchet-ctl/1` directly over `tokio-rustls` using the operator's
//! persisted Ed25519 identity and the server's pinned Ed25519 public key from
//! the delegable join token. Supports only `register`, `ping`,
//! `mint_child_key`, and `revoke_child_key`.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::control::{
    encode_request_frame, EmptyParams, FrameDecoder, Method, MintChildKeyParams,
    MintChildKeyResult, RegisterParams, RegisterResult, RevokeChildKeyParams, ServerFrame,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{ControlEndpoint, JoinSecret, JoinToken, NodeId, NodeName, Tag};
use latchet_proto::naming::{CONTROL_ALPN, PRODUCT_VERSION, PROTOCOL_VERSION};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const MAX_CERTIFICATE_LEN: usize = 2048;
const READ_BUFFER_LEN: usize = 8192;

/// Canonical DER encoding of an Ed25519 SubjectPublicKeyInfo (RFC 8410) without the 32-byte key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const TAG_INTEGER: u8 = 0x02;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CONTEXT_0: u8 = 0xa0;

/// Persisted Ed25519 identity of the operator's parent node.
pub struct ParentIdentity {
    pkcs8_der: Zeroizing<Vec<u8>>,
    certificate: CertificateDer<'static>,
    node_id: NodeId,
}

impl ParentIdentity {
    /// Generates a new random Ed25519 keypair and self-signed certificate.
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "could not generate Ed25519 parent identity keypair".to_owned())?;
        Self::from_pkcs8(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// Rebuilds the parent identity from persisted PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_der: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_der.as_slice())
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der.as_slice()))
            .map_err(|_| "invalid persisted Ed25519 PKCS#8 private key".to_owned())?;
        let node_id = NodeId::from_slice(key_pair.public_key().as_ref())
            .map_err(|_| "invalid Ed25519 public key length".to_owned())?;

        let rcgen_key = rcgen::KeyPair::from_der_and_sign_algo(
            &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.as_slice())),
            &rcgen::PKCS_ED25519,
        )
        .map_err(|_| "could not load Ed25519 key for TLS certificate".to_owned())?;
        let mut params = rcgen::CertificateParams::new(vec!["node".to_owned()])
            .map_err(|e| format!("could not build parent TLS certificate params: {e}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, node_id.short());
        let cert = params
            .self_signed(&rcgen_key)
            .map_err(|e| format!("could not self-sign parent TLS certificate: {e}"))?;

        Ok(Self {
            pkcs8_der,
            certificate: CertificateDer::from(cert.der().to_vec()),
            node_id,
        })
    }

    /// Returns this parent node's Ed25519 `NodeId`.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Returns the PKCS#8 private key bytes for Secret persistence.
    pub fn pkcs8_der(&self) -> &[u8] {
        self.pkcs8_der.as_slice()
    }

    /// Builds a TLS 1.3 mTLS client configuration pinned to `server_key` with ALPN `latchet-ctl/1`.
    pub fn control_tls_config(&self, server_key: NodeId) -> Result<ClientConfig, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedServerVerifier {
            expected_server: *server_key.as_bytes(),
            sig_algs: provider.signature_verification_algorithms,
        });
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.as_slice().to_vec()));
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("could not configure TLS 1.3 for control channel: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.certificate.clone()], private_key)
            .map_err(|e| format!("could not attach parent client certificate: {e}"))?;
        config.alpn_protocols = vec![CONTROL_ALPN.to_vec()];
        config.enable_early_data = false;
        Ok(config)
    }
}

impl fmt::Debug for ParentIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParentIdentity")
            .field("node_id", &self.node_id.short())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct PinnedServerVerifier {
    expected_server: [u8; 32],
    sig_algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(pinned_cert_error());
        }
        let key =
            extract_ed25519_public_key(end_entity.as_ref()).map_err(|_| pinned_cert_error())?;
        if key != self.expected_server {
            return Err(pinned_cert_error());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn pinned_cert_error() -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        std::io::Error::other("server certificate does not carry the pinned Ed25519 key"),
    ))))
}

/// Extracts the 32-byte Ed25519 public key from a bounded DER X.509 certificate.
pub(crate) fn extract_ed25519_public_key(cert: &[u8]) -> Result<[u8; 32], ()> {
    if cert.len() > MAX_CERTIFICATE_LEN {
        return Err(());
    }
    let mut outer = DerReader::new(cert);
    let cert_body = outer.sequence()?;
    if !outer.is_empty() {
        return Err(());
    }
    let mut cert_seq = DerReader::new(cert_body);
    let mut tbs = DerReader::new(cert_seq.sequence()?);

    if tbs.peek_tag() == Some(TAG_CONTEXT_0) {
        tbs.skip()?;
    }
    tbs.skip_tag(TAG_INTEGER)?;
    for _ in 0..4 {
        tbs.skip_tag(TAG_SEQUENCE)?;
    }
    let spki = tbs.sequence()?;

    let value_prefix = &ED25519_SPKI_PREFIX[2..];
    if spki.len() != value_prefix.len() + 32 || !spki.starts_with(value_prefix) {
        return Err(());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&spki[value_prefix.len()..]);
    Ok(key)
}

struct DerReader<'a> {
    bytes: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    fn read(&mut self) -> Result<(u8, &'a [u8]), ()> {
        let (tag, rest) = self.bytes.split_first().ok_or(())?;
        let (first, rest) = rest.split_first().ok_or(())?;
        let (len, rest) = if first & 0x80 == 0 {
            (*first as usize, rest)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 2 {
                return Err(());
            }
            let mut len = 0usize;
            let mut rest = rest;
            for _ in 0..count {
                let (byte, next) = rest.split_first().ok_or(())?;
                len = (len << 8) | (*byte as usize);
                rest = next;
            }
            (len, rest)
        };
        if rest.len() < len {
            return Err(());
        }
        let (value, rest) = rest.split_at(len);
        self.bytes = rest;
        Ok((*tag, value))
    }

    fn sequence(&mut self) -> Result<&'a [u8], ()> {
        let (tag, value) = self.read()?;
        if tag == TAG_SEQUENCE {
            Ok(value)
        } else {
            Err(())
        }
    }

    fn skip(&mut self) -> Result<(), ()> {
        self.read().map(|_| ())
    }

    fn skip_tag(&mut self, expected: u8) -> Result<(), ()> {
        let (tag, _) = self.read()?;
        if tag == expected {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// Configuration for the thin delegated control client.
pub struct ControlClientConfig {
    /// Parsed parent delegable join token (contains control endpoints, pinned server key, and secret).
    pub join_token: JoinToken,
    /// Persisted Ed25519 parent identity.
    pub identity: ParentIdentity,
    /// Whether `identity` was loaded from an existing Secret (may already be registered).
    pub identity_existed: bool,
    /// Cluster name used to construct the operator parent node's requested name and hostname.
    pub cluster_name: String,
}

enum Command {
    Register {
        reply: oneshot::Sender<Result<RegisterResult, ErrorObject>>,
    },
    Ping {
        reply: oneshot::Sender<Result<(), ErrorObject>>,
    },
    MintChildKey {
        params: MintChildKeyParams,
        reply: oneshot::Sender<Result<MintChildKeyResult, ErrorObject>>,
    },
    RevokeChildKey {
        params: RevokeChildKeyParams,
        reply: oneshot::Sender<Result<(), ErrorObject>>,
    },
}

/// Handle to the background control-channel actor for parent delegation RPCs.
#[derive(Clone)]
pub struct DelegatedControlClient {
    tx: mpsc::Sender<Command>,
    parent_node_id: NodeId,
    server_key: NodeId,
}

impl DelegatedControlClient {
    /// Spawns the control-channel actor and completes initial parent registration.
    pub async fn connect(cfg: ControlClientConfig) -> Result<Self, ErrorObject> {
        let parent_node_id = cfg.identity.node_id();
        let server_key = cfg.join_token.server_key();
        let tls_config = cfg
            .identity
            .control_tls_config(server_key)
            .map_err(|msg| ErrorObject::new(ErrorCode::Internal, msg))?;
        let (tx, rx) = mpsc::channel(32);
        let actor = ControlActor {
            endpoints: cfg.join_token.endpoints(),
            join_secret: cfg.join_token.secret().clone(),
            tls: TlsConnector::from(Arc::new(tls_config)),
            cluster_name: cfg.cluster_name,
            parent_node_id,
            registered: cfg.identity_existed,
            session: None,
            next_id: 1,
        };
        tokio::spawn(actor.run(rx));

        let client = Self {
            tx,
            parent_node_id,
            server_key,
        };
        let reg = client.register().await?;
        debug!(
            parent_node_id = %parent_node_id.short(),
            assigned_name = %reg.name,
            "registered operator parent node on control server"
        );
        Ok(client)
    }

    /// Returns the operator parent node's `NodeId`.
    pub fn parent_node_id(&self) -> NodeId {
        self.parent_node_id
    }

    /// Returns the pinned server `NodeId`.
    pub fn server_key(&self) -> NodeId {
        self.server_key
    }

    /// Ensures the parent node is connected and registered.
    async fn register(&self) -> Result<RegisterResult, ErrorObject> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Register { reply })
            .await
            .map_err(|_| control_unavailable("control channel actor stopped"))?;
        rx.await
            .map_err(|_| control_unavailable("control channel actor dropped register reply"))?
    }

    /// Sends a liveness `ping` over the control channel.
    pub async fn ping(&self) -> Result<(), ErrorObject> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::Ping { reply })
            .await
            .map_err(|_| control_unavailable("control channel actor stopped"))?;
        rx.await
            .map_err(|_| control_unavailable("control channel actor dropped ping reply"))?
    }

    /// Mints a child join key within the parent node's delegation scope.
    pub async fn mint_child_key(
        &self,
        tags: Vec<Tag>,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        let params = MintChildKeyParams {
            tags,
            ttl: ttl_secs,
            max_uses,
        };
        params.validate()?;
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::MintChildKey { params, reply })
            .await
            .map_err(|_| control_unavailable("control channel actor stopped"))?;
        rx.await
            .map_err(|_| control_unavailable("control channel actor dropped mint reply"))?
    }

    /// Revokes a previously minted child join key owned by this parent node.
    pub async fn revoke_child_key(&self, key_id: String) -> Result<(), ErrorObject> {
        let params = RevokeChildKeyParams { key_id };
        params.validate()?;
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Command::RevokeChildKey { params, reply })
            .await
            .map_err(|_| control_unavailable("control channel actor stopped"))?;
        rx.await
            .map_err(|_| control_unavailable("control channel actor dropped revoke reply"))?
    }
}

struct ActiveSession {
    stream: TlsStream<TcpStream>,
    decoder: FrameDecoder,
}

struct ControlActor {
    endpoints: Vec<ControlEndpoint>,
    join_secret: JoinSecret,
    tls: TlsConnector,
    cluster_name: String,
    parent_node_id: NodeId,
    registered: bool,
    session: Option<ActiveSession>,
    next_id: u64,
}

impl ControlActor {
    async fn run(mut self, mut rx: mpsc::Receiver<Command>) {
        let mut ping_tick = tokio::time::interval(PING_INTERVAL);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so we ping after PING_INTERVAL.
        ping_tick.tick().await;

        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    let Some(cmd) = cmd else {
                        // All handles dropped: exit cleanly without sending `logout`
                        // so child nodes of this persistent parent stay online.
                        break;
                    };
                    match cmd {
                        Command::Register { reply } => {
                            let res = self.ensure_connected().await;
                            let _ = reply.send(res);
                        }
                        Command::Ping { reply } => {
                            let res = self
                                .call_with_retry::<_, serde_json::Value>(Method::Ping, &EmptyParams {})
                                .await
                                .map(|_| ());
                            let _ = reply.send(res);
                        }
                        Command::MintChildKey { params, reply } => {
                            let res = self
                                .call_with_retry::<_, MintChildKeyResult>(Method::MintChildKey, &params)
                                .await;
                            let _ = reply.send(res);
                        }
                        Command::RevokeChildKey { params, reply } => {
                            let res = self
                                .call_with_retry::<_, serde_json::Value>(Method::RevokeChildKey, &params)
                                .await
                                .map(|_| ());
                            let _ = reply.send(res);
                        }
                    }
                }
                _ = ping_tick.tick(), if self.session.is_some() => {
                    if let Err(err) = self.send_on_active::<_, serde_json::Value>(Method::Ping, &EmptyParams {}).await {
                        debug!(
                            parent_node_id = %self.parent_node_id.short(),
                            code = %err.code,
                            "control channel keepalive ping failed; will reconnect on next request"
                        );
                        self.session = None;
                    }
                }
            }
        }
    }

    async fn call_with_retry<P, R>(&mut self, method: Method, params: &P) -> Result<R, ErrorObject>
    where
        P: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        if self.session.is_none() {
            self.ensure_connected().await?;
        }
        match self.send_on_active::<P, R>(method, params).await {
            Ok(val) => Ok(val),
            Err(err) if is_transport_error(err.code) => {
                // Connection dropped or timed out; reconnect once and retry.
                self.session = None;
                self.ensure_connected().await?;
                self.send_on_active::<P, R>(method, params).await
            }
            Err(err) => Err(err),
        }
    }

    async fn ensure_connected(&mut self) -> Result<RegisterResult, ErrorObject> {
        let mut last_err = control_unavailable("no control endpoints available");
        let endpoints = self.endpoints.clone();
        for endpoint in &endpoints {
            match self.dial_and_register(endpoint).await {
                Ok((session, result)) => {
                    if let Some(updated) = result.control_endpoint_list() {
                        self.endpoints = updated;
                    }
                    self.registered = true;
                    self.session = Some(session);
                    return Ok(result);
                }
                Err(err) => {
                    if !is_transport_error(err.code) {
                        return Err(err);
                    }
                    warn!(
                        endpoint = %endpoint,
                        code = %err.code,
                        "control endpoint dial failed; trying next endpoint"
                    );
                    last_err = err;
                }
            }
        }
        Err(last_err)
    }

    async fn dial_and_register(
        &mut self,
        endpoint: &ControlEndpoint,
    ) -> Result<(ActiveSession, RegisterResult), ErrorObject> {
        let mut send_join_secret = !self.registered;
        for attempt in 0..2 {
            let mut session = self.dial_endpoint(endpoint).await?;
            let params = self.register_params(send_join_secret);
            match self
                .rpc_on_session::<_, RegisterResult>(&mut session, Method::Register, &params)
                .await
            {
                Ok(result) => return Ok((session, result)),
                Err(err)
                    if attempt == 0
                        && !send_join_secret
                        && matches!(
                            err.code,
                            ErrorCode::NodeRemoved
                                | ErrorCode::NodeExpired
                                | ErrorCode::JoinSecretRequired
                        ) =>
                {
                    // Identity Secret existed on disk/K8s, but the server does not have
                    // an active record for this NodeId yet: re-register with join_secret.
                    send_join_secret = true;
                    continue;
                }
                Err(err)
                    if attempt == 0 && send_join_secret && err.code == ErrorCode::InvalidParams =>
                {
                    // Server rejected join_secret because this NodeId is already registered.
                    send_join_secret = false;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(control_unavailable("control registration failed"))
    }

    async fn dial_endpoint(
        &self,
        endpoint: &ControlEndpoint,
    ) -> Result<ActiveSession, ErrorObject> {
        let addr = endpoint.to_string();
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| ErrorObject::new(ErrorCode::Timeout, "control TCP connect timed out"))?
            .map_err(|e| control_unavailable(format!("control TCP connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let server_name =
            ServerName::try_from("node").expect("static server name is valid DNS name");
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.tls.connect(server_name, tcp))
            .await
            .map_err(|_| ErrorObject::new(ErrorCode::Timeout, "control TLS handshake timed out"))?
            .map_err(|e| {
                ErrorObject::new(
                    ErrorCode::TlsInvalid,
                    format!("control TLS handshake failed: {e}"),
                )
            })?;

        if tls.get_ref().1.alpn_protocol() != Some(CONTROL_ALPN) {
            return Err(ErrorObject::new(
                ErrorCode::VersionUnsupported,
                "control server did not negotiate latchet-ctl/1 ALPN",
            ));
        }

        Ok(ActiveSession {
            stream: tls,
            decoder: FrameDecoder::new(),
        })
    }

    fn register_params(&self, include_join_secret: bool) -> RegisterParams {
        let node_name = operator_node_name(&self.cluster_name);
        let hostname = format!("latchet-operator-{}", self.cluster_name);
        let hostname = if hostname.len() > 253 {
            hostname[..253].to_owned()
        } else {
            hostname
        };
        RegisterParams {
            join_secret: include_join_secret.then(|| self.join_secret.clone()),
            name: Some(node_name),
            hostname,
            os: current_os().to_owned(),
            arch: current_arch().to_owned(),
            version: PRODUCT_VERSION.to_owned(),
            ephemeral: Some(false),
            protocol: PROTOCOL_VERSION,
            lock: None,
        }
    }

    async fn send_on_active<P, R>(&mut self, method: Method, params: &P) -> Result<R, ErrorObject>
    where
        P: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let mut session = self
            .session
            .take()
            .ok_or_else(|| control_unavailable("control channel not connected"))?;
        let res = self.rpc_on_session(&mut session, method, params).await;
        match &res {
            Ok(_) => {
                self.session = Some(session);
            }
            Err(err) if !is_transport_error(err.code) => {
                // Server returned an application-level error; keep the session open.
                self.session = Some(session);
            }
            Err(_) => {
                // Drop broken session.
            }
        }
        res
    }

    async fn rpc_on_session<P, R>(
        &mut self,
        session: &mut ActiveSession,
        method: Method,
        params: &P,
    ) -> Result<R, ErrorObject>
    where
        P: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        let frame = encode_request_frame(id, method, params).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "could not encode control request frame",
            )
        })?;

        tokio::time::timeout(REQUEST_TIMEOUT, async {
            session
                .stream
                .write_all(&frame)
                .await
                .map_err(|e| control_unavailable(format!("control write failed: {e}")))?;
            session
                .stream
                .flush()
                .await
                .map_err(|e| control_unavailable(format!("control flush failed: {e}")))?;

            let mut buf = [0u8; READ_BUFFER_LEN];
            loop {
                while let Some(payload) = session
                    .decoder
                    .next_frame()
                    .map_err(|_| control_unavailable("control server sent invalid frame"))?
                {
                    let parsed = ServerFrame::decode(&payload)
                        .map_err(|_| control_unavailable("control server sent unreadable frame"))?;
                    match parsed {
                        ServerFrame::ResponseOk {
                            id: resp_id,
                            result,
                        } if resp_id == id => {
                            return serde_json::from_str::<R>(result.get()).map_err(|_| {
                                ErrorObject::new(
                                    ErrorCode::Internal,
                                    "control server returned malformed response body",
                                )
                            });
                        }
                        ServerFrame::ResponseErr { id: resp_id, error } if resp_id == id => {
                            return Err(error);
                        }
                        ServerFrame::ResponseOk { .. }
                        | ServerFrame::ResponseErr { .. }
                        | ServerFrame::Event(_) => {
                            // Ignore push events and unrelated responses per control spec §3.2/§3.3.
                        }
                    }
                }
                let n = session
                    .stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| control_unavailable(format!("control read failed: {e}")))?;
                if n == 0 {
                    return Err(control_unavailable(
                        "control server closed the connection before answering",
                    ));
                }
                session
                    .decoder
                    .push(&buf[..n])
                    .map_err(|_| control_unavailable("control frame exceeded maximum length"))?;
            }
        })
        .await
        .map_err(|_| {
            ErrorObject::new(
                ErrorCode::Timeout,
                "control server did not answer within 15 seconds",
            )
        })?
    }
}

fn is_transport_error(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::ControlUnavailable | ErrorCode::Timeout)
}

fn control_unavailable(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::ControlUnavailable, msg)
}

fn operator_node_name(cluster_name: &str) -> NodeName {
    let mut sanitized = String::from("latchet-operator-");
    for ch in cluster_name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' {
            sanitized.push(lower);
        } else {
            sanitized.push('-');
        }
    }
    sanitized.truncate(63);
    while sanitized.ends_with('-') {
        sanitized.pop();
    }
    NodeName::parse(&sanitized)
        .unwrap_or_else(|_| NodeName::parse("latchet-operator").expect("valid fallback node name"))
}

fn current_os() -> &'static str {
    match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "macos",
        "windows" => "windows",
        _ => "other",
    }
}

fn current_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "armv7",
        "x86" => "x86",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_identity_generates_and_reloads_same_node_id() {
        let first = ParentIdentity::generate().unwrap();
        let pkcs8 = Zeroizing::new(first.pkcs8_der().to_vec());
        let reloaded = ParentIdentity::from_pkcs8(pkcs8).unwrap();
        assert_eq!(first.node_id(), reloaded.node_id());

        let extracted = extract_ed25519_public_key(first.certificate.as_ref()).unwrap();
        assert_eq!(&extracted, first.node_id().as_bytes());
    }

    #[test]
    fn pinned_verifier_accepts_expected_key_and_rejects_wrong_key_or_intermediates() {
        let server_id = ParentIdentity::generate().unwrap();
        let other_id = ParentIdentity::generate().unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let verifier = PinnedServerVerifier {
            expected_server: *server_id.node_id().as_bytes(),
            sig_algs: provider.signature_verification_algorithms,
        };
        let sn = ServerName::try_from("node").unwrap();

        assert!(verifier
            .verify_server_cert(&server_id.certificate, &[], &sn, &[], UnixTime::now())
            .is_ok());
        assert!(verifier
            .verify_server_cert(&other_id.certificate, &[], &sn, &[], UnixTime::now())
            .is_err());
        assert!(verifier
            .verify_server_cert(
                &server_id.certificate,
                std::slice::from_ref(&other_id.certificate),
                &sn,
                &[],
                UnixTime::now(),
            )
            .is_err());
    }

    #[test]
    fn operator_node_name_sanitizes_cluster_name() {
        assert_eq!(operator_node_name("prod").as_str(), "latchet-operator-prod");
        assert_eq!(
            operator_node_name("US_East.1").as_str(),
            "latchet-operator-us-east-1"
        );
    }
}
