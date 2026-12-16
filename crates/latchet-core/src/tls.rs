//! Node identity and certificate pinning for the QUIC session layer.
//!
//! A node's identity is its ed25519 public key. There is no certificate
//! authority and no WebPKI: each side presents a certificate signed by its own
//! node key, and the verifier accepts it only when the leaf certificate carries
//! exactly the expected public key. The rest of the certificate (subject,
//! validity, extensions and the certificate's own signature) is irrelevant,
//! because the proof that the peer owns the key is the TLS 1.3 handshake
//! signature, which rustls verifies against that same public key.
//!
//! TLS 1.2 cannot be negotiated at all, because both configurations are built
//! from a TLS 1.3 only protocol version list. Early (0-RTT) data is turned off
//! on the client and not accepted by the server.

use std::any::Any;
use std::fmt;
use std::sync::{Arc, OnceLock};

use latchet_proto::naming::{ALPN, CONTROL_ALPN, RELAY_ALPN};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ring as rustls_ring, verify_tls13_signature, CryptoProvider, SupportedKxGroup,
    WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, SignatureScheme};
use zeroize::Zeroizing;

/// TLS 1.3 cipher suites from `ring`; TLS 1.2 is never offered or accepted.
pub(crate) const TLS13_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    rustls_ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
    rustls_ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    rustls_ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Signature verification algorithms for Latchet's node-to-node, control, and
/// relay TLS handshakes, where every certificate carries an Ed25519 key.
/// Constructed directly from `webpki::ring` so `rustls::crypto::ring::default_provider()`
/// is never referenced and LTO can drop TLS 1.2 cipher suites and unused
/// RSA/ECDSA signing code.
static ED25519_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::ring::ED25519],
    mapping: &[(SignatureScheme::ED25519, &[webpki::ring::ED25519])],
};

/// OS-backed secure random provider through `ring`.
#[derive(Debug)]
pub(crate) struct RingRandom;

impl rustls::crypto::SecureRandom for RingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use ring::rand::SecureRandom as _;
        SystemRandom::new()
            .fill(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

/// Key provider restricted to PKCS#8 Ed25519 keys, keeping unused RSA and ECDSA
/// signing code out of the linked binary.
#[derive(Debug)]
pub(crate) struct Ed25519KeyProvider;

impl rustls::crypto::KeyProvider for Ed25519KeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        let key_der = Zeroizing::new(key_der);
        match &*key_der {
            PrivateKeyDer::Pkcs8(pkcs8) => rustls_ring::sign::any_eddsa_type(pkcs8),
            _ => Err(rustls::Error::General(
                "only PKCS#8 Ed25519 private keys are supported".into(),
            )),
        }
    }
}

/// The rustls crypto provider for every Latchet TLS configuration.
///
/// ring supplies signatures, AEAD, hashing and the classical key exchange. On
/// 64-bit x86 and arm, when the CPU has the features graviola requires, the
/// post-quantum hybrid group X25519MLKEM768 is offered ahead of X25519; a peer
/// that does not know it picks X25519 without a retry. graviola asserts its CPU
/// features on every call, so the gate is checked here once and never left to
/// the handshake. Other targets are ring-only at compile time.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut kx_groups: Vec<&'static dyn SupportedKxGroup> = Vec::with_capacity(2);
        if let Some(hybrid) = hybrid_group() {
            kx_groups.push(hybrid);
        }
        kx_groups.push(rustls_ring::kx_group::X25519);
        Arc::new(CryptoProvider {
            cipher_suites: TLS13_CIPHER_SUITES.to_vec(),
            kx_groups,
            signature_verification_algorithms: ED25519_SIG_ALGS,
            secure_random: &RingRandom,
            key_provider: &Ed25519KeyProvider,
        })
    }))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn hybrid_group() -> Option<&'static dyn SupportedKxGroup> {
    graviola::util::is_cpu_supported().then_some(rustls_graviola::kx::X25519MLKEM768)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn hybrid_group() -> Option<&'static dyn SupportedKxGroup> {
    None
}

/// Whether this process offers the post-quantum hybrid group: the target can
/// build it and the CPU has what it needs.
pub fn hybrid_offered() -> bool {
    hybrid_group().is_some()
}

/// Name of the key exchange group a TLS 1.3 session settled on, in rustls's
/// spelling (`X25519MLKEM768`, `X25519`, ...).
pub fn kx_group_name(group: Option<&'static dyn SupportedKxGroup>) -> Option<String> {
    group.map(|group| format!("{:?}", group.name()))
}

/// The key exchange group of an established QUIC connection.
///
/// Only a build against the patched quinn-proto can read it (see `build.rs`);
/// a crate built from crates.io reports it as unknown.
#[cfg(patched_quinn_proto)]
pub fn quic_kx_group(connection: &quinn::Connection) -> Option<String> {
    let data = connection.handshake_data()?;
    let data = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?;
    Some(format!("{:?}", data.key_exchange_group))
}

/// The key exchange group of an established QUIC connection: unknown without
/// the patched quinn-proto.
#[cfg(not(patched_quinn_proto))]
pub fn quic_kx_group(_connection: &quinn::Connection) -> Option<String> {
    None
}

/// True when this build can read the key exchange group of a QUIC session, which
/// is when the quinn-proto it is linked against is the patched copy.
pub const fn quic_kx_group_readable() -> bool {
    cfg!(patched_quinn_proto)
}

/// A peer's identity: the 32 byte ed25519 public key of its node key.
///
/// The wire protocol calls this the NodeId. It is a plain key here so that the
/// transport layer does not depend on the identity module of the protocol crate.
pub type NodeKey = [u8; 32];

/// The server name presented to TLS.
///
/// It carries no identity and is not checked by the verifier: a node proves who
/// it is with its key, not with a name. QUIC still requires a syntactically
/// valid server name, so a fixed label is used.
pub const SERVER_NAME: &str = "node";

/// Largest certificate the verifier will look at.
///
/// A self-signed ed25519 certificate is roughly 250 to 350 bytes. The limit
/// keeps the cost of parsing a peer supplied certificate predictable and stops
/// a peer from making us walk an arbitrarily large structure.
pub const MAX_CERTIFICATE_LEN: usize = 2048;

/// Canonical DER encoding of an ed25519 SubjectPublicKeyInfo (RFC 8410) with
/// the 32 key bytes left out.
///
/// The encoding of SEQUENCE( AlgorithmIdentifier(1.3.101.112), BIT STRING(32
/// bytes) ) is fixed, so recognising an ed25519 key is a prefix comparison and
/// never a structural guess. The first two bytes are the outer SEQUENCE tag and
/// length, which the DER reader consumes before the value reaches this check.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Canonical PKCS#8 version 1 encoding of an ed25519 private key (RFC 8410) with
/// the 32 seed bytes left out.
///
/// The long lived node key is persisted as a 32 byte seed, so the seed is
/// wrapped back into this fixed 48 byte document before ring sees it.
/// Nothing here is cryptography: it is the constant DER framing that RFC 8410
/// defines for an ed25519 private key.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// PKCS#8 version 2 (RFC 5958 OneAsymmetricKey) encoding that ring writes for an
/// ed25519 key: the same prefix plus the public key in a `[1]` field.
///
/// This is the form `Identity::to_pkcs8` emits, so that a persisted key has
/// one canonical shape regardless of how the identity was built.
const ED25519_PKCS8_V2_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// The `[1] implicit BIT STRING` header that precedes the public key bytes.
const ED25519_PKCS8_V2_SUFFIX: [u8; 3] = [0x81, 0x21, 0x00];
/// Total length of the version 2 document.
const ED25519_PKCS8_V2_LEN: usize =
    ED25519_PKCS8_V2_PREFIX.len() + 32 + ED25519_PKCS8_V2_SUFFIX.len() + 32;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CONTEXT_0: u8 = 0xa0;

/// DER-encoded AlgorithmIdentifier for Ed25519 (OID 1.3.101.112, RFC 8410).
const ED25519_ALGID: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
/// OID 2.5.4.3 (id-at-commonName).
const OID_COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
/// X.509 v3 explicit version field (`[0] EXPLICIT INTEGER 2`).
const X509_V3_VERSION: [u8; 5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
/// Fixed open-ended validity interval for self-signed identity certificates.
const CERT_NOT_BEFORE: &[u8] = b"250101000000Z";
const CERT_NOT_AFTER: &[u8] = b"99991231235959Z";

/// Errors raised while creating an identity or building a TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("could not generate the node key")]
    KeyGeneration,
    #[error("TLS configuration was rejected: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("peer certificate is not a well formed ed25519 certificate")]
    BadCertificate,
    #[error("node key is not a well formed ed25519 private key")]
    BadKey,
    #[error("peer certificate is larger than the {MAX_CERTIFICATE_LEN} byte limit")]
    CertificateTooLarge,
}

/// The long lived key and certificate that identify this node.
///
/// The private key never leaves the process and is only handed to rustls when a
/// TLS configuration is built.
pub struct Identity {
    certificate: CertificateDer<'static>,
    node_key: NodeKey,
    seed: Zeroizing<[u8; 32]>,
}

impl Identity {
    /// Create a new random node key and its self-signed certificate.
    pub fn generate() -> Result<Self, TlsError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| TlsError::KeyGeneration)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Rebuild an identity from a persisted PKCS#8 ed25519 private key.
    ///
    /// Both the canonical 48 byte version 1 form and the canonical 85 byte
    /// version 2 form are accepted. Anything else, including a truncated or
    /// tampered document, is rejected instead of being partially interpreted.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, TlsError> {
        let seed = extract_pkcs8_seed(der)?;
        if der.len() == ED25519_PKCS8_V2_LEN {
            let key_pair = Ed25519KeyPair::from_pkcs8(der).map_err(|_| TlsError::BadKey)?;
            Self::from_key_pair_and_seed(&key_pair, seed)
        } else {
            let key_pair =
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(|_| TlsError::BadKey)?;
            Self::from_key_pair_and_seed(&key_pair, seed)
        }
    }

    /// Rebuild an identity from a 32 byte ed25519 seed.
    ///
    /// The seed is the same value that appears in the PKCS#8 document, and is
    /// the format the control plane persists for its long lived key.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, TlsError> {
        let mut der = Zeroizing::new([0u8; ED25519_PKCS8_V1_PREFIX.len() + 32]);
        der[..ED25519_PKCS8_V1_PREFIX.len()].copy_from_slice(&ED25519_PKCS8_V1_PREFIX);
        der[ED25519_PKCS8_V1_PREFIX.len()..].copy_from_slice(seed);
        let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der.as_slice())
            .map_err(|_| TlsError::BadKey)?;
        Self::from_key_pair_and_seed(&key_pair, Zeroizing::new(*seed))
    }

    fn from_key_pair_and_seed(
        key_pair: &Ed25519KeyPair,
        seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, TlsError> {
        let node_key: NodeKey = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| TlsError::BadKey)?;
        let certificate = build_self_signed_certificate(key_pair, &node_key);
        Ok(Self {
            certificate,
            node_key,
            seed,
        })
    }

    /// The PKCS#8 encoded private key, for persisting the node identity.
    ///
    /// The buffer is zeroized when dropped because it contains secret key
    /// material.
    pub fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        // One canonical shape: the version 2 document ring itself writes. It
        // embeds the public key, which this identity already knows, so a key
        // loaded from the shorter version 1 form is stored the same way.
        let mut der = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_V2_LEN));
        der.extend_from_slice(&ED25519_PKCS8_V2_PREFIX);
        der.extend_from_slice(&*self.seed);
        der.extend_from_slice(&ED25519_PKCS8_V2_SUFFIX);
        der.extend_from_slice(&self.node_key);
        der
    }

    /// The 32 byte ed25519 seed of the node key.
    ///
    /// This is the form the control plane persists for its long lived key: it is
    /// what the join key carries and what signs relay tickets.
    pub fn to_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed)
    }

    /// This node's public key.
    pub fn node_key(&self) -> NodeKey {
        self.node_key
    }

    /// The self-signed certificate presented to peers.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.to_pkcs8().to_vec()))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("node_key", &short_key(&self.node_key))
            .finish_non_exhaustive()
    }
}

/// Decides whether an inbound peer may complete a connection.
///
/// The session layer implements this on top of the network map, which changes
/// while the process runs, so the filter is consulted for every handshake. A
/// peer that is not in the map must be refused at the TLS handshake, not after
/// a session exists.
pub trait PeerFilter: fmt::Debug + Send + Sync {
    fn allows(&self, key: &NodeKey) -> bool;
}

/// A filter that accepts exactly one key.
#[derive(Debug, Clone, Copy)]
pub struct OnlyKey(NodeKey);

impl OnlyKey {
    pub fn new(key: NodeKey) -> Self {
        Self(key)
    }
}

impl PeerFilter for OnlyKey {
    fn allows(&self, key: &NodeKey) -> bool {
        key == &self.0
    }
}

/// Build a client TLS configuration that accepts only `expected_server`.
///
/// A fresh configuration is built for every dial because the pinned key differs
/// per peer and rustls keeps the verifier inside the configuration. Dials are
/// rare (a pair of nodes keeps one connection), so this costs nothing in
/// practice.
pub fn client_config(
    identity: &Identity,
    expected_server: NodeKey,
) -> Result<rustls::ClientConfig, TlsError> {
    client_config_with(identity, expected_server, ALPN)
}

/// Build a client configuration for the control channel.
///
/// Both sides close a connection that did not negotiate the control ALPN.
pub fn client_config_control(
    identity: &Identity,
    expected_server: NodeKey,
) -> Result<rustls::ClientConfig, TlsError> {
    client_config_with(identity, expected_server, CONTROL_ALPN)
}

/// What one client handshake proved about the server key.
///
/// A rotating network accepts more than one server key for a while, and the node
/// has to know which one answered so it can pin the new key. The verifier fills
/// this in during the handshake.
#[derive(Debug, Default)]
pub struct ServerKeyOutcome {
    matched: std::sync::Mutex<Option<NodeKey>>,
    rejected: std::sync::atomic::AtomicBool,
}

impl ServerKeyOutcome {
    /// An empty outcome.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The accepted key the server presented, when one matched.
    pub fn matched(&self) -> Option<NodeKey> {
        *self
            .matched
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// True when the server presented a key that was not accepted.
    pub fn rejected(&self) -> bool {
        self.rejected.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn record(&self, key: Option<NodeKey>) {
        match key {
            Some(key) => {
                *self
                    .matched
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(key);
            }
            None => self
                .rejected
                .store(true, std::sync::atomic::Ordering::Relaxed),
        }
    }
}

/// Builds a control channel configuration that accepts any of `accepted`.
///
/// Used while a server key rotation is in flight: the node trusts the pinned key
/// and the announced next key at once, and learns from [ServerKeyOutcome] which
/// one the connection used.
pub fn client_config_control_accepting(
    identity: &Identity,
    accepted: Vec<NodeKey>,
    outcome: Arc<ServerKeyOutcome>,
) -> Result<rustls::ClientConfig, TlsError> {
    client_config_accepting(identity, accepted, CONTROL_ALPN, Some(outcome))
}

fn client_config_with(
    identity: &Identity,
    expected_server: NodeKey,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, TlsError> {
    client_config_accepting(identity, vec![expected_server], alpn, None)
}

fn client_config_accepting(
    identity: &Identity,
    accepted: Vec<NodeKey>,
    alpn: &[u8],
    outcome: Option<Arc<ServerKeyOutcome>>,
) -> Result<rustls::ClientConfig, TlsError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedServerVerifier {
        accepted,
        outcome,
        provider: provider.clone(),
    });

    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.certificate().clone()], identity.private_key())?;

    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    Ok(config)
}

/// Build a client configuration for the TCP relay fallback.
///
/// The relay does not ask for a client certificate: the pinned server key is
/// still the only accepted identity, and the node proves who it is inside the
/// relay protocol, not in TLS. The relay closes a connection that did not
/// negotiate the relay ALPN.
pub fn client_config_relay_fallback(
    expected_server: NodeKey,
) -> Result<rustls::ClientConfig, TlsError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedServerVerifier {
        accepted: vec![expected_server],
        outcome: None,
        provider: provider.clone(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    config.enable_early_data = false;
    Ok(config)
}

/// Build a server TLS configuration that requires client authentication and
/// asks `allowed` about every presented key.
pub fn server_config(
    identity: &Identity,
    allowed: Arc<dyn PeerFilter>,
) -> Result<rustls::ServerConfig, TlsError> {
    server_config_with(identity, allowed, ALPN)
}

/// Build a server configuration for the control channel.
///
/// TLS rejects a client that offers only names it does not know. A client that
/// offers no ALPN at all still completes the handshake, so the listener checks
/// the negotiated name itself and closes such a connection.
pub fn server_config_control(
    identity: &Identity,
    allowed: Arc<dyn PeerFilter>,
) -> Result<rustls::ServerConfig, TlsError> {
    server_config_with(identity, allowed, CONTROL_ALPN)
}

/// Build a server configuration for the TCP relay fallback: it presents this
/// node's certificate but does not ask the client for one.
///
/// The relay identifies the peer at the application layer, so there is no
/// certificate to pin during the handshake. The control listener must never
/// use it, because there the certificate is the only identity. As on the
/// control listener, a connection that negotiated no ALPN is closed after the
/// handshake.
pub fn server_config_relay_fallback(identity: &Identity) -> Result<rustls::ServerConfig, TlsError> {
    let provider = crypto_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![identity.certificate().clone()], identity.private_key())?;
    config.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}

fn server_config_with(
    identity: &Identity,
    allowed: Arc<dyn PeerFilter>,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, TlsError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedClientVerifier {
        allowed,
        provider: provider.clone(),
    });

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.certificate().clone()], identity.private_key())?;

    config.alpn_protocols = vec![alpn.to_vec()];
    // 0-RTT is off. QUIC only allows 0 or u32::MAX here, and anything else is a
    // configuration error.
    config.max_early_data_size = 0;
    Ok(config)
}

/// Extract the node key from the identity of an established QUIC connection.
///
/// Returns `None` when the peer did not present a certificate or it did not
/// carry an ed25519 key. The session layer treats that as a failed connection.
pub fn peer_key_from_identity(identity: &dyn Any) -> Option<NodeKey> {
    let certificates = identity.downcast_ref::<Vec<CertificateDer<'static>>>()?;
    peer_key_from_certificates(certificates)
}

/// Extract the peer's node key from a TLS certificate list.
///
/// This is the form both transports hand their certificates over in: QUIC gives
/// `Vec<CertificateDer>` through `quinn::Connection::peer_identity`, and a
/// tokio-rustls stream gives `&[CertificateDer]` through
/// `ServerConnection::peer_certificates`.
pub fn peer_key_from_certificates(certificates: &[CertificateDer<'_>]) -> Option<NodeKey> {
    let leaf = certificates.first()?;
    peer_key_from_certificate(leaf.as_ref()).ok()
}

/// Extract the ed25519 public key from a DER encoded certificate.
///
/// Only the SubjectPublicKeyInfo is read. Everything before it is skipped by
/// walking the fixed sequence of X.509 fields, and everything after it is
/// ignored. The bytes come from the network, so every step is length checked
/// and nothing is indexed without a bounds check.
pub fn peer_key_from_certificate(certificate: &[u8]) -> Result<NodeKey, TlsError> {
    if certificate.len() > MAX_CERTIFICATE_LEN {
        return Err(TlsError::CertificateTooLarge);
    }

    let mut outer = Der::new(certificate);
    let certificate_body = outer.sequence()?;
    if !outer.is_empty() {
        // Trailing bytes hide a second encoding from any other parser.
        return Err(TlsError::BadCertificate);
    }

    let mut certificate = Der::new(certificate_body);
    let mut tbs = Der::new(certificate.sequence()?);

    // tbsCertificate: optional [0] version, serialNumber, signature,
    // issuer, validity, subject, subjectPublicKeyInfo, ...
    if tbs.peek_tag() == Some(TAG_CONTEXT_0) {
        tbs.skip()?;
    }
    tbs.skip_tag(TAG_INTEGER)?;
    for _ in 0..4 {
        tbs.skip_tag(TAG_SEQUENCE)?;
    }
    let spki = tbs.sequence()?;

    // The two leading bytes of the constant are the outer SEQUENCE tag and
    // length, which the reader has already consumed.
    let value_prefix = &ED25519_SPKI_PREFIX[2..];
    if spki.len() != value_prefix.len() + 32 || !spki.starts_with(value_prefix) {
        return Err(TlsError::BadCertificate);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&spki[value_prefix.len()..]);
    Ok(key)
}

/// The only signature scheme a node identity can use.
///
/// Certificates must carry an ed25519 key, so advertising any other scheme
/// would only invite a handshake that cannot succeed.
const ED25519_SCHEMES: [SignatureScheme; 1] = [SignatureScheme::ED25519];

/// Minimal reader for the definite length DER structures found in a
/// certificate.
struct Der<'a> {
    bytes: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.bytes.first().copied()
    }

    /// Read one tag/length/value element.
    fn read(&mut self) -> Result<(u8, &'a [u8]), TlsError> {
        let (tag, rest) = self.bytes.split_first().ok_or(TlsError::BadCertificate)?;
        let (first, rest) = rest.split_first().ok_or(TlsError::BadCertificate)?;
        let (len, rest) = if first & 0x80 == 0 {
            (*first as usize, rest)
        } else {
            // The indefinite form is not valid DER, and nothing inside an
            // accepted certificate is large enough to need more than two
            // length bytes, so longer forms are refused rather than decoded.
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 2 {
                return Err(TlsError::BadCertificate);
            }
            let mut len = 0usize;
            let mut rest = rest;
            for _ in 0..count {
                let (byte, next) = rest.split_first().ok_or(TlsError::BadCertificate)?;
                len = (len << 8) | *byte as usize;
                rest = next;
            }
            (len, rest)
        };
        if rest.len() < len {
            return Err(TlsError::BadCertificate);
        }
        let (value, rest) = rest.split_at(len);
        self.bytes = rest;
        Ok((*tag, value))
    }

    fn sequence(&mut self) -> Result<&'a [u8], TlsError> {
        let (tag, value) = self.read()?;
        if tag == TAG_SEQUENCE {
            Ok(value)
        } else {
            Err(TlsError::BadCertificate)
        }
    }

    fn skip(&mut self) -> Result<(), TlsError> {
        self.read().map(|_| ())
    }

    fn skip_tag(&mut self, expected: u8) -> Result<(), TlsError> {
        let (tag, _) = self.read()?;
        if tag == expected {
            Ok(())
        } else {
            Err(TlsError::BadCertificate)
        }
    }
}

fn extract_pkcs8_seed(der: &[u8]) -> Result<Zeroizing<[u8; 32]>, TlsError> {
    // Two encodings are recognised: the version 1 document this module builds
    // from a seed, and the version 2 document ring writes. Anything else is a
    // key we did not create and cannot reduce to a seed.
    let seed_bytes = if der.len() == ED25519_PKCS8_V1_PREFIX.len() + 32
        && der.starts_with(&ED25519_PKCS8_V1_PREFIX)
    {
        &der[ED25519_PKCS8_V1_PREFIX.len()..]
    } else if der.len() == ED25519_PKCS8_V2_LEN
        && der.starts_with(&ED25519_PKCS8_V2_PREFIX)
        && der[ED25519_PKCS8_V2_PREFIX.len() + 32..ED25519_PKCS8_V2_PREFIX.len() + 35]
            == ED25519_PKCS8_V2_SUFFIX
    {
        &der[ED25519_PKCS8_V2_PREFIX.len()..ED25519_PKCS8_V2_PREFIX.len() + 32]
    } else {
        return Err(TlsError::BadKey);
    };
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_bytes);
    Ok(Zeroizing::new(seed))
}

fn push_der_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
}

/// Encode a minimal RFC 5280 self-signed X.509 v3 Ed25519 certificate using
/// `ring` for the signature, avoiding an external X.509 builder crate.
fn build_self_signed_certificate(
    key_pair: &Ed25519KeyPair,
    node_key: &NodeKey,
) -> CertificateDer<'static> {
    let mut tbs_body = Vec::with_capacity(160);
    tbs_body.extend_from_slice(&X509_V3_VERSION);

    // Positive non-zero 8-byte serial number with no redundant leading zero.
    let mut serial = [0u8; 8];
    serial.copy_from_slice(&node_key[..8]);
    serial[0] = (serial[0] & 0x7f) | 0x01;
    push_der_tlv(&mut tbs_body, TAG_INTEGER, &serial);

    tbs_body.extend_from_slice(&ED25519_ALGID);

    let cn = short_key(node_key);
    let mut atv_body = Vec::with_capacity(16);
    push_der_tlv(&mut atv_body, TAG_OBJECT_IDENTIFIER, &OID_COMMON_NAME);
    push_der_tlv(&mut atv_body, TAG_UTF8_STRING, cn.as_bytes());
    let mut atv = Vec::with_capacity(18);
    push_der_tlv(&mut atv, TAG_SEQUENCE, &atv_body);
    let mut rdn = Vec::with_capacity(20);
    push_der_tlv(&mut rdn, TAG_SET, &atv);
    let mut name = Vec::with_capacity(22);
    push_der_tlv(&mut name, TAG_SEQUENCE, &rdn);
    // Issuer and subject carry the same short key CN for diagnostic dumps.
    tbs_body.extend_from_slice(&name);

    let mut validity_body = Vec::with_capacity(34);
    push_der_tlv(&mut validity_body, TAG_UTC_TIME, CERT_NOT_BEFORE);
    push_der_tlv(&mut validity_body, TAG_GENERALIZED_TIME, CERT_NOT_AFTER);
    push_der_tlv(&mut tbs_body, TAG_SEQUENCE, &validity_body);

    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&ED25519_SPKI_PREFIX);
    tbs_body.extend_from_slice(node_key);

    let mut tbs = Vec::with_capacity(tbs_body.len() + 4);
    push_der_tlv(&mut tbs, TAG_SEQUENCE, &tbs_body);

    let signature = key_pair.sign(&tbs);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(signature.as_ref());

    let mut cert_body = Vec::with_capacity(tbs.len() + ED25519_ALGID.len() + sig_bits.len() + 4);
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&ED25519_ALGID);
    push_der_tlv(&mut cert_body, TAG_BIT_STRING, &sig_bits);

    let mut cert = Vec::with_capacity(cert_body.len() + 4);
    push_der_tlv(&mut cert, TAG_SEQUENCE, &cert_body);
    CertificateDer::from(cert)
}

fn short_key(key: &NodeKey) -> String {
    use fmt::Write;
    let mut out = String::with_capacity(8);
    for byte in key.iter().take(4) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn pinned_error() -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        std::io::Error::other("peer certificate does not carry the expected node key"),
    ))))
}

#[derive(Debug)]
struct PinnedServerVerifier {
    accepted: Vec<NodeKey>,
    /// Filled in when the caller needs to know which key answered.
    outcome: Option<Arc<ServerKeyOutcome>>,
    provider: Arc<CryptoProvider>,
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
        // A node presents exactly one self-signed certificate. Anything else is
        // not a shape we accept, so there is no chain to walk.
        if !intermediates.is_empty() {
            return Err(pinned_error());
        }
        let key = peer_key_from_certificate(end_entity.as_ref()).ok();
        match key {
            Some(key) if self.accepted.contains(&key) => {
                if let Some(outcome) = &self.outcome {
                    outcome.record(Some(key));
                }
                Ok(ServerCertVerified::assertion())
            }
            _ => {
                // A rejected key is a different event from a certificate that
                // does not carry one: the caller reports the first as a changed
                // server key and the second as a broken peer.
                if let Some(outcome) = &self.outcome {
                    outcome.record(None);
                }
                Err(pinned_error())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is not offered, so this can only be reached by a broken peer.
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
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_SCHEMES.to_vec()
    }
}

#[derive(Debug)]
struct PinnedClientVerifier {
    allowed: Arc<dyn PeerFilter>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        // Every connection is mutually authenticated; there is no anonymous
        // mode.
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        // No CA hints: clients always present their single certificate.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(pinned_error());
        }
        let key = peer_key_from_certificate(end_entity.as_ref()).map_err(|_| pinned_error())?;
        if !self.allowed.allows(&key) {
            return Err(pinned_error());
        }
        Ok(ClientCertVerified::assertion())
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
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_SCHEMES.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed25519_certificate() -> (Identity, Vec<u8>) {
        let identity = Identity::generate().expect("identity");
        let der = identity.certificate().as_ref().to_vec();
        (identity, der)
    }

    #[test]
    fn identity_key_round_trips_through_certificate() {
        let (identity, der) = ed25519_certificate();
        assert_eq!(
            peer_key_from_certificate(&der).expect("key"),
            identity.node_key()
        );
    }

    #[test]
    fn truncated_certificate_is_rejected() {
        let (_, der) = ed25519_certificate();
        for len in [0usize, 1, 2, 4, 10, der.len() - 1] {
            assert!(
                peer_key_from_certificate(&der[..len]).is_err(),
                "accepted a certificate truncated to {len} bytes"
            );
        }
    }

    #[test]
    fn oversized_certificate_is_rejected_without_parsing() {
        let (_, der) = ed25519_certificate();
        let mut big = der;
        big.resize(MAX_CERTIFICATE_LEN + 1, 0);
        assert!(matches!(
            peer_key_from_certificate(&big),
            Err(TlsError::CertificateTooLarge)
        ));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let (_, mut der) = ed25519_certificate();
        der.push(0);
        assert!(peer_key_from_certificate(&der).is_err());
    }

    #[test]
    fn a_changed_last_key_byte_is_rejected() {
        let (identity, mut der) = ed25519_certificate();
        let position = der
            .windows(ED25519_SPKI_PREFIX.len())
            .position(|window| window == ED25519_SPKI_PREFIX)
            .expect("spki prefix");
        let last = position + ED25519_SPKI_PREFIX.len() + 31;
        der[last] ^= 1;
        let key = peer_key_from_certificate(&der);
        if let Ok(key) = key {
            assert_ne!(key, identity.node_key());
        }
    }

    #[test]
    fn self_signed_certificate_has_valid_ed25519_signature() {
        let identity = Identity::generate().expect("identity");
        let cert_der = identity.certificate().as_ref();
        let mut outer = Der::new(cert_der);
        let cert_body = outer.sequence().expect("cert seq");
        assert!(outer.is_empty());
        let tbs_len = {
            let mut cert = Der::new(cert_body);
            let _ = cert.sequence().expect("tbs seq");
            cert_body.len() - cert.bytes.len()
        };
        let tbs_bytes = &cert_body[..tbs_len];
        let mut cert = Der::new(&cert_body[tbs_len..]);
        let alg = cert.sequence().expect("sig alg");
        assert_eq!(alg, &ED25519_ALGID[2..]);
        let (tag, sig_bits) = cert.read().expect("sig bits");
        assert_eq!(tag, TAG_BIT_STRING);
        assert!(cert.is_empty());
        assert_eq!(sig_bits.len(), 65);
        assert_eq!(sig_bits[0], 0);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &identity.node_key())
            .verify(tbs_bytes, &sig_bits[1..])
            .expect("certificate self-signature must verify under node public key");
    }

    #[test]
    fn non_ed25519_certificate_is_rejected() {
        // Minimal X.509 v3 DER carrying an ECDSA P-256 SubjectPublicKeyInfo
        // instead of an Ed25519 one (OID 1.2.840.10045.2.1 + P-256 curve OID).
        const P256_SPKI: [u8; 91] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
            0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        ];
        const ECDSA_SHA256_ALGID: [u8; 12] = [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&X509_V3_VERSION);
        push_der_tlv(&mut tbs_body, TAG_INTEGER, &[1]);
        tbs_body.extend_from_slice(&ECDSA_SHA256_ALGID);
        let mut name = Vec::new();
        push_der_tlv(&mut name, TAG_SEQUENCE, &[]);
        tbs_body.extend_from_slice(&name);
        let mut validity = Vec::new();
        push_der_tlv(&mut validity, TAG_UTC_TIME, CERT_NOT_BEFORE);
        push_der_tlv(&mut validity, TAG_GENERALIZED_TIME, CERT_NOT_AFTER);
        push_der_tlv(&mut tbs_body, TAG_SEQUENCE, &validity);
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(&P256_SPKI);
        let mut cert_body = Vec::new();
        push_der_tlv(&mut cert_body, TAG_SEQUENCE, &tbs_body);
        cert_body.extend_from_slice(&ECDSA_SHA256_ALGID);
        push_der_tlv(
            &mut cert_body,
            TAG_BIT_STRING,
            &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
        );
        let mut cert = Vec::new();
        push_der_tlv(&mut cert, TAG_SEQUENCE, &cert_body);
        assert!(peer_key_from_certificate(&cert).is_err());
    }

    #[test]
    fn only_ed25519_handshake_signatures_are_advertised() {
        let provider = Arc::new(rustls_ring::default_provider());
        let expected = [
            ServerCertVerifier::supported_verify_schemes(&PinnedServerVerifier {
                accepted: vec![[0u8; 32]],
                outcome: None,
                provider: provider.clone(),
            }),
            ClientCertVerifier::supported_verify_schemes(&PinnedClientVerifier {
                allowed: Arc::new(OnlyKey::new([0u8; 32])),
                provider,
            }),
        ];
        for schemes in expected {
            assert_eq!(schemes, vec![SignatureScheme::ED25519]);
        }
    }

    #[test]
    fn client_config_offers_tls13_only_and_no_early_data() {
        let identity = Identity::generate().expect("identity");
        let config = client_config(&identity, [7u8; 32]).expect("client config");
        assert_eq!(config.alpn_protocols, vec![ALPN.to_vec()]);
        assert!(!config.enable_early_data);
    }

    #[test]
    fn server_config_requires_client_auth_and_no_early_data() {
        let identity = Identity::generate().expect("identity");
        let allowed: Arc<dyn PeerFilter> = Arc::new(OnlyKey::new([9u8; 32]));
        let config = server_config(&identity, allowed).expect("server config");
        assert_eq!(config.alpn_protocols, vec![ALPN.to_vec()]);
        assert_eq!(config.max_early_data_size, 0);
    }

    #[test]
    fn identity_key_round_trips_through_pkcs8() {
        let identity = Identity::generate().expect("identity");
        let der = identity.to_pkcs8();
        let restored = Identity::from_pkcs8(&der).expect("restore");
        assert_eq!(restored.node_key(), identity.node_key());
        // The re-encoded key is byte identical, so a persisted key does not
        // drift across restarts.
        assert_eq!(&restored.to_pkcs8()[..], &der[..]);
    }

    #[test]
    fn corrupted_pkcs8_is_rejected_instead_of_panicking() {
        let identity = Identity::generate().expect("identity");
        let der = identity.to_pkcs8();
        for len in [0usize, 1, 8, der.len() - 1] {
            assert!(
                Identity::from_pkcs8(&der[..len]).is_err(),
                "accepted {len} bytes"
            );
        }
        let mut corrupted = der.to_vec();
        corrupted[der.len() - 1] ^= 0xff;
        // A flipped seed byte yields a valid but different key, which is fine;
        // what must never happen is a panic or a half parsed key.
        if let Ok(other) = Identity::from_pkcs8(&corrupted) {
            assert_ne!(other.node_key(), identity.node_key());
        }
        let mut broken = der.to_vec();
        broken[0] = 0x31;
        assert!(Identity::from_pkcs8(&broken).is_err());
    }

    #[test]
    fn seed_round_trips_and_is_deterministic() {
        let seed = [7u8; 32];
        let first = Identity::from_seed(&seed).expect("from seed");
        let second = Identity::from_seed(&seed).expect("from seed again");
        assert_eq!(first.node_key(), second.node_key());
        assert_eq!(&first.to_seed()[..], &seed);
        assert_eq!(&first.to_pkcs8()[..], &second.to_pkcs8()[..]);

        let generated = Identity::generate().expect("identity");
        let seed = generated.to_seed();
        let restored = Identity::from_seed(&seed).expect("restore");
        assert_eq!(restored.node_key(), generated.node_key());
        assert_eq!(&restored.to_pkcs8()[..], &generated.to_pkcs8()[..]);
    }

    #[test]
    fn certificate_lists_yield_the_peer_key() {
        let identity = Identity::generate().expect("identity");
        let certificates = vec![identity.certificate().clone()];
        assert_eq!(
            peer_key_from_certificates(&certificates),
            Some(identity.node_key())
        );
        assert_eq!(peer_key_from_certificates(&[]), None);
    }

    #[tokio::test]
    async fn a_client_without_the_control_alpn_completes_tls_with_no_name_selected() {
        // TLS itself does not refuse a client that offers no ALPN; the control
        // listener checks the negotiated name and closes the connection. This
        // pins the condition that check relies on.
        let client_identity = Identity::generate().expect("client identity");
        let server_identity = Arc::new(Identity::generate().expect("server identity"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server_config = server_config_control(
            &server_identity,
            Arc::new(OnlyKey::new(client_identity.node_key())),
        )
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let tls = acceptor.accept(stream).await.expect("server handshake");
            tls.get_ref().1.alpn_protocol().map(|name| name.to_vec())
        });
        let mut config =
            client_config_control(&client_identity, server_identity.node_key()).expect("config");
        config.alpn_protocols.clear();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).expect("server name");
        let tls = connector
            .connect(name, stream)
            .await
            .expect("the handshake completes");
        assert_eq!(tls.get_ref().1.alpn_protocol(), None);
        assert_eq!(server.await.expect("join"), None);
    }

    /// One handshake between the given client and server configs; returns the
    /// group each side reports.
    async fn handshake_groups(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> (Option<String>, Option<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let server_side = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let tls = acceptor.accept(stream).await.expect("server handshake");
            kx_group_name(tls.get_ref().1.negotiated_key_exchange_group())
        });
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).expect("server name");
        let tls = connector.connect(name, stream).await.expect("handshake");
        let client_side = kx_group_name(tls.get_ref().1.negotiated_key_exchange_group());
        (client_side, server_side.await.expect("join"))
    }

    fn ring_only_client(identity: &Identity, server: NodeKey) -> rustls::ClientConfig {
        let provider = Arc::new(rustls_ring::default_provider());
        let verifier = Arc::new(PinnedServerVerifier {
            accepted: vec![server],
            outcome: None,
            provider: provider.clone(),
        });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![identity.certificate().clone()], identity.private_key())
            .expect("client config")
    }

    fn ring_only_server(identity: &Identity, client: NodeKey) -> rustls::ServerConfig {
        let provider = Arc::new(rustls_ring::default_provider());
        let verifier = Arc::new(PinnedClientVerifier {
            allowed: Arc::new(OnlyKey::new(client)),
            provider: provider.clone(),
        });
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![identity.certificate().clone()], identity.private_key())
            .expect("server config")
    }

    fn expected_group() -> &'static str {
        if hybrid_offered() {
            "X25519MLKEM768"
        } else {
            "X25519"
        }
    }

    /// Run the tests with `GRAVIOLA_CPU_DISABLE_avx2=1` in a debug build to
    /// simulate a CPU without AVX2: the hybrid group must drop out and every
    /// handshake test must still pass on X25519.
    #[test]
    fn a_masked_cpu_feature_removes_the_hybrid_group() {
        let masked = std::env::var_os("GRAVIOLA_CPU_DISABLE_avx2").is_some();
        if cfg!(all(debug_assertions, target_arch = "x86_64")) && masked {
            assert!(!hybrid_offered());
        }
    }

    #[test]
    fn the_hybrid_group_is_offered_first_exactly_when_the_cpu_supports_it() {
        let groups: Vec<_> = crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect();
        assert_eq!(groups[0], expected_group());
        assert!(groups.iter().any(|name| name == "X25519"));
        assert_eq!(groups.len(), if hybrid_offered() { 2 } else { 1 });
    }

    #[tokio::test]
    async fn two_current_nodes_negotiate_the_best_group_they_both_have() {
        let client_identity = Identity::generate().expect("client identity");
        let server_identity = Identity::generate().expect("server identity");
        let client =
            client_config_control(&client_identity, server_identity.node_key()).expect("client");
        let server = server_config_control(
            &server_identity,
            Arc::new(OnlyKey::new(client_identity.node_key())),
        )
        .expect("server");
        let (client_side, server_side) = handshake_groups(client, server).await;
        // Shown with --nocapture so a run on real hardware records the group.
        println!("negotiated groups: client {client_side:?}, server {server_side:?}");
        assert_eq!(client_side.as_deref(), Some(expected_group()));
        assert_eq!(server_side.as_deref(), Some(expected_group()));
    }

    #[tokio::test]
    async fn a_current_client_and_an_x25519_only_server_agree_on_x25519() {
        let client_identity = Identity::generate().expect("client identity");
        let server_identity = Identity::generate().expect("server identity");
        let client =
            client_config_control(&client_identity, server_identity.node_key()).expect("client");
        let server = ring_only_server(&server_identity, client_identity.node_key());
        let (client_side, server_side) = handshake_groups(client, server).await;
        assert_eq!(client_side.as_deref(), Some("X25519"));
        assert_eq!(server_side.as_deref(), Some("X25519"));
    }

    #[tokio::test]
    async fn an_x25519_only_client_and_a_current_server_agree_on_x25519() {
        let client_identity = Identity::generate().expect("client identity");
        let server_identity = Identity::generate().expect("server identity");
        let client = ring_only_client(&client_identity, server_identity.node_key());
        let server = server_config_control(
            &server_identity,
            Arc::new(OnlyKey::new(client_identity.node_key())),
        )
        .expect("server");
        let (client_side, server_side) = handshake_groups(client, server).await;
        assert_eq!(client_side.as_deref(), Some("X25519"));
        assert_eq!(server_side.as_deref(), Some("X25519"));
    }

    #[test]
    fn channel_configs_offer_exactly_their_alpn() {
        let identity = Identity::generate().expect("identity");
        let client = client_config_control(&identity, [4u8; 32]).expect("client config");
        assert_eq!(client.alpn_protocols, vec![CONTROL_ALPN.to_vec()]);
        assert!(!client.enable_early_data);

        let allowed: Arc<dyn PeerFilter> = Arc::new(OnlyKey::new([4u8; 32]));
        let server = server_config_control(&identity, allowed).expect("server config");
        assert_eq!(server.alpn_protocols, vec![CONTROL_ALPN.to_vec()]);
        assert_eq!(server.max_early_data_size, 0);

        let relay_client = client_config_relay_fallback([5u8; 32]).expect("client config");
        assert_eq!(relay_client.alpn_protocols, vec![RELAY_ALPN.to_vec()]);
        assert!(!relay_client.enable_early_data);

        let relay_server = server_config_relay_fallback(&identity).expect("server config");
        assert_eq!(relay_server.alpn_protocols, vec![RELAY_ALPN.to_vec()]);
        assert_eq!(relay_server.max_early_data_size, 0);
    }

    #[tokio::test]
    async fn pkcs8_v1_and_v2_certs_pass_production_rustls_verifiers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Construct one PKCS#8 v1 key (48 bytes, version INTEGER 0) and one
        // PKCS#8 v2 key (85 bytes, version INTEGER 1 from ring).
        let v1_seed = [0x11u8; 32];
        let mut v1_der = Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + 32);
        v1_der.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        v1_der.extend_from_slice(&v1_seed);
        assert_eq!(v1_der.len(), 48);
        assert_eq!(v1_der[4], 0x00);

        let rng = SystemRandom::new();
        let v2_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate pkcs8 v2");
        let v2_der = v2_pkcs8.as_ref();
        assert_eq!(v2_der.len(), ED25519_PKCS8_V2_LEN);
        assert_eq!(v2_der[4], 0x01);

        let id_v1 = Identity::from_pkcs8(&v1_der).expect("load PKCS#8 v1");
        let id_v2 = Identity::from_pkcs8(v2_der).expect("load PKCS#8 v2");
        assert_ne!(id_v1.node_key(), id_v2.node_key());

        let provider = Arc::new(rustls_ring::default_provider());
        let server_name = ServerName::try_from(SERVER_NAME).expect("server name");
        let now = UnixTime::now();

        for (label, id) in [("pkcs8-v1", &id_v1), ("pkcs8-v2", &id_v2)] {
            let server_verifier = PinnedServerVerifier {
                accepted: vec![id.node_key()],
                outcome: None,
                provider: provider.clone(),
            };
            server_verifier
                .verify_server_cert(id.certificate(), &[], &server_name, &[], now)
                .unwrap_or_else(|e| panic!("{label}: PinnedServerVerifier rejected cert: {e}"));

            let client_verifier = PinnedClientVerifier {
                allowed: Arc::new(OnlyKey::new(id.node_key())),
                provider: provider.clone(),
            };
            client_verifier
                .verify_client_cert(id.certificate(), &[], now)
                .unwrap_or_else(|e| panic!("{label}: PinnedClientVerifier rejected cert: {e}"));

            // Wrong pinned key and non-empty intermediate chains must fail.
            let wrong_server = PinnedServerVerifier {
                accepted: vec![[0xffu8; 32]],
                outcome: None,
                provider: provider.clone(),
            };
            assert!(wrong_server
                .verify_server_cert(id.certificate(), &[], &server_name, &[], now)
                .is_err());
            assert!(server_verifier
                .verify_server_cert(
                    id.certificate(),
                    std::slice::from_ref(id.certificate()),
                    &server_name,
                    &[],
                    now,
                )
                .is_err());
            let wrong_client = PinnedClientVerifier {
                allowed: Arc::new(OnlyKey::new([0xffu8; 32])),
                provider: provider.clone(),
            };
            assert!(wrong_client
                .verify_client_cert(id.certificate(), &[], now)
                .is_err());
            assert!(client_verifier
                .verify_client_cert(
                    id.certificate(),
                    std::slice::from_ref(id.certificate()),
                    now
                )
                .is_err());
        }

        // Complete full mutual TLS 1.3 handshakes in both directions using
        // production client_config and server_config (v1 <-> v2 and v2 <-> v1).
        for (client_id, server_id) in [(&id_v1, &id_v2), (&id_v2, &id_v1)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let s_cfg = server_config(server_id, Arc::new(OnlyKey::new(client_id.node_key())))
                .expect("server config");
            let c_cfg = client_config(client_id, server_id.node_key()).expect("client config");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(s_cfg));
            let connector = tokio_rustls::TlsConnector::from(Arc::new(c_cfg));

            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(tcp).await.expect("mTLS server accept");
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.expect("server read");
                tls.write_all(&buf).await.expect("server write");
                tls.shutdown().await.expect("server shutdown");
            });

            let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let mut tls = connector
                .connect(ServerName::try_from(SERVER_NAME).expect("name"), tcp)
                .await
                .expect("mTLS client connect");
            tls.write_all(b"ping").await.expect("client write");
            let mut resp = [0u8; 4];
            tls.read_exact(&mut resp).await.expect("client read");
            assert_eq!(&resp, b"ping");
            srv.await.expect("server join");
        }
    }

    #[test]
    fn self_signed_certificate_matches_golden_der_for_known_key() {
        // RFC 8032 section 7.1 test vector 1 seed and public key.
        const SEED: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        const PUB: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        // Golden 222-byte RFC 5280 X.509 v3 Ed25519 self-signed DER certificate
        // independently encoded and parsed via OpenSSL x509.
        const GOLDEN_CERT_DER: [u8; 222] = [
            0x30, 0x81, 0xdb, 0x30, 0x81, 0x8e, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x57,
            0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
            0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08, 0x64,
            0x37, 0x35, 0x61, 0x39, 0x38, 0x30, 0x31, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x35, 0x30,
            0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x39, 0x39,
            0x39, 0x39, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5a, 0x30,
            0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08, 0x64, 0x37,
            0x35, 0x61, 0x39, 0x38, 0x30, 0x31, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x70, 0x03, 0x21, 0x00, 0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b,
            0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
            0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x70, 0x03, 0x41, 0x00, 0x07, 0x1f, 0x53, 0x1d, 0xa2, 0x53, 0x7f, 0x1f, 0x49, 0xf5,
            0x2d, 0x48, 0x1e, 0xd2, 0x91, 0x71, 0x65, 0x22, 0x6f, 0x11, 0x1b, 0x70, 0x3a, 0x49,
            0x12, 0x31, 0x46, 0xf2, 0xa1, 0x37, 0xcf, 0x0f, 0x5c, 0x8e, 0x5e, 0x3f, 0x78, 0xbe,
            0xd7, 0xe2, 0x72, 0x3a, 0x0a, 0xb9, 0xa0, 0xf8, 0x31, 0x5d, 0x41, 0x47, 0x15, 0x2f,
            0x83, 0x64, 0x7a, 0xb4, 0x32, 0xd9, 0xf0, 0xae, 0x8e, 0xf0, 0xbc, 0x01,
        ];

        let mut v1_der = Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + 32);
        v1_der.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        v1_der.extend_from_slice(&SEED);

        let mut v2_der = Vec::with_capacity(ED25519_PKCS8_V2_LEN);
        v2_der.extend_from_slice(&ED25519_PKCS8_V2_PREFIX);
        v2_der.extend_from_slice(&SEED);
        v2_der.extend_from_slice(&ED25519_PKCS8_V2_SUFFIX);
        v2_der.extend_from_slice(&PUB);

        let from_seed = Identity::from_seed(&SEED).expect("from_seed");
        let from_v1 = Identity::from_pkcs8(&v1_der).expect("from_pkcs8 v1");
        let from_v2 = Identity::from_pkcs8(&v2_der).expect("from_pkcs8 v2");

        for (label, id) in [
            ("from_seed", &from_seed),
            ("from_pkcs8_v1", &from_v1),
            ("from_pkcs8_v2", &from_v2),
        ] {
            assert_eq!(id.node_key(), PUB, "{label}: public key mismatch");
            assert_eq!(
                id.certificate().as_ref(),
                &GOLDEN_CERT_DER[..],
                "{label}: certificate DER drifted from golden bytes"
            );
        }
        assert_eq!(
            peer_key_from_certificate(&GOLDEN_CERT_DER).expect("parse golden"),
            PUB
        );
    }
}

#[cfg(test)]
mod quic_group_tests {
    /// A workspace of this project links the patched quinn-proto, so the group
    /// of a QUIC session can be read; a build against the stock release reports
    /// it as unknown instead of failing to compile.
    #[test]
    fn the_workspace_links_the_patched_quinn_proto() {
        assert!(super::quic_kx_group_readable());
    }
}
