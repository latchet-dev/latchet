//! Ed25519 node/relay identity, rustls crypto provider, and relay TLS fallback
//! server configuration.

use std::fmt;
use std::sync::{Arc, LazyLock};

use latchet_proto::naming::RELAY_ALPN;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::crypto::{
    ring as rustls_ring, CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::SignatureScheme;
use zeroize::Zeroizing;

/// TLS 1.3 cipher suites from `ring`; TLS 1.2 is never offered or accepted.
pub const TLS13_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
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
pub struct RingRandom;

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
pub struct Ed25519KeyProvider;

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
/// 64-bit x86 and arm, when the `hybrid-kx` feature is enabled and the CPU has
/// the features graviola requires, the post-quantum hybrid group X25519MLKEM768
/// is offered ahead of X25519; a peer that does not know it picks X25519
/// without a retry. graviola asserts its CPU features on every call, so the
/// gate is checked here once and never left to the handshake. Other targets and
/// builds without `hybrid-kx` are ring-only at compile time.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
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
    });
    Arc::clone(&PROVIDER)
}

#[cfg(all(
    feature = "hybrid-kx",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn hybrid_group() -> Option<&'static dyn SupportedKxGroup> {
    graviola::util::is_cpu_supported().then_some(rustls_graviola::kx::X25519MLKEM768)
}

#[cfg(not(all(
    feature = "hybrid-kx",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn hybrid_group() -> Option<&'static dyn SupportedKxGroup> {
    None
}

/// Whether this process offers the post-quantum hybrid group: the target can
/// build it and the CPU has what it needs.
pub fn hybrid_offered() -> bool {
    hybrid_group().is_some()
}

/// A peer's identity: the 32 byte ed25519 public key of its node key.
///
/// The wire protocol calls this the NodeId. It is a plain key here so that the
/// transport layer does not depend on the identity module of the protocol crate.
pub type NodeKey = [u8; 32];

/// Largest certificate the verifier will look at.
///
/// A self-signed ed25519 certificate is roughly 250 to 350 bytes. The limit
/// keeps the cost of parsing a peer supplied certificate predictable and stops
/// a peer from making us walk an arbitrarily large structure.
pub const MAX_CERTIFICATE_LEN: usize = 2048;

/// Canonical DER encoding of an ed25519 SubjectPublicKeyInfo (RFC 8410) with
/// the 32 key bytes left out.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Canonical PKCS#8 version 1 encoding of an ed25519 private key (RFC 8410) with
/// the 32 seed bytes left out.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// PKCS#8 version 2 (RFC 5958 OneAsymmetricKey) encoding that ring writes for an
/// ed25519 key: the same prefix plus the public key in a `[1]` field.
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

    /// Private key formatted for rustls configuration builders.
    #[doc(hidden)]
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_key_round_trips_through_pkcs8() {
        let identity = Identity::generate().expect("identity");
        let der = identity.to_pkcs8();
        let restored = Identity::from_pkcs8(&der).expect("restore");
        assert_eq!(restored.node_key(), identity.node_key());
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
    fn crypto_provider_offers_hybrid_only_when_feature_enabled() {
        let identity = Identity::generate().expect("identity");
        let config = server_config_relay_fallback(&identity).expect("server config");
        assert_eq!(config.alpn_protocols, vec![RELAY_ALPN.to_vec()]);
        assert_eq!(config.max_early_data_size, 0);

        let groups: Vec<_> = crypto_provider()
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect();
        if cfg!(not(feature = "hybrid-kx")) {
            assert!(!hybrid_offered());
            assert_eq!(groups, vec!["X25519"]);
        } else {
            assert!(groups.iter().any(|name| name == "X25519"));
            assert_eq!(groups.len(), if hybrid_offered() { 2 } else { 1 });
        }
    }
}
