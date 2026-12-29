//! Crate-internal TLS 1.3 probe helpers for observing a peer's leaf certificate.
//!
//! Both `doctor` (checking whether an outbound proxy intercepts TLS) and
//! `login` (detecting whether an address speaks the control-plane protocol)
//! need a TLS 1.3 client that offers `CONTROL_ALPN`, sends no client
//! certificate, disables early data, rejects certificate chains with
//! intermediates, and records the leaf certificate presented by the peer.

use std::sync::{Arc, LazyLock, Mutex};

use ring::rand::SystemRandom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as rustls_ring, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, SignatureScheme,
};
use tokio_rustls::TlsConnector;

/// TLS 1.3 cipher suites from `ring`; TLS 1.2 is never offered or accepted.
const TLS13_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    rustls_ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
    rustls_ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    rustls_ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// TLS 1.3 signature verification algorithms for web HTTPS endpoints, Kubernetes
/// API servers, and intercepting-proxy certificate observation. Built directly
/// from `rustls_webpki::ring` so `rustls::crypto::ring::default_provider()` is
/// never linked into the CLI binary (dropping TLS 1.2 cipher suites and unused
/// RSA/ECDSA signing code).
///
/// `all` includes RSA-PKCS1 algorithms so X.509 certificate chains signed by
/// RSA CAs verify cleanly alongside ECDSA, Ed25519, and RSA-PSS certificates.
static TLS13_WEB_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
        webpki::ring::ED25519,
        webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki::ring::RSA_PKCS1_2048_8192_SHA256,
        webpki::ring::RSA_PKCS1_2048_8192_SHA384,
        webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::ring::ECDSA_P384_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[webpki::ring::ECDSA_P256_SHA256],
        ),
        (SignatureScheme::ED25519, &[webpki::ring::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
    ],
};

#[derive(Debug)]
struct RingRandom;

impl rustls::crypto::SecureRandom for RingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use ring::rand::SecureRandom as _;
        SystemRandom::new()
            .fill(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

/// Rejects client private key loading: all web HTTPS / Kubernetes / proxy probe
/// callers use `.with_no_client_auth()`, keeping RSA/ECDSA signing code unlinked.
#[derive(Debug)]
struct NoClientKeyProvider;

impl rustls::crypto::KeyProvider for NoClientKeyProvider {
    fn load_private_key(
        &self,
        _key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General(
            "client private keys are not supported by the CLI web TLS provider".into(),
        ))
    }
}

/// Shared TLS 1.3 crypto provider for web HTTPS (`login`), Kubernetes API
/// (`k8s_secret`), and intercepting-proxy certificate observation (`doctor`).
pub(crate) fn web_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        Arc::new(CryptoProvider {
            cipher_suites: TLS13_CIPHER_SUITES.to_vec(),
            kx_groups: vec![
                rustls_ring::kx_group::X25519,
                rustls_ring::kx_group::SECP256R1,
            ],
            signature_verification_algorithms: TLS13_WEB_SIG_ALGS,
            secure_random: &RingRandom,
            key_provider: &NoClientKeyProvider,
        })
    });
    Arc::clone(&PROVIDER)
}

/// Shared handle to the leaf certificate DER bytes recorded during a probe.
pub(crate) type ObservedCert = Arc<Mutex<Option<Vec<u8>>>>;

/// Records the leaf certificate a TLS 1.3 peer presents without trusting it.
///
/// Any certificate chain containing intermediate certificates is rejected so
/// probes fail closed rather than recording or accepting multi-cert chains.
#[derive(Debug)]
struct ObservingCertVerifier {
    seen: ObservedCert,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for ObservingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `TlsConnector` for control-plane probing using `provider` and
/// returns it alongside the handle that captures the peer's leaf certificate.
pub(crate) fn control_probe_connector(
    provider: Arc<CryptoProvider>,
) -> Result<(TlsConnector, ObservedCert), Error> {
    let seen = Arc::new(Mutex::new(None));
    let verifier = Arc::new(ObservingCertVerifier {
        seen: Arc::clone(&seen),
        provider: Arc::clone(&provider),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![latchet_proto::naming::CONTROL_ALPN.to_vec()];
    config.enable_early_data = false;
    Ok((TlsConnector::from(Arc::new(config)), seen))
}
