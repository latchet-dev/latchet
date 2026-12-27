//! Crate-internal TLS 1.3 probe helpers for observing a peer's leaf certificate.
//!
//! Both `doctor` (checking whether an outbound proxy intercepts TLS) and
//! `login` (detecting whether an address speaks the control-plane protocol)
//! need a TLS 1.3 client that offers `CONTROL_ALPN`, sends no client
//! certificate, disables early data, rejects certificate chains with
//! intermediates, and records the leaf certificate presented by the peer.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, SignatureScheme,
};
use tokio_rustls::TlsConnector;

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

/// Builds a TLS 1.3 `ClientConfig` configured for control-plane probing and
/// returns it alongside the handle that captures the peer's leaf certificate.
pub(crate) fn control_probe_client_config(
    provider: Arc<CryptoProvider>,
) -> Result<(ClientConfig, ObservedCert), Error> {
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
    Ok((config, seen))
}

/// Builds a `TlsConnector` for control-plane probing using `provider` and
/// returns it alongside the handle that captures the peer's leaf certificate.
pub(crate) fn control_probe_connector(
    provider: Arc<CryptoProvider>,
) -> Result<(TlsConnector, ObservedCert), Error> {
    let (config, seen) = control_probe_client_config(provider)?;
    Ok((TlsConnector::from(Arc::new(config)), seen))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_verifier() -> (ObservingCertVerifier, ObservedCert) {
        let seen = Arc::new(Mutex::new(None));
        let verifier = ObservingCertVerifier {
            seen: Arc::clone(&seen),
            provider: latchet_core::tls::crypto_provider(),
        };
        (verifier, seen)
    }

    #[test]
    fn verify_server_cert_records_leaf_certificate() {
        let (verifier, seen) = test_verifier();
        let leaf = CertificateDer::from(vec![0x30, 0x82, 0x01, 0x0a]);
        let server_name = ServerName::try_from("node").expect("server name");

        verifier
            .verify_server_cert(&leaf, &[], &server_name, &[], UnixTime::now())
            .expect("single leaf cert should be accepted");

        let recorded = seen.lock().expect("lock").clone();
        assert_eq!(recorded.as_deref(), Some(leaf.as_ref()));
    }

    #[test]
    fn verify_server_cert_rejects_intermediates() {
        let (verifier, seen) = test_verifier();
        let leaf = CertificateDer::from(vec![0x30, 0x82, 0x01, 0x0a]);
        let intermediate = CertificateDer::from(vec![0x30, 0x82, 0x01, 0x0b]);
        let server_name = ServerName::try_from("node").expect("server name");

        let err = verifier
            .verify_server_cert(&leaf, &[intermediate], &server_name, &[], UnixTime::now())
            .expect_err("non-empty intermediates must be rejected");

        assert!(matches!(
            err,
            Error::InvalidCertificate(CertificateError::BadEncoding)
        ));
        assert_eq!(*seen.lock().expect("lock"), None);
    }

    #[test]
    fn supported_verify_schemes_matches_provider() {
        let ed25519_provider = latchet_core::tls::crypto_provider();
        let verifier = ObservingCertVerifier {
            seen: Arc::new(Mutex::new(None)),
            provider: Arc::clone(&ed25519_provider),
        };
        assert_eq!(
            verifier.supported_verify_schemes(),
            ed25519_provider
                .signature_verification_algorithms
                .supported_schemes()
        );

        let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
        let ring_verifier = ObservingCertVerifier {
            seen: Arc::new(Mutex::new(None)),
            provider: Arc::clone(&ring_provider),
        };
        assert_eq!(
            ring_verifier.supported_verify_schemes(),
            ring_provider
                .signature_verification_algorithms
                .supported_schemes()
        );
    }

    #[test]
    fn control_probe_client_config_sets_alpn_and_disables_early_data() {
        let (config, seen) =
            control_probe_client_config(latchet_core::tls::crypto_provider()).expect("config");

        assert_eq!(
            config.alpn_protocols,
            vec![latchet_proto::naming::CONTROL_ALPN.to_vec()]
        );
        assert!(!config.enable_early_data);
        assert_eq!(*seen.lock().expect("lock"), None);
    }
}
