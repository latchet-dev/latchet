#![no_main]
//! Public key extraction from the certificate chain a peer presents.
//!
//! The pinning check reads the ed25519 SubjectPublicKeyInfo out of the end
//! entity certificate; the bytes come from the peer, so the parser must reject
//! anything malformed without panicking or reading out of bounds.

use libfuzzer_sys::fuzz_target;
use rustls_pki_types::CertificateDer;

fuzz_target!(|data: &[u8]| {
    let end_entity = CertificateDer::from(data);
    let chain = [end_entity];
    let _ = latchet_core::tls::peer_key_from_certificates(&chain);
});
