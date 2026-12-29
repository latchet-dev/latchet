//! The self-signed P-256 certificates of the device link.
//!
//! Only the SubjectPublicKeyInfo of a certificate means anything. The parser
//! walks the DER just far enough to take those bytes and ignores names,
//! validity, extensions and the certificate's own signature. The TLS
//! `CertificateVerify` signature, checked elsewhere, proves possession.

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use crate::limits::MAX_CERTIFICATE_LEN;

/// Length of a P-256 SubjectPublicKeyInfo with an uncompressed point.
pub const SPKI_LEN: usize = 91;
/// The fixed start of that encoding, up to and including the point's `04` tag.
const SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const EXPLICIT_VERSION: u8 = 0xa0;

/// A key or certificate that could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertError;

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a P-256 certificate or key of the device link")
    }
}

impl std::error::Error for CertError {}

/// Splits one DER value with the expected tag off the front of `input`.
fn take(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), CertError> {
    let (&found, rest) = input.split_first().ok_or(CertError)?;
    let (&first, rest) = rest.split_first().ok_or(CertError)?;
    let (length, header) = match first {
        0..=0x7f => (usize::from(first), 2),
        0x81 => (usize::from(*rest.first().ok_or(CertError)?), 3),
        0x82 => {
            let bytes = rest.get(..2).ok_or(CertError)?;
            (usize::from(u16::from_be_bytes([bytes[0], bytes[1]])), 4)
        }
        _ => return Err(CertError),
    };
    let end = header + length;
    if found != tag || input.len() < end {
        return Err(CertError);
    }
    Ok((&input[header..end], &input[end..]))
}

/// The SubjectPublicKeyInfo of a version 3 certificate that carries a P-256 key.
pub fn subject_public_key(certificate: &[u8]) -> Result<&[u8], CertError> {
    if certificate.len() > MAX_CERTIFICATE_LEN {
        return Err(CertError);
    }
    let (body, rest) = take(certificate, SEQUENCE)?;
    if !rest.is_empty() {
        return Err(CertError);
    }
    let (tbs, after) = take(body, SEQUENCE)?;
    let (_, after) = take(after, SEQUENCE)?;
    let (_, after) = take(after, BIT_STRING)?;
    if !after.is_empty() {
        return Err(CertError);
    }
    let (version, tbs) = take(tbs, EXPLICIT_VERSION)?;
    if version != [INTEGER, 1, 2] {
        return Err(CertError);
    }
    let (_, tbs) = take(tbs, INTEGER)?;
    // Signature algorithm, issuer, validity and subject.
    let mut tbs = tbs;
    for _ in 0..4 {
        tbs = take(tbs, SEQUENCE)?.1;
    }
    let (_, after_spki) = take(tbs, SEQUENCE)?;
    let spki = &tbs[..tbs.len() - after_spki.len()];
    if spki.len() != SPKI_LEN || !spki.starts_with(&SPKI_PREFIX) {
        return Err(CertError);
    }
    Ok(spki)
}

/// A device link key with its certificate.
pub struct LinkIdentity {
    pub pkcs8: zeroize::Zeroizing<Vec<u8>>,
    pub spki: Vec<u8>,
    pub certificate: Vec<u8>,
}

/// A new P-256 private key in PKCS#8.
pub fn generate_key() -> Result<zeroize::Zeroizing<Vec<u8>>, CertError> {
    let document =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
            .map_err(|_| CertError)?;
    Ok(zeroize::Zeroizing::new(document.as_ref().to_vec()))
}

impl LinkIdentity {
    /// Builds the certificate for a stored PKCS#8 key.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, CertError> {
        let random = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &random)
            .map_err(|_| CertError)?;
        let mut spki = SPKI_PREFIX[..SPKI_PREFIX.len() - 1].to_vec();
        spki.extend_from_slice(key.public_key().as_ref());

        // ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
        let algorithm = der(
            SEQUENCE,
            &der(
                OBJECT_IDENTIFIER,
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
            ),
        );
        let mut attribute = der(OBJECT_IDENTIFIER, &[0x55, 0x04, 0x03]);
        attribute.extend(der(UTF8_STRING, b"latchet-mcu"));
        let name = der(SEQUENCE, &der(SET, &der(SEQUENCE, &attribute)));
        let mut validity = der(UTC_TIME, b"250101000000Z");
        validity.extend(der(GENERALIZED_TIME, b"99991231235959Z"));

        let mut tbs = der(EXPLICIT_VERSION, &der(INTEGER, &[2]));
        tbs.extend(der(INTEGER, &[1]));
        tbs.extend(&algorithm);
        tbs.extend(&name);
        tbs.extend(der(SEQUENCE, &validity));
        tbs.extend(&name);
        tbs.extend(&spki);
        let tbs = der(SEQUENCE, &tbs);

        let signature = key.sign(&random, &tbs).map_err(|_| CertError)?;
        let mut bits = vec![0];
        bits.extend_from_slice(signature.as_ref());
        let mut certificate = tbs;
        certificate.extend(&algorithm);
        certificate.extend(der(BIT_STRING, &bits));
        Ok(Self {
            pkcs8: zeroize::Zeroizing::new(pkcs8.to_vec()),
            spki,
            certificate: der(SEQUENCE, &certificate),
        })
    }
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = value.len();
    match length {
        0..=0x7f => out.push(length as u8),
        0x80..=0xff => out.extend([0x81, length as u8]),
        _ => {
            out.push(0x82);
            out.extend((length as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> LinkIdentity {
        LinkIdentity::from_pkcs8(&generate_key().unwrap()).unwrap()
    }

    #[test]
    fn the_built_certificate_yields_the_key_and_webpki_accepts_it() {
        let identity = identity();
        assert_eq!(identity.spki.len(), SPKI_LEN);
        assert_eq!(
            subject_public_key(&identity.certificate).unwrap(),
            identity.spki
        );
        // A second implementation of X.509 reads it too.
        let der = rustls::pki_types::CertificateDer::from(identity.certificate.clone());
        webpki::EndEntityCert::try_from(&der).unwrap();
    }

    #[test]
    fn the_certificate_carries_no_extensions() {
        let identity = identity();
        let (body, _) = take(&identity.certificate, SEQUENCE).unwrap();
        let (tbs, _) = take(body, SEQUENCE).unwrap();
        // Extensions would follow the key; nothing does.
        assert!(tbs.ends_with(&identity.spki));
    }

    #[test]
    fn every_truncation_and_any_trailing_byte_is_refused() {
        let certificate = identity().certificate;
        for length in 0..certificate.len() {
            assert!(subject_public_key(&certificate[..length]).is_err());
        }
        let mut longer = certificate.clone();
        longer.push(0);
        assert!(subject_public_key(&longer).is_err());
    }

    #[test]
    fn a_damaged_byte_never_yields_another_shape_of_key() {
        let certificate = identity().certificate;
        for index in 0..certificate.len() {
            let mut damaged = certificate.clone();
            damaged[index] ^= 0xff;
            if let Ok(spki) = subject_public_key(&damaged) {
                assert!(spki.len() == SPKI_LEN && spki.starts_with(&SPKI_PREFIX));
            }
        }
    }

    #[test]
    fn a_certificate_over_the_limit_is_refused() {
        assert!(subject_public_key(&vec![0x30; MAX_CERTIFICATE_LEN + 1]).is_err());
    }

    #[test]
    fn a_broken_stored_key_is_refused() {
        assert!(LinkIdentity::from_pkcs8(&[1, 2, 3]).is_err());
    }
}
