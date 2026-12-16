//! Resolving a short join key: one bounded HTTPS GET for the discovery document.
//!
//! HTTPS is only the transport here. The document is trusted because its server
//! key matches the fingerprint in the short key and that key signed it, which
//! the protocol crate verifies. The TLS client therefore accepts any server
//! certificate for this one request and carries no certificate store; a
//! certificate check would add a trust store to every node without adding
//! protection, because whoever can answer for the domain can only make the join
//! fail, never make the node trust another server.
//!
//! The HTTP side is the smallest client that can fetch a static file: one
//! request, `Connection: close`, no redirects, no chunked encoding, hard caps on
//! the header block, the body and the total time.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use latchet_proto::discovery::{DiscoveryDocument, ShortJoinKey};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::JoinToken;
use latchet_proto::naming::JOIN_DISCOVERY_PATH;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::proxy::{ProxySettings, TargetAddr};

/// Largest status line plus header block, including the blank line.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Largest number of header lines.
pub const MAX_HEADER_LINES: usize = 64;
/// Largest body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// The whole fetch, from name resolution to the last byte.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The HTTPS port.
const HTTPS_PORT: u16 = 443;

/// Why an HTTP answer was not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// More bytes are needed before the answer can be judged.
    Incomplete,
    /// The header block or the body is over its limit.
    TooLarge,
    /// The answer is not the HTTP/1.x shape this client accepts.
    Malformed,
    /// The server answered with a status other than 200.
    Status(u16),
}

/// Parses an HTTP/1.x answer and returns its body.
///
/// `complete` says the connection has ended, so a missing byte is an error
/// rather than a reason to read more. The bytes are untrusted; this is the
/// pure half of the reader so a fuzz target can call it without a socket.
pub fn parse_response(buf: &[u8], complete: bool) -> Result<&[u8], HttpError> {
    let window = &buf[..buf.len().min(MAX_HEADER_BYTES)];
    let Some(head_len) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(if buf.len() >= MAX_HEADER_BYTES {
            HttpError::TooLarge
        } else if complete {
            HttpError::Malformed
        } else {
            HttpError::Incomplete
        });
    };
    let head = &buf[..head_len];
    let body = &buf[head_len + 4..];
    let mut lines = head.split(|b| *b == b'\n');
    let status_line = lines.next().ok_or(HttpError::Malformed)?;
    let status = parse_status_line(strip_cr(status_line)?)?;
    if status != 200 {
        return Err(HttpError::Status(status));
    }
    let mut content_length = None;
    for (count, raw) in lines.enumerate() {
        if count >= MAX_HEADER_LINES {
            return Err(HttpError::TooLarge);
        }
        let line = strip_cr(raw)?;
        let (name, value) = parse_header(line)?;
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(HttpError::Malformed);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_length.is_some() || value.is_empty() || value.len() > 10 {
                return Err(HttpError::Malformed);
            }
            if !value.iter().all(u8::is_ascii_digit) {
                return Err(HttpError::Malformed);
            }
            let length: u64 = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse().ok())
                .ok_or(HttpError::Malformed)?;
            content_length = Some(length);
        }
    }
    match content_length {
        Some(length) => {
            if length > MAX_BODY_BYTES as u64 {
                return Err(HttpError::TooLarge);
            }
            let length = length as usize;
            if body.len() < length {
                return Err(if complete {
                    HttpError::Malformed
                } else {
                    HttpError::Incomplete
                });
            }
            if body.len() > length {
                return Err(HttpError::Malformed);
            }
            Ok(body)
        }
        None => {
            if body.len() > MAX_BODY_BYTES {
                return Err(HttpError::TooLarge);
            }
            if complete {
                Ok(body)
            } else {
                Err(HttpError::Incomplete)
            }
        }
    }
}

fn strip_cr(line: &[u8]) -> Result<&[u8], HttpError> {
    // Every line but the last one before the blank line ends in CRLF; the last
    // one lost its CRLF to the search for the blank line.
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.contains(&b'\r') {
        return Err(HttpError::Malformed);
    }
    Ok(line)
}

fn parse_status_line(line: &[u8]) -> Result<u16, HttpError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or(HttpError::Malformed)?;
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err(HttpError::Malformed);
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return Err(HttpError::Malformed);
    }
    if !rest[3..]
        .iter()
        .all(|b| *b == b'\t' || (0x20..0x7f).contains(b) || *b >= 0x80)
    {
        return Err(HttpError::Malformed);
    }
    let code = u16::from(rest[0] - b'0') * 100
        + u16::from(rest[1] - b'0') * 10
        + u16::from(rest[2] - b'0');
    Ok(code)
}

fn parse_header(line: &[u8]) -> Result<(&[u8], &[u8]), HttpError> {
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or(HttpError::Malformed)?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    // A token name; a leading space would be a folded continuation line, which
    // HTTP/1.1 deprecated and this client refuses.
    if name.is_empty() || !name.iter().all(|b| is_token_byte(*b)) {
        return Err(HttpError::Malformed);
    }
    if !value
        .iter()
        .all(|b| *b == b'\t' || (0x20..0x7f).contains(b) || *b >= 0x80)
    {
        return Err(HttpError::Malformed);
    }
    let start = value
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| *b != b' ' && *b != b'\t')
        .map_or(start, |i| i + 1);
    Ok((name, &value[start..end]))
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Resolves a short key to the full join key it stands for.
///
/// The returned token is exactly what a full join key with the document's
/// endpoints, the document's server key and the short key's secret would be.
pub async fn resolve(
    key: &ShortJoinKey,
    proxy: Option<&ProxySettings>,
) -> Result<JoinToken, ErrorObject> {
    let domain = key.domain().as_str();
    let body = match tokio::time::timeout(FETCH_TIMEOUT, async {
        let stream = connect(domain, proxy).await?;
        fetch(stream, domain).await
    })
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            return Err(unreachable(
                domain,
                &format!("did not answer within {} seconds", FETCH_TIMEOUT.as_secs()),
            ))
        }
    };
    verify(&body, key)
}

/// Verifies a downloaded body against the short key.
pub fn verify(body: &[u8], key: &ShortJoinKey) -> Result<JoinToken, ErrorObject> {
    let document = DiscoveryDocument::verify(body, key).map_err(|error| {
        let domain = key.domain();
        let message = match error.code() {
            ErrorCode::DiscoveryKeyMismatch => format!(
                "The discovery document at {domain} names a server key that does not match the join key."
            ),
            ErrorCode::DiscoverySignatureInvalid => format!(
                "The discovery document at {domain} is not signed by its server key, so it was changed."
            ),
            _ => format!("The discovery document at {domain} is not a valid document."),
        };
        ErrorObject::new(error.code(), message)
    })?;
    Ok(document.join_token(key))
}

async fn connect(domain: &str, proxy: Option<&ProxySettings>) -> Result<TcpStream, ErrorObject> {
    match proxy {
        Some(proxy) => {
            let target = TargetAddr::new(domain, HTTPS_PORT)
                .map_err(|error| unreachable(domain, &error.to_string()))?;
            proxy
                .connect(&target, FETCH_TIMEOUT)
                .await
                .map_err(|error| unreachable(domain, &error.to_string()))
        }
        None => crate::egress::connect_tcp((domain, HTTPS_PORT))
            .await
            .map_err(|error| unreachable(domain, &error.to_string())),
    }
}

/// Sends the request over TLS and returns the body of a 200 answer.
pub async fn fetch<S>(stream: S, domain: &str) -> Result<Vec<u8>, ErrorObject>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name = ServerName::try_from(domain.to_owned())
        .map_err(|_| unreachable(domain, "is not a usable TLS server name"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config()?));
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| unreachable(domain, &format!("failed the TLS handshake: {error}")))?;
    let request = format!(
        "GET {JOIN_DISCOVERY_PATH} HTTP/1.1\r\nHost: {domain}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|error| unreachable(domain, &format!("refused the request: {error}")))?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let read = match tls.read(&mut chunk).await {
            Ok(read) => read,
            // A server that closes without a TLS close_notify is common for
            // plain file hosts. A cut-off body still fails: its length is
            // checked, and a shortened document never verifies.
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(error) => {
                return Err(unreachable(
                    domain,
                    &format!("broke off the answer: {error}"),
                ))
            }
        };
        let complete = read == 0;
        buf.extend_from_slice(&chunk[..read]);
        if buf.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(http_error(domain, HttpError::TooLarge));
        }
        match parse_response(&buf, complete) {
            Ok(body) => return Ok(body.to_vec()),
            Err(HttpError::Incomplete) if !complete => continue,
            Err(error) => return Err(http_error(domain, error)),
        }
    }
}

fn http_error(domain: &str, error: HttpError) -> ErrorObject {
    match error {
        HttpError::TooLarge => ErrorObject::new(
            ErrorCode::DiscoveryTooLarge,
            format!(
                "The answer from {domain} is larger than {MAX_HEADER_BYTES} bytes of headers or {MAX_BODY_BYTES} bytes of body."
            ),
        ),
        HttpError::Status(status) => unreachable(domain, &format!("answered HTTP {status}")),
        HttpError::Malformed | HttpError::Incomplete => ErrorObject::new(
            ErrorCode::DiscoveryInvalid,
            format!("The answer from {domain} is not a plain HTTP/1.1 response."),
        ),
    }
}

fn unreachable(domain: &str, what: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::DiscoveryUnreachable,
        format!("The discovery document at https://{domain}{JOIN_DISCOVERY_PATH} could not be downloaded: the host {what}."),
    )
}

/// TLS 1.3 handshake signature verification algorithms for public HTTPS hosts
/// (RFC 8446 section 4.2.3). Built directly from `webpki::ring` so
/// `rustls::crypto::ring::default_provider()` is not linked into SDK binaries.
static TLS13_WEB_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
        webpki::ring::ED25519,
        webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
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

fn discovery_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        Arc::new(CryptoProvider {
            cipher_suites: crate::tls::TLS13_CIPHER_SUITES.to_vec(),
            kx_groups: vec![ring::kx_group::X25519, ring::kx_group::SECP256R1],
            signature_verification_algorithms: TLS13_WEB_SIG_ALGS,
            secure_random: &crate::tls::RingRandom,
            key_provider: &crate::tls::Ed25519KeyProvider,
        })
    }))
}

fn client_config() -> Result<rustls::ClientConfig, ErrorObject> {
    let provider = discovery_crypto_provider();
    let verifier = Arc::new(AnyServerCertificate {
        provider: provider.clone(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The TLS configuration was rejected: {error}."),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.enable_early_data = false;
    Ok(config)
}

/// Accepts any certificate: the discovery document carries its own proof.
///
/// The handshake signature is still verified against the presented
/// certificate, which keeps the session a normal TLS 1.3 session; nothing
/// downstream relies on who the certificate names.
#[derive(Debug)]
struct AnyServerCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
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
        verify_tls13_signature(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{server_config_relay_fallback, Identity};
    use ::ring::signature::{Ed25519KeyPair, KeyPair};
    use latchet_proto::discovery::DiscoveryDomain;
    use latchet_proto::identity::{ControlEndpoint, NodeId};
    use tokio::net::TcpListener;

    const OK_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";

    fn answer(head: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = head.to_vec();
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_plain_answer_yields_its_body() {
        let buf = answer(OK_HEAD, b"{}");
        assert_eq!(parse_response(&buf, false), Ok(&b"{}"[..]));
        assert_eq!(parse_response(&buf, true), Ok(&b"{}"[..]));
        // Without a length the body runs to the end of the connection.
        let buf = b"HTTP/1.0 200 OK\r\n\r\n{\"a\":1}";
        assert_eq!(parse_response(buf, false), Err(HttpError::Incomplete));
        assert_eq!(parse_response(buf, true), Ok(&b"{\"a\":1}"[..]));
        // A status line without a reason phrase is valid too.
        assert_eq!(
            parse_response(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", true),
            Ok(&b""[..])
        );
    }

    #[test]
    fn a_partial_answer_asks_for_more_until_the_connection_ends() {
        let buf = answer(OK_HEAD, b"{\"payload\":1}");
        for cut in 0..buf.len() {
            assert_eq!(
                parse_response(&buf[..cut], false),
                Err(HttpError::Incomplete),
                "cut at {cut}"
            );
            assert_eq!(
                parse_response(&buf[..cut], true),
                Err(HttpError::Malformed),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn statuses_other_than_200_are_refused_including_redirects() {
        for status in [301u16, 302, 404, 500] {
            let buf = format!("HTTP/1.1 {status} X\r\nLocation: https://elsewhere/\r\n\r\n");
            assert_eq!(
                parse_response(buf.as_bytes(), false),
                Err(HttpError::Status(status))
            );
        }
        let error = http_error("join.example.com", HttpError::Status(302));
        assert_eq!(error.code, ErrorCode::DiscoveryUnreachable);
    }

    #[test]
    fn oversized_headers_and_bodies_are_too_large() {
        // A header block that never ends within the limit.
        let mut buf = OK_HEAD.to_vec();
        buf.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES));
        assert_eq!(parse_response(&buf, false), Err(HttpError::TooLarge));
        // Too many header lines.
        let mut buf = OK_HEAD.to_vec();
        for i in 0..=MAX_HEADER_LINES {
            buf.extend_from_slice(format!("X-{i}: y\r\n").as_bytes());
        }
        buf.extend_from_slice(b"\r\n");
        assert_eq!(parse_response(&buf, true), Err(HttpError::TooLarge));
        // A declared body over the limit is refused before it arrives.
        let buf = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert_eq!(
            parse_response(buf.as_bytes(), false),
            Err(HttpError::TooLarge)
        );
        // An undelimited body over the limit too.
        let mut buf = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        buf.extend(std::iter::repeat_n(b'x', MAX_BODY_BYTES + 1));
        assert_eq!(parse_response(&buf, false), Err(HttpError::TooLarge));
        assert_eq!(
            http_error("join.example.com", HttpError::TooLarge).code,
            ErrorCode::DiscoveryTooLarge
        );
    }

    #[test]
    fn malformed_answers_are_invalid() {
        let cases: &[&[u8]] = &[
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"http/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNo-Colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n folded: yes\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\rb\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n",
        ];
        for case in cases {
            assert_eq!(
                parse_response(case, true),
                Err(HttpError::Malformed),
                "{}",
                String::from_utf8_lossy(case)
            );
        }
        assert_eq!(
            http_error("join.example.com", HttpError::Malformed).code,
            ErrorCode::DiscoveryInvalid
        );
    }

    fn signer() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[5u8; 32]).expect("seed")
    }

    fn short_key(pair: &Ed25519KeyPair) -> ShortJoinKey {
        ShortJoinKey::new(
            [7u8; 16],
            &NodeId::from_slice(pair.public_key().as_ref()).expect("key"),
            DiscoveryDomain::parse("join.example.com").expect("domain"),
        )
    }

    fn signed_document(pair: &Ed25519KeyPair, endpoint: &str) -> String {
        DiscoveryDocument::new(
            NodeId::from_slice(pair.public_key().as_ref()).expect("key"),
            vec![ControlEndpoint::parse(endpoint).expect("endpoint")],
        )
        .encode_signed(|input| {
            let mut out = [0u8; 64];
            out.copy_from_slice(pair.sign(input).as_ref());
            out
        })
    }

    /// Serves one TLS connection with a fixed answer, the way a static file
    /// host would, and returns the request it received.
    async fn serve_once(
        reply: Vec<u8>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let identity = Identity::generate().expect("identity");
        let mut config = server_config_relay_fallback(&identity).expect("config");
        config.alpn_protocols.clear();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls");
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).await.expect("read") == 0 {
                    break;
                }
                request.push(byte[0]);
            }
            tls.write_all(&reply).await.expect("write");
            tls.shutdown().await.ok();
            request
        });
        (addr, task)
    }

    async fn fetch_and_verify(
        reply: Vec<u8>,
        key: &ShortJoinKey,
    ) -> Result<JoinToken, ErrorObject> {
        let (addr, task) = serve_once(reply).await;
        let stream = TcpStream::connect(addr).await.expect("connect");
        let result = match fetch(stream, key.domain().as_str()).await {
            Ok(body) => verify(&body, key),
            Err(error) => Err(error),
        };
        let request = task.await.expect("server");
        let request = String::from_utf8(request).expect("ascii request");
        assert!(request.starts_with("GET /.well-known/latchet-join HTTP/1.1\r\n"));
        assert!(request.contains("\r\nHost: join.example.com\r\n"));
        assert!(request.contains("\r\nConnection: close\r\n"));
        result
    }

    #[tokio::test]
    async fn a_signed_document_over_tls_resolves_to_the_full_token() {
        let pair = signer();
        let key = short_key(&pair);
        let body = signed_document(&pair, "control.example.net:7300");
        let token = fetch_and_verify(answer(OK_HEAD, body.as_bytes()), &key)
            .await
            .expect("resolves");
        assert_eq!(token.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(token.secret(), &key.join_secret());
    }

    #[tokio::test]
    async fn a_document_for_another_key_over_tls_is_a_mismatch() {
        let pair = signer();
        let other = Ed25519KeyPair::from_seed_unchecked(&[6u8; 32]).expect("seed");
        let body = signed_document(&other, "control.example.net:7300");
        let error = fetch_and_verify(answer(OK_HEAD, body.as_bytes()), &short_key(&pair))
            .await
            .expect_err("mismatch");
        assert_eq!(error.code, ErrorCode::DiscoveryKeyMismatch);
        assert!(!error.hint.is_empty());
    }

    #[tokio::test]
    async fn a_tampered_document_over_tls_has_a_bad_signature() {
        let pair = signer();
        let key = short_key(&pair);
        let honest: serde_json::Value =
            serde_json::from_str(&signed_document(&pair, "control.example.net:7300"))
                .expect("json");
        let evil: serde_json::Value =
            serde_json::from_str(&signed_document(&pair, "evil.example.net:7300")).expect("json");
        let tampered = serde_json::json!({
            "payload": evil["payload"],
            "signature": honest["signature"],
        })
        .to_string();
        let error = fetch_and_verify(answer(OK_HEAD, tampered.as_bytes()), &key)
            .await
            .expect_err("tampered");
        assert_eq!(error.code, ErrorCode::DiscoverySignatureInvalid);
    }

    #[tokio::test]
    async fn an_oversized_body_over_tls_is_too_large() {
        let pair = signer();
        let mut reply = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        reply.extend(std::iter::repeat_n(b' ', MAX_BODY_BYTES + 10));
        let error = fetch_and_verify(reply, &short_key(&pair))
            .await
            .expect_err("too large");
        assert_eq!(error.code, ErrorCode::DiscoveryTooLarge);
    }

    #[tokio::test]
    async fn a_malformed_answer_over_tls_is_invalid() {
        let pair = signer();
        let error = fetch_and_verify(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
            &short_key(&pair),
        )
        .await
        .expect_err("malformed");
        assert_eq!(error.code, ErrorCode::DiscoveryInvalid);
    }

    #[tokio::test]
    async fn an_unreachable_domain_is_reported_without_the_secret() {
        let pair = signer();
        let key = ShortJoinKey::new(
            [7u8; 16],
            &NodeId::from_slice(pair.public_key().as_ref()).expect("key"),
            // A reserved name that never resolves.
            DiscoveryDomain::parse("join.invalid").expect("domain"),
        );
        let error = resolve(&key, None).await.expect_err("unreachable");
        assert_eq!(error.code, ErrorCode::DiscoveryUnreachable);
        let secret = key.encode();
        let secret = &secret[9..35];
        assert!(!error.message.contains(secret));
        assert!(!error.message.contains(key.join_secret().as_str()));
    }
}
