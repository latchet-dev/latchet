//! A stand-in for a microcontroller that speaks the MCU gateway's device link,
//! for the lab scenarios. It does not join the network and holds no Latchet key.
//!
//! The device key is made in --key on first use. The gateway key is pinned in
//! --pin: written there at flashing time, or taken from the first handshake.
//!
//! --do claim sends one claim; --do dial sends --message to --target:--port and
//! expects it echoed, then sends close_notify, or with --end cut drops the TCP
//! connection without it; --do accept waits for one stream to --port and echoes it.
//! Every result is one JSON line. A session the gateway ends without an answer
//! prints {"event":"refused"}.
//!
//! Options: --gateway, --key, --pin, --do (required), --target, --port,
//! --message, --end.

use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_lab_harness::{emit, hex, misuse, Args};
use latchet_mcu_gateway::cert::{generate_key, subject_public_key, LinkIdentity};
use latchet_mcu_gateway::code::{claim_code, fingerprint};
use latchet_mcu_gateway::tls::ALPN;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const OPTIONS: &[&str] = &[
    "gateway", "key", "pin", "do", "target", "port", "message", "end",
];

/// Accepts the pinned gateway key, or stores the first one whose signature
/// verified, before the device sends its own certificate.
#[derive(Debug)]
struct Pin {
    pinned: Option<Vec<u8>>,
    file: String,
    seen: Mutex<Vec<u8>>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = subject_public_key(end_entity)
            .map_err(|_| rustls::Error::General("not a gateway".into()))?;
        if self.pinned.as_deref().is_some_and(|pinned| pinned != spki) {
            return Err(rustls::Error::General("another gateway".into()));
        }
        *self.seen.lock().expect("seen") = spki.to_vec();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider::default_provider().signature_verification_algorithms,
        )?;
        if self.pinned.is_none() {
            let spki = self.seen.lock().expect("seen");
            std::fs::write(&self.file, hex(&spki))
                .map_err(|_| rustls::Error::General("the gateway key was not stored".into()))?;
        }
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

struct Device {
    spki: Vec<u8>,
    gateway_spki: Vec<u8>,
    session: TlsStream<TcpStream>,
}

fn load_identity(path: &str) -> Result<LinkIdentity, String> {
    let pkcs8 = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => {
            let pkcs8 = generate_key().map_err(|e| e.to_string())?;
            std::fs::write(path, &*pkcs8).map_err(|e| e.to_string())?;
            pkcs8.to_vec()
        }
    };
    LinkIdentity::from_pkcs8(&pkcs8).map_err(|e| e.to_string())
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

async fn connect(address: &str, key: &str, pin_file: &str) -> Result<Device, String> {
    let identity = load_identity(key)?;
    let pinned = std::fs::read_to_string(pin_file)
        .ok()
        .and_then(|text| unhex(text.trim()));
    let pin = Arc::new(Pin {
        pinned,
        file: pin_file.to_owned(),
        seen: Mutex::default(),
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(pin.clone())
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.certificate.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.pkcs8.to_vec())),
        )
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    let tcp = TcpStream::connect(address)
        .await
        .map_err(|e| e.to_string())?;
    let session = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("gateway").expect("name"), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let gateway_spki = pin.seen.lock().expect("seen").clone();
    Ok(Device {
        spki: identity.spki,
        gateway_spki,
        session,
    })
}

async fn byte(session: &mut TlsStream<TcpStream>) -> Option<u8> {
    let mut byte = [0u8; 1];
    session.read_exact(&mut byte).await.ok().map(|_| byte[0])
}

async fn run(args: &Args) -> Result<(), String> {
    let (address, key, pin) = (
        args.required("gateway")?,
        args.required("key")?,
        args.required("pin")?,
    );
    let mut device = connect(&address, &key, &pin).await?;
    let port = args.number("port", 0)? as u16;
    match args.required("do")?.as_str() {
        "claim" => {
            let code = claim_code(&device.spki, &device.gateway_spki);
            let print = fingerprint(&device.spki);
            device
                .session
                .write_all(&[1, 3])
                .await
                .map_err(|e| e.to_string())?;
            match byte(&mut device.session).await {
                Some(answer) => emit(
                    json!({"event": "claim", "answer": answer, "code": code, "fingerprint": print}),
                ),
                None => emit(json!({"event": "refused"})),
            }
        }
        "dial" => {
            let target = args.required("target")?;
            let message = args.value("message", "from the device");
            let mut request = vec![1, 1];
            request.extend(port.to_be_bytes());
            request.push(target.len() as u8);
            request.extend(target.as_bytes());
            device
                .session
                .write_all(&request)
                .await
                .map_err(|e| e.to_string())?;
            match byte(&mut device.session).await {
                Some(0) => {
                    let _ = device.session.write_all(message.as_bytes()).await;
                    let mut echo = vec![0; message.len()];
                    let matched = device.session.read_exact(&mut echo).await.is_ok()
                        && echo == message.as_bytes();
                    if args.value("end", "close") != "cut" {
                        let _ = device.session.shutdown().await;
                    }
                    emit(json!({"event": "dial", "status": 0, "echo": matched}));
                }
                Some(status) => emit(json!({"event": "dial", "status": status})),
                None => emit(json!({"event": "refused"})),
            }
        }
        "accept" => {
            let mut request = vec![1, 2];
            request.extend(port.to_be_bytes());
            device
                .session
                .write_all(&request)
                .await
                .map_err(|e| e.to_string())?;
            emit(json!({"event": "waiting"}));
            match byte(&mut device.session).await {
                Some(0) => {
                    let length = byte(&mut device.session).await.ok_or("no name")?;
                    let mut name = vec![0; usize::from(length)];
                    device
                        .session
                        .read_exact(&mut name)
                        .await
                        .map_err(|e| e.to_string())?;
                    emit(json!({"event": "accepted", "peer": String::from_utf8_lossy(&name)}));
                    let mut buffer = [0u8; 4096];
                    let mut total = 0;
                    while let Ok(read @ 1..) = device.session.read(&mut buffer).await {
                        if device.session.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                        total += read;
                    }
                    let _ = device.session.shutdown().await;
                    emit(json!({"event": "accept-end", "bytes": total}));
                }
                Some(status) => emit(json!({"event": "accept", "status": status})),
                None => emit(json!({"event": "refused"})),
            }
        }
        other => return Err(format!("unknown --do {other}")),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    match tokio::time::timeout(Duration::from_secs(120), run(&args)).await {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(message)) => {
            emit(json!({"event": "refused", "reason": message}));
            ExitCode::FAILURE
        }
        Err(_) => {
            emit(json!({"event": "timeout"}));
            ExitCode::FAILURE
        }
    }
}
