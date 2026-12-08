//! The vendor-side node of the customer connector example.
//!
//! It joins the network, prints the routes the control plane compiled for it and
//! uses the two ways a vendor application reaches the customer's internal
//! services: a direct dial through the connector node and the loopback proxy an
//! ordinary HTTP client can use.

use std::io::{Read as _, Write as _};
use std::process::ExitCode;

use latchet::Node;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The PostgreSQL SSLRequest message: length 8, protocol 80877103.
const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!(
                "{}",
                serde_json::json!({"step": "error", "ok": false, "error": message})
            );
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let value = |flag: &str| -> Option<String> {
        arguments
            .iter()
            .position(|argument| argument == flag)
            .and_then(|index| arguments.get(index + 1))
            .cloned()
    };
    let router = value("--router").ok_or("--router is required")?;
    let database = value("--db").ok_or("--db is required")?;
    let http_host = value("--http").ok_or("--http is required")?;
    let http_port: u16 = value("--http-port")
        .unwrap_or_else(|| String::from("8080"))
        .parse()
        .map_err(|_| "--http-port is not a port number")?;
    let state_dir = value("--state").ok_or("--state is required")?;
    let node_name = value("--name").ok_or("--name is required")?;
    let (database_host, database_port) = split_endpoint(&database)?;

    let node = Node::builder()
        .join_from_env()
        .state_dir(state_dir)
        .name(&node_name)
        .build()
        .await
        .map_err(|error| format!("the vendor node did not start: {error}"))?;

    // The policy is proposed after this node registered (a route only compiles
    // for a registered source), so wait for the compiled route to arrive.
    let mut routes = node.routes();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while routes.is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        routes = node.routes();
    }
    println!(
        "{}",
        serde_json::json!({
            "step": "routes",
            "ok": !routes.is_empty(),
            "routes": routes.iter().map(|route| route.name.clone()).collect::<Vec<_>>(),
        })
    );

    // 1. The unmodified PostgreSQL answers a PostgreSQL protocol probe.
    let mut db = node
        .dial_via(router.as_str(), database_host, database_port)
        .await
        .map_err(|error| format!("dial_via to the database failed: {error}"))?;
    db.write_all(&PG_SSL_REQUEST)
        .await
        .map_err(|error| format!("the database did not accept the probe: {error}"))?;
    let mut reply = [0u8; 1];
    db.read_exact(&mut reply)
        .await
        .map_err(|error| format!("the database did not answer the probe: {error}"))?;
    // PostgreSQL answers S when it supports TLS and N when it does not; both
    // prove that the protocol was reached through the route.
    println!(
        "{}",
        serde_json::json!({
            "step": "postgres",
            "ok": matches!(reply[0], b'S' | b'N'),
            "reply": (reply[0] as char).to_string(),
        })
    );

    // 2. The internal HTTP service by its customer-internal name.
    let body = http_get_via(&node, router.as_str(), &http_host, http_port).await?;
    println!(
        "{}",
        serde_json::json!({
            "step": "http-via",
            "ok": body.contains("customer-http"),
            "body": body,
        })
    );

    // 3. The same service through the loopback proxy, with a plain HTTP client.
    let proxy = node
        .proxy()
        .await
        .map_err(|error| format!("the proxy did not start: {error}"))?;
    let token = proxy_token(proxy.http_url()).ok_or("the proxy URL does not carry its token")?;
    let body = http_get_through_proxy(proxy.port(), &token, &format!("{http_host}:{http_port}"))?;
    println!(
        "{}",
        serde_json::json!({
            "step": "http-proxy",
            "ok": body.contains("customer-http"),
            "body": body,
        })
    );

    let _ = node.shutdown().await;
    Ok(())
}

/// Splits IP:PORT for the database endpoint.
fn split_endpoint(text: &str) -> Result<(&str, u16), String> {
    let (host, port) = text.rsplit_once(':').ok_or("--db must be HOST:PORT")?;
    let port: u16 = port.parse().map_err(|_| "--db has no port number")?;
    Ok((host, port))
}

/// Reads one HTTP response through a routed session stream.
async fn http_get_via(node: &Node, router: &str, host: &str, port: u16) -> Result<String, String> {
    let mut stream = node
        .dial_via(router, host, port)
        .await
        .map_err(|error| format!("dial_via to the HTTP service failed: {error}"))?;
    let request = format!("GET /internal HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("the HTTP service did not accept the request: {error}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|error| format!("the HTTP service did not answer: {error}"))?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

/// Reads the token the proxy URL carries, which is used as both the user name
/// and the password.
fn proxy_token(url: &str) -> Option<String> {
    let authority = url.strip_prefix("http://")?;
    let credentials = authority.split('@').next()?;
    let (user, _password) = credentials.split_once(':')?;
    Some(user.to_owned())
}

/// Reads one HTTP response through the loopback proxy with a plain TCP client.
fn http_get_through_proxy(proxy_port: u16, token: &str, authority: &str) -> Result<String, String> {
    let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .map_err(|error| format!("the proxy did not accept a connection: {error}"))?;
    // The proxy takes the URL token as HTTP Basic credentials with the token as
    // both the user name and the password.
    let credentials = base64_encode(format!("{token}:{token}").as_bytes());
    let connect = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    );
    client
        .write_all(connect.as_bytes())
        .map_err(|error| format!("the proxy did not accept the request: {error}"))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client
            .read_exact(&mut byte)
            .map_err(|error| format!("the proxy did not answer: {error}"))?;
        head.push(byte[0]);
        if head.len() > 8192 {
            return Err(String::from("the proxy sent no complete response head"));
        }
    }
    if !String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200") {
        return Err(format!(
            "the proxy refused the tunnel: {}",
            String::from_utf8_lossy(&head).trim()
        ));
    }
    let request = format!("GET /proxy HTTP/1.0\r\nHost: {authority}\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .map_err(|error| format!("the tunnel did not accept the request: {error}"))?;
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .map_err(|error| format!("the tunnel did not answer: {error}"))?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}
/// Standard base64, enough for one HTTP Basic header.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(first >> 2) as usize] as char);
        out.push(ALPHABET[(((first & 0b11) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((second & 0b1111) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(third & 0b11_1111) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
