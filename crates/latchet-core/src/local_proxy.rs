//! The loopback proxy of `--local-proxy`: no credential, loopback only.
//!
//! The token protected proxy of [crate::services] is for a program that owns the
//! node. This one is for a browser, `curl`, `git` or a proxy application on the
//! same machine, so it takes no credential and is reachable only from loopback.
//! A destination of the private network goes through it; any other destination
//! is connected directly, as the client would have done without a proxy. The
//! embedding program decides which is which through
//! [LocalProxyHost::destination]; everything else (the listener, the handshakes,
//! the dial and the byte splice) is the code of the token protected proxy.
//!
//! The same port also answers plain requests for a few loopback documents (an
//! auto-configuration script and rule lists). Those are served only when the
//! `Host` header names the listener itself, so a web page that makes the
//! browser resolve its own name to this address cannot read them (DNS
//! rebinding).
//!
//! The head parser reads only from the slice it is given, accepts at most
//! [crate::services::PROXY_HEADER_LIMIT] bytes and allocates nothing larger
//! than the request, so it is safe to run on bytes any local process chose.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::policy::Proto;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::node::{Node, Target};
use crate::own_ports::OwnPort;
use crate::services::{
    http_reject, proxy_loop, split_authority, ProxyAccess, ProxyReject, ProxyTarget, ServiceHost,
    Services, PROXY_HEADER_LIMIT, SOCKS5_VERSION,
};
use crate::session::SessionLayer;

/// Most tunnels one local proxy carries at the same time.
///
/// A browser opens many connections at once, so this is higher than the limit of
/// the token protected proxy.
const LOCAL_PROXY_TUNNELS: usize = 256;
/// Most header lines one request may carry.
const MAX_HEADER_LINES: usize = 64;
/// SOCKS5 method "no authentication required".
const SOCKS5_NO_AUTH: u8 = 0;

/// A document the loopback port serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The `Content-Type` of the body.
    pub content_type: &'static str,
    /// The body.
    pub body: Vec<u8>,
}

/// Where a [LocalProxy] sends a connection.
#[derive(Debug, Clone)]
pub enum Destination {
    /// Not part of a private network: connected directly.
    Public,
    /// The network of the node the proxy was started on. A proxy started with
    /// [serve] has no such node and refuses the connection.
    Private,
    /// The network of this node.
    Through(Node),
}

/// What the embedding program decides for a [LocalProxy].
pub trait LocalProxyHost: Send + Sync + 'static {
    /// The private network the destination belongs to, if it belongs to one.
    ///
    /// `host` is exactly what the client wrote: a name, or an IP literal.
    fn destination(&self, host: &str) -> Destination;

    /// The document served at a loopback path, or none for a 404.
    ///
    /// `local` is the address the proxy listens on.
    fn endpoint(&self, path: &str, local: SocketAddr) -> Option<Endpoint>;
}

/// What a request head asks the local proxy for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalRequest {
    /// A CONNECT tunnel.
    Connect(ProxyTarget),
    /// A plain HTTP request for another host; `head` is the request to send to
    /// that host: origin-form request line, one connection per request.
    Forward {
        /// Where the request goes.
        target: ProxyTarget,
        /// The rewritten request head.
        head: Vec<u8>,
    },
    /// A request for a document of the loopback port.
    Endpoint {
        /// The path, without the query.
        path: String,
    },
}

/// A running local proxy. Dropping it stops the listener.
pub struct LocalProxy {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LocalProxy {
    /// The address the proxy listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        self.task.abort();
    }
}

impl std::fmt::Debug for LocalProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Starts a local proxy that belongs to no node: every private destination
/// names the node that serves it. See [Services::local_proxy].
pub async fn serve(
    addr: SocketAddr,
    host: Arc<dyn LocalProxyHost>,
) -> Result<LocalProxy, ErrorObject> {
    Arc::new(Services::new(Arc::new(NoNode)))
        .local_proxy(addr, host)
        .await
}

/// Stands in for the node of a proxy started with [serve].
#[derive(Debug)]
struct NoNode;

fn away() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "The network of this destination is not connected.",
    )
}

impl ServiceHost for NoNode {
    fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
        Err(away())
    }

    fn resolve(&self, _: &Target) -> Result<NodeId, ErrorObject> {
        Err(away())
    }

    fn publish(&self, _: Proto, _: u16) {}

    fn withdraw(&self, _: Proto, _: u16) {}

    fn report_service_health(&self, _: Proto, _: u16, _: bool) {}
}

/// The access rule of one listener, shared by every connection it accepts.
pub(crate) struct LocalAccess {
    host: Arc<dyn LocalProxyHost>,
    bound: SocketAddr,
}

impl LocalAccess {
    pub(crate) fn destination(&self, host: &str) -> Destination {
        self.host.destination(host)
    }

    /// True for an address that leads back to this proxy's own listener, which
    /// a direct connection must never dial: every such connection would take
    /// another tunnel slot until none was left.
    pub(crate) fn is_own_listener(&self, address: SocketAddr) -> bool {
        address.port() == self.bound.port() && address.ip().is_loopback()
    }

    pub(crate) fn parse_http(&self, head: &[u8]) -> Result<LocalRequest, ProxyReject> {
        parse_local_request(head, self.bound)
    }

    /// The full reply for a loopback path.
    pub(crate) fn endpoint_reply(&self, path: &str) -> ProxyReject {
        match self.host.endpoint(path, self.bound) {
            Some(endpoint) => endpoint_reply(&endpoint),
            None => http_reject(404, "Not Found"),
        }
    }
}

fn endpoint_reply(endpoint: &Endpoint) -> ProxyReject {
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        endpoint.content_type,
        endpoint.body.len()
    )
    .into_bytes();
    reply.extend_from_slice(&endpoint.body);
    ProxyReject::new(reply)
}

impl Services {
    /// Starts the local proxy on a loopback address.
    ///
    /// Any other address is refused: the proxy takes no credential, so it must
    /// never be reachable from another machine.
    pub async fn local_proxy(
        self: &Arc<Self>,
        addr: SocketAddr,
        host: Arc<dyn LocalProxyHost>,
    ) -> Result<LocalProxy, ErrorObject> {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The local proxy needs a loopback address and a port.",
            )
            .with_hint("Use 127.0.0.1:7378 or another loopback address."));
        }
        let own = OwnPort::claim(Proto::Tcp, addr);
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The local proxy cannot listen on {addr}: {error}."),
            )
            .with_hint(
                "Pick another loopback port with `latchet set local-proxy 127.0.0.1:PORT` (or `latchet up --local-proxy=127.0.0.1:PORT`), or stop the program that uses it.",
            )
        })?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let access = Arc::new(ProxyAccess::Local(LocalAccess { host, bound: addr }));
        let accepting = proxy_loop(
            self.clone(),
            listener,
            access,
            LOCAL_PROXY_TUNNELS,
            shutdown_rx,
        );
        let task = tokio::spawn(async move {
            let _own = own;
            accepting.await;
        });
        Ok(LocalProxy {
            addr,
            shutdown,
            task,
        })
    }
}

/// Parses the SOCKS5 greeting of the local proxy and returns the method to
/// select: no authentication.
///
/// A greeting that does not offer that method is refused with 0xff, which is
/// what the protocol uses to say that no offered method is acceptable.
pub fn parse_socks5_greeting_open(bytes: &[u8]) -> Result<u8, ProxyReject> {
    let no_method = || ProxyReject::new(vec![SOCKS5_VERSION, 0xff]);
    if bytes.len() < 2 || bytes[0] != SOCKS5_VERSION {
        return Err(no_method());
    }
    let count = bytes[1] as usize;
    if bytes.len() < 2 + count {
        return Err(no_method());
    }
    if bytes[2..2 + count].contains(&SOCKS5_NO_AUTH) {
        Ok(SOCKS5_NO_AUTH)
    } else {
        Err(no_method())
    }
}

/// True when a `Host` header value names the proxy's own listener.
///
/// The names are `localhost`, `127.0.0.1` and the listen address, each with the
/// listen port. A name an attacker controls can resolve to this address, but it
/// cannot make the browser send another `Host`.
pub fn host_header_allowed(value: &str, bound: SocketAddr) -> bool {
    let value = value.trim().to_ascii_lowercase();
    let Some((name, port)) = value.rsplit_once(':') else {
        return false;
    };
    if port.parse::<u16>() != Ok(bound.port()) {
        return false;
    }
    // An IPv6 address is written in brackets in a Host header.
    let own = match bound.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    };
    name == "localhost" || name == "127.0.0.1" || name == own
}

/// Parses the head of a request that reached the local proxy.
///
/// The argument is the request up to and including the empty line.
pub fn parse_local_request(head: &[u8], bound: SocketAddr) -> Result<LocalRequest, ProxyReject> {
    let bad = || http_reject(400, "Bad Request");
    if head.len() > PROXY_HEADER_LIMIT {
        return Err(http_reject(431, "Request Header Fields Too Large"));
    }
    let mut lines = head.split(|byte| *byte == b'\n');
    let request = strip_cr(lines.next().unwrap_or_default()).ok_or_else(bad)?;
    let request = std::str::from_utf8(request).map_err(|_| bad())?;
    // The target is copied into the request sent on, so nothing that frames a
    // line may be in it.
    if request.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(bad());
    }
    let mut parts = request.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") || method.is_empty() {
        return Err(bad());
    }

    let mut headers: Vec<(&[u8], &[u8])> = Vec::new();
    for line in lines {
        let line = strip_cr(line).ok_or_else(bad)?;
        if line.is_empty() {
            break;
        }
        // Folded headers and lines without a name are how requests get
        // smuggled past a parser that reads them differently.
        if line[0] == b' ' || line[0] == b'\t' || headers.len() >= MAX_HEADER_LINES {
            return Err(bad());
        }
        // A bare carriage return or another control character is read as a
        // line end by some servers, which would let a header hide a second one.
        if line
            .iter()
            .any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
        {
            return Err(bad());
        }
        let colon = line.iter().position(|byte| *byte == b':').ok_or_else(bad)?;
        let name = &line[..colon];
        if name.is_empty() || name.iter().any(|byte| byte.is_ascii_whitespace()) {
            return Err(bad());
        }
        headers.push((name, line[colon + 1..].trim_ascii()));
    }

    if method == "CONNECT" {
        let Some((host, port)) = split_authority(target) else {
            return Err(bad());
        };
        return Ok(LocalRequest::Connect(ProxyTarget { host, port }));
    }

    if target.starts_with('/') {
        if method != "GET" {
            return Err(http_reject(405, "Method Not Allowed"));
        }
        let mut hosts = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(b"host"));
        let host = hosts
            .next()
            .and_then(|(_, value)| std::str::from_utf8(value).ok());
        if hosts.next().is_some() || !host.is_some_and(|host| host_header_allowed(host, bound)) {
            return Err(http_reject(403, "Forbidden"));
        }
        let path = target.split('?').next().unwrap_or_default();
        return Ok(LocalRequest::Endpoint {
            path: path.to_owned(),
        });
    }

    // A request for another host. Only plain HTTP can be forwarded this way;
    // HTTPS arrives as CONNECT.
    let scheme_len = "http://".len();
    // Compared as bytes: a multi-byte character may straddle the scheme length.
    if target.len() < scheme_len
        || !target.as_bytes()[..scheme_len].eq_ignore_ascii_case(b"http://")
    {
        return Err(bad());
    }
    let rest = &target[scheme_len..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') || authority.starts_with('[') {
        return Err(bad());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some(_) => split_authority(authority).ok_or_else(bad)?,
        None => (authority.to_owned(), 80),
    };
    if host.is_empty() || host.len() > 253 {
        return Err(bad());
    }
    let path = match path.as_bytes().first() {
        None => "/".to_owned(),
        Some(b'?') => format!("/{path}"),
        Some(_) => path.split('#').next().unwrap_or("/").to_owned(),
    };

    let mut lengths = 0usize;
    let mut has_encoding = false;
    let mut upgrade_header = false;
    let mut connection_upgrade = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case(b"content-length") {
            lengths += 1;
        }
        has_encoding |= name.eq_ignore_ascii_case(b"transfer-encoding");
        upgrade_header |= name.eq_ignore_ascii_case(b"upgrade");
        if name.eq_ignore_ascii_case(b"connection") {
            connection_upgrade |= value
                .split(|byte| *byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
        }
    }
    // Two lengths are how a request gets read as two by one party and as one
    // by another.
    if lengths > 1 || (lengths == 1 && has_encoding) {
        return Err(bad());
    }
    // An upgrade is only an upgrade when the request says the connection is
    // being upgraded; an `Upgrade` header alone must not keep it open.
    let upgrade = upgrade_header && connection_upgrade;

    // The target is fixed by this first request, so the connection must not
    // carry a second one: a browser reuses its proxy connection for other
    // hosts. A protocol upgrade is the exception, it is not a second request.
    let mut out = format!("{method} {path} {version}\r\nHost: {authority}\r\n").into_bytes();
    for (name, value) in &headers {
        let skip = name.eq_ignore_ascii_case(b"host")
            || name.eq_ignore_ascii_case(b"proxy-connection")
            || name.eq_ignore_ascii_case(b"proxy-authorization")
            || (!upgrade
                && (name.eq_ignore_ascii_case(b"connection")
                    || name.eq_ignore_ascii_case(b"keep-alive")));
        if !skip {
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
    }
    if !upgrade {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(LocalRequest::Forward {
        target: ProxyTarget { host, port },
        head: out,
    })
}

/// The line without its carriage return, or none when a line ends in a bare
/// line feed.
fn strip_cr(line: &[u8]) -> Option<&[u8]> {
    if line.is_empty() {
        // The part after the last line feed of a head that ends in an empty line.
        return Some(line);
    }
    line.strip_suffix(b"\r")
}

#[cfg(test)]
mod tests;
