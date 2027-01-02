//! Outbound proxy egress for the control channel and the relay's TCP fallback.
//!
//! A node on a host that can only reach the outside world through a proxy needs
//! two of its own TCP connections to go through that proxy: the control channel
//! and the relay's TCP/TLS fallback. Both are plain TCP with TLS on top, so an
//! HTTP CONNECT tunnel or a SOCKS5 CONNECT carries them without changing
//! anything above the socket.
//!
//! The handshakes are written here instead of pulling in an HTTP client: the
//! protocol needs one request line and a few fixed bytes, and a proxy sits on
//! the path between this node and its control plane, so the less code that
//! parses its answers the better. Every read is bounded.
//!
//! A proxy that decrypts TLS cannot work with Latchet: both ends pin the other's
//! key, so an interposed certificate is rejected by the TLS handshake itself.
//! That is a hard failure, not a fallback, and latchet doctor names it.
//!
//! Configuration is read once, from the first source that is set: an explicit
//! value, then LATCHET_PROXY, then HTTPS_PROXY, then ALL_PROXY. NO_PROXY exempts
//! hosts from the proxy, and an exempted host is dialled directly.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use latchet_proto::identity::ControlEndpoint;

/// Environment variable that names the proxy for Latchet alone.
pub const LATCHET_PROXY_ENV: &str = "LATCHET_PROXY";
/// Environment variable that names the proxy for HTTPS traffic.
pub const HTTPS_PROXY_ENV: &str = "HTTPS_PROXY";
/// Environment variable that names the proxy for every protocol.
pub const ALL_PROXY_ENV: &str = "ALL_PROXY";
/// Environment variable that lists hosts which bypass the proxy.
pub const NO_PROXY_ENV: &str = "NO_PROXY";

/// Longest proxy URL accepted.
const MAX_URL_LEN: usize = 2048;
/// Longest one NO_PROXY entry.
const MAX_NO_PROXY_ENTRY_LEN: usize = 255;
/// Longest NO_PROXY list accepted, as entries.
const MAX_NO_PROXY_ENTRIES: usize = 64;
/// Longest status line read from an HTTP proxy.
const MAX_HTTP_STATUS_LINE: usize = 1024;
/// Longest header block, in bytes, read from an HTTP proxy.
const MAX_HTTP_HEADER_BLOCK: usize = 16 * 1024;
/// Longest single header line read from an HTTP proxy.
const MAX_HTTP_HEADER_LINE: usize = 8 * 1024;
/// Most header lines read from an HTTP proxy.
const MAX_HTTP_HEADERS: usize = 64;
/// Longest user name or password a SOCKS5 proxy can carry.
const MAX_SOCKS_CREDENTIAL_LEN: usize = 255;

/// Which handshake a proxy speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    /// An HTTP CONNECT tunnel.
    Http,
    /// A SOCKS5 CONNECT request.
    Socks5,
}

impl ProxyScheme {
    /// The scheme as it appears in a URL.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a proxy configuration or handshake failed.
///
/// No variant carries a credential: errors end up in logs and in the terminal,
/// and a proxy password must never be one of them.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The proxy URL is not something this module can dial.
    #[error("the proxy URL is not usable: {reason}")]
    InvalidUrl {
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The proxy address itself could not be reached.
    #[error("the proxy at {proxy} could not be reached: {source}")]
    Connect {
        /// Proxy address without credentials.
        proxy: String,
        /// Why the connection failed.
        source: io::Error,
    },
    /// The proxy refused the tunnel.
    #[error("the proxy refused the tunnel to {target}: {reason}")]
    Rejected {
        /// The address that was asked for.
        target: String,
        /// What the proxy said.
        reason: String,
    },
    /// The proxy wants credentials that were not configured, or refused ours.
    #[error("the proxy needs a user name and password, or refused the configured one")]
    Authentication,
    /// The proxy answered something the handshake cannot use.
    #[error("the proxy handshake failed: {reason}")]
    Handshake {
        /// What was unexpected.
        reason: String,
    },
    /// The proxy did not answer in time.
    #[error("the proxy did not answer within the time limit")]
    Timeout,
    /// The direct connection a NO_PROXY entry asked for failed.
    #[error("the direct connection to {target} failed: {source}")]
    Direct {
        /// The address that was asked for.
        target: String,
        /// Why the connection failed.
        source: io::Error,
    },
}

/// One address a proxied connection is asked to reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddr {
    host: String,
    port: u16,
}

impl TargetAddr {
    /// Builds a target from a host name or IP literal and a port.
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, ProxyError> {
        let host = host.into();
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() || host.len() > MAX_NO_PROXY_ENTRY_LEN {
            return Err(ProxyError::InvalidUrl {
                reason: "the target host is empty or too long",
            });
        }
        if host.contains(':') && host.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyError::InvalidUrl {
                reason: "the target host is not a host name or an IP address",
            });
        }
        // A host name goes into an HTTP CONNECT request line and a SOCKS5
        // request; whitespace or a control character there would let a caller
        // frame a request of its own.
        if host
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(ProxyError::InvalidUrl {
                reason: "the target host contains a space or a control character",
            });
        }
        if port == 0 {
            return Err(ProxyError::InvalidUrl {
                reason: "the target port is zero",
            });
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// Builds a target from a socket address.
    pub fn from_socket_addr(addr: SocketAddr) -> Result<Self, ProxyError> {
        Self::new(addr.ip().to_string(), addr.port())
    }

    /// The host this target names.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port this target names.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The target as an IP literal, when the host is one.
    pub fn ip_literal(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    /// host:port in the form both handshakes expect, with an IPv6 literal in
    /// brackets.
    fn authority(&self) -> String {
        match self.ip_literal() {
            Some(IpAddr::V6(_)) => format!("[{}]:{}", self.host, self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

/// The user name and password sent to a proxy.
///
/// The values are only ever written into the handshake. Debug redacts them so
/// that a logged configuration cannot leak them.
#[derive(Clone)]
struct ProxyAuth {
    user: Vec<u8>,
    password: Vec<u8>,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A parsed proxy address.
#[derive(Debug, Clone)]
pub struct ProxyUrl {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    auth: Option<ProxyAuth>,
}

impl ProxyUrl {
    /// Parses scheme://[user:password@]host:port.
    ///
    /// Only http and socks5 are accepted. An https proxy would mean TLS to the
    /// proxy itself, which this module does not implement, and accepting the
    /// scheme would fail later in a way that is harder to explain.
    pub fn parse(text: &str) -> Result<Self, ProxyError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(ProxyError::InvalidUrl {
                reason: "the proxy URL is empty",
            });
        }
        if text.len() > MAX_URL_LEN {
            return Err(ProxyError::InvalidUrl {
                reason: "the proxy URL is too long",
            });
        }
        let (scheme, rest) = text.split_once("://").ok_or(ProxyError::InvalidUrl {
            reason: "the proxy URL has no scheme",
        })?;
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            "https" | "socks5s" => {
                return Err(ProxyError::InvalidUrl {
                    reason: "a proxy reached over TLS is not supported; use http or socks5",
                })
            }
            _ => {
                return Err(ProxyError::InvalidUrl {
                    reason: "the proxy scheme is not http or socks5",
                })
            }
        };
        if rest.is_empty() || rest.contains(char::is_whitespace) {
            return Err(ProxyError::InvalidUrl {
                reason: "the proxy address is empty or contains whitespace",
            });
        }
        // A password may contain '@', so the authority is split at the last one.
        let (auth, host_port) = match rest.rsplit_once('@') {
            Some((auth, host_port)) => (Some(auth), host_port),
            None => (None, rest),
        };
        let auth = match auth {
            Some(auth) => {
                let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
                let (user, password) = (percent_decode(user), percent_decode(password));
                if user.len() > MAX_SOCKS_CREDENTIAL_LEN
                    || password.len() > MAX_SOCKS_CREDENTIAL_LEN
                {
                    return Err(ProxyError::InvalidUrl {
                        reason: "the proxy user name or password is too long",
                    });
                }
                Some(ProxyAuth { user, password })
            }
            None => None,
        };
        let (host, port) = split_host_port(host_port)?;
        if host.is_empty() {
            return Err(ProxyError::InvalidUrl {
                reason: "the proxy URL has no host",
            });
        }
        Ok(Self {
            scheme,
            host,
            port,
            auth,
        })
    }

    /// Which handshake this proxy speaks.
    pub fn scheme(&self) -> ProxyScheme {
        self.scheme
    }

    /// The proxy host.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The proxy port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// True when the proxy URL carried a user name or password.
    pub fn has_auth(&self) -> bool {
        self.auth.is_some()
    }
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => format!("[{}]", self.host),
            _ => self.host.clone(),
        };
        write!(f, "{}://{host}:{}", self.scheme, self.port)
    }
}

/// Decodes the %XX escapes a proxy URL carries in its user name and password,
/// as curl does. A '%' that starts no escape stays, so a password written
/// without escapes keeps working.
fn percent_decode(text: &str) -> Vec<u8> {
    let mut parts = text.split('%');
    let mut decoded = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        let escape = part
            .get(..2)
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escape {
            Some(byte) => {
                decoded.push(byte);
                decoded.extend_from_slice(&part.as_bytes()[2..]);
            }
            None => {
                decoded.push(b'%');
                decoded.extend_from_slice(part.as_bytes());
            }
        }
    }
    decoded
}

/// Splits host:port and requires the port.
fn split_host_port(text: &str) -> Result<(String, u16), ProxyError> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        // A bracketed IPv6 literal; the port follows the closing bracket.
        let (host, tail) = rest.split_once(']').ok_or(ProxyError::InvalidUrl {
            reason: "the bracketed IPv6 proxy host is not closed",
        })?;
        let port = tail.strip_prefix(':').ok_or(ProxyError::InvalidUrl {
            reason: "the proxy URL has no port",
        })?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyError::InvalidUrl {
                reason: "the bracketed proxy host is not an IPv6 address",
            });
        }
        (host.to_owned(), port)
    } else {
        let (host, port) = text.rsplit_once(':').ok_or(ProxyError::InvalidUrl {
            reason: "the proxy URL has no port",
        })?;
        (host.to_owned(), port)
    };
    let port: u16 = port.parse().map_err(|_| ProxyError::InvalidUrl {
        reason: "the proxy port is not a number",
    })?;
    if port == 0 {
        return Err(ProxyError::InvalidUrl {
            reason: "the proxy port is zero",
        });
    }
    Ok((host, port))
}

/// One entry of a NO_PROXY list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NoProxyEntry {
    /// Every target bypasses the proxy.
    Everything,
    /// An exact host, or a domain suffix when the entry asked for one.
    Name {
        /// Lowercase host or suffix without the leading dot.
        name: String,
        /// Only this port bypasses the proxy, when given.
        port: Option<u16>,
        /// True when the name matches subdomains too.
        suffix: bool,
    },
    /// An IPv4 or IPv6 range.
    Range {
        /// The range.
        range: IpRange,
        /// Only this port bypasses the proxy, when given.
        port: Option<u16>,
    },
}

/// An IP range used by a NO_PROXY entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpRange {
    /// An IPv4 range.
    V4 {
        /// Network address bits.
        network: u32,
        /// Prefix length.
        prefix: u8,
    },
    /// An IPv6 range.
    V6 {
        /// Network address bits.
        network: u128,
        /// Prefix length.
        prefix: u8,
    },
}

impl IpRange {
    /// Parses address/prefix.
    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let prefix: u8 = prefix.parse().ok()?;
        if let Ok(address) = address.parse::<Ipv4Addr>() {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            return Some(Self::V4 {
                network: u32::from(address) & mask,
                prefix,
            });
        }
        let address = address
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(address);
        let address: Ipv6Addr = address.parse().ok()?;
        if prefix > 128 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        Some(Self::V6 {
            network: u128::from(address) & mask,
            prefix,
        })
    }

    /// True when the address falls inside this range.
    fn contains(&self, address: IpAddr) -> bool {
        match (self, address) {
            (Self::V4 { network, prefix }, IpAddr::V4(address)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                u32::from(address) & mask == *network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(address)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                u128::from(address) & mask == *network
            }
            _ => false,
        }
    }
}

/// The hosts that bypass the proxy.
#[derive(Debug, Clone, Default)]
struct NoProxy {
    entries: Vec<NoProxyEntry>,
}

impl NoProxy {
    /// Parses a comma separated list.
    fn parse(text: &str) -> Result<Self, ProxyError> {
        let mut entries = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if part.len() > MAX_NO_PROXY_ENTRY_LEN {
                return Err(ProxyError::InvalidUrl {
                    reason: "a NO_PROXY entry is too long",
                });
            }
            if entries.len() >= MAX_NO_PROXY_ENTRIES {
                return Err(ProxyError::InvalidUrl {
                    reason: "the NO_PROXY list has too many entries",
                });
            }
            entries.push(parse_no_proxy_entry(part)?);
        }
        Ok(Self { entries })
    }

    /// True when the target bypasses the proxy.
    fn matches(&self, target: &TargetAddr) -> bool {
        let lower = target.host.to_ascii_lowercase();
        let ip = target.ip_literal();
        self.entries.iter().any(|entry| match entry {
            NoProxyEntry::Everything => true,
            NoProxyEntry::Name { name, port, suffix } => {
                if port.is_some_and(|port| port != target.port) {
                    return false;
                }
                if *suffix {
                    lower == *name
                        || lower
                            .strip_suffix(name)
                            .is_some_and(|head| head.ends_with('.'))
                } else {
                    lower == *name
                }
            }
            NoProxyEntry::Range { range, port } => {
                if port.is_some_and(|port| port != target.port) {
                    return false;
                }
                ip.is_some_and(|ip| range.contains(ip))
            }
        })
    }
}

/// Parses one NO_PROXY entry.
fn parse_no_proxy_entry(text: &str) -> Result<NoProxyEntry, ProxyError> {
    if text == "*" {
        return Ok(NoProxyEntry::Everything);
    }
    // An address range is recognised before a port is split off, because an
    // IPv6 range contains colons.
    if text.contains('/') {
        let range = IpRange::parse(text).ok_or(ProxyError::InvalidUrl {
            reason: "a NO_PROXY range is not address/prefix",
        })?;
        return Ok(NoProxyEntry::Range { range, port: None });
    }
    let (rest, port) = match text.rsplit_once(':') {
        // A bare IPv6 literal has many colons and no port; anything else has a
        // port when the tail is numeric.
        Some((head, tail))
            if !tail.is_empty()
                && tail.bytes().all(|b| b.is_ascii_digit())
                && text.parse::<Ipv6Addr>().is_err() =>
        {
            let port: u16 = tail.parse().map_err(|_| ProxyError::InvalidUrl {
                reason: "a NO_PROXY port is not a number",
            })?;
            if port == 0 {
                return Err(ProxyError::InvalidUrl {
                    reason: "a NO_PROXY port is zero",
                });
            }
            (head, Some(port))
        }
        _ => (text, None),
    };
    let name = rest
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(rest);
    if name.contains('[') || name.contains(']') {
        return Err(ProxyError::InvalidUrl {
            reason: "a NO_PROXY entry has an unbalanced bracket",
        });
    }
    let name = name.to_ascii_lowercase();
    if name.is_empty() {
        return Err(ProxyError::InvalidUrl {
            reason: "a NO_PROXY entry has no host",
        });
    }
    let (name, suffix) = if let Some(name) = name.strip_prefix("*.") {
        (name.to_owned(), true)
    } else if let Some(name) = name.strip_prefix('.') {
        (name.to_owned(), true)
    } else {
        (name, false)
    };
    if name.is_empty() {
        return Err(ProxyError::InvalidUrl {
            reason: "a NO_PROXY entry has no host",
        });
    }
    // An IP literal is matched exactly; a name matches subdomains only when the
    // entry asked for that.
    let suffix = suffix && name.parse::<IpAddr>().is_err();
    Ok(NoProxyEntry::Name { name, port, suffix })
}

/// A resolved proxy configuration.
#[derive(Debug, Clone)]
pub struct ProxySettings {
    proxy: ProxyUrl,
    no_proxy: NoProxy,
}

impl ProxySettings {
    /// Builds settings from a proxy URL and an optional NO_PROXY list.
    pub fn parse(url: &str, no_proxy: Option<&str>) -> Result<Self, ProxyError> {
        let proxy = ProxyUrl::parse(url)?;
        let no_proxy = match no_proxy {
            Some(text) => NoProxy::parse(text)?,
            None => NoProxy::default(),
        };
        Ok(Self { proxy, no_proxy })
    }

    /// Reads the configuration from the first source that is set.
    ///
    /// A malformed value is an error rather than a silent fallback: connecting
    /// around a proxy the operator configured would be the surprising outcome.
    pub fn from_environment(
        explicit: Option<&str>,
        explicit_no_proxy: Option<&str>,
    ) -> Result<Option<Self>, ProxyError> {
        Self::resolve(explicit, explicit_no_proxy, |name| std::env::var(name).ok())
    }

    /// The resolution behind from_environment, with the environment as a
    /// parameter so that it can be tested.
    fn resolve(
        explicit: Option<&str>,
        explicit_no_proxy: Option<&str>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, ProxyError> {
        let read = |name: &str| -> Option<String> {
            env(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let url = explicit
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| read(LATCHET_PROXY_ENV))
            .or_else(|| {
                read(HTTPS_PROXY_ENV).or_else(|| read(&HTTPS_PROXY_ENV.to_ascii_lowercase()))
            })
            .or_else(|| read(ALL_PROXY_ENV).or_else(|| read(&ALL_PROXY_ENV.to_ascii_lowercase())));
        let Some(url) = url else {
            return Ok(None);
        };
        let no_proxy = explicit_no_proxy
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| read(NO_PROXY_ENV))
            .or_else(|| read(&NO_PROXY_ENV.to_ascii_lowercase()));
        Self::parse(&url, no_proxy.as_deref()).map(Some)
    }

    /// The proxy this configuration names.
    pub fn proxy(&self) -> &ProxyUrl {
        &self.proxy
    }

    /// True when the target has to go through the proxy.
    pub fn uses_proxy_for(&self, target: &TargetAddr) -> bool {
        !self.no_proxy.matches(target)
    }

    /// Notes the proxy, and which of these control servers it leads to, so that
    /// no network on this device takes its name or its addresses.
    pub(crate) fn reserve(&self, control: &[ControlEndpoint]) {
        let through = control.iter().filter(|endpoint| self.leads_to(endpoint));
        crate::egress::use_proxy(&self.proxy.host, through.map(ControlEndpoint::host));
    }

    /// True when the connection to this control server goes through the proxy.
    pub(crate) fn leads_to(&self, control: &ControlEndpoint) -> bool {
        TargetAddr::new(control.host(), control.port())
            .map_or(true, |target| self.uses_proxy_for(&target))
    }

    /// Connects to the target, through the proxy when the target is not
    /// exempted.
    ///
    /// The timeout covers the proxy connection and its handshake, not just the
    /// TCP connect: a proxy that accepts the TCP connection and then says
    /// nothing must not hang the caller.
    pub async fn connect(
        &self,
        target: &TargetAddr,
        timeout: Duration,
    ) -> Result<TcpStream, ProxyError> {
        match tokio::time::timeout(timeout, self.connect_inner(target)).await {
            Ok(result) => result,
            Err(_) => Err(ProxyError::Timeout),
        }
    }

    async fn connect_inner(&self, target: &TargetAddr) -> Result<TcpStream, ProxyError> {
        if !self.uses_proxy_for(target) {
            let stream = crate::egress::connect_control(&target.host, target.port)
                .await
                .map_err(|source| ProxyError::Direct {
                    target: target.authority(),
                    source,
                })?;
            stream.set_nodelay(true).ok();
            return Ok(stream);
        }
        let mut stream = crate::egress::connect_proxy(&self.proxy.host, self.proxy.port)
            .await
            .map_err(|source| ProxyError::Connect {
                proxy: self.proxy.to_string(),
                source,
            })?;
        stream.set_nodelay(true).ok();
        match self.proxy.scheme {
            ProxyScheme::Http => http_connect(&mut stream, &self.proxy, target).await?,
            ProxyScheme::Socks5 => socks5_connect(&mut stream, &self.proxy, target).await?,
        }
        Ok(stream)
    }
}

/// Notes the proxy that the environment names before a node that goes through it
/// runs, see [`crate::egress::use_proxy`]. A setting that cannot be read is
/// reported when the node starts.
pub fn reserve_environment(control: &[ControlEndpoint]) {
    if let Ok(Some(settings)) = ProxySettings::from_environment(None, None) {
        settings.reserve(control);
    }
}

/// Performs the HTTP CONNECT handshake.
async fn http_connect(
    stream: &mut TcpStream,
    proxy: &ProxyUrl,
    target: &TargetAddr,
) -> Result<(), ProxyError> {
    let authority = target.authority();
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = &proxy.auth {
        let encoded = BASE64.encode([&auth.user[..], b":", &auth.password].concat());
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| ProxyError::Handshake {
            reason: format!("the CONNECT request could not be written: {error}"),
        })?;

    let status = read_http_status_line(stream).await?;
    if status != 200 {
        if status == 407 {
            return Err(ProxyError::Authentication);
        }
        let reason = if (400..500).contains(&status) {
            "the proxy refused the CONNECT request"
        } else {
            "the proxy could not reach the target"
        };
        return Err(ProxyError::Rejected {
            target: authority,
            reason: format!("{reason} (HTTP {status})"),
        });
    }
    read_http_header_block(stream).await
}

/// Parses the status line of an HTTP proxy answer, without its line ending.
///
/// The bytes come from the proxy, so they are untrusted; the parser is separate
/// from the reader so a fuzz target can exercise it directly.
pub fn parse_http_status_line(line: &[u8]) -> Result<u16, ProxyError> {
    if line.len() > MAX_HTTP_STATUS_LINE {
        return Err(ProxyError::Handshake {
            reason: String::from("the proxy status line is too long"),
        });
    }
    let line = std::str::from_utf8(line).map_err(|_| ProxyError::Handshake {
        reason: String::from("the proxy status line is not text"),
    })?;
    let line = line.trim_end_matches('\r');
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(ProxyError::Handshake {
            reason: String::from("the proxy did not answer HTTP"),
        });
    }
    let status: u16 =
        parts
            .next()
            .and_then(|status| status.parse().ok())
            .ok_or(ProxyError::Handshake {
                reason: String::from("the proxy status line has no status code"),
            })?;
    Ok(status)
}

/// Reads the status line of an HTTP proxy answer and returns its status code.
async fn read_http_status_line(stream: &mut TcpStream) -> Result<u16, ProxyError> {
    let mut line = Vec::new();
    loop {
        let byte = read_byte(stream).await?;
        if byte == b'\n' {
            break;
        }
        if line.len() >= MAX_HTTP_STATUS_LINE {
            return Err(ProxyError::Handshake {
                reason: String::from("the proxy status line is too long"),
            });
        }
        line.push(byte);
    }
    parse_http_status_line(&line)
}

/// Parses a complete HTTP header block, up to and including the empty line.
///
/// The block is untrusted proxy input. This is the pure half of the reader so
/// the fuzz target can call it without a socket.
pub fn parse_http_header_block(block: &[u8]) -> Result<(), ProxyError> {
    if block.len() > MAX_HTTP_HEADER_BLOCK {
        return Err(ProxyError::Handshake {
            reason: String::from("the proxy header block is too large"),
        });
    }
    let mut lines = 0usize;
    for raw in block.split(|byte| *byte == b'\n') {
        lines += 1;
        if lines > MAX_HTTP_HEADERS {
            return Err(ProxyError::Handshake {
                reason: String::from("the proxy sent too many headers"),
            });
        }
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.len() >= MAX_HTTP_HEADER_LINE {
            return Err(ProxyError::Handshake {
                reason: String::from("a proxy header line is too long"),
            });
        }
        if line.is_empty() {
            return Ok(());
        }
    }
    Err(ProxyError::Handshake {
        reason: String::from("the proxy closed the connection during the handshake"),
    })
}

/// Reads the header block that ends with an empty line.
async fn read_http_header_block(stream: &mut TcpStream) -> Result<(), ProxyError> {
    let mut block = Vec::new();
    let mut current = 0usize;
    loop {
        let byte = read_byte(stream).await?;
        block.push(byte);
        if block.len() > MAX_HTTP_HEADER_BLOCK {
            return Err(ProxyError::Handshake {
                reason: String::from("the proxy header block is too large"),
            });
        }
        if byte == b'\n' {
            let blank = current == 0
                || (current == 1 && block.len() >= 2 && block[block.len() - 2] == b'\r');
            current = 0;
            if blank {
                break;
            }
        } else {
            current += 1;
        }
    }
    parse_http_header_block(&block)
}

/// Reads one byte, mapping a clean end of stream to an error.
async fn read_byte(stream: &mut TcpStream) -> Result<u8, ProxyError> {
    let mut byte = [0u8; 1];
    stream
        .read_exact(&mut byte)
        .await
        .map_err(|error| ProxyError::Handshake {
            reason: if error.kind() == io::ErrorKind::UnexpectedEof {
                String::from("the proxy closed the connection during the handshake")
            } else {
                format!("the proxy connection failed during the handshake: {error}")
            },
        })?;
    Ok(byte[0])
}

/// Performs the SOCKS5 handshake.
async fn socks5_connect(
    stream: &mut TcpStream,
    proxy: &ProxyUrl,
    target: &TargetAddr,
) -> Result<(), ProxyError> {
    let methods: &[u8] = match &proxy.auth {
        Some(_) => &[0x02],
        None => &[0x00],
    };
    let mut greeting = Vec::with_capacity(3);
    greeting.push(0x05);
    greeting.push(methods.len() as u8);
    greeting.extend_from_slice(methods);
    write(stream, &greeting, "the SOCKS5 greeting").await?;

    let mut answer = [0u8; 2];
    read_exact(stream, &mut answer, "the SOCKS5 greeting answer").await?;
    if answer[0] != 0x05 {
        return Err(ProxyError::Handshake {
            reason: String::from("the proxy did not answer SOCKS5"),
        });
    }
    match answer[1] {
        0x00 => {}
        0x02 => {
            let Some(auth) = &proxy.auth else {
                return Err(ProxyError::Authentication);
            };
            let mut message = Vec::with_capacity(3 + auth.user.len() + auth.password.len());
            message.push(0x01);
            message.push(auth.user.len() as u8);
            message.extend_from_slice(&auth.user);
            message.push(auth.password.len() as u8);
            message.extend_from_slice(&auth.password);
            write(stream, &message, "the SOCKS5 credentials").await?;
            let mut reply = [0u8; 2];
            read_exact(stream, &mut reply, "the SOCKS5 authentication answer").await?;
            if reply[0] != 0x01 || reply[1] != 0x00 {
                return Err(ProxyError::Authentication);
            }
        }
        0xff => return Err(ProxyError::Authentication),
        _ => {
            return Err(ProxyError::Handshake {
                reason: String::from(
                    "the proxy chose an authentication method that was not offered",
                ),
            })
        }
    }

    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target.ip_literal() {
        Some(IpAddr::V4(address)) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        Some(IpAddr::V6(address)) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
        None => {
            if target.host.len() > MAX_SOCKS_CREDENTIAL_LEN {
                return Err(ProxyError::InvalidUrl {
                    reason: "the target host is too long for SOCKS5",
                });
            }
            request.push(0x03);
            request.push(target.host.len() as u8);
            request.extend_from_slice(target.host.as_bytes());
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    write(stream, &request, "the SOCKS5 request").await?;

    let mut reply = [0u8; 4];
    read_exact(stream, &mut reply, "the SOCKS5 reply").await?;
    if reply[0] != 0x05 {
        return Err(ProxyError::Handshake {
            reason: String::from("the proxy did not answer SOCKS5"),
        });
    }
    if reply[1] != 0x00 {
        return Err(ProxyError::Rejected {
            target: target.authority(),
            reason: socks5_reason(reply[1]).to_owned(),
        });
    }
    // The bound address in the reply is not used; it is read only to keep the
    // stream at the start of the tunnelled data.
    match reply[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            read_exact(stream, &mut rest, "the SOCKS5 reply address").await?;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            read_exact(stream, &mut rest, "the SOCKS5 reply address").await?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            read_exact(stream, &mut length, "the SOCKS5 reply address").await?;
            let mut rest = vec![0u8; length[0] as usize + 2];
            read_exact(stream, &mut rest, "the SOCKS5 reply address").await?;
        }
        _ => {
            return Err(ProxyError::Handshake {
                reason: String::from("the SOCKS5 reply has an unknown address type"),
            })
        }
    }
    Ok(())
}

/// The explanation of a SOCKS5 reply code.
fn socks5_reason(code: u8) -> &'static str {
    match code {
        0x01 => "the proxy reported a general failure",
        0x02 => "the proxy does not allow this connection",
        0x03 => "the network is unreachable from the proxy",
        0x04 => "the host is unreachable from the proxy",
        0x05 => "the target refused the connection",
        0x06 => "the connection timed out at the proxy",
        0x07 => "the proxy does not support CONNECT",
        0x08 => "the proxy does not support this address type",
        _ => "the proxy reported an unknown failure",
    }
}

/// Writes a fixed handshake message.
async fn write(stream: &mut TcpStream, bytes: &[u8], what: &str) -> Result<(), ProxyError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|error| ProxyError::Handshake {
            reason: format!("{what} could not be written: {error}"),
        })
}

/// Reads a fixed handshake answer.
async fn read_exact(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    what: &str,
) -> Result<(), ProxyError> {
    stream
        .read_exact(buffer)
        .await
        .map(|_| ())
        .map_err(|error| ProxyError::Handshake {
            reason: if error.kind() == io::ErrorKind::UnexpectedEof {
                format!("the proxy closed the connection while sending {what}")
            } else {
                format!("{what} could not be read: {error}")
            },
        })
}

#[cfg(test)]
mod tests;
