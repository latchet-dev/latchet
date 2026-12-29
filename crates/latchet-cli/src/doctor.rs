//! The self check behind `latchet doctor`.
//!
//! The doctor judges what a user can act on from this host: the join key, the
//! control plane, the relay, the path to peers, the policy as this node sees it
//! and the service helpers. Every check ends in a verdict, and every failure
//! carries the protocol error code that names it plus the hint that says what
//! to do next.
//!
//! The check runs against the daemon when one is running, so it reports the
//! live node; otherwise it runs standalone.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use latchet_core::proxy::{ProxyError, ProxySettings, TargetAddr};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinToken, NodeId};
use latchet_proto::relay::{Hello, RelayMessage};

use crate::daemon::view::{DialCheckView, DoctorSnapshot, EventView, PeerView};

/// How long one relay probe waits for the challenge.
pub const RELAY_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Head start given to UDP before starting TCP fallback within the same
/// [`RELAY_PROBE_TIMEOUT`] budget.
const RELAY_TCP_FALLBACK_DELAY: Duration = Duration::from_millis(250);
/// Most peer services one doctor run dials.
pub const MAX_SERVICE_PROBES: usize = 8;
/// Maximum concurrent dial probes across `services` and `--connect` checks,
/// kept below the daemon IPC server's `MAX_CONNECTIONS` (16).
const MAX_CONCURRENT_DIALS: usize = 8;
/// Schema identifier carried by files written by `latchet doctor --report`.
pub const DIAGNOSTIC_REPORT_FORMAT: &str = "latchet-doctor-report/1";
/// Default output filename when `--report` is passed without a path.
pub const DEFAULT_DIAGNOSTIC_REPORT_PATH: &str = "latchet-doctor-report.json";
/// Hard size limit of a rendered diagnostic report (256 KiB, matching feedback upload limits).
pub const MAX_DIAGNOSTIC_REPORT_BYTES: usize = 256 * 1024;
/// Maximum peer path entries kept in one diagnostic report.
pub const MAX_DIAGNOSTIC_PEERS: usize = 128;
/// Maximum relay probe entries kept in one diagnostic report.
pub const MAX_DIAGNOSTIC_RELAYS: usize = 128;
/// Maximum recent error entries kept in one diagnostic report.
pub const MAX_DIAGNOSTIC_EVENTS: usize = 64;

/// A boxed future used by the dial prober.
pub type ProberFuture =
    Pin<Box<dyn Future<Output = Result<DialCheckView, ErrorObject>> + Send + 'static>>;

/// Tries one access, so the doctor can classify a real failure.
pub trait Prober: Send + Sync {
    /// Dials one peer, port and transport and classifies the outcome.
    fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture;
}

/// Which check could be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Everything is in order.
    Ok,
    /// Not wrong, but worth looking at.
    Warn,
    /// A real failure.
    Fail,
}

/// Structured relay fallback reason for one peer in JSON doctor output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerFallbackReason {
    /// Peer name.
    pub peer: String,
    /// Stable snake_case fallback reason identifier (for example `hole_punch_timeout`).
    pub reason: String,
}

/// One check result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Check {
    /// Check name.
    pub name: String,
    /// Verdict.
    pub verdict: Verdict,
    /// Protocol error code that names a failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// What the check found.
    pub message: String,
    /// What to do about it.
    pub hint: String,
    /// Structured relay fallback reasons for peers, omitted when none apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_reasons: Vec<PeerFallbackReason>,
}

impl Check {
    fn new(name: &str, verdict: Verdict, message: String, hint: String) -> Self {
        Self {
            name: name.to_owned(),
            verdict,
            code: None,
            message,
            hint,
            fallback_reasons: Vec::new(),
        }
    }

    pub(crate) fn ok(name: &str, message: String) -> Self {
        Self::new(name, Verdict::Ok, message, String::new())
    }

    pub(crate) fn warn(name: &str, message: String, hint: String) -> Self {
        Self::new(name, Verdict::Warn, message, hint)
    }

    fn with_fallback_reasons(mut self, fallback_reasons: Vec<PeerFallbackReason>) -> Self {
        self.fallback_reasons = fallback_reasons;
        self
    }

    fn fail(name: &str, code: ErrorCode, message: String) -> Self {
        Self {
            name: name.to_owned(),
            verdict: Verdict::Fail,
            code: Some(code.as_str().to_owned()),
            message,
            hint: code.hint().to_owned(),
            fallback_reasons: Vec::new(),
        }
    }

    pub(crate) fn fail_with(name: &str, code: ErrorCode, message: String, hint: String) -> Self {
        Self {
            name: name.to_owned(),
            verdict: Verdict::Fail,
            code: Some(code.as_str().to_owned()),
            message,
            hint,
            fallback_reasons: Vec::new(),
        }
    }
}

/// Notice printed when standalone doctor runs against a temporary throwaway node.
pub const TEMPORARY_NODE_NOTICE: &str =
    "No running daemon was found; diagnosing a temporary throwaway node, not an installed node.";

/// Notice printed when standalone doctor runs against a stopped node's saved identity.
pub const STOPPED_NODE_NOTICE: &str =
    "No running daemon was found; running a standalone check against the saved node identity.";

/// Probe outcome for one relay in the network map.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayProbeResult {
    /// Relay identifier from the network map.
    pub id: String,
    /// Whether the relay answered a probe.
    pub reachable: bool,
    /// Round-trip time in milliseconds, when reachable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

/// The whole doctor answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    /// True when no check failed.
    pub ok: bool,
    /// daemon or standalone.
    pub mode: String,
    /// True when standalone doctor diagnosed a temporary throwaway node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary_node: bool,
    /// Notice shown when doctor is not querying a live daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// How applications on this host reach the network, as status reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<crate::daemon::view::AccessView>,
    /// Per-relay reachability and round-trip times, sorted fastest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayProbeResult>,
    /// The checks in output order.
    pub checks: Vec<Check>,
}

impl Report {
    /// Marks whether a standalone report ran on a temporary throwaway node.
    pub fn with_standalone_context(mut self, temporary_node: bool) -> Self {
        if self.mode == "standalone" {
            self.temporary_node = temporary_node;
            self.notice = Some(String::from(if temporary_node {
                TEMPORARY_NODE_NOTICE
            } else {
                STOPPED_NODE_NOTICE
            }));
        }
        self
    }
}

/// CLI and daemon version strings included in a diagnostic report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticVersion {
    /// Version of the CLI binary generating the report.
    pub cli: String,
    /// Version reported by the running daemon, when connected to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon: Option<String>,
}

/// Operating system and CPU architecture summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticPlatform {
    /// Operating system identifier (for example `linux`, `macos`, `windows`).
    pub os: String,
    /// CPU architecture identifier (for example `x86_64`, `aarch64`).
    pub arch: String,
    /// OS family (`unix` or `windows`).
    pub family: String,
}

/// Control-plane and node mode summary without local filesystem paths or keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticControl {
    /// Control connection state (`connecting`, `registered`, `reconnecting`, `failed`, `stopped`).
    pub state: String,
    /// Consecutive reconnect attempts, when reconnecting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// Last control error code, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Key exchange group of the control connection (`X25519MLKEM768` or `X25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx: Option<String>,
    /// Network map generation currently applied.
    pub map_version: u64,
    /// Whether the router role is enabled on this node.
    pub router: bool,
    /// Active TUN termination mode, when `--tun` is running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_mode: Option<String>,
}

/// Redacted path summary for one visible peer (IPv6 address and path state only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticPeerPath {
    /// Peer IPv6 overlay address.
    pub ip6: String,
    /// Whether the peer currently holds a control connection.
    pub online: bool,
    /// Selected path class (`direct` or `relay:<id>`), when established.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Smoothed round-trip time in milliseconds, when measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// Structured reason why this peer is using a relay instead of a direct path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// Key exchange group of the live session (`X25519MLKEM768` or `X25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx: Option<String>,
}

/// One recent error code or non-allowed local event, stripped of personal metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticErrorEntry {
    /// Where the error was observed (`control`, `check:<name>`, or `event:<kind>`).
    pub source: String,
    /// Stable protocol error code or event result string.
    pub code: String,
    /// Transport protocol, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// Service port, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Shareable, redacted diagnostic report written by `latchet doctor --report`.
///
/// Contains only version, platform, path state, doctor check verdicts, and
/// recent error codes; never private keys, join keys, API tokens, or local user
/// directory paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticReport {
    /// Format identifier (`latchet-doctor-report/1`).
    pub format: String,
    /// CLI and daemon versions.
    pub version: DiagnosticVersion,
    /// Host OS and architecture.
    pub platform: DiagnosticPlatform,
    /// `daemon` or `standalone`.
    pub mode: String,
    /// True when standalone doctor diagnosed a temporary throwaway node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary_node: bool,
    /// Notice shown when the report did not come from a live daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// True when no doctor check failed.
    pub ok: bool,
    /// Control-plane connection summary.
    pub control: DiagnosticControl,
    /// Visible peer path states (IPv6 address and path/RTT only).
    pub paths: Vec<DiagnosticPeerPath>,
    /// Per-relay reachability and round-trip times after redaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayProbeResult>,
    /// Doctor checks after secret/path redaction.
    pub checks: Vec<Check>,
    /// Recent control errors, failed check codes, and non-allowed local events.
    pub recent_errors: Vec<DiagnosticErrorEntry>,
    /// True when entries were trimmed to stay within the 256 KiB limit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl DiagnosticReport {
    /// Builds a redacted diagnostic report from a doctor run and snapshot.
    pub fn from_doctor(
        report: &Report,
        snapshot: &DoctorSnapshot,
        recent_events: &[EventView],
    ) -> Self {
        let mut truncated = false;
        let daemon_version = if report.mode == "daemon" && !snapshot.status.version.is_empty() {
            Some(redact_sensitive_text(&snapshot.status.version))
        } else {
            None
        };
        let control_code = snapshot
            .status
            .control
            .code
            .as_deref()
            .or_else(|| {
                snapshot
                    .status
                    .control
                    .error
                    .as_ref()
                    .map(|error| error.code.as_str())
            })
            .map(redact_sensitive_text);

        let mut paths = Vec::with_capacity(snapshot.peers.len().min(MAX_DIAGNOSTIC_PEERS));
        if snapshot.peers.len() > MAX_DIAGNOSTIC_PEERS {
            truncated = true;
        }
        for peer in snapshot.peers.iter().take(MAX_DIAGNOSTIC_PEERS) {
            paths.push(DiagnosticPeerPath {
                ip6: redact_sensitive_text(&peer.ip6),
                online: peer.online,
                path: peer.path.as_deref().map(redact_sensitive_text),
                rtt_ms: peer.rtt_ms,
                fallback_reason: peer.fallback_reason.as_deref().map(redact_sensitive_text),
                kx: peer.kx.as_deref().map(redact_sensitive_text),
            });
        }

        let mut relays = Vec::with_capacity(report.relays.len().min(MAX_DIAGNOSTIC_RELAYS));
        if report.relays.len() > MAX_DIAGNOSTIC_RELAYS {
            truncated = true;
        }
        for relay in report.relays.iter().take(MAX_DIAGNOSTIC_RELAYS) {
            relays.push(RelayProbeResult {
                id: redact_sensitive_text(&relay.id),
                reachable: relay.reachable,
                rtt_ms: relay.rtt_ms,
            });
        }

        let checks: Vec<Check> = report
            .checks
            .iter()
            .map(|check| Check {
                name: redact_sensitive_text(&check.name),
                verdict: check.verdict,
                code: check.code.as_deref().map(redact_sensitive_text),
                message: redact_sensitive_text(&check.message),
                hint: redact_sensitive_text(&check.hint),
                fallback_reasons: check
                    .fallback_reasons
                    .iter()
                    .map(|entry| PeerFallbackReason {
                        peer: redact_sensitive_text(&entry.peer),
                        reason: redact_sensitive_text(&entry.reason),
                    })
                    .collect(),
            })
            .collect();

        let mut recent_errors = Vec::new();
        if let Some(code) = &control_code {
            recent_errors.push(DiagnosticErrorEntry {
                source: String::from("control"),
                code: code.clone(),
                proto: None,
                port: None,
            });
        }
        for check in &checks {
            if check.verdict == Verdict::Fail {
                recent_errors.push(DiagnosticErrorEntry {
                    source: format!("check:{}", check.name),
                    code: check
                        .code
                        .clone()
                        .unwrap_or_else(|| String::from("check_failed")),
                    proto: None,
                    port: None,
                });
            }
        }
        for event in recent_events.iter().rev() {
            if event.result == "allowed" {
                continue;
            }
            if recent_errors.len() >= MAX_DIAGNOSTIC_EVENTS {
                truncated = true;
                break;
            }
            recent_errors.push(DiagnosticErrorEntry {
                source: format!("event:{}", redact_sensitive_text(&event.kind)),
                code: redact_sensitive_text(&event.result),
                proto: Some(redact_sensitive_text(&event.proto)),
                port: event.port,
            });
        }
        if recent_errors.len() > MAX_DIAGNOSTIC_EVENTS {
            recent_errors.truncate(MAX_DIAGNOSTIC_EVENTS);
            truncated = true;
        }

        Self {
            format: String::from(DIAGNOSTIC_REPORT_FORMAT),
            version: DiagnosticVersion {
                cli: env!("CARGO_PKG_VERSION").to_owned(),
                daemon: daemon_version,
            },
            platform: DiagnosticPlatform {
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                family: std::env::consts::FAMILY.to_owned(),
            },
            mode: redact_sensitive_text(&report.mode),
            temporary_node: report.temporary_node,
            notice: report.notice.as_deref().map(redact_sensitive_text),
            ok: report.ok,
            control: DiagnosticControl {
                state: redact_sensitive_text(&snapshot.status.control.state),
                attempt: snapshot.status.control.attempt,
                code: control_code,
                kx: snapshot.status.control_kx.clone(),
                map_version: snapshot.status.map_version,
                router: snapshot.router || snapshot.status.router,
                tun_mode: snapshot
                    .status
                    .tun
                    .as_ref()
                    .map(|tun| redact_sensitive_text(&tun.mode)),
            },
            paths,
            relays,
            checks,
            recent_errors,
            truncated,
        }
    }

    /// Serializes the report as pretty JSON guaranteed to fit within 256 KiB.
    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        let mut bounded = self.clone();
        loop {
            let mut rendered = serde_json::to_string_pretty(&bounded)?;
            rendered.push('\n');
            if rendered.len() <= MAX_DIAGNOSTIC_REPORT_BYTES {
                return Ok(rendered);
            }
            bounded.truncated = true;
            if !bounded.paths.is_empty() {
                let next = bounded.paths.len() / 2;
                bounded.paths.truncate(next);
                continue;
            }
            if !bounded.relays.is_empty() {
                let next = bounded.relays.len() / 2;
                bounded.relays.truncate(next);
                continue;
            }
            if !bounded.recent_errors.is_empty() {
                let next = bounded.recent_errors.len() / 2;
                bounded.recent_errors.truncate(next);
                continue;
            }
            let mut shortened = false;
            for check in &mut bounded.checks {
                if check.message.len() > 256 {
                    check.message = truncate_utf8(&check.message, 256);
                    shortened = true;
                }
                if check.hint.len() > 256 {
                    check.hint = truncate_utf8(&check.hint, 256);
                    shortened = true;
                }
            }
            if !shortened && !bounded.checks.is_empty() {
                bounded.checks.pop();
            } else if !shortened {
                return Ok(rendered);
            }
        }
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Strips credentials, keys, tokens, and local user home paths from diagnostic text.
///
/// The report is meant to be shared with support or attached to a feedback form,
/// so every free-form string passes through this scrubber even if the caller did
/// not expect a secret to appear there.
pub fn redact_sensitive_text(input: &str) -> String {
    let text = strip_pem_blocks(input);
    let text = strip_url_userinfo(&text);
    let text = strip_prefixed_tokens(&text);
    let text = strip_auth_headers(&text);
    let text = strip_labeled_secrets(&text);
    let text = strip_hex_keys(&text);
    strip_home_paths(&text)
}

fn strip_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        out.push_str("[REDACTED_KEY]");
        let after = &rest[start + "-----BEGIN ".len()..];
        if let Some(end_marker) = after.find("-----END ") {
            let tail = &after[end_marker + "-----END ".len()..];
            if let Some(close) = tail.find("-----") {
                rest = &tail[close + "-----".len()..];
                continue;
            }
        }
        return out;
    }
    out.push_str(rest);
    out
}

fn strip_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme) = rest.find("://") {
        let after_scheme = scheme + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/' | b'=')
}

fn strip_prefixed_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prefix_replacement =
            if bytes[i..].starts_with(b"latchet1.") || bytes[i..].starts_with(b"latchet1_") {
                Some((9usize, "[REDACTED_JOIN_KEY]"))
            } else if bytes[i..].starts_with(b"lct_")
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            {
                Some((4usize, "[REDACTED_TOKEN]"))
            } else {
                None
            };
        if let Some((prefix_len, replacement)) = prefix_replacement {
            let mut end = i + prefix_len;
            while end < bytes.len() && is_token_char(bytes[end]) {
                end += 1;
            }
            // Keep trailing sentence punctuation (for example a period at the end of a hint).
            while end > i + prefix_len && bytes[end - 1] == b'.' {
                end -= 1;
            }
            out.push_str(replacement);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_auth_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let tail = &input[i..];
        let matched = ["Bearer ", "Basic "]
            .iter()
            .find(|prefix| {
                tail.len() >= prefix.len()
                    && tail[..prefix.len()].eq_ignore_ascii_case(prefix)
                    && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            })
            .copied();
        if let Some(prefix) = matched {
            out.push_str(&tail[..prefix.len()]);
            let mut end = i + prefix.len();
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b')' | b']')
            {
                end += 1;
            }
            out.push_str("[REDACTED]");
            i = end;
            continue;
        }
        let ch = tail.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_labeled_secrets(input: &str) -> String {
    const LABELS: &[&str] = &[
        "latchet_join",
        "private_key",
        "api_key",
        "secret_key",
        "access_token",
        "refresh_token",
        "password",
        "secret",
    ];
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let tail = &input[i..];
        let mut matched = None;
        if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_' {
            for label in LABELS {
                if tail.len() > label.len() && tail[..label.len()].eq_ignore_ascii_case(label) {
                    let sep = tail.as_bytes()[label.len()];
                    if sep == b'=' || sep == b':' {
                        matched = Some(label.len() + 1);
                        break;
                    }
                }
            }
        }
        if let Some(prefix_len) = matched {
            out.push_str(&tail[..prefix_len]);
            let mut value_start = i + prefix_len;
            while value_start < bytes.len() && bytes[value_start] == b' ' {
                out.push(' ');
                value_start += 1;
            }
            let mut end = value_start;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
            {
                end += 1;
            }
            if end > value_start {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
            i = value_start;
            continue;
        }
        let ch = tail.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_hex_keys(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let len = end - i;
            let boundary_after = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if len >= 64 && boundary_after {
                out.push_str("[REDACTED_HEX_KEY]");
                i = end;
                continue;
            }
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_home_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let tail = &input[i..];
        let unix_prefix_len = if bytes[i] == b'/' {
            let after_slash = &tail[1..];
            let rest = after_slash.as_bytes();
            // Avoid trailing slashes in literals so adjacent rodata strings
            // cannot coalesce into `/home/<next-literal>` under binary string audits.
            if rest.starts_with(b"Users") && rest.get(5) == Some(&b'/') {
                Some(1 + 6)
            } else if rest.starts_with(b"home") && rest.get(4) == Some(&b'/') {
                Some(1 + 5)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(prefix_len) = unix_prefix_len {
            out.push_str(&tail[..prefix_len]);
            let mut end = i + prefix_len;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(
                    bytes[end],
                    b'/' | b'\\' | b'"' | b'\'' | b',' | b';' | b')' | b']'
                )
            {
                end += 1;
            }
            if end > i + prefix_len {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
            i += prefix_len;
            continue;
        }
        if tail.len() >= 10
            && bytes[i].is_ascii_alphabetic()
            && tail[1..10].eq_ignore_ascii_case(":\\Users\\")
        {
            out.push_str(&tail[..10]);
            let mut end = i + 10;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(
                    bytes[end],
                    b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b')' | b']'
                )
            {
                end += 1;
            }
            if end > i + 10 {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
            i += 10;
            continue;
        }
        let ch = tail.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// What the caller knows about the join key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenState {
    /// The node is registered, so the token is not needed.
    NotNeeded,
    /// A token was used and the control plane accepted it.
    Valid,
    /// No token was given and the node has no saved identity.
    Missing,
    /// The token could not be parsed.
    Invalid,
    /// The token was not needed for this check.
    Unverified,
    /// The control plane rejected the token; the code says why.
    Rejected {
        /// Error code the server reported.
        code: String,
        /// What the server said.
        message: String,
    },
}

/// One access target passed to `latchet doctor --connect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectTarget {
    /// Target peer name, FQDN, or node ID.
    pub node: String,
    /// Target port number.
    pub port: u16,
    /// Explicit transport protocol (`tcp` or `udp`), or `None` to infer from peer services.
    pub proto: Option<String>,
}

impl ConnectTarget {
    /// Builds a target without an explicit protocol override.
    pub fn auto(node: impl Into<String>, port: u16) -> Self {
        Self {
            node: node.into(),
            port,
            proto: None,
        }
    }

    /// Builds a target with an explicit protocol (`tcp` or `udp`).
    pub fn with_proto(node: impl Into<String>, port: u16, proto: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            port,
            proto: Some(proto.into()),
        }
    }
}

/// Everything the checks need.
pub struct Inputs {
    /// daemon or standalone.
    pub mode: String,
    /// The live state of the node.
    pub snapshot: DoctorSnapshot,
    /// The join key state.
    pub token: TokenState,
    /// Extra accesses to probe, from --connect.
    pub targets: Vec<ConnectTarget>,
}

/// Runs every check.
pub async fn report(inputs: Inputs, prober: &dyn Prober) -> Report {
    let mut checks = Vec::new();
    // Resolve outbound proxy from the doctor's environment first; if unset,
    // fall back to the sanitized proxy reported by the running daemon so a
    // doctor run in a clean shell still diagnoses the daemon's proxy path.
    let mut proxy_from_daemon_with_auth = false;
    let proxy = match ProxySettings::from_environment(None, None) {
        Ok(Some(settings)) => Some(settings),
        Ok(None) => match inputs.snapshot.outbound_proxy.as_deref() {
            Some(url) => {
                proxy_from_daemon_with_auth = inputs.snapshot.outbound_proxy_has_auth;
                match ProxySettings::parse(url, inputs.snapshot.outbound_no_proxy.as_deref()) {
                    Ok(settings) => Some(settings),
                    Err(error) => {
                        checks.push(Check::fail_with(
                            "proxy",
                            ErrorCode::InvalidArgument,
                            format!("The daemon's outbound proxy setting is not usable: {error}."),
                            String::from(
                                "Write the proxy as http://host:port or socks5://host:port, or unset LATCHET_PROXY, HTTPS_PROXY and ALL_PROXY.",
                            ),
                        ));
                        None
                    }
                }
            }
            None => None,
        },
        Err(error) => {
            checks.push(Check::fail_with(
                "proxy",
                ErrorCode::InvalidArgument,
                format!("The outbound proxy setting is not usable: {error}."),
                String::from(
                    "Write the proxy as http://host:port or socks5://host:port, or unset LATCHET_PROXY, HTTPS_PROXY and ALL_PROXY.",
                ),
            ));
            None
        }
    };
    // The probes have to leave the tunnel the way the daemon's own sockets do.
    if let Some(mark) = inputs.snapshot.bypass_mark {
        if let Err(error) = latchet_core::egress::set_bypass_mark(mark) {
            checks.push(Check::warn(
                "relay-route",
                format!("The relay probe below goes through the tunnel, because this user may not mark sockets: {error}."),
                String::from("Run latchet doctor with sudo."),
            ));
        }
    }
    if let Some(name) = inputs.snapshot.bypass_interface.as_deref() {
        if let Err(error) = latchet_core::egress::set_transport_interface(Some(name)) {
            checks.push(Check::warn(
                "relay-route",
                format!("The relay probe below goes through the tunnel, because its sockets cannot be kept on {name}: {error}."),
                String::from("Run latchet doctor again. If the network of this device just changed, wait a moment first."),
            ));
        }
    }
    checks.push(token_check(&inputs));
    let registered = inputs.snapshot.status.control.is_registered();
    // A running daemon keeps using its last network map while the control
    // server is away, so what depends on the map can still be checked.
    let mapped = registered || (inputs.mode == "daemon" && inputs.snapshot.self_node.is_some());
    checks.push(control_check(&inputs.snapshot));
    let dial_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS));
    let proxy_fut = async {
        match proxy.as_ref() {
            Some(proxy) => {
                Some(proxy_check(&inputs.snapshot, proxy, proxy_from_daemon_with_auth).await)
            }
            None => None,
        }
    };
    let (proxy_result, (relay, relays), services, connects) = tokio::join!(
        proxy_fut,
        relay_check(&inputs.snapshot, mapped, proxy.as_ref()),
        services_check(&inputs.snapshot, mapped, prober, Arc::clone(&dial_slots)),
        connect_checks(
            &inputs.snapshot,
            &inputs.mode,
            &inputs.targets,
            prober,
            dial_slots,
        ),
    );
    if let Some(proxy_result) = proxy_result {
        checks.push(proxy_result);
    }
    let relay_down = relay.verdict == Verdict::Fail;
    checks.push(relay);
    checks.push(path_check(
        &inputs.snapshot,
        mapped,
        relay_down,
        proxy.as_ref(),
    ));
    checks.push(policy_check(&inputs.snapshot, mapped));
    checks.push(services);
    checks.extend(connects);
    checks.extend(route_checks(&inputs.snapshot, mapped));
    checks.extend(access_checks(&inputs.snapshot));
    checks.extend(tun_checks(&inputs.snapshot));
    checks.extend(exit_node_check(&inputs.snapshot));
    checks.extend(dns_checks(&inputs.snapshot));
    for check in &mut checks {
        if check.hint == ErrorCode::Timeout.hint() {
            check.hint = String::from(crate::cli::TIMEOUT_HINT);
        }
    }
    let ok = checks.iter().all(|check| check.verdict != Verdict::Fail);
    let access = &inputs.snapshot.status.access;
    Report {
        ok,
        mode: inputs.mode,
        temporary_node: false,
        notice: None,
        access: (!access.mode.is_empty()).then(|| access.clone()),
        relays,
        checks,
    }
}

fn token_check(inputs: &Inputs) -> Check {
    if inputs.snapshot.status.control.is_registered() {
        return Check::ok("token", String::from("Registered; join key not needed."));
    }
    match &inputs.token {
        TokenState::NotNeeded => Check::ok(
            "token",
            String::from("Using saved identity; join key not needed."),
        ),
        TokenState::Valid => Check::ok("token", String::from("Join key is valid.")),
        TokenState::Missing => Check::fail_with(
            "token",
            ErrorCode::JoinSecretRequired,
            String::from("No join key or saved identity."),
            String::from(
                "Run latchet login to sign in with your account, or set LATCHET_JOIN / pass --join.",
            ),
        ),
        TokenState::Invalid => Check::fail(
            "token",
            ErrorCode::InvalidJoinToken,
            String::from("Join key could not be parsed."),
        ),
        TokenState::Unverified => Check::warn(
            "token",
            String::from("Join key unverified; node is not registered."),
            String::from("Fix the control check below first, then retry."),
        ),
        TokenState::Rejected { code, message } => {
            let parsed = ErrorCode::parse(code);
            let hint = parsed
                .map(|code| code.hint().to_owned())
                .unwrap_or_else(|| String::from("Ask an administrator for a new join key."));
            Check {
                name: String::from("token"),
                verdict: Verdict::Fail,
                code: Some(code.clone()),
                message: message.clone(),
                hint,
                fallback_reasons: Vec::new(),
            }
        }
    }
}

fn control_check(snapshot: &DoctorSnapshot) -> Check {
    let control = &snapshot.status.control;
    match control.state.as_str() {
        "registered" => {
            let who = match &snapshot.status.name {
                Some(name) => name.clone(),
                None => snapshot.status.node.clone(),
            };
            Check::ok(
                "control",
                format!(
                    "Registered as {who}; network map version {}.",
                    snapshot.status.map_version
                ),
            )
        }
        "connecting" => {
            if let Some(error) = &control.error {
                Check {
                    name: String::from("control"),
                    verdict: Verdict::Fail,
                    code: Some(error.code.as_str().to_owned()),
                    message: error.message.clone(),
                    hint: if error.hint.is_empty() {
                        error.code.hint().to_owned()
                    } else {
                        error.hint.clone()
                    },
                    fallback_reasons: Vec::new(),
                }
            } else {
                Check::warn(
                    "control",
                    String::from("The node is still connecting to the control plane."),
                    String::from("Wait a moment and run latchet doctor again."),
                )
            }
        }
        "reconnecting" => {
            let code = control.code.as_deref().unwrap_or("control_unavailable");
            let parsed = ErrorCode::parse(code).unwrap_or(ErrorCode::ControlUnavailable);
            let mut message = String::from("The control plane is not reachable.");
            if let Some(attempt) = control.attempt {
                message = format!("The control plane is not reachable (attempt {attempt}).");
            }
            Check::fail("control", parsed, message)
        }
        "failed" => {
            if let Some(error) = &control.error {
                Check {
                    name: String::from("control"),
                    verdict: Verdict::Fail,
                    code: Some(error.code.as_str().to_owned()),
                    message: error.message.clone(),
                    hint: if error.hint.is_empty() {
                        error.code.hint().to_owned()
                    } else {
                        error.hint.clone()
                    },
                    fallback_reasons: Vec::new(),
                }
            } else {
                Check::fail(
                    "control",
                    ErrorCode::ControlUnavailable,
                    String::from("The node could not register and will not retry."),
                )
            }
        }
        other => Check::fail(
            "control",
            ErrorCode::ControlUnavailable,
            format!("The control connection is {other}."),
        ),
    }
}

async fn relay_check(
    snapshot: &DoctorSnapshot,
    registered: bool,
    proxy: Option<&ProxySettings>,
) -> (Check, Vec<RelayProbeResult>) {
    if !registered {
        return (
            Check::warn(
                "relay",
                String::from("Skipped: the node has no network map, so no relay is known."),
                String::from("Fix the control plane check above first."),
            ),
            Vec::new(),
        );
    }
    if snapshot.relays.is_empty() {
        return (
            Check::fail(
                "relay",
                ErrorCode::RelayUnavailable,
                String::from("The network has no relay, so peers behind a NAT cannot be reached."),
            ),
            Vec::new(),
        );
    }
    let Some(self_node) = &snapshot.self_node else {
        return (
            Check::warn(
                "relay",
                String::from("Skipped: the node has no network map entry."),
                String::from("Fix the control plane check above first."),
            ),
            Vec::new(),
        );
    };
    let Ok(node_key) = NodeId::from_hex(&self_node.key) else {
        return (
            Check::fail(
                "relay",
                ErrorCode::Internal,
                String::from("The node identity in the network map is not valid."),
            ),
            Vec::new(),
        );
    };
    let has_proxy = proxy.is_some();
    let proxy = proxy.cloned();
    let mut outcomes: Vec<Result<(&'static str, Duration), String>> =
        vec![Err(String::from("relay probe did not complete")); snapshot.relays.len()];

    let mut probes = JoinSet::new();
    for (idx, relay) in snapshot.relays.iter().enumerate() {
        let key = NodeId::from_hex(&relay.key).ok();
        let udp = relay.udp.clone();
        let tcp = relay.tcp.clone();
        let proxy = proxy.clone();
        probes.spawn(async move {
            let outcome = probe_one_relay(udp, tcp, key, node_key, proxy).await;
            (idx, outcome)
        });
    }
    while let Some(joined) = probes.join_next().await {
        if let Ok((idx, outcome)) = joined {
            outcomes[idx] = outcome;
        }
    }

    let mut relays = Vec::with_capacity(snapshot.relays.len());
    let mut best_ok: Option<(String, &'static str, Duration)> = None;
    let mut best_tcp_warn: Option<(String, Duration, Vec<u16>)> = None;
    let mut failures = Vec::new();
    for (relay, outcome) in snapshot.relays.iter().zip(outcomes) {
        match outcome {
            Ok((transport, elapsed)) => {
                let rtt_ms = u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX);
                relays.push(RelayProbeResult {
                    id: relay.id.clone(),
                    reachable: true,
                    rtt_ms: Some(rtt_ms),
                });
                let udp_ports = extract_udp_ports(&relay.udp);
                if transport == "UDP" || has_proxy || udp_ports.is_empty() {
                    if best_ok.as_ref().is_none_or(|(_, _, prev)| elapsed < *prev) {
                        best_ok = Some((relay.id.clone(), transport, elapsed));
                    }
                } else if best_tcp_warn
                    .as_ref()
                    .is_none_or(|(_, prev, _)| elapsed < *prev)
                {
                    best_tcp_warn = Some((relay.id.clone(), elapsed, udp_ports));
                }
            }
            Err(error) => {
                relays.push(RelayProbeResult {
                    id: relay.id.clone(),
                    reachable: false,
                    rtt_ms: None,
                });
                failures.push(format!("{}: {error}", relay.id));
            }
        }
    }
    relays.sort_by(|a, b| {
        b.reachable
            .cmp(&a.reachable)
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
            .then_with(|| a.id.cmp(&b.id))
    });

    let check = if let Some((id, transport, elapsed)) = best_ok {
        Check::ok(
            "relay",
            format!(
                "Relay {id} answered over {transport} in {} ms.",
                elapsed.as_millis()
            ),
        )
    } else if let Some((id, elapsed, udp_ports)) = best_tcp_warn {
        let ports = format_port_list(&udp_ports);
        Check::warn(
            "relay",
            format!(
                "Relay {id} answered over TCP in {} ms after UDP probes failed; outbound UDP appears blocked.",
                elapsed.as_millis()
            ),
            format!(
                "Allow outbound {ports} in your firewall or security group so traffic can use direct UDP paths instead of TCP relay fallback, then run latchet doctor again."
            ),
        )
    } else {
        Check::fail_with(
            "relay",
            ErrorCode::RelayUnavailable,
            format!(
                "No relay answered a UDP probe ({}).",
                if failures.is_empty() {
                    String::from("no UDP address configured")
                } else {
                    failures.join("; ")
                }
            ),
            String::from(
                "Check that the relay is running and that this host may send UDP to its address, then run latchet doctor again.",
            ),
        )
    };
    (check, relays)
}

fn join_probe_errors(first: String, second: String) -> String {
    if first.is_empty() {
        second
    } else if second.is_empty() {
        first
    } else {
        format!("{first}; {second}")
    }
}

async fn probe_one_relay(
    udp: Vec<String>,
    tcp: Vec<String>,
    relay_key: Option<NodeId>,
    node_key: NodeId,
    proxy: Option<ProxySettings>,
) -> Result<(&'static str, Duration), String> {
    let deadline = tokio::time::Instant::now() + RELAY_PROBE_TIMEOUT;
    if udp.is_empty() {
        return match relay_key {
            Some(key) => probe_relay_tcp_any(&tcp, key, proxy.as_ref(), deadline)
                .await
                .map(|elapsed| ("TCP", elapsed)),
            None => Err(String::from("no relay address is configured")),
        };
    }
    let Some(key) = relay_key.filter(|_| !tcp.is_empty()) else {
        return probe_relay_udp_any(&udp, node_key, deadline)
            .await
            .map(|elapsed| ("UDP", elapsed));
    };

    // Give UDP a short head start so healthy relays do not open a TCP fallback
    // connection, then run TCP concurrently within the same deadline if UDP has
    // not answered yet (or immediately if UDP fails early).
    let udp_fut = probe_relay_udp_any(&udp, node_key, deadline);
    tokio::pin!(udp_fut);

    let udp_err = match tokio::time::timeout(RELAY_TCP_FALLBACK_DELAY, &mut udp_fut).await {
        Ok(Ok(elapsed)) => return Ok(("UDP", elapsed)),
        Ok(Err(err)) => Some(err),
        Err(_) => None,
    };

    if let Some(udp_err) = udp_err {
        return match probe_relay_tcp_any(&tcp, key, proxy.as_ref(), deadline).await {
            Ok(elapsed) => Ok(("TCP", elapsed)),
            Err(tcp_err) => Err(join_probe_errors(udp_err, tcp_err)),
        };
    }

    let tcp_fut = probe_relay_tcp_any(&tcp, key, proxy.as_ref(), deadline);
    tokio::pin!(tcp_fut);
    let mut tcp_result: Option<Result<Duration, String>> = None;

    let udp_err = loop {
        tokio::select! {
            udp_res = &mut udp_fut => match udp_res {
                Ok(elapsed) => return Ok(("UDP", elapsed)),
                Err(err) => break err,
            },
            tcp_res = &mut tcp_fut, if tcp_result.is_none() => {
                tcp_result = Some(tcp_res);
            }
        }
    };

    let tcp_res = match tcp_result {
        Some(res) => res,
        None => tcp_fut.await,
    };
    match tcp_res {
        Ok(elapsed) => Ok(("TCP", elapsed)),
        Err(tcp_err) => Err(join_probe_errors(udp_err, tcp_err)),
    }
}

async fn probe_relay_udp_any(
    udp: &[String],
    node: NodeId,
    deadline: tokio::time::Instant,
) -> Result<Duration, String> {
    if udp.is_empty() {
        return Err(String::from("no relay address is configured"));
    }
    let mut probes = JoinSet::new();
    for address in udp {
        let address = address.clone();
        probes.spawn(async move {
            probe_relay(&address, node, deadline)
                .await
                .map_err(|error| format!("udp {address}: {error}"))
        });
    }
    let mut failures = Vec::new();
    while let Some(joined) = probes.join_next().await {
        match joined {
            Ok(Ok(elapsed)) => return Ok(elapsed),
            Ok(Err(error)) => failures.push(error),
            Err(_) => failures.push(String::from("udp probe did not complete")),
        }
    }
    Err(failures.join("; "))
}

async fn probe_relay_tcp_any(
    tcp: &[String],
    relay_key: NodeId,
    proxy: Option<&ProxySettings>,
    deadline: tokio::time::Instant,
) -> Result<Duration, String> {
    if tcp.is_empty() {
        return Err(String::from("no relay address is configured"));
    }
    let mut probes = JoinSet::new();
    let proxy = proxy.cloned();
    for address in tcp {
        let address = address.clone();
        let proxy = proxy.clone();
        probes.spawn(async move {
            probe_relay_tcp(&address, relay_key, proxy.as_ref(), deadline)
                .await
                .map_err(|error| format!("tcp {address}: {error}"))
        });
    }
    let mut failures = Vec::new();
    while let Some(joined) = probes.join_next().await {
        match joined {
            Ok(Ok(elapsed)) => return Ok(elapsed),
            Ok(Err(error)) => failures.push(error),
            Err(_) => failures.push(String::from("tcp probe did not complete")),
        }
    }
    Err(failures.join("; "))
}

/// Proves the relay answers on its TCP/TLS fallback with the expected key.
///
/// With an outbound proxy configured the TCP connection is tunnelled through
/// it; the pinning handshake is unchanged, so a proxy that decrypts TLS fails
/// here exactly as the node would fail.
async fn probe_relay_tcp(
    address: &str,
    relay_key: NodeId,
    proxy: Option<&ProxySettings>,
    deadline: tokio::time::Instant,
) -> Result<Duration, String> {
    let config = latchet_core::tls::client_config_relay_fallback(*relay_key.as_bytes())
        .map_err(|error| error.to_string())?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(String::from("relay.invalid"))
        .map_err(|_| String::from("could not prepare the TLS connection"))?;
    let started = Instant::now();
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let proxy = proxy.cloned();
    let address = address.to_owned();
    let connect = async move {
        let target: TargetAddr = parse_target_addr(&address)?;
        let stream = match proxy.as_ref() {
            Some(proxy) => proxy
                .connect(&target, remaining)
                .await
                .map_err(|error| error.to_string())?,
            None => latchet_core::egress::connect_past_tunnel(address.as_str())
                .await
                .map_err(|error| error.to_string())?,
        };
        connector
            .connect(server_name, stream)
            .await
            .map_err(|error| error.to_string())
    };
    match tokio::time::timeout_at(deadline, connect).await {
        Ok(Ok(_stream)) => Ok(started.elapsed()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(String::from("no answer in time")),
    }
}

async fn probe_relay(
    address: &str,
    node: NodeId,
    deadline: tokio::time::Instant,
) -> Result<Duration, String> {
    let address: SocketAddr = address
        .parse()
        .map_err(|_| format!("{address} is not an address"))?;
    let bind_addr = if address.is_ipv6() {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    };
    let socket = latchet_core::egress::bind_past_tunnel(bind_addr)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .connect(address)
        .await
        .map_err(|error| error.to_string())?;
    use ring::rand::SecureRandom;
    let mut nonce = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| String::from("could not initialize the relay probe"))?;
    let hello = RelayMessage::Hello(Hello { nonce, node })
        .encode()
        .map_err(|error| error.to_string())?;
    let started = Instant::now();
    socket
        .send(&hello)
        .await
        .map_err(|error| error.to_string())?;
    let mut buffer = [0u8; 1500];
    tokio::time::timeout_at(deadline, async {
        loop {
            let len = socket.recv(&mut buffer).await.map_err(|error| error.to_string())?;
            if matches!(RelayMessage::decode(&buffer[..len]), Ok(RelayMessage::Challenge(challenge)) if challenge.nonce == nonce) {
                return Ok(started.elapsed());
            }
        }
    }).await.map_err(|_| String::from("no answer in time"))?
}

fn path_check(
    snapshot: &DoctorSnapshot,
    registered: bool,
    relay_down: bool,
    proxy: Option<&ProxySettings>,
) -> Check {
    if !registered {
        return Check::warn(
            "path",
            String::from("Skipped: the node has no network map."),
            String::from("Fix the control plane check above first."),
        );
    }
    if snapshot.peers.is_empty() {
        return Check::warn(
            "path",
            String::from("No peer is visible, so there is no path to check."),
            String::from("See the policy check: a node with no relation to any peer sees none."),
        );
    }
    let online: Vec<&PeerView> = snapshot.peers.iter().filter(|peer| peer.online).collect();
    if online.is_empty() {
        return Check::warn(
            "path",
            format!(
                "All {} visible peers are offline, so there is no path to check.",
                snapshot.peers.len()
            ),
            String::from("Start Latchet on another node, then run latchet doctor again."),
        );
    }
    let established: Vec<&PeerView> = online
        .iter()
        .copied()
        .filter(|peer| peer.path.is_some())
        .collect();
    if established.is_empty() {
        return Check::warn(
            "path",
            format!(
                "{} online peers are visible but no connection is established yet.",
                online.len()
            ),
            String::from("Paths are chosen when traffic starts; open a connection and run latchet doctor again."),
        );
    }
    let has_proxy = proxy.is_some();
    let described: Vec<String> = established
        .iter()
        .map(|peer| match (&peer.path, peer.rtt_ms) {
            (Some(path), Some(rtt)) => format!("{} {path} {rtt} ms{}", peer.name, kx_text(peer)),
            (Some(path), None) => format!("{} {path}{}", peer.name, kx_text(peer)),
            (None, _) => peer.name.clone(),
        })
        .collect();
    let fallback_reasons: Vec<PeerFallbackReason> = established
        .iter()
        .filter_map(|peer| {
            peer.fallback_reason
                .as_ref()
                .map(|reason| PeerFallbackReason {
                    peer: peer.name.clone(),
                    reason: reason.clone(),
                })
        })
        .collect();
    let mut summary = format!(
        "{} of {} online peers have an established path: {}.",
        established.len(),
        online.len(),
        described.join(", ")
    );
    let over_relay = |peer: &&PeerView| peer.path.as_deref().is_some_and(is_managed_relay_path);
    if has_proxy {
        if established.iter().any(over_relay) {
            summary.push_str(" Traffic uses TCP through the outbound proxy.");
        }
    } else {
        for peer in &established {
            if let Some(reason) = peer.fallback_reason.as_deref() {
                summary.push(' ');
                summary.push_str(&fallback_reason_sentence(&peer.name, reason));
            }
        }
    }
    if relay_down && established.iter().any(over_relay) {
        return Check::warn(
            "path",
            format!("{summary} The relay did not answer, so the paths over it may no longer work."),
            String::from("Fix the relay check above first."),
        )
        .with_fallback_reasons(fallback_reasons);
    }
    if has_proxy {
        return Check::ok("path", summary).with_fallback_reasons(fallback_reasons);
    }
    let relayed_past_probing: Vec<&PeerView> = established
        .iter()
        .copied()
        .filter(|peer| {
            peer.path.as_deref().is_some_and(is_managed_relay_path)
                && peer.fallback_reason.as_deref() != Some("initial_probing")
        })
        .collect();
    if !relayed_past_probing.is_empty() {
        let all_no_direct_candidates = relayed_past_probing
            .iter()
            .all(|peer| peer.fallback_reason.as_deref() == Some("no_direct_candidates"));
        let hint = if all_no_direct_candidates {
            if relayed_past_probing.len() == 1 {
                String::from(
                    "The peer has not published a direct address; run latchet doctor on that peer to check its network.",
                )
            } else {
                String::from(
                    "Those peers have not published direct addresses; run latchet doctor on them to check their networks.",
                )
            }
        } else {
            let all_udp: Vec<String> = snapshot
                .relays
                .iter()
                .flat_map(|relay| relay.udp.iter().cloned())
                .collect();
            let relay_ports = extract_udp_ports(&all_udp);
            if relay_ports.is_empty() {
                String::from(
                    "Allow outbound UDP for relay and direct peer-to-peer traffic in your firewall or NAT, then run latchet doctor again.",
                )
            } else {
                format!(
                    "Allow outbound {} and ephemeral UDP ports for direct peer-to-peer traffic in your firewall or NAT, then run latchet doctor again.",
                    format_port_list(&relay_ports)
                )
            }
        };
        let detail = if relayed_past_probing.len() == 1 {
            String::from("1 peer is using a managed relay instead of a direct UDP path.")
        } else {
            format!(
                "{} peers are using a managed relay instead of a direct UDP path.",
                relayed_past_probing.len()
            )
        };
        return Check::warn("path", format!("{summary} {detail}"), hint)
            .with_fallback_reasons(fallback_reasons);
    }
    Check::ok("path", summary).with_fallback_reasons(fallback_reasons)
}

fn fallback_reason_sentence(peer: &str, reason: &str) -> String {
    match reason {
        "udp_blocked" => format!("For {peer}, outbound UDP is blocked."),
        "direct_blackhole" => format!("For {peer}, the direct path stopped passing traffic."),
        "direct_send_error" => format!("For {peer}, this host refused direct UDP packets."),
        "hole_punch_timeout" => format!("For {peer}, a direct UDP connection timed out."),
        "no_direct_candidates" => format!("For {peer}, no direct address is available to try."),
        "initial_probing" => format!("For {peer}, Latchet is still trying a direct path."),
        other => format!(
            "For {peer}, traffic fell back to a relay ({}).",
            other.replace('_', " ")
        ),
    }
}

fn is_managed_relay_path(path: &str) -> bool {
    path.starts_with("relay:") || path.starts_with("relay-tcp:")
}

fn extract_udp_ports(addresses: &[String]) -> Vec<u16> {
    let mut ports: Vec<u16> = addresses
        .iter()
        .filter_map(|address| {
            address
                .parse::<SocketAddr>()
                .ok()
                .map(|addr| addr.port())
                .or_else(|| {
                    address
                        .rsplit_once(':')
                        .and_then(|(_, port)| port.parse::<u16>().ok())
                })
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn format_port_list(ports: &[u16]) -> String {
    match ports {
        [] => String::from("UDP"),
        [port] => format!("UDP port {port}"),
        many => {
            let joined = many
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("UDP ports {joined}")
        }
    }
}

/// The key exchange group of a session, as a suffix for the path check.
fn kx_text(peer: &PeerView) -> String {
    peer.kx
        .as_deref()
        .map(|group| format!(" ({group})"))
        .unwrap_or_default()
}

fn policy_check(snapshot: &DoctorSnapshot, registered: bool) -> Check {
    if !registered {
        return Check::warn(
            "policy",
            String::from("Skipped: the node has no network map."),
            String::from("Fix the control plane check above first."),
        );
    }
    if snapshot.peers.is_empty() {
        return Check::warn(
            "policy",
            String::from("No other nodes are visible to this node yet."),
            String::from(
                "If this is the first node in the network, add a second one; otherwise check that a policy rule allows this node, then retry.",
            ),
        );
    }
    let peer_phrase = if snapshot.peers.len() == 1 {
        String::from("1 peer is")
    } else {
        format!("{} peers are", snapshot.peers.len())
    };
    Check::ok(
        "policy",
        format!("{peer_phrase} allowed by policy; other traffic is denied by default."),
    )
}

fn classify_service_probe(
    peer_name: &str,
    port: u16,
    outcome: Result<DialCheckView, ErrorObject>,
    denied: &mut usize,
) -> Option<Check> {
    let probe = match outcome {
        Ok(probe) => probe,
        Err(error) if error.code == ErrorCode::PolicyDenied => {
            *denied += 1;
            return None;
        }
        Err(error) => {
            return Some(Check::fail_with(
                "services",
                error.code,
                format!("Probing {peer_name}:{port} failed: {}.", error.message),
                if error.hint.is_empty() {
                    error.code.hint().to_owned()
                } else {
                    error.hint
                },
            ));
        }
    };
    match probe.result.as_str() {
        "ok" => None,
        "policy_denied" => {
            *denied += 1;
            None
        }
        "port_not_published" => {
            let message = format!(
                "{peer_name} does not publish the port {port} that its network map entry advertises."
            );
            Some(Check::fail(
                "services",
                ErrorCode::PortNotPublished,
                message,
            ))
        }
        "service_unavailable" => Some(Check::fail(
            "services",
            ErrorCode::ServiceUnavailable,
            format!(
                "{peer_name} publishes the port {port}, but its local service is not reachable."
            ),
        )),
        "peer_paused" => Some(Check::fail(
            "services",
            ErrorCode::PeerPaused,
            format!("{peer_name} is paused in silent power mode."),
        )),
        _ => {
            let code = probe
                .code
                .as_deref()
                .and_then(ErrorCode::parse)
                .filter(|code| *code != ErrorCode::Unknown)
                .unwrap_or(ErrorCode::PeerUnreachable);
            let hint = if code == ErrorCode::PeerUnreachable {
                String::from(
                    "Check the path and relay checks; if both pass, the peer may have gone away.",
                )
            } else {
                code.hint().to_owned()
            };
            Some(Check::fail_with(
                "services",
                code,
                format!(
                    "{peer_name}:{port} could not be reached ({}).",
                    probe.result
                ),
                hint,
            ))
        }
    }
}

async fn services_check(
    snapshot: &DoctorSnapshot,
    registered: bool,
    prober: &dyn Prober,
    dial_slots: Arc<Semaphore>,
) -> Check {
    let published = snapshot.expose.len();
    if !registered {
        return Check::warn(
            "services",
            String::from("Skipped: the node has no network map."),
            String::from("Fix the control plane check above first."),
        );
    }
    // An offline peer cannot answer, and that says nothing about this node.
    let mut targets = Vec::new();
    'collect: for peer in snapshot
        .peers
        .iter()
        .filter(|peer| peer.online || peer.paused)
    {
        for service in &peer.services {
            if targets.len() >= MAX_SERVICE_PROBES {
                break 'collect;
            }
            targets.push((peer.name.as_str(), service.port, service.proto.as_str()));
        }
    }
    let probes = targets.len();
    // A port the policy keeps this node away from is the default, not a fault:
    // the map lists every port a peer publishes, whoever may reach it.
    let mut denied = 0usize;
    if !targets.is_empty() {
        let mut outcomes: Vec<Option<Result<DialCheckView, ErrorObject>>> =
            (0..targets.len()).map(|_| None).collect();
        let mut join_set = JoinSet::new();
        for (idx, &(peer_name, port, proto)) in targets.iter().enumerate() {
            let dial = prober.dial(peer_name, port, proto);
            let slots = Arc::clone(&dial_slots);
            join_set.spawn(async move {
                let Ok(_permit) = slots.acquire_owned().await else {
                    return (
                        idx,
                        Err(ErrorObject::new(
                            ErrorCode::Internal,
                            "Dial probe semaphore closed unexpectedly.",
                        )),
                    );
                };
                (idx, dial.await)
            });
        }
        let mut next_idx = 0usize;
        while let Some(joined) = join_set.join_next().await {
            if let Ok((idx, outcome)) = joined {
                outcomes[idx] = Some(outcome);
            }
            while next_idx < targets.len() {
                let Some(outcome) = outcomes[next_idx].take() else {
                    break;
                };
                let (peer_name, port, _) = targets[next_idx];
                next_idx += 1;
                if let Some(failure) = classify_service_probe(peer_name, port, outcome, &mut denied)
                {
                    join_set.abort_all();
                    return failure;
                }
            }
        }
        while next_idx < targets.len() {
            let (peer_name, port, _) = targets[next_idx];
            let outcome = outcomes[next_idx].take().unwrap_or_else(|| {
                Err(ErrorObject::new(
                    ErrorCode::Internal,
                    "Service probe task did not complete.",
                ))
            });
            next_idx += 1;
            if let Some(failure) = classify_service_probe(peer_name, port, outcome, &mut denied) {
                return failure;
            }
        }
    }
    let local = match published {
        0 => String::from("This node publishes no port"),
        1 => String::from("This node publishes one port"),
        count => format!("This node publishes {count} ports"),
    };
    let answered = probes - denied;
    let mut message = match probes {
        0 => format!("{local}; no peer publishes a port to probe"),
        _ => format!("{local}; {answered} published peer ports answered"),
    };
    if denied > 0 {
        message.push_str(&format!(
            ", {denied} not allowed by the policy (access is denied by default)"
        ));
    }
    message.push('.');
    Check::ok("services", message)
}

fn matches_node_label(target: &str, name: &str, key: &str, suffix: Option<&str>) -> bool {
    let trimmed = target.trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case(name) || trimmed.eq_ignore_ascii_case(key) {
        return true;
    }
    if let Some(suffix) = suffix.filter(|s| !s.is_empty()) {
        let fqdn = format!("{name}.{suffix}");
        if trimmed.eq_ignore_ascii_case(&fqdn) {
            return true;
        }
    }
    false
}

fn is_self_target(snapshot: &DoctorSnapshot, node: &str) -> bool {
    let suffix = snapshot
        .status
        .network
        .as_ref()
        .map(|network| network.suffix.as_str());
    if let Some(self_node) = &snapshot.self_node {
        if matches_node_label(node, &self_node.name, &self_node.key, suffix) {
            return true;
        }
    }
    if let Some(name) = snapshot.status.name.as_deref() {
        if matches_node_label(node, name, &snapshot.status.node, suffix) {
            return true;
        }
    }
    false
}

fn resolve_connect_proto(snapshot: &DoctorSnapshot, target: &ConnectTarget) -> String {
    if let Some(proto) = &target.proto {
        return proto.clone();
    }
    let suffix = snapshot
        .status
        .network
        .as_ref()
        .map(|network| network.suffix.as_str());
    if let Some(peer) = snapshot
        .peers
        .iter()
        .find(|peer| matches_node_label(&target.node, &peer.name, &peer.key, suffix))
    {
        let has_tcp = peer
            .services
            .iter()
            .any(|service| service.port == target.port && service.proto == "tcp");
        let has_udp = peer
            .services
            .iter()
            .any(|service| service.port == target.port && service.proto == "udp");
        if has_udp && !has_tcp {
            return String::from("udp");
        }
    }
    String::from("tcp")
}

fn classify_connect_probe(
    name: &str,
    node: &str,
    port: u16,
    proto: &str,
    mode: &str,
    outcome: Result<DialCheckView, ErrorObject>,
) -> Check {
    let probe = match outcome {
        Ok(probe) => probe,
        Err(error) => {
            return Check::fail_with(
                name,
                error.code,
                format!(
                    "Could not probe {node}:{port}: {}.",
                    error.message.trim_end_matches('.')
                ),
                if error.hint.is_empty() {
                    error.code.hint().to_owned()
                } else {
                    error.hint
                },
            );
        }
    };
    match probe.result.as_str() {
        "ok" => {
            let label = if proto == "udp" {
                format!("{node}:{port} (udp)")
            } else {
                format!("{node}:{port}")
            };
            Check::ok(
                name,
                format!("{label} accepted a connection in {} ms.", probe.elapsed_ms),
            )
        }
        "policy_denied" => Check::fail_with(
            name,
            ErrorCode::PolicyDenied,
            format!("The policy does not allow this node to reach {node}:{port}."),
            if mode == "standalone" {
                format!("Ask an administrator for {proto} access to {node}:{port} from the node you plan to use.")
            } else {
                let flag = if proto == "udp" { " --udp" } else { "" };
                format!("Run `latchet request {node}:{port}{flag} --reason \"...\"` to ask an administrator for access.")
            },
        ),
        "port_not_published" => Check::fail(
            name,
            ErrorCode::PortNotPublished,
            format!("{node} does not publish the port {port}."),
        ),
        "service_unavailable" => Check::fail(
            name,
            ErrorCode::ServiceUnavailable,
            format!("{node} publishes the port {port}, but its local service is not reachable."),
        ),
        "peer_paused" => Check::fail(
            name,
            ErrorCode::PeerPaused,
            format!("{node} is paused in silent power mode."),
        ),
        _ => {
            // An unrecognised dial result keeps the code the daemon reported when
            // it knows one, so a new classification does not disappear here.
            let code = probe
                .code
                .as_deref()
                .and_then(ErrorCode::parse)
                .filter(|code| *code != ErrorCode::Unknown)
                .unwrap_or(ErrorCode::PeerUnreachable);
            Check::fail_with(
                name,
                code,
                format!("{node}:{port} could not be reached ({}).", probe.result),
                String::from("Check the path and relay checks above."),
            )
        }
    }
}

async fn connect_checks(
    snapshot: &DoctorSnapshot,
    mode: &str,
    targets: &[ConnectTarget],
    prober: &dyn Prober,
    dial_slots: Arc<Semaphore>,
) -> Vec<Check> {
    if targets.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<Check>> = vec![None; targets.len()];
    let mut pending: Vec<Option<(String, String)>> = vec![None; targets.len()];
    let mut join_set = JoinSet::new();

    for (idx, target) in targets.iter().enumerate() {
        let node = target.node.as_str();
        let port = target.port;
        let name = match &target.proto {
            Some(proto) => format!("connect:{proto}:{node}:{port}"),
            None => format!("connect:{node}:{port}"),
        };
        if !snapshot.status.control.is_registered() {
            results[idx] = Some(Check::fail_with(
                &name,
                ErrorCode::ControlUnavailable,
                format!(
                    "Cannot probe {node}:{port} before this node connects to the control plane."
                ),
                String::from("Check the control and proxy checks first, then retry."),
            ));
            continue;
        }
        if is_self_target(snapshot, node) {
            results[idx] = Some(Check::fail_with(
                &name,
                ErrorCode::InvalidArgument,
                format!(
                    "{node} is this node itself; --connect tests reaching another peer across the network."
                ),
                format!(
                    "Run `latchet doctor --connect {node}:{port}` from a different node allowed by policy, or run `latchet services` on this node to verify port {port} is published."
                ),
            ));
            continue;
        }
        let proto = resolve_connect_proto(snapshot, target);
        let dial = prober.dial(node, port, &proto);
        pending[idx] = Some((name, proto));
        let slots = Arc::clone(&dial_slots);
        join_set.spawn(async move {
            let Ok(_permit) = slots.acquire_owned().await else {
                return (
                    idx,
                    Err(ErrorObject::new(
                        ErrorCode::Internal,
                        "Dial probe semaphore closed unexpectedly.",
                    )),
                );
            };
            (idx, dial.await)
        });
    }

    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, outcome)) = joined {
            if let Some((name, proto)) = pending[idx].take() {
                let target = &targets[idx];
                results[idx] = Some(classify_connect_probe(
                    &name,
                    target.node.as_str(),
                    target.port,
                    &proto,
                    mode,
                    outcome,
                ));
            }
        }
    }

    results
        .into_iter()
        .enumerate()
        .map(|(idx, check)| {
            check.unwrap_or_else(|| {
                let target = &targets[idx];
                let (name, proto) = pending[idx].take().unwrap_or_else(|| {
                    let fallback_name = match &target.proto {
                        Some(proto) => {
                            format!("connect:{proto}:{}:{}", target.node, target.port)
                        }
                        None => format!("connect:{}:{}", target.node, target.port),
                    };
                    (fallback_name, String::from("tcp"))
                });
                classify_connect_probe(
                    &name,
                    target.node.as_str(),
                    target.port,
                    &proto,
                    mode,
                    Err(ErrorObject::new(
                        ErrorCode::Internal,
                        "Connect probe task did not complete.",
                    )),
                )
            })
        })
        .collect()
}

#[cfg(test)]
async fn connect_check(
    snapshot: &DoctorSnapshot,
    mode: &str,
    target: &ConnectTarget,
    prober: &dyn Prober,
) -> Check {
    connect_checks(
        snapshot,
        mode,
        std::slice::from_ref(target),
        prober,
        Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
    )
    .await
    .into_iter()
    .next()
    .expect("single target produces one check")
}

// --- outbound proxy -----------------------------------------------------

/// Most a proxy probe waits for the tunnel and the TLS hello.
pub const PROXY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Parses host:port or [v6]:port into a proxy target.
fn parse_target_addr(address: &str) -> Result<TargetAddr, String> {
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("{address} is not a bracketed address"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("{address} has no port"))?;
        (host.to_owned(), port)
    } else {
        let (host, port) = address
            .rsplit_once(':')
            .ok_or_else(|| format!("{address} is not address:port"))?;
        (host.to_owned(), port)
    };
    let port: u16 = port
        .parse()
        .map_err(|_| format!("{address} has no numeric port"))?;
    TargetAddr::new(host, port).map_err(|error| error.to_string())
}

/// The control endpoint and server key this node knows, if any.
fn known_control_endpoint(snapshot: &DoctorSnapshot) -> Option<(String, u16, NodeId)> {
    // A join key in the environment is what a standalone doctor run has; a
    // starting daemon reports its endpoint directly in the snapshot; a
    // registered node has its endpoint in the state file.
    if let Ok(text) = std::env::var(latchet_proto::naming::JOIN_TOKEN_ENV) {
        if let Ok(token) = JoinToken::parse(&text) {
            return Some((
                token.endpoint().host().to_owned(),
                token.endpoint().port(),
                token.server_key(),
            ));
        }
    }
    if let (Some(endpoint), Some(key_hex)) = (
        snapshot.control_endpoint.as_deref(),
        snapshot.server_key.as_deref(),
    ) {
        if let (Ok(target), Ok(key)) = (parse_target_addr(endpoint), NodeId::from_hex(key_hex)) {
            return Some((target.host().to_owned(), target.port(), key));
        }
    }
    let location = latchet_core::state::StateLocation::directory(&snapshot.status.state_dir);
    let state = latchet_core::state::load(&location).ok().flatten()?;
    let endpoint = state.endpoint().ok()?;
    Some((
        endpoint.host().to_owned(),
        endpoint.port(),
        state.server_key,
    ))
}

/// Which key the far end of a proxy tunnel presents.
async fn observed_server_certificate(
    settings: &ProxySettings,
    target: &TargetAddr,
) -> Result<Option<Vec<u8>>, ProxyError> {
    let stream = settings.connect(target, PROXY_PROBE_TIMEOUT).await?;
    // Use the full ring provider rather than latchet_core::tls::crypto_provider():
    // an intercepting proxy typically presents an RSA or ECDSA certificate and
    // would abort the handshake before sending it if we only advertised Ed25519.
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let (connector, seen) =
        crate::tls_probe::control_probe_connector(provider).map_err(|error| {
            ProxyError::Handshake {
                reason: error.to_string(),
            }
        })?;
    let Ok(server_name) = rustls::pki_types::ServerName::try_from(String::from("node")) else {
        return Ok(None);
    };
    // The outcome of the handshake is deliberately ignored: the control
    // listener wants a client certificate this probe does not have, so a
    // successful certificate observation followed by a failure is the normal
    // case for an honest tunnel.
    let _ = tokio::time::timeout(PROXY_PROBE_TIMEOUT, connector.connect(server_name, stream)).await;
    let certificate = seen.lock().ok().and_then(|seen| seen.clone());
    Ok(certificate)
}

/// Explains what the configured outbound proxy does to the control channel.
///
/// Latchet pins the control plane key, so a proxy that terminates TLS cannot
/// work. The check connects through the proxy, watches which certificate comes
/// back and reports whether that is the pinned key or an interposed one.
async fn proxy_check(
    snapshot: &DoctorSnapshot,
    settings: &ProxySettings,
    from_daemon_with_auth: bool,
) -> Check {
    let Some((host, port, expected)) = known_control_endpoint(snapshot) else {
        return Check::warn(
            "proxy",
            format!(
                "The outbound proxy {} is configured but the control endpoint is unknown, so its effect was not checked.",
                settings.proxy()
            ),
            String::from(
                "Run latchet doctor with the join key or from the node's state directory.",
            ),
        );
    };
    let Ok(target) = TargetAddr::new(host.clone(), port) else {
        return Check::warn(
            "proxy",
            format!(
                "The control endpoint {host}:{port} is not an address the proxy can be asked for."
            ),
            String::from("Check the join key or the node state file."),
        );
    };
    if !settings.uses_proxy_for(&target) {
        return Check::ok(
            "proxy",
            format!(
                "The outbound proxy {} is configured; the control endpoint matches NO_PROXY and is dialled directly.",
                settings.proxy()
            ),
        );
    }
    match observed_server_certificate(settings, &target).await {
        // The tunnel carried the control plane's own certificate when the
        // presented certificate parses to the pinned key.
        Ok(Some(certificate))
            if latchet_core::tls::peer_key_from_certificate(&certificate)
                .is_ok_and(|key| key == *expected.as_bytes()) =>
        {
            Check::ok(
                "proxy",
                format!(
                    "The outbound proxy {} tunnelled TLS to the control plane without decrypting it.",
                    settings.proxy()
                ),
            )
        }
        Ok(Some(_)) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            String::from(
                "An intercepting proxy is terminating TLS for the control plane: the proxy presented a certificate for a different key than the server has.",
            ),
            String::from(
                "Latchet pins the control plane key, so a proxy that decrypts TLS cannot be used. Add the control endpoint to NO_PROXY, or use a proxy that only tunnels TCP.",
            ),
        ),
        Ok(None) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            format!(
                "The outbound proxy {} accepted the tunnel but no TLS certificate came back from the control plane.",
                settings.proxy()
            ),
            String::from(
                "Check that the proxy forwards the connection; a proxy that answers itself instead of tunnelling cannot be used.",
            ),
        ),
        Err(ProxyError::Authentication) if from_daemon_with_auth => Check::warn(
            "proxy",
            format!(
                "The daemon uses outbound proxy {} with credentials that are not set in this shell, so it could not be probed from here.",
                settings.proxy()
            ),
            String::from(
                "Run latchet doctor with the same LATCHET_PROXY or HTTPS_PROXY environment as the daemon to probe it.",
            ),
        ),
        Err(error) => Check::fail_with(
            "proxy",
            ErrorCode::ControlUnavailable,
            format!("The outbound proxy could not be used: {error}."),
            String::from(
                "Check the proxy URL, the credentials in it, and that this host may reach the proxy.",
            ),
        ),
    }
}
// --- routes ---------------------------------------------------------------

/// Checks the routes this node reaches and the routes it serves.
///
/// An empty route list is healthy: a node that no route names simply reaches
/// nothing through a router. The dangerous state is a node the policy routes
/// connections through that was started without the router role, because every
/// such request is refused and nothing else in the output says why.
fn route_checks(snapshot: &DoctorSnapshot, registered: bool) -> Vec<Check> {
    if !registered {
        return vec![
            Check::warn(
                "routes",
                String::from("Skipped: the node has no network map."),
                String::from("Fix the control plane check above first."),
            ),
            Check::warn(
                "router",
                String::from("Skipped: the node has no network map."),
                String::from("Fix the control plane check above first."),
            ),
        ];
    }
    let mut checks = Vec::new();
    if snapshot.routes.is_empty() {
        checks.push(Check::ok(
            "routes",
            String::from("No route names this node, so it dials its peers directly."),
        ));
    } else {
        let mut via: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for route in &snapshot.routes {
            *via.entry(route.via.as_str()).or_default() += 1;
        }
        let described: Vec<String> = via
            .iter()
            .map(|(peer, count)| match count {
                1 => format!("1 via {peer}"),
                count => format!("{count} via {peer}"),
            })
            .collect();
        let off: Vec<String> = snapshot
            .routes
            .iter()
            .filter(|route| !route.router_enabled)
            .map(|route| format!("{} (via {})", route.name, route.via))
            .collect();
        if off.is_empty() {
            checks.push(Check::ok(
                "routes",
                format!(
                    "{} route(s) are available to this node: {}.",
                    snapshot.routes.len(),
                    described.join(", ")
                ),
            ));
        } else {
            checks.push(Check::warn(
                "routes",
                format!(
                    "{} of {} route(s) carry nothing, because the router role is off on their node: {}.",
                    off.len(),
                    snapshot.routes.len(),
                    off.join(", ")
                ),
                String::from("Run latchet set router on on that node."),
            ));
        }
    }
    let served = snapshot.routes_in.len();
    if served > 0 && !snapshot.router {
        checks.push(Check::warn(
            "router",
            format!(
                "The policy routes {served} connection(s) through this node, but the router role is off.",
            ),
            String::from(
                "Run latchet set router on if this node is meant to be a connector, or change the policy if it is not.",
            ),
        ));
    } else if served > 0 {
        checks.push(Check::ok(
            "router",
            format!("This node is a router and serves {served} route(s)."),
        ));
    } else {
        checks.push(Check::ok(
            "router",
            String::from("This node serves no routes; it is not a connector for another network."),
        ));
    }
    if snapshot.router || served > 0 {
        let support = snapshot.icmp_support.clone().unwrap_or_else(|| {
            let probed = latchet_core::sys::probe_unprivileged_icmp();
            crate::daemon::view::IcmpSupportView {
                supported: probed.supported,
                reason: probed.reason,
                fix_hint: probed.fix_hint,
            }
        });
        if support.supported {
            checks.push(Check::ok(
                "router-icmp",
                String::from(
                    "Unprivileged ICMP echo sockets are available for routes that allow icmp.",
                ),
            ));
        } else {
            let reason = support
                .reason
                .unwrap_or_else(|| String::from("the operating system refused unprivileged ICMP"));
            let hint = support.fix_hint.unwrap_or_else(|| {
                String::from(
                    "Allow unprivileged ICMP echo on this host (on Linux: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\").",
                )
            });
            checks.push(Check::warn(
                "router-icmp",
                format!("Routed ICMP ping cannot be forwarded from this router: {reason}."),
                hint,
            ));
        }
    }
    checks
}

/// Whether TUN mode runs as asked, the block moves of this run and the name
/// resolution notes.
fn access_checks(snapshot: &DoctorSnapshot) -> Vec<Check> {
    use crate::tun_names::NoteLevel;
    let mut checks = Vec::new();
    let access = &snapshot.status.access;
    if let Some(line) = access.fallback_line() {
        // The daemon wrote the hint status shows; doctor gives the same one.
        let hint = access
            .hint
            .clone()
            .unwrap_or_else(|| String::from(crate::sys::tun::FALLBACK_DEVICE_HINT));
        checks.push(Check::warn(
            "tun-access",
            format!("{line} The next start tries TUN mode again."),
            hint,
        ));
    }
    if let Some(tun) = &snapshot.status.tun {
        if !tun.moves.is_empty() {
            checks.push(Check::ok("tun-block", tun.moves.join(" ")));
        }
        for note in &tun.checks.notes {
            let text = crate::cli::note_text(note);
            checks.push(match note.level {
                NoteLevel::Error => Check::fail_with(
                    "tun-names",
                    ErrorCode::IoError,
                    text,
                    if note.todo.is_empty() {
                        String::from("Check the hosts file and the DNS settings of this machine.")
                    } else {
                        note.todo.clone()
                    },
                ),
                NoteLevel::Hint if note.todo.is_empty() => Check::ok("tun-names", text),
                NoteLevel::Hint => Check::warn("tun-names", text, note.todo.clone()),
            });
        }
    }
    checks
}

/// Whether the exit node carries this machine's traffic, while it is asked to.
fn exit_node_check(snapshot: &DoctorSnapshot) -> Option<Check> {
    let exit = snapshot.status.exit_node.as_ref()?;
    let line = format!("Exit node: {}", exit.status_line()?);
    Some(if exit.state == "active" {
        Check::ok("exit-node", format!("{line}."))
    } else {
        Check::warn(
            "exit-node",
            line,
            String::from(
                "Fix the reason given, or run latchet set exit-node off to use this machine's own connection.",
            ),
        )
    })
}

/// The TUN address conflict checks.
///
/// With TUN mode running the daemon's live findings are reported; without it the
/// doctor says what enabling TUN mode would run into, as a warning because
/// nothing is broken yet.
fn tun_checks(snapshot: &DoctorSnapshot) -> Vec<Check> {
    tun_checks_with(snapshot, &crate::sys::host_net::ipv6_disabled)
}

/// [tun_checks] with the live IPv6 state of the host given by `ipv6_now`,
/// which gets the TUN device's name when a bridge runs.
fn tun_checks_with(
    snapshot: &DoctorSnapshot,
    ipv6_now: &dyn Fn(Option<&str>) -> Option<bool>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    let (active, found) = match (&snapshot.status.tun, &snapshot.tun_check) {
        (Some(tun), _) => (true, &tun.checks),
        (None, Some(found)) => (false, found),
        (None, None) => return checks,
    };
    if !found.checked {
        checks.push(Check::ok(
            "tun-addr",
            String::from("Address conflicts for TUN mode were not checked on this platform."),
        ));
    } else if !found.conflicts.is_empty() {
        let text = found
            .conflicts
            .iter()
            .map(|conflict| conflict.text())
            .collect::<Vec<_>>()
            .join("; ");
        if active {
            checks.push(Check::fail_with(
                "tun-addr",
                ErrorCode::InvalidArgument,
                format!("The addresses TUN mode uses clash with this host: {text}."),
                String::from(crate::tun_check::conflict_hint(&found.conflicts)),
            ));
        } else {
            checks.push(Check::warn(
                "tun-addr",
                format!(
                    "TUN mode would fall back to the local proxy because every local address block is taken on this host: {text}."
                ),
                String::from(crate::tun_check::conflict_hint(&found.conflicts)),
            ));
        }
    } else {
        let mut message =
            String::from("No address on this host clashes with the ranges TUN mode takes over.");
        for hint in &found.hints {
            message.push_str(" Note: ");
            message.push_str(hint);
        }
        checks.push(Check::ok("tun-addr", message));
    }
    if !found.skipped_routes.is_empty() {
        let text = found
            .skipped_routes
            .iter()
            .map(|conflict| conflict.text())
            .collect::<Vec<_>>()
            .join("; ");
        let lead = if active {
            "These route targets were not installed"
        } else {
            "These route targets would be skipped"
        };
        checks.push(Check::warn(
            "tun-routes",
            format!("{lead} because they clash with this host: {text}."),
            String::from("The other routes work. Ask the network admin to pick route targets that do not overlap this host's own networks, or reach those targets through the local proxy."),
        ));
    }
    if active {
        use crate::tun_check::EgressState;
        let egress = &found.egress;
        match egress.state {
            EgressState::Ok => checks.push(Check::ok(
                "tun-egress",
                format!(
                    "Traffic to {} of {} local addresses enters the TUN device as it should.",
                    egress.checked, egress.total
                ),
            )),
            EgressState::Pending => checks.push(Check::ok(
                "tun-egress",
                String::from("The route check for traffic to the local addresses has not finished yet."),
            )),
            EgressState::NotChecked => checks.push(Check::ok(
                "tun-egress",
                String::from(
                    "Which interface traffic to the local addresses leaves through was not checked on this platform.",
                ),
            )),
            EgressState::Error => {
                let text = egress
                    .leaks
                    .iter()
                    .take(3)
                    .map(|leak| format!("{} leaves through {}", leak.address, leak.device))
                    .collect::<Vec<_>>()
                    .join(", ");
                checks.push(Check::fail_with(
                    "tun-egress",
                    ErrorCode::IoError,
                    format!("Traffic to the local addresses does not enter the TUN device and would leave this host without Latchet's encryption: {text}."),
                    String::from("Another VPN or a policy routing rule (ip rule) takes these addresses. Remove that rule or stop the other VPN, or use the library API or the local proxy instead of TUN mode."),
                ));
            }
        }
    }
    // IPv6 is read now, not from the daemon's last look: it can be switched
    // off or on while the daemon runs, and the daemon only has the IPv6
    // address it was started with.
    let running = snapshot.status.tun.as_ref();
    let ipv6_disabled = match running {
        Some(tun) => ipv6_now(Some(&tun.device)).or(found.ipv6_disabled),
        None => found.ipv6_disabled,
    };
    match ipv6_disabled {
        Some(true) => checks.push(Check::warn(
            "tun-ipv6",
            String::from(
                "IPv6 is disabled on this host, so the IPv6 addresses of other nodes cannot be routed through the TUN device.",
            ),
            String::from(
                "Enable IPv6 (net.ipv6.conf.all.disable_ipv6=0 and net.ipv6.conf.default.disable_ipv6=0) to reach nodes by their IPv6 address, then restart the daemon: it takes its IPv6 address only when it starts. Names work without it.",
            ),
        )),
        Some(false) if running.is_some_and(|tun| tun.ip6_prefix.is_none()) => {
            checks.push(Check::warn(
                "tun-ipv6",
                String::from(
                    "IPv6 is enabled on this host, but this run has no IPv6 address on the TUN device, so the IPv6 addresses of other nodes are not reachable.",
                ),
                String::from(
                    "Restart the daemon: it takes its IPv6 address only when it starts. Names and IPv4 work without it.",
                ),
            ))
        }
        Some(false) => checks.push(Check::ok(
            "tun-ipv6",
            String::from("IPv6 is enabled on this host for the IPv6 addresses of other nodes."),
        )),
        None => {}
    }
    checks
}

/// What the DNS side of TUN mode does and cannot do on this machine.
fn dns_checks(snapshot: &DoctorSnapshot) -> Vec<Check> {
    let Some(tun) = &snapshot.status.tun else {
        return Vec::new();
    };
    let mut checks = Vec::new();
    // Names the hosts file cannot carry: a wildcard, and every host name a
    // route covers, because the address of such a name is chosen per connection.
    let mut dns_only: Vec<String> = snapshot
        .names
        .iter()
        .filter(|name| name.starts_with("*."))
        .cloned()
        .collect();
    for route in &snapshot.routes {
        dns_only.extend(
            route
                .targets
                .iter()
                .filter(|target| {
                    target.parse::<std::net::Ipv4Addr>().is_err() && !target.contains('/')
                })
                .cloned(),
        );
    }
    match tun.dns.as_str() {
        // The connection was made but another program's entry keeps the
        // network's domain, so only the hosts file names the peers.
        "hosts" if tun.checks.dns_unused.is_some() => {
            let reason = tun.checks.dns_unused.as_deref().unwrap_or_default();
            checks.push(Check::warn(
                "tun-dns",
                format!("The DNS answerer is not connected to the system resolver: {reason}."),
                String::from("Remove the other program's entry for the network's domain, then restart the daemon; see the tun-names line for the file or rule."),
            ));
        }
        // Connected to systemd-resolved, but the C library does not ask it.
        "hosts" if tun.checks.libc_skips_resolver => {
            checks.push(Check::warn(
                "tun-dns",
                String::from("The DNS answerer is connected to systemd-resolved, but programs on this machine that use the C library (curl, ssh, browsers and most others) do not ask systemd-resolved, so for them only the hosts file names the peers. Programs that ask systemd-resolved (resolvectl, systemd services) get every name."),
                String::from("Link /etc/resolv.conf to the stub file (ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf), or add resolve to the hosts line of /etc/nsswitch.conf; then every program gets every name."),
            ));
        }
        "off" | "" => {
            if !dns_only.is_empty() {
                checks.push(Check::warn(
                    "tun-dns",
                    format!(
                        "These names cannot be resolved without the DNS answerer: {}.",
                        dns_only.join(", ")
                    ),
                    String::from("Start the daemon with --dns, or reach them through the library API or the local proxy."),
                ));
            }
        }
        "hosts" => {
            let mut message = String::from(
                "This machine has no per-domain resolver (systemd-resolved, NetworkManager in its dnsmasq mode, or an OpenWrt dnsmasq), so only the hosts file names the peers.",
            );
            if !dns_only.is_empty() {
                message.push_str(&format!(
                    " These names do not resolve: {}.",
                    dns_only.join(", ")
                ));
            }
            checks.push(Check::warn(
                "tun-dns",
                message,
                String::from("Use the library API or the local proxy for the names the hosts file does not carry, or start the daemon with --dns=resolv-conf to let the answerer take every query on this machine."),
            ));
        }
        connection => checks.push(Check::ok(
            "tun-dns",
            format!("The DNS answerer is connected to {connection}."),
        )),
    }
    if tun.dns_listen.is_none() && crate::sys::docker::present() {
        checks.push(Check::warn(
            "tun-dns-containers",
            String::from("Docker runs on this machine, and its containers cannot see the DNS answerer of this host."),
            String::from("Start the daemon with --dns --dns-listen <bridge address>:53 and set \"dns\" in Docker's daemon.json to that address alone (it passes public names on to this host's name servers), or use the library API or a proxy inside the container."),
        ));
    }
    checks
}

// --- running the checks -----------------------------------------------------

use std::path::Path;

use latchet_core::node::{Node, Target};

use crate::daemon::protocol::{self, Method};
use crate::daemon::publications::Publications;
use crate::daemon::view::doctor_snapshot;

/// Probes one access through the running daemon.
pub struct DaemonProber {
    state_dir: std::path::PathBuf,
}

impl DaemonProber {
    /// Builds a prober for the daemon of one state directory.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            state_dir: state_dir.to_path_buf(),
        }
    }
}

impl Prober for DaemonProber {
    fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture {
        let state_dir = self.state_dir.clone();
        let node = node.to_owned();
        let proto = proto.to_owned();
        Box::pin(async move {
            protocol::call_typed_once::<DialCheckView>(
                &state_dir,
                Method::DialCheck,
                serde_json::json!({ "node": node, "port": port, "proto": proto }),
            )
            .await
        })
    }
}

/// Runs every check against a node the caller started itself, returning both the
/// report and the snapshot used to build it.
pub async fn node_report_with_snapshot(
    node: &Node,
    mode: &str,
    state_dir: &Path,
    token: TokenState,
    targets: Vec<ConnectTarget>,
) -> (Report, DoctorSnapshot) {
    let publications = Publications::default();
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let snapshot = doctor_snapshot(node, state_dir, "", &publications, None, None, started);
    let prober = NodeProber::new(node.clone());
    let report = report(
        Inputs {
            mode: mode.to_owned(),
            snapshot: snapshot.clone(),
            token,
            targets,
        },
        &prober,
    )
    .await;
    (report, snapshot)
}

/// Probes one access directly through a node the doctor started itself.
pub struct NodeProber {
    node: Node,
}

impl NodeProber {
    /// Builds a prober for one node handle.
    pub fn new(node: Node) -> Self {
        Self { node }
    }
}

impl Prober for NodeProber {
    fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture {
        let handle = self.node.clone();
        let text = node.to_owned();
        let proto = proto.to_owned();
        Box::pin(async move {
            let target = Target::from(text.clone());

            let started = Instant::now();
            let udp = proto == "udp";
            let dial = async move {
                if udp {
                    let socket = handle.dial_udp_target(&target, port).await?;
                    socket.close();
                    Ok::<(), ErrorObject>(())
                } else {
                    let stream = handle.dial_tcp_target(&target, port).await?;
                    drop(stream);
                    Ok::<(), ErrorObject>(())
                }
            };
            let (result, code) = match tokio::time::timeout(Duration::from_secs(10), dial).await {
                Ok(Ok(())) => (String::from("ok"), None),
                Ok(Err(error))
                    if matches!(error.code, ErrorCode::NotFound | ErrorCode::InvalidName) =>
                {
                    return Err(error)
                }
                Ok(Err(error)) => {
                    let result = match error.code {
                        ErrorCode::PolicyDenied => "policy_denied",
                        ErrorCode::PortNotPublished => "port_not_published",
                        ErrorCode::ServiceUnavailable => "service_unavailable",
                        ErrorCode::PeerPaused => "peer_paused",
                        _ => "unreachable",
                    };
                    (result.to_owned(), Some(error.code.as_str().to_owned()))
                }
                Err(_) => (String::from("unreachable"), Some(String::from("timeout"))),
            };
            Ok(DialCheckView {
                node: text,
                port,
                proto,
                result,
                code,
                elapsed_ms: started.elapsed().as_millis() as u64,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::view::{
        ControlView, NetworkView, PeerView, RelayView, SelfView, ServiceView, StatusView,
    };
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::policy::Proto;
    use latchet_proto::relay::{Challenge, RelayMessage};
    use std::net::Ipv4Addr;

    fn registered() -> ControlView {
        ControlView {
            state: String::from("registered"),
            attempt: None,
            delay_ms: None,
            code: None,
            error: None,
        }
    }

    #[test]
    fn the_control_plane_notice_is_a_status_member_only_when_there_is_one() {
        let mut view = status(registered(), 0);
        let plain = serde_json::to_value(&view).expect("status json");
        assert!(plain.get("notice").is_none());
        view.notice = Some(String::from("Version 0.1 stops working on 2027-06-01."));
        let with = serde_json::to_value(&view).expect("status json");
        assert_eq!(with["notice"], "Version 0.1 stops working on 2027-06-01.");
    }

    fn status(control: ControlView, peers: usize) -> StatusView {
        StatusView {
            replicas: Default::default(),
            version: String::from("test"),
            commit: None,
            node: String::from("ab").repeat(32),
            name: Some(String::from("a")),
            ip6: None,
            network: Some(NetworkView {
                id: String::from("x").repeat(22),
                suffix: String::from("latchet.internal"),
            }),
            control_kx: None,
            notice: None,
            update_available: None,
            ready: control.is_registered(),
            control,
            map_version: 3,
            peers,
            shared_peers: 0,
            published: 0,
            all_tcp: false,
            state_dir: String::from("/tmp/state"),
            socket: String::from("/tmp/state/daemon.sock"),
            started_unix: 0,
            router: false,
            routes_waiting: Vec::new(),
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay: None,
            exit_node: None,
            inactive: Vec::new(),
        }
    }

    fn self_node() -> SelfView {
        SelfView {
            key: String::from("ab").repeat(32),
            name: String::from("a"),
            ip6: String::from("fd88:833a:6602::5"),
            tags: Vec::new(),
            expires_at: None,
        }
    }

    fn peer(name: &str, path: Option<&str>, services: &[(Proto, u16)]) -> PeerView {
        PeerView {
            key: String::from("cd").repeat(32),
            name: name.to_owned(),
            ip6: String::from("fd88:833a:6602::6"),
            tun_addr: None,
            tags: Vec::new(),
            shared: false,
            online: true,
            paused: false,
            path: path.map(str::to_owned),
            rtt_ms: path.map(|_| 7),
            fallback_reason: None,
            kx: None,
            allow_in: vec![String::from("*")],
            allow_out: vec![String::from("*")],
            services: services
                .iter()
                .map(|(proto, port)| ServiceView::new(*proto, *port))
                .collect(),
        }
    }

    fn relay_view(address: &str) -> RelayView {
        RelayView {
            id: String::from("r1"),
            key: String::from("ef").repeat(32),
            udp: vec![address.to_owned()],
            tcp: Vec::new(),
        }
    }

    fn snapshot(
        control: ControlView,
        peers: Vec<PeerView>,
        relays: Vec<RelayView>,
    ) -> DoctorSnapshot {
        DoctorSnapshot {
            status: status(control, peers.len()),
            self_node: Some(self_node()),
            relays,
            peers,
            expose: Vec::new(),
            forward: Vec::new(),
            proxy: None,
            routes: Vec::new(),
            router: false,
            routes_in: Vec::new(),
            icmp_support: None,
            tun_check: None,
            names: Vec::new(),
            bypass_mark: None,
            bypass_interface: None,
            outbound_proxy: None,
            outbound_proxy_has_auth: false,
            outbound_no_proxy: None,
            control_endpoint: None,
            server_key: None,
        }
    }

    struct FixedProber {
        result: &'static str,
        code: Option<&'static str>,
    }

    impl Prober for FixedProber {
        fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture {
            let result = self.result.to_owned();
            let code = self.code.map(str::to_owned);
            let node = node.to_owned();
            let proto = proto.to_owned();
            Box::pin(async move {
                Ok(DialCheckView {
                    node,
                    port,
                    proto,
                    result,
                    code,
                    elapsed_ms: 1,
                })
            })
        }
    }

    fn accepted() -> FixedProber {
        FixedProber {
            result: "ok",
            code: None,
        }
    }

    fn find<'a>(report: &'a Report, name: &str) -> &'a Check {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("no {name} check in {report:?}"))
    }

    /// Starts a UDP socket that answers HELLO with a CHALLENGE.
    async fn fake_relay() -> String {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind the fake relay");
        let address = socket.local_addr().expect("the fake relay address");
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(RelayMessage::Hello(hello)) = RelayMessage::decode(&buffer[..length]) else {
                    continue;
                };
                let challenge = RelayMessage::Challenge(Challenge {
                    nonce: hello.nonce,
                    cookie: [7u8; 16],
                    observed_addr: EndpointAddr::new(Ipv4Addr::LOCALHOST, from.port()),
                })
                .encode()
                .expect("encode the challenge");
                let _ = socket.send_to(&challenge, from).await;
            }
        });
        format!("127.0.0.1:{}", address.port())
    }

    #[tokio::test]
    async fn a_healthy_node_passes_every_check() {
        let relay = fake_relay().await;
        let snapshot = snapshot(
            registered(),
            vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
            vec![relay_view(&relay)],
        );
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok, "{result:?}");
        for check in &result.checks {
            assert_ne!(check.verdict, Verdict::Fail, "{check:?}");
        }
        assert_eq!(find(&result, "control").verdict, Verdict::Ok);
        assert_eq!(find(&result, "relay").verdict, Verdict::Ok);
        assert_eq!(find(&result, "policy").verdict, Verdict::Ok);
        assert_eq!(find(&result, "services").verdict, Verdict::Ok);
        assert!(
            find(&result, "policy").message.starts_with("1 peer is "),
            "{}",
            find(&result, "policy").message
        );
        assert!(
            find(&result, "services")
                .message
                .starts_with("This node publishes "),
            "{}",
            find(&result, "services").message
        );
    }

    /// The daemon keeps its last map while the control server is away, an
    /// offline peer says nothing about this node, a path over a relay that does
    /// not answer is not fine, and a route with its router off carries nothing.
    #[tokio::test]
    async fn the_checks_read_the_cached_map_and_stay_honest_about_it() {
        let control = ControlView {
            state: String::from("reconnecting"),
            attempt: Some(1),
            delay_ms: Some(1000),
            code: Some(String::from("control_unavailable")),
            error: None,
        };
        let mut offline = peer("gone", Some("direct"), &[(Proto::Tcp, 7000)]);
        offline.online = false;
        let relayed = peer("far", Some("relay:r1"), &[]);
        let mut snap = snapshot(
            control,
            vec![offline, relayed],
            vec![relay_view("127.0.0.1:1")],
        );
        snap.relays[0].tcp = Vec::new();
        snap.routes = vec![crate::daemon::view::RouteView {
            name: String::from("crm"),
            via: String::from("connector"),
            targets: vec![String::from("10.20.0.0/24")],
            ports: vec![String::from("tcp:80")],
            router_enabled: false,
            routers: Vec::new(),
        }];
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &FixedProber {
                result: "service_unavailable",
                code: None,
            },
        )
        .await;
        assert_eq!(find(&result, "relay").verdict, Verdict::Fail);
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Warn, "{path:?}");
        assert!(path.message.contains("1 of 1 online"), "{path:?}");
        assert!(!path.message.contains("gone"), "{path:?}");
        // The only published port belongs to the offline peer.
        assert_eq!(find(&result, "services").verdict, Verdict::Ok);
        let routes = find(&result, "routes");
        assert_eq!(routes.verdict, Verdict::Warn, "{routes:?}");
        assert!(routes.message.contains("crm (via connector)"), "{routes:?}");
    }

    #[tokio::test]
    async fn skipped_checks_point_to_the_control_check_in_the_right_direction() {
        let control = ControlView {
            state: String::from("reconnecting"),
            attempt: Some(1),
            delay_ms: Some(1000),
            code: Some(String::from("control_unavailable")),
            error: None,
        };
        let mut no_map = snapshot(control, Vec::new(), Vec::new());
        no_map.self_node = None;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: no_map,
                token: TokenState::Unverified,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(
            find(&result, "token").hint.contains("below first"),
            "{:?}",
            find(&result, "token")
        );
        for name in ["relay", "path", "policy", "services", "routes", "router"] {
            let check = find(&result, name);
            assert!(
                check.hint.contains("above first"),
                "{name} hint should point above: {:?}",
                check
            );
        }
    }

    #[tokio::test]
    async fn an_expired_token_is_classified_as_a_token_failure() {
        let mut control = ControlView {
            state: String::from("failed"),
            attempt: None,
            delay_ms: None,
            code: Some(String::from("join_secret_expired")),
            error: None,
        };
        control.error = Some(latchet_proto::errors::ErrorObject::new(
            ErrorCode::JoinSecretExpired,
            "The join key has expired.",
        ));
        let result = report(
            Inputs {
                mode: String::from("standalone"),
                snapshot: snapshot(control, Vec::new(), Vec::new()),
                token: TokenState::Rejected {
                    code: String::from("join_secret_expired"),
                    message: String::from("The join key has expired."),
                },
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(!result.ok);
        let token = find(&result, "token");
        assert_eq!(token.verdict, Verdict::Fail);
        assert_eq!(token.code.as_deref(), Some("join_secret_expired"));
    }

    #[tokio::test]
    async fn an_unreachable_control_plane_is_classified() {
        let control = ControlView {
            state: String::from("reconnecting"),
            attempt: Some(3),
            delay_ms: Some(2000),
            code: Some(String::from("control_unavailable")),
            error: None,
        };
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(control, Vec::new(), Vec::new()),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(!result.ok);
        let check = find(&result, "control");
        assert_eq!(check.verdict, Verdict::Fail);
        assert_eq!(check.code.as_deref(), Some("control_unavailable"));
        assert!(check.hint.contains("control plane") || !check.hint.is_empty());
    }

    #[tokio::test]
    async fn a_missing_relay_is_classified() {
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[])],
                    Vec::new(),
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let check = find(&result, "relay");
        assert_eq!(check.verdict, Verdict::Fail);
        assert_eq!(check.code.as_deref(), Some("relay_unavailable"));
    }

    #[tokio::test]
    async fn a_dead_relay_is_classified() {
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[])],
                    vec![relay_view("127.0.0.1:1")],
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let check = find(&result, "relay");
        assert_eq!(check.verdict, Verdict::Fail);
        assert_eq!(check.code.as_deref(), Some("relay_unavailable"));
    }

    #[tokio::test]
    async fn a_policy_that_relates_no_peer_warns_without_failing_first_node() {
        let relay = fake_relay().await;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), Vec::new(), vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok);
        let check = find(&result, "policy");
        assert_eq!(check.verdict, Verdict::Warn);
        assert_eq!(check.code, None);
    }

    #[tokio::test]
    async fn a_policy_denied_access_is_classified() {
        let relay = fake_relay().await;
        let denied = FixedProber {
            result: "policy_denied",
            code: Some("policy_denied"),
        };
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: vec![ConnectTarget::auto("b", 8000)],
            },
            &denied,
        )
        .await;
        assert!(!result.ok);
        // A published port the policy keeps this node away from is expected.
        let services = find(&result, "services");
        assert_eq!(services.verdict, Verdict::Ok, "{services:?}");
        assert!(
            services.message.contains("1 not allowed by the policy"),
            "{}",
            services.message
        );
        // Asking for that port by name is a request that should succeed.
        let connect = find(&result, "connect:b:8000");
        assert_eq!(connect.verdict, Verdict::Fail);
        assert_eq!(connect.code.as_deref(), Some("policy_denied"));
    }

    struct RefusingProber;

    impl Prober for RefusingProber {
        fn dial(&self, _node: &str, _port: u16, _proto: &str) -> ProberFuture {
            Box::pin(async {
                Err(ErrorObject::new(
                    ErrorCode::PolicyDenied,
                    "The policy does not allow this connection.",
                ))
            })
        }
    }

    #[tokio::test]
    async fn a_dial_the_policy_refuses_does_not_fail_the_services_check() {
        let relay = fake_relay().await;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &RefusingProber,
        )
        .await;
        let services = find(&result, "services");
        assert_eq!(services.verdict, Verdict::Ok, "{services:?}");
        assert!(services.message.contains("not allowed by the policy"));
        assert!(result.ok, "{result:?}");
    }

    #[tokio::test]
    async fn an_unpublished_port_is_classified() {
        let relay = fake_relay().await;
        let unpublished = FixedProber {
            result: "port_not_published",
            code: Some("port_not_published"),
        };
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: vec![ConnectTarget::auto("b", 8000)],
            },
            &unpublished,
        )
        .await;
        assert!(!result.ok);
        let connect = find(&result, "connect:b:8000");
        assert_eq!(connect.verdict, Verdict::Fail);
        assert_eq!(connect.code.as_deref(), Some("port_not_published"));
        let services = find(&result, "services");
        assert_eq!(services.code.as_deref(), Some("port_not_published"));
    }

    #[tokio::test]
    async fn an_unreachable_local_service_is_classified_with_its_own_code() {
        let relay = fake_relay().await;
        let down = FixedProber {
            result: "service_unavailable",
            code: Some("service_unavailable"),
        };
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: vec![ConnectTarget::auto("b", 8000)],
            },
            &down,
        )
        .await;
        assert!(!result.ok);
        let connect = find(&result, "connect:b:8000");
        assert_eq!(connect.verdict, Verdict::Fail);
        assert_eq!(connect.code.as_deref(), Some("service_unavailable"));
        assert!(!connect.hint.is_empty());
    }

    fn conflict(range: &str, with: &str) -> crate::tun_check::Conflict {
        crate::tun_check::Conflict {
            range: range.to_owned(),
            with: with.to_owned(),
        }
    }

    fn tun_view(checks: crate::tun_check::TunChecks) -> crate::daemon::view::TunView {
        crate::daemon::view::TunView {
            device: String::from("latchet0"),
            local_block: String::from("100.127.0.0/16"),
            dns_address: String::from("100.127.255.53"),
            ip6_prefix: None,
            hosts_file: String::from("/etc/hosts"),
            mode: String::from("system-stack"),
            dns: String::from("off"),
            dns_listen: None,
            checks,
            moves: Vec::new(),
        }
    }

    #[test]
    fn a_stolen_overlay_route_is_a_failure_with_a_fix() {
        use crate::tun_check::{Egress, EgressLeak, EgressState, TunChecks};
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.status.tun = Some(tun_view(TunChecks {
            checked: true,
            egress: Egress {
                state: EgressState::Error,
                checked: 2,
                total: 2,
                leaks: vec![EgressLeak {
                    address: String::from("100.64.0.6"),
                    device: String::from("wg0"),
                }],
            },
            ..TunChecks::default()
        }));
        let checks = tun_checks(&snap);
        let egress = checks
            .iter()
            .find(|c| c.name == "tun-egress")
            .expect("egress");
        assert_eq!(egress.verdict, Verdict::Fail);
        assert!(egress.message.contains("100.64.0.6 leaves through wg0"));
        assert!(!egress.hint.is_empty());
    }

    #[test]
    fn name_notes_are_errors_or_warnings_by_level() {
        use crate::tun_check::TunChecks;
        use crate::tun_names::{Note, NoteLevel};
        let note = |level, place: &str, todo: &str| Note {
            place: place.to_owned(),
            did: String::from("did"),
            todo: todo.to_owned(),
            level,
        };
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.status.tun = Some(tun_view(TunChecks {
            notes: vec![
                note(NoteLevel::Hint, "hosts, line 2", "Use the full name."),
                note(NoteLevel::Error, "hosts, line 3", "Delete that line."),
                note(NoteLevel::Hint, "hosts, line 4", ""),
            ],
            ..TunChecks::default()
        }));
        let checks = access_checks(&snap);
        let names: Vec<_> = checks.iter().filter(|c| c.name == "tun-names").collect();
        assert_eq!(names.len(), 3);
        assert_eq!(names[0].verdict, Verdict::Warn);
        assert!(names[0].message.contains("line 2"));
        assert_eq!(names[1].verdict, Verdict::Fail);
        assert!(names[1].message.contains("line 3"));
        assert_eq!(names[1].hint, "Delete that line.");
        assert_eq!(names[2].verdict, Verdict::Ok);
    }

    #[test]
    fn the_fallback_check_gives_the_hint_status_shows() {
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.status.access = crate::daemon::view::AccessView {
            mode: String::from("local-proxy"),
            wanted: String::from("tun"),
            reason_code: Some(String::from("no_permission")),
            reason: Some(String::from("this process may not create a TUN device")),
            local_proxy: Some(String::from("127.0.0.1:7378")),
            hint: Some(String::from("Start the daemon as root.")),
            ..Default::default()
        };
        let checks = access_checks(&snap);
        let access = checks
            .iter()
            .find(|c| c.name == "tun-access")
            .expect("tun-access");
        assert_eq!(access.hint, "Start the daemon as root.");
        snap.status.access.hint = None;
        let checks = access_checks(&snap);
        let access = checks
            .iter()
            .find(|c| c.name == "tun-access")
            .expect("tun-access");
        assert_eq!(access.hint, crate::sys::tun::FALLBACK_DEVICE_HINT);
    }

    #[test]
    fn doctor_reports_whether_host_ipv6_is_disabled() {
        use crate::tun_check::TunChecks;
        let ipv6 = |snap: &DoctorSnapshot, now: Option<bool>| {
            tun_checks_with(snap, &move |_| now)
                .into_iter()
                .find(|c| c.name == "tun-ipv6")
        };
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        let checked = |ipv6_disabled| TunChecks {
            checked: true,
            ipv6_disabled,
            ..TunChecks::default()
        };
        snap.status.tun = Some(tun_view(checked(Some(true))));
        let found = ipv6(&snap, Some(true)).expect("tun-ipv6 check");
        assert_eq!(found.verdict, Verdict::Warn);
        assert!(found.message.contains("IPv6 is disabled"));
        assert!(found.hint.contains("restart"), "{}", found.hint);

        let mut view = tun_view(checked(Some(false)));
        view.ip6_prefix = Some(String::from("fd00::/48"));
        snap.status.tun = Some(view);
        let found = ipv6(&snap, Some(false)).expect("tun-ipv6 check");
        assert_eq!(found.verdict, Verdict::Ok);
        assert!(found.message.contains("enabled"));
    }

    #[test]
    fn doctor_warns_on_exit_node_ipv6_leak() {
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.status.exit_node = Some(crate::daemon::view::ExitNodeView {
            enabled: true,
            mode: Some(String::from("auto")),
            state: String::from("partial"),
            router: Some(String::from("gw")),
            pinned_key: None,
            reason: Some(String::from(
                "public IPv6 traffic still leaves through eth0 outside the exit node",
            )),
        });
        let warn = exit_node_check(&snap).expect("exit-node check");
        assert_eq!(warn.verdict, Verdict::Warn);
        assert!(warn.message.contains("eth0"), "{}", warn.message);
    }

    /// IPv6 switched off while the daemon runs, and on again after it started
    /// without, are both seen at once: the daemon's own last look is stale.
    #[test]
    fn the_ipv6_check_follows_the_host_now() {
        use crate::tun_check::TunChecks;
        let ipv6 = |snap: &DoctorSnapshot, now: Option<bool>| {
            tun_checks_with(snap, &move |_| now)
                .into_iter()
                .find(|c| c.name == "tun-ipv6")
                .expect("tun-ipv6 check")
        };
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        // Started with IPv6 (the daemon last saw it on), then it was switched off.
        let mut view = tun_view(TunChecks {
            checked: true,
            ipv6_disabled: Some(false),
            ..TunChecks::default()
        });
        view.ip6_prefix = Some(String::from("fd00::/48"));
        snap.status.tun = Some(view);
        let off = ipv6(&snap, Some(true));
        assert_eq!(off.verdict, Verdict::Warn);
        assert!(off.hint.contains("restart"), "{}", off.hint);
        // Started without IPv6, then it was switched on: no address yet.
        snap.status.tun = Some(tun_view(TunChecks {
            checked: true,
            ipv6_disabled: Some(true),
            ..TunChecks::default()
        }));
        let on = ipv6(&snap, Some(false));
        assert_eq!(on.verdict, Verdict::Warn);
        assert!(on.message.contains("no IPv6 address"), "{}", on.message);
        assert!(on.hint.contains("Restart"), "{}", on.hint);
    }

    #[test]
    fn the_dns_check_names_what_a_machine_without_a_resolver_cannot_resolve() {
        use crate::tun_check::TunChecks;
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.names = vec![
            String::from("*.dev.example.com"),
            String::from("api.example.com"),
        ];
        snap.routes = vec![crate::daemon::view::RouteView {
            name: String::from("crm"),
            via: String::from("connector"),
            targets: vec![
                String::from("10.20.0.0/24"),
                String::from("*.corp.internal"),
            ],
            ports: vec![String::from("tcp:8080")],
            router_enabled: true,
            routers: Vec::new(),
        }];
        let mut view = tun_view(TunChecks::default());
        view.dns = String::from("hosts");
        snap.status.tun = Some(view.clone());
        let checks = dns_checks(&snap);
        let dns = checks
            .iter()
            .find(|c| c.name == "tun-dns")
            .expect("dns check");
        assert_eq!(dns.verdict, Verdict::Warn);
        assert!(dns.message.contains("*.dev.example.com"));
        assert!(dns.message.contains("*.corp.internal"));
        assert!(
            !dns.message.contains("api.example.com"),
            "an exact name is in the hosts file"
        );
        assert!(!dns.message.contains("10.20.0.0/24"));
        assert!(dns.hint.contains("--dns=resolv-conf"));
        // With the answerer off the same names are reported with the way out.
        view.dns = String::from("off");
        snap.status.tun = Some(view.clone());
        let off = dns_checks(&snap);
        assert!(off
            .iter()
            .any(|c| c.name == "tun-dns" && c.hint.contains("--dns")));
        // A connected answerer is a pass and names the connection.
        view.dns = String::from("systemd-resolved");
        snap.status.tun = Some(view);
        let connected = dns_checks(&snap);
        let dns = connected
            .iter()
            .find(|c| c.name == "tun-dns")
            .expect("dns check");
        assert_eq!(dns.verdict, Verdict::Ok);
        assert!(dns.message.contains("systemd-resolved"));
    }

    /// A connection that left the network's domain to another program's rule
    /// is not reported as connected.
    #[test]
    fn an_answerer_left_out_by_another_rule_is_not_called_connected() {
        use crate::tun_check::TunChecks;
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        let mut view = tun_view(TunChecks {
            dns_unused: Some(String::from(
                "NRPT rule .latchet.internal (local) keeps the network's domain; the hosts file names the peers",
            )),
            ..TunChecks::default()
        });
        view.dns = String::from("hosts");
        snap.status.tun = Some(view);
        let checks = dns_checks(&snap);
        let dns = checks
            .iter()
            .find(|c| c.name == "tun-dns")
            .expect("dns check");
        assert_eq!(dns.verdict, Verdict::Warn);
        assert!(
            dns.message.contains("not connected to the system resolver"),
            "{}",
            dns.message
        );
        assert!(dns.message.contains("NRPT rule"), "{}", dns.message);
        assert!(dns.message.contains("hosts file"), "{}", dns.message);
    }

    /// Connected to systemd-resolved while the C library reads the uplink
    /// servers: doctor says which programs get the names and how to fix it.
    #[test]
    fn an_answerer_the_c_library_does_not_reach_is_explained() {
        use crate::tun_check::TunChecks;
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        let mut view = tun_view(TunChecks {
            libc_skips_resolver: true,
            ..TunChecks::default()
        });
        view.dns = String::from("hosts");
        snap.status.tun = Some(view);
        let checks = dns_checks(&snap);
        let dns = checks
            .iter()
            .find(|c| c.name == "tun-dns")
            .expect("dns check");
        assert_eq!(dns.verdict, Verdict::Warn);
        assert!(dns.message.contains("resolvectl"), "{}", dns.message);
        assert!(dns.message.contains("hosts file"), "{}", dns.message);
        assert!(dns.hint.contains("stub-resolv.conf"), "{}", dns.hint);
        assert!(
            !dns.message.contains("no per-domain resolver"),
            "{}",
            dns.message
        );
    }

    #[test]
    fn skipped_routes_warn_and_live_conflicts_fail() {
        use crate::tun_check::TunChecks;
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.status.tun = Some(tun_view(TunChecks {
            checked: true,
            conflicts: vec![conflict("overlay address 100.64.0.5", "interface eth1")],
            skipped_routes: vec![conflict("route target 10.99.1.0/24", "interface eth0")],
            ..TunChecks::default()
        }));
        let checks = tun_checks(&snap);
        let addr = checks.iter().find(|c| c.name == "tun-addr").expect("addr");
        assert_eq!(addr.verdict, Verdict::Fail);
        let routes = checks
            .iter()
            .find(|c| c.name == "tun-routes")
            .expect("routes");
        assert_eq!(routes.verdict, Verdict::Warn);
        assert!(routes.message.contains("10.99.1.0/24"));
    }

    #[test]
    fn without_tun_a_conflict_is_only_a_warning_and_a_clean_host_is_ok() {
        use crate::tun_check::TunChecks;
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.tun_check = Some(TunChecks {
            checked: true,
            conflicts: vec![conflict("overlay address 100.64.0.5", "interface eth1")],
            ..TunChecks::default()
        });
        let warn = tun_checks(&snap);
        assert_eq!(warn[0].verdict, Verdict::Warn);
        assert!(warn[0]
            .message
            .contains("would fall back to the local proxy"));

        snap.tun_check = Some(TunChecks {
            checked: true,
            hints: vec![String::from("some cloud providers use 100.100.0.0/16")],
            ..TunChecks::default()
        });
        let clean = tun_checks(&snap);
        assert_eq!(clean[0].verdict, Verdict::Ok);
        assert!(clean[0].message.contains("100.100.0.0/16"));

        snap.tun_check = Some(TunChecks::default());
        assert!(tun_checks(&snap)[0].message.contains("not checked"));
        snap.tun_check = None;
        assert!(tun_checks(&snap).is_empty());
    }

    #[test]
    fn router_icmp_check_reports_ping_group_range_when_unsupported() {
        let mut snap = snapshot(registered(), Vec::new(), Vec::new());
        snap.router = true;
        snap.routes_in = vec![String::from("exit")];
        snap.icmp_support = Some(crate::daemon::view::IcmpSupportView {
            supported: false,
            reason: Some(String::from(
                "unprivileged ICMP echo is disabled (net.ipv4.ping_group_range is 1 0)",
            )),
            fix_hint: Some(String::from(
                "Run: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"",
            )),
        });
        let checks = route_checks(&snap, true);
        let icmp = checks
            .iter()
            .find(|c| c.name == "router-icmp")
            .expect("router-icmp check");
        assert_eq!(icmp.verdict, Verdict::Warn);
        assert!(icmp.message.contains("ping_group_range"));
        assert!(icmp.hint.contains("net.ipv4.ping_group_range"));

        snap.icmp_support = Some(crate::daemon::view::IcmpSupportView {
            supported: true,
            reason: None,
            fix_hint: None,
        });
        let checks = route_checks(&snap, true);
        let icmp = checks
            .iter()
            .find(|c| c.name == "router-icmp")
            .expect("router-icmp check");
        assert_eq!(icmp.verdict, Verdict::Ok);
    }

    #[test]
    fn diagnostic_report_strips_secrets_join_keys_tokens_pems_and_home_paths() {
        let hex_fixture: String = (0u8..32).map(|b| format!("{b:02x}")).collect();
        let secret_hex = hex_fixture.as_str();
        let full_join = "latchet1.eyJ2IjoxLCJzZWNyZXQiOiJzdXBlcnNlY3JldGtleSJ9";
        let short_join = "latchet1_AbCdEf0123456789.join.example.com";
        let api_token_buf = ["lct", "_live_", "0123456789abcdef", "SECRET"].concat();
        let api_token = api_token_buf.as_str();
        let pem = concat!(
            "-----BEGIN ",
            "PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINotARealKey\n-----END ",
            "PRIVATE KEY-----"
        );
        let mac_home_prefix = format!("/{}/alice/", "Users");

        let mut snap = snapshot(
            registered(),
            vec![PeerView {
                key: secret_hex.to_owned(),
                name: String::from("alice-laptop"),
                ip6: String::from("fd88:833a:6602::2"),
                tun_addr: None,
                tags: vec![String::from("dev")],
                shared: false,
                online: true,
                paused: false,
                path: Some(String::from("relay:r1")),
                rtt_ms: Some(18),
                fallback_reason: None,
                kx: None,
                allow_in: Vec::new(),
                allow_out: Vec::new(),
                services: Vec::new(),
            }],
            Vec::new(),
        );
        snap.status.node = secret_hex.to_owned();
        snap.status.state_dir = format!("{mac_home_prefix}private/.latchet");
        snap.status.socket = String::from("/home/bob/.latchet/daemon.sock");

        let report = Report {
            ok: false,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: Vec::new(),
            checks: vec![
                Check {
                    name: String::from("token"),
                    verdict: Verdict::Fail,
                    code: Some(String::from("join_secret_invalid")),
                    message: format!(
                        "Bad key {full_join} and {short_join} with LATCHET_JOIN={short_join} and {api_token}"
                    ),
                    hint: format!(
                        "Check {mac_home_prefix}.latchet/node.key, /home/bob/.latchet/state.json, C:\\Users\\carol\\AppData\\Local\\Latchet, Bearer my-secret-jwt, http://alice:s3cr3t@127.0.0.1:8080, key {secret_hex}, and {pem}."
                    ),
                    fallback_reasons: Vec::new(),
                },
                Check::ok("path", String::from("1 of 1 peer uses a relay.")),
            ],
        };
        let events = vec![
            EventView {
                seq: 1,
                ts: 1_760_000_000,
                kind: String::from("connection"),
                node: Some(secret_hex.to_owned()),
                name: Some(String::from("alice-laptop")),
                proto: String::from("tcp"),
                port: Some(5432),
                result: String::from("allowed"),
                direction: None,
                ingress: None,
                source: None,
                message: None,
                network: None,
            },
            EventView {
                seq: 2,
                ts: 1_760_000_001,
                kind: String::from("connection"),
                node: Some(secret_hex.to_owned()),
                name: Some(String::from("alice-laptop")),
                proto: String::from("tcp"),
                port: Some(5432),
                result: String::from("denied"),
                direction: None,
                ingress: None,
                source: Some(String::from("198.51.100.77:54321")),
                message: None,
                network: None,
            },
        ];

        let diag = DiagnosticReport::from_doctor(&report, &snap, &events);
        let rendered = diag.render_json().expect("render diagnostic report");
        assert!(rendered.len() <= MAX_DIAGNOSTIC_REPORT_BYTES);

        for forbidden in [
            secret_hex,
            full_join,
            short_join,
            api_token,
            "MC4CAQAwBQYDK2VwBCIEINotARealKey",
            concat!("BEGIN ", "PRIVATE KEY"),
            "my-secret-jwt",
            "s3cr3t",
            mac_home_prefix.as_str(),
            "/home/bob/",
            "C:\\Users\\carol\\",
            "alice-laptop",
            "198.51.100.77",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "diagnostic report leaked forbidden text {forbidden:?}:\n{rendered}"
            );
        }

        let parsed: DiagnosticReport =
            serde_json::from_str(&rendered).expect("valid diagnostic report JSON");
        assert_eq!(parsed.format, DIAGNOSTIC_REPORT_FORMAT);
        assert_eq!(parsed.platform.os, std::env::consts::OS);
        assert_eq!(parsed.platform.arch, std::env::consts::ARCH);
        assert_eq!(parsed.paths.len(), 1);
        assert_eq!(parsed.paths[0].ip6, "fd88:833a:6602::2");
        assert_eq!(parsed.paths[0].path.as_deref(), Some("relay:r1"));
        assert!(parsed
            .recent_errors
            .iter()
            .any(|entry| entry.source == "check:token" && entry.code == "join_secret_invalid"));
        assert!(parsed
            .recent_errors
            .iter()
            .any(|entry| entry.source == "event:connection"
                && entry.code == "denied"
                && entry.port == Some(5432)));
        assert!(!parsed
            .recent_errors
            .iter()
            .any(|entry| entry.code == "allowed"));
    }

    #[test]
    fn diagnostic_report_stays_within_256_kib_limit() {
        let mut peers = Vec::new();
        for i in 0..500u32 {
            peers.push(PeerView {
                key: format!("{i:064x}"),
                name: format!("peer-{i}"),
                ip6: format!("fd88:833a:6602::{:x}", i + 1),
                tun_addr: None,
                tags: Vec::new(),
                shared: false,
                online: true,
                paused: false,
                path: Some(String::from("direct")),
                rtt_ms: Some(4),
                fallback_reason: None,
                kx: None,
                allow_in: Vec::new(),
                allow_out: Vec::new(),
                services: Vec::new(),
            });
        }
        let snap = snapshot(registered(), peers, Vec::new());
        let huge = "x".repeat(400_000);
        let report = Report {
            ok: false,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: Vec::new(),
            checks: vec![Check::fail("control", ErrorCode::ControlUnavailable, huge)],
        };
        let diag = DiagnosticReport::from_doctor(&report, &snap, &[]);
        let rendered = diag.render_json().expect("bounded JSON");
        assert!(
            rendered.len() <= MAX_DIAGNOSTIC_REPORT_BYTES,
            "rendered report was {} bytes",
            rendered.len()
        );
        let parsed: DiagnosticReport =
            serde_json::from_str(&rendered).expect("truncated report must remain valid JSON");
        assert!(parsed.truncated);
    }

    #[tokio::test]
    async fn connect_check_does_not_double_trailing_period() {
        struct NotFoundProber;
        impl Prober for NotFoundProber {
            fn dial(&self, _node: &str, _port: u16, _proto: &str) -> ProberFuture {
                Box::pin(async {
                    Err(ErrorObject::new(
                        ErrorCode::NotFound,
                        "No peer matching \"srv\" is visible in the current network map.",
                    ))
                })
            }
        }
        let snap = snapshot(registered(), Vec::new(), Vec::new());
        let target = ConnectTarget::auto("srv", 18080);
        let check = connect_check(&snap, "daemon", &target, &NotFoundProber).await;
        assert_eq!(check.verdict, Verdict::Fail);
        assert_eq!(check.code.as_deref(), Some("not_found"));
        assert!(check.message.ends_with('.'));
        assert!(
            !check.message.ends_with(".."),
            "unexpected double period: {}",
            check.message
        );

        let unregistered = snapshot(
            ControlView {
                state: String::from("connecting"),
                attempt: None,
                delay_ms: None,
                error: None,
                code: None,
            },
            Vec::new(),
            Vec::new(),
        );
        let short_circuit = connect_check(&unregistered, "daemon", &target, &NotFoundProber).await;
        assert_eq!(short_circuit.verdict, Verdict::Fail);
        assert_eq!(short_circuit.code.as_deref(), Some("control_unavailable"));
    }

    #[tokio::test]
    async fn first_node_with_no_peers_warns_instead_of_failing_policy() {
        let relay = fake_relay().await;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), Vec::new(), vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok, "first node alone must be ok: {result:?}");
        let check = find(&result, "policy");
        assert_eq!(check.verdict, Verdict::Warn);
        assert_eq!(check.code, None);
    }

    #[tokio::test]
    async fn services_check_reports_service_unavailable_and_peer_paused() {
        let relay = fake_relay().await;
        let down = FixedProber {
            result: "service_unavailable",
            code: Some("service_unavailable"),
        };
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &down,
        )
        .await;
        assert!(!result.ok);
        let services = find(&result, "services");
        assert_eq!(services.verdict, Verdict::Fail);
        assert_eq!(services.code.as_deref(), Some("service_unavailable"));
        assert!(
            services.hint.contains("local service"),
            "hint should point to local service: {}",
            services.hint
        );

        let paused = FixedProber {
            result: "peer_paused",
            code: Some("peer_paused"),
        };
        let paused_result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[(Proto::Tcp, 8000)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &paused,
        )
        .await;
        let services = find(&paused_result, "services");
        assert_eq!(services.verdict, Verdict::Fail);
        assert_eq!(services.code.as_deref(), Some("peer_paused"));
    }

    #[tokio::test]
    async fn connect_check_dials_udp_when_peer_publishes_only_udp() {
        struct ProtoAwareProber;
        impl Prober for ProtoAwareProber {
            fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture {
                let node = node.to_owned();
                let proto = proto.to_owned();
                Box::pin(async move {
                    let (result, code) = if proto == "udp" && port == 9090 {
                        ("ok", None)
                    } else {
                        ("port_not_published", Some("port_not_published"))
                    };
                    Ok(DialCheckView {
                        node,
                        port,
                        proto,
                        result: result.to_owned(),
                        code: code.map(str::to_owned),
                        elapsed_ms: 2,
                    })
                })
            }
        }
        let relay = fake_relay().await;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("svc1", Some("direct"), &[(Proto::Udp, 9090)])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: vec![ConnectTarget::auto("svc1", 9090)],
            },
            &ProtoAwareProber,
        )
        .await;
        assert!(result.ok, "{result:?}");
        let check = find(&result, "connect:svc1:9090");
        assert_eq!(check.verdict, Verdict::Ok, "{check:?}");
    }

    #[tokio::test]
    async fn connect_check_explains_self_node_instead_of_not_found() {
        let relay = fake_relay().await;
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![peer("b", Some("direct"), &[])],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: vec![ConnectTarget::auto("a", 8000)],
            },
            &accepted(),
        )
        .await;
        assert!(!result.ok);
        let check = find(&result, "connect:a:8000");
        assert_eq!(check.verdict, Verdict::Fail);
        assert_eq!(check.code.as_deref(), Some("invalid_argument"));
        assert!(
            check.message.contains("this node itself"),
            "unexpected message: {}",
            check.message
        );
        assert!(
            check.hint.contains("different node"),
            "unexpected hint: {}",
            check.hint
        );
    }

    #[test]
    fn standalone_context_flags_temporary_node_in_report_and_diagnostic() {
        let snap = snapshot(registered(), Vec::new(), Vec::new());
        let daemon_report = Report {
            ok: true,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: Vec::new(),
            checks: Vec::new(),
        };
        let daemon_diag = DiagnosticReport::from_doctor(&daemon_report, &snap, &[]);
        let daemon_json = serde_json::to_value(&daemon_diag).expect("daemon diag json");
        assert!(daemon_json.get("temporary_node").is_none());
        assert!(daemon_json.get("notice").is_none());

        let temp_report = Report {
            ok: false,
            mode: String::from("standalone"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: Vec::new(),
            checks: Vec::new(),
        }
        .with_standalone_context(true);
        assert!(temp_report.temporary_node);
        assert_eq!(temp_report.notice.as_deref(), Some(TEMPORARY_NODE_NOTICE));

        let temp_diag = DiagnosticReport::from_doctor(&temp_report, &snap, &[]);
        assert!(temp_diag.temporary_node);
        assert_eq!(temp_diag.notice.as_deref(), Some(TEMPORARY_NODE_NOTICE));
        let temp_json = serde_json::to_value(&temp_diag).expect("temp diag json");
        assert_eq!(temp_json["temporary_node"], true);
        assert!(temp_json["notice"]
            .as_str()
            .is_some_and(|text| text.contains("temporary throwaway node")));
    }

    #[tokio::test]
    async fn observed_server_certificate_receives_ecdsa_mitm_certificate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cert = rcgen::generate_simple_self_signed(vec![String::from("node")])
            .expect("generate ECDSA self-signed cert");
        let expected_der = cert.cert.der().to_vec();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key_der)
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock proxy");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            // Read the HTTP CONNECT request up to the blank line.
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if tcp.read(&mut byte).await.expect("read connect") == 0 {
                    break;
                }
                req.push(byte[0]);
            }
            tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write 200");
            let _ = acceptor.accept(tcp).await;
        });

        let settings =
            ProxySettings::parse(&format!("http://{proxy_addr}"), None).expect("proxy settings");
        let target = TargetAddr::new("control.example.test", 7300).expect("target");
        let seen = observed_server_certificate(&settings, &target)
            .await
            .expect("probe succeeds");
        server.await.expect("mock proxy finished");
        assert_eq!(seen.as_deref(), Some(expected_der.as_slice()));
    }

    /// Starts a pinned TLS 1.3 TCP relay fallback listener and returns `(addr, relay_key_hex)`.
    async fn fake_tcp_relay() -> (String, String) {
        let identity = latchet_core::tls::Identity::generate().expect("relay identity");
        let key_hex = NodeId::from_bytes(identity.node_key()).to_hex();
        let server_cfg = latchet_core::tls::server_config_relay_fallback(&identity)
            .expect("relay fallback server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake tcp relay");
        let addr = listener.local_addr().expect("tcp relay addr");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        (format!("127.0.0.1:{}", addr.port()), key_hex)
    }

    #[tokio::test]
    async fn relay_check_warns_with_udp_ports_when_udp_fails_and_tcp_succeeds() {
        let (tcp_addr, key_hex) = fake_tcp_relay().await;
        // Bind a UDP socket and drop it immediately so its port is closed on loopback.
        let closed_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("ephemeral udp");
        let closed_port = closed_udp.local_addr().expect("udp local addr").port();
        drop(closed_udp);

        let relay = RelayView {
            id: String::from("r1"),
            key: key_hex,
            udp: vec![format!("127.0.0.1:{closed_port}")],
            tcp: vec![tcp_addr],
        };
        let snap = snapshot(
            registered(),
            vec![peer("b", Some("direct"), &[])],
            vec![relay],
        );
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok, "warn must keep Report.ok true: {result:?}");
        let relay_check = find(&result, "relay");
        assert_eq!(relay_check.verdict, Verdict::Warn, "{relay_check:?}");
        assert!(
            relay_check.message.contains("TCP") && relay_check.message.contains("UDP"),
            "{relay_check:?}"
        );
        assert!(
            relay_check.hint.contains(&closed_port.to_string()),
            "hint must name the exact relay UDP port {closed_port}: {relay_check:?}"
        );
    }

    #[tokio::test]
    async fn path_check_warns_for_managed_relay_past_probing_and_passes_for_probing_or_direct() {
        let relay = fake_relay().await;
        let relay_port = relay.rsplit_once(':').expect("relay port").1.to_owned();

        // 1. Peer stuck on managed relay with fallback_reason -> Warn with plain-sentence reason,
        // port hint, and structured snake_case reason preserved for --json.
        let mut stuck = peer("db", Some("relay:r1"), &[]);
        stuck.fallback_reason = Some(String::from("hole_punch_timeout"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), vec![stuck], vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok, "warn must keep Report.ok true: {result:?}");
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Warn, "{path:?}");
        assert!(
            path.message
                .contains("For db, a direct UDP connection timed out."),
            "text output must use plain sentences: {path:?}"
        );
        assert!(
            !path.message.contains("hole_punch_timeout"),
            "text output must not print internal reason names: {path:?}"
        );
        assert!(path.hint.contains(&relay_port), "{path:?}");
        assert_eq!(
            path.fallback_reasons,
            vec![PeerFallbackReason {
                peer: String::from("db"),
                reason: String::from("hole_punch_timeout"),
            }]
        );
        let json = serde_json::to_value(&result).expect("report json");
        let path_json = json["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|check| check["name"] == "path")
            .expect("path check in json");
        assert_eq!(
            path_json["fallback_reasons"],
            serde_json::json!([{"peer": "db", "reason": "hole_punch_timeout"}])
        );

        // 2. Peer still in initial_probing on managed relay -> Ok with plain sentence, structured name in JSON.
        let mut probing = peer("db", Some("relay:r1"), &[]);
        probing.fallback_reason = Some(String::from("initial_probing"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), vec![probing], vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok);
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Ok, "{path:?}");
        assert!(
            path.message
                .contains("For db, Latchet is still trying a direct path."),
            "{path:?}"
        );
        assert!(
            !path.message.contains("initial_probing"),
            "text output must not print internal reason names: {path:?}"
        );
        assert_eq!(
            path.fallback_reasons,
            vec![PeerFallbackReason {
                peer: String::from("db"),
                reason: String::from("initial_probing"),
            }]
        );

        // 3. Direct peer -> Ok and fallback_reasons omitted from JSON.
        let direct = peer("db", Some("direct"), &[]);
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), vec![direct], vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok);
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Ok, "{path:?}");
        let json = serde_json::to_value(&result).expect("report json");
        let path_json = json["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|check| check["name"] == "path")
            .expect("path check in json");
        assert!(
            path_json.get("fallback_reasons").is_none(),
            "empty fallback_reasons must be omitted in JSON: {path_json}"
        );
    }

    #[tokio::test]
    async fn path_check_passes_without_udp_hint_when_outbound_proxy_configured() {
        let relay = fake_relay().await;
        let mut relayed = peer("db", Some("relay-tcp:r1"), &[]);
        relayed.fallback_reason = Some(String::from("udp_blocked"));
        let mut snap = snapshot(registered(), vec![relayed], vec![relay_view(&relay)]);
        snap.outbound_proxy = Some(String::from("http://127.0.0.1:8080"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let path = find(&result, "path");
        assert_eq!(
            path.verdict,
            Verdict::Ok,
            "TCP relay is expected with an outbound proxy: {path:?}"
        );
        assert!(
            path.hint.is_empty(),
            "must not suggest opening UDP ports when an outbound proxy is configured: {path:?}"
        );
        assert!(
            path.message
                .contains("Traffic uses TCP through the outbound proxy."),
            "{path:?}"
        );
        assert!(
            !path.message.contains("udp_blocked"),
            "text output must not print internal reason names: {path:?}"
        );
        assert_eq!(
            path.fallback_reasons,
            vec![PeerFallbackReason {
                peer: String::from("db"),
                reason: String::from("udp_blocked"),
            }]
        );
    }

    #[tokio::test]
    async fn path_check_uses_peer_hint_for_no_direct_candidates() {
        let relay = fake_relay().await;
        let relay_port = relay.rsplit_once(':').expect("relay port").1.to_owned();

        // 1. Single peer with no_direct_candidates -> Warn, hint points to peer, not local outbound UDP.
        let mut single = peer("db", Some("relay:r1"), &[]);
        single.fallback_reason = Some(String::from("no_direct_candidates"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), vec![single], vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        assert!(result.ok, "warn must keep Report.ok true: {result:?}");
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Warn, "{path:?}");
        assert!(
            path.hint.contains("not published a direct address"),
            "hint should explain peer has no published address: {path:?}"
        );
        assert!(
            !path.hint.contains("Allow outbound") && !path.hint.contains(&relay_port),
            "hint must not suggest opening outbound UDP on this host: {path:?}"
        );

        // 2. Multiple peers all with no_direct_candidates -> plural peer hint, no local UDP hint.
        let mut p1 = peer("db", Some("relay:r1"), &[]);
        p1.fallback_reason = Some(String::from("no_direct_candidates"));
        let mut p2 = peer("api", Some("relay:r1"), &[]);
        p2.fallback_reason = Some(String::from("no_direct_candidates"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(registered(), vec![p1, p2], vec![relay_view(&relay)]),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Warn, "{path:?}");
        assert!(
            path.hint.contains("not published direct addresses"),
            "plural hint should explain peers have no published addresses: {path:?}"
        );
        assert!(
            !path.hint.contains("Allow outbound") && !path.hint.contains(&relay_port),
            "hint must not suggest opening outbound UDP on this host: {path:?}"
        );

        // 3. Mixed peers (no_direct_candidates + hole_punch_timeout) -> local UDP hint still applies.
        let mut no_addr = peer("db", Some("relay:r1"), &[]);
        no_addr.fallback_reason = Some(String::from("no_direct_candidates"));
        let mut timed_out = peer("api", Some("relay:r1"), &[]);
        timed_out.fallback_reason = Some(String::from("hole_punch_timeout"));
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snapshot(
                    registered(),
                    vec![no_addr, timed_out],
                    vec![relay_view(&relay)],
                ),
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let path = find(&result, "path");
        assert_eq!(path.verdict, Verdict::Warn, "{path:?}");
        assert!(
            path.hint.contains("Allow outbound") && path.hint.contains(&relay_port),
            "mixed reasons should keep outbound UDP hint for peers that need it: {path:?}"
        );
    }

    #[test]
    fn diagnostic_report_includes_fallback_reason_and_omits_when_none() {
        let mut relayed = peer("far", Some("relay-tcp:r1"), &[]);
        relayed.fallback_reason = Some(String::from("udp_blocked"));
        let direct = peer("near", Some("direct"), &[]);
        let snap = snapshot(registered(), vec![relayed, direct], Vec::new());
        let doc = Report {
            ok: true,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: Vec::new(),
            checks: Vec::new(),
        };
        let diag = DiagnosticReport::from_doctor(&doc, &snap, &[]);
        let json = serde_json::to_value(&diag).expect("diag json");
        assert_eq!(json["paths"][0]["fallback_reason"], "udp_blocked");
        assert!(json["paths"][1].get("fallback_reason").is_none());
    }

    async fn fake_delayed_relay(delay: Duration) -> String {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = socket.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if let Ok(RelayMessage::Hello(hello)) = RelayMessage::decode(&buffer[..len]) {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let reply = RelayMessage::Challenge(Challenge {
                        nonce: hello.nonce,
                        cookie: [7u8; 16],
                        observed_addr: EndpointAddr::new(Ipv4Addr::LOCALHOST, from.port()),
                    })
                    .encode()
                    .expect("encode");
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn relay_check_probes_all_relays_concurrently_and_sorts_by_rtt() {
        let fast = fake_delayed_relay(Duration::ZERO).await;
        let slow = fake_delayed_relay(Duration::from_millis(60)).await;
        // Blackhole UDP socket that never replies.
        let silent_a = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent a");
        let silent_a_addr = silent_a.local_addr().expect("addr").to_string();
        let silent_b = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent b");
        let silent_b_addr = silent_b.local_addr().expect("addr").to_string();
        // Also give silent_a a blackhole TCP listener to prove TCP fallback does not add a second timeout.
        let silent_tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent tcp");
        let silent_tcp_addr = silent_tcp.local_addr().expect("addr").to_string();

        let relays = vec![
            RelayView {
                id: String::from("r-down-b"),
                key: String::from("11"),
                udp: vec![silent_b_addr],
                tcp: Vec::new(),
            },
            RelayView {
                id: String::from("r-slow"),
                key: String::from("22"),
                udp: vec![slow],
                tcp: Vec::new(),
            },
            RelayView {
                id: String::from("r-down-a"),
                key: String::from("33"),
                udp: vec![silent_a_addr],
                tcp: vec![silent_tcp_addr],
            },
            RelayView {
                id: String::from("r-fast"),
                key: String::from("44"),
                udp: vec![fast],
                tcp: Vec::new(),
            },
        ];
        let snap = snapshot(registered(), vec![peer("b", Some("direct"), &[])], relays);
        let started = Instant::now();
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let elapsed = started.elapsed();
        drop((silent_a, silent_b, silent_tcp));

        assert!(
            elapsed < RELAY_PROBE_TIMEOUT + Duration::from_millis(700),
            "concurrent probing should finish within one timeout window, took {elapsed:?}"
        );
        let check = find(&result, "relay");
        assert_eq!(check.verdict, Verdict::Ok);
        assert!(check.message.contains("r-fast"), "{check:?}");

        let ids: Vec<&str> = result.relays.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["r-fast", "r-slow", "r-down-a", "r-down-b"]);
        assert!(result.relays[0].reachable && result.relays[0].rtt_ms.is_some());
        assert!(result.relays[1].reachable && result.relays[1].rtt_ms.is_some());
        assert!(!result.relays[2].reachable && result.relays[2].rtt_ms.is_none());
        assert!(!result.relays[3].reachable && result.relays[3].rtt_ms.is_none());
    }

    #[tokio::test]
    async fn relay_check_marks_udp_blocked_tcp_working_relay_reachable_when_another_answers_udp() {
        let udp_ok_addr = fake_delayed_relay(Duration::ZERO).await;
        let (tcp_ok_addr, tcp_key_hex) = fake_tcp_relay().await;
        // Blackhole UDP socket: silently drops UDP probes so TCP fallback must run within the same timeout.
        let silent_udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent udp");
        let silent_udp_addr = silent_udp.local_addr().expect("addr").to_string();

        let relays = vec![
            RelayView {
                id: String::from("r-udp"),
                key: String::from("11"),
                udp: vec![udp_ok_addr],
                tcp: Vec::new(),
            },
            RelayView {
                id: String::from("r-tcp-fallback"),
                key: tcp_key_hex,
                udp: vec![silent_udp_addr],
                tcp: vec![tcp_ok_addr],
            },
        ];
        let snap = snapshot(registered(), vec![peer("b", Some("direct"), &[])], relays);
        let started = Instant::now();
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let elapsed = started.elapsed();
        drop(silent_udp);

        assert!(
            elapsed < RELAY_PROBE_TIMEOUT + Duration::from_millis(700),
            "mixed UDP + TCP fallback should stay within one timeout window, took {elapsed:?}"
        );
        let check = find(&result, "relay");
        assert_eq!(check.verdict, Verdict::Ok, "{check:?}");
        assert!(check.message.contains("r-udp"), "{check:?}");

        let by_id: std::collections::HashMap<&str, &RelayProbeResult> =
            result.relays.iter().map(|r| (r.id.as_str(), r)).collect();
        let udp_entry = by_id.get("r-udp").expect("r-udp entry");
        let tcp_entry = by_id.get("r-tcp-fallback").expect("r-tcp-fallback entry");
        assert!(udp_entry.reachable && udp_entry.rtt_ms.is_some());
        assert!(
            tcp_entry.reachable && tcp_entry.rtt_ms.is_some(),
            "relay with UDP blocked and TCP working must be reachable: {tcp_entry:?}"
        );
    }

    #[tokio::test]
    async fn relay_check_probes_silent_tcp_only_relay_once() {
        let identity = latchet_core::tls::Identity::generate().expect("relay identity");
        let key_hex = NodeId::from_bytes(identity.node_key()).to_hex();
        let silent_tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent tcp");
        let silent_tcp_addr = silent_tcp.local_addr().expect("addr").to_string();

        let relays = vec![RelayView {
            id: String::from("r-tcp-only"),
            key: key_hex,
            udp: Vec::new(),
            tcp: vec![silent_tcp_addr.clone()],
        }];
        let snap = snapshot(registered(), vec![peer("b", Some("direct"), &[])], relays);
        let started = Instant::now();
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets: Vec::new(),
            },
            &accepted(),
        )
        .await;
        let elapsed = started.elapsed();
        drop(silent_tcp);

        assert!(
            elapsed < RELAY_PROBE_TIMEOUT + Duration::from_millis(700),
            "silent TCP-only relay should only be probed once, took {elapsed:?}"
        );
        let check = find(&result, "relay");
        assert_eq!(check.verdict, Verdict::Fail, "{check:?}");
        assert_eq!(
            check.message.matches(&silent_tcp_addr).count(),
            1,
            "TCP error must not be duplicated: {}",
            check.message
        );
        assert_eq!(result.relays.len(), 1);
        assert!(!result.relays[0].reachable && result.relays[0].rtt_ms.is_none());
    }

    #[test]
    fn diagnostic_report_redacts_and_trims_relays() {
        let snap = snapshot(registered(), Vec::new(), Vec::new());
        let mut relays = Vec::new();
        for idx in 0..(MAX_DIAGNOSTIC_RELAYS + 5) {
            relays.push(RelayProbeResult {
                id: format!("relay-{idx}-/home/bob/.latchet"),
                reachable: true,
                rtt_ms: Some(idx as u32),
            });
        }
        let doc = Report {
            ok: true,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays,
            checks: Vec::new(),
        };
        let diag = DiagnosticReport::from_doctor(&doc, &snap, &[]);
        assert!(diag.truncated);
        assert_eq!(diag.relays.len(), MAX_DIAGNOSTIC_RELAYS);
        assert!(
            !diag.relays[0].id.contains("/home/bob"),
            "relay id must be redacted: {:?}",
            diag.relays[0]
        );
        let rendered = diag.render_json().expect("render json");
        assert!(rendered.len() <= MAX_DIAGNOSTIC_REPORT_BYTES);
    }

    type ScriptedOutcome = Result<(&'static str, Option<&'static str>), ErrorCode>;

    struct ScriptedDial {
        delay: Duration,
        outcome: ScriptedOutcome,
    }

    struct ScriptedProber {
        outcomes: std::sync::Arc<std::collections::HashMap<(String, u16), ScriptedDial>>,
        active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        max_active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        total: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ScriptedProber {
        fn new(entries: Vec<(&str, u16, Duration, ScriptedOutcome)>) -> Self {
            let mut map = std::collections::HashMap::new();
            for (node, port, delay, outcome) in entries {
                map.insert((node.to_owned(), port), ScriptedDial { delay, outcome });
            }
            Self {
                outcomes: std::sync::Arc::new(map),
                active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                max_active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                total: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }
    }

    impl Prober for ScriptedProber {
        fn dial(&self, node: &str, port: u16, proto: &str) -> ProberFuture {
            let outcomes = std::sync::Arc::clone(&self.outcomes);
            let active = std::sync::Arc::clone(&self.active);
            let max_active = std::sync::Arc::clone(&self.max_active);
            let total = std::sync::Arc::clone(&self.total);
            let node = node.to_owned();
            let proto = proto.to_owned();
            Box::pin(async move {
                use std::sync::atomic::Ordering;
                struct Guard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(current, Ordering::SeqCst);
                total.fetch_add(1, Ordering::SeqCst);
                let _guard = Guard(active);

                let (delay, outcome) = match outcomes.get(&(node.clone(), port)) {
                    Some(entry) => (entry.delay, entry.outcome),
                    None => (Duration::ZERO, Ok(("ok", None))),
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                match outcome {
                    Ok((result, code)) => Ok(DialCheckView {
                        node,
                        port,
                        proto,
                        result: result.to_owned(),
                        code: code.map(str::to_owned),
                        elapsed_ms: delay.as_millis() as u64,
                    }),
                    Err(code) => Err(ErrorObject::new(code, format!("simulated {code:?}"))),
                }
            })
        }
    }

    #[tokio::test]
    async fn doctor_report_runs_relay_services_and_connect_probes_concurrently() {
        let delay = Duration::from_millis(200);
        let relay = fake_delayed_relay(delay).await;
        let peers = vec![
            peer(
                "p1",
                Some("direct"),
                &[(Proto::Tcp, 8001), (Proto::Tcp, 8002)],
            ),
            peer(
                "p2",
                Some("direct"),
                &[(Proto::Tcp, 8003), (Proto::Tcp, 8004)],
            ),
        ];
        let snap = snapshot(registered(), peers, vec![relay_view(&relay)]);
        let targets = vec![
            ConnectTarget {
                node: String::from("p1"),
                port: 9001,
                proto: None,
            },
            ConnectTarget {
                node: String::from("p1"),
                port: 9002,
                proto: None,
            },
            ConnectTarget {
                node: String::from("p2"),
                port: 9003,
                proto: None,
            },
            ConnectTarget {
                node: String::from("p2"),
                port: 9004,
                proto: None,
            },
        ];
        let prober = ScriptedProber::new(vec![
            ("p1", 8001, delay, Ok(("ok", None))),
            ("p1", 8002, delay, Ok(("ok", None))),
            ("p2", 8003, delay, Ok(("ok", None))),
            ("p2", 8004, delay, Ok(("ok", None))),
            ("p1", 9001, delay, Ok(("ok", None))),
            ("p1", 9002, delay, Ok(("ok", None))),
            ("p2", 9003, delay, Ok(("ok", None))),
            ("p2", 9004, delay, Ok(("ok", None))),
        ]);

        let started = Instant::now();
        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets,
            },
            &prober,
        )
        .await;
        let elapsed = started.elapsed();

        assert!(result.ok, "{result:?}");
        // 9 x 200ms sequential probes would take >= 1800ms; concurrently they fit well under 1000ms.
        assert!(
            elapsed < Duration::from_millis(1000),
            "expected concurrent speedup across relay, services, and --connect, took {elapsed:?}"
        );
        let names: Vec<&str> = result.checks.iter().map(|c| c.name.as_str()).collect();
        let services_pos = names
            .iter()
            .position(|n| *n == "services")
            .expect("services check");
        assert_eq!(
            &names[services_pos + 1..services_pos + 5],
            &[
                "connect:p1:9001",
                "connect:p1:9002",
                "connect:p2:9003",
                "connect:p2:9004",
            ]
        );
    }

    #[tokio::test]
    async fn services_check_picks_first_failure_in_index_order_and_aborts_slower_trailing_probes() {
        // Case 1: probe 2 fails fastest, probe 1 fails later, probe 0 is policy_denied.
        // Deterministic index-order evaluation must report probe 1's ServiceUnavailable.
        let peers = vec![peer(
            "p1",
            Some("direct"),
            &[(Proto::Tcp, 8001), (Proto::Tcp, 8002), (Proto::Tcp, 8003)],
        )];
        let snap = snapshot(registered(), peers, Vec::new());
        let prober = ScriptedProber::new(vec![
            (
                "p1",
                8001,
                Duration::from_millis(100),
                Ok(("policy_denied", None)),
            ),
            (
                "p1",
                8002,
                Duration::from_millis(60),
                Ok(("service_unavailable", None)),
            ),
            (
                "p1",
                8003,
                Duration::from_millis(10),
                Ok(("port_not_published", None)),
            ),
        ]);
        let check = services_check(
            &snap,
            true,
            &prober,
            Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
        )
        .await;
        assert_eq!(check.verdict, Verdict::Fail, "{check:?}");
        assert_eq!(
            check.code.as_deref(),
            Some("service_unavailable"),
            "{check:?}"
        );
        assert!(check.message.contains("8002"), "{check:?}");

        // Case 2: probe 0 fails fast while probe 1 hangs for 5s; probe 1 must be aborted.
        let peers_abort = vec![peer(
            "p1",
            Some("direct"),
            &[(Proto::Tcp, 8001), (Proto::Tcp, 8002)],
        )];
        let snap_abort = snapshot(registered(), peers_abort, Vec::new());
        let abort_prober = ScriptedProber::new(vec![
            (
                "p1",
                8001,
                Duration::from_millis(10),
                Ok(("port_not_published", None)),
            ),
            ("p1", 8002, Duration::from_secs(5), Ok(("ok", None))),
        ]);
        let started = Instant::now();
        let abort_check = services_check(
            &snap_abort,
            true,
            &abort_prober,
            Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
        )
        .await;
        let elapsed = started.elapsed();
        assert_eq!(abort_check.verdict, Verdict::Fail, "{abort_check:?}");
        assert_eq!(
            abort_check.code.as_deref(),
            Some("port_not_published"),
            "{abort_check:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "failing earlier probe must abort hanging trailing probe, took {elapsed:?}"
        );

        // Case 3: out-of-order ok and policy_denied preserve exact answered/denied counts.
        let peers_counts = vec![peer(
            "p1",
            Some("direct"),
            &[(Proto::Tcp, 8001), (Proto::Tcp, 8002), (Proto::Tcp, 8003)],
        )];
        let snap_counts = snapshot(registered(), peers_counts, Vec::new());
        let counts_prober = ScriptedProber::new(vec![
            ("p1", 8001, Duration::from_millis(80), Ok(("ok", None))),
            (
                "p1",
                8002,
                Duration::from_millis(10),
                Err(ErrorCode::PolicyDenied),
            ),
            (
                "p1",
                8003,
                Duration::from_millis(40),
                Ok(("policy_denied", None)),
            ),
        ]);
        let counts_check = services_check(
            &snap_counts,
            true,
            &counts_prober,
            Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
        )
        .await;
        assert_eq!(counts_check.verdict, Verdict::Ok, "{counts_check:?}");
        assert!(
            counts_check
                .message
                .contains("1 published peer ports answered, 2 not allowed by the policy"),
            "{counts_check:?}"
        );
    }

    #[tokio::test]
    async fn connect_checks_preserve_target_order_and_bound_shared_dial_concurrency() {
        let relay = fake_relay().await;
        // 8 peer services + 6 --connect targets = 14 concurrent dial requests.
        let services: Vec<(Proto, u16)> = (8001..=8008).map(|p| (Proto::Tcp, p)).collect();
        let snap = snapshot(
            registered(),
            vec![peer("p1", Some("direct"), &services)],
            vec![relay_view(&relay)],
        );
        let targets: Vec<ConnectTarget> = (9001..=9006)
            .map(|port| ConnectTarget {
                node: String::from("p1"),
                port,
                proto: None,
            })
            .collect();

        let mut entries = Vec::new();
        for port in 8001..=8008 {
            entries.push(("p1", port, Duration::from_millis(80), Ok(("ok", None))));
        }
        // Reverse delays on --connect targets so later targets complete first.
        for (i, port) in (9001..=9006).enumerate() {
            let delay = Duration::from_millis(120 - (i as u64) * 15);
            entries.push(("p1", port, delay, Ok(("ok", None))));
        }
        let prober = ScriptedProber::new(entries);

        let result = report(
            Inputs {
                mode: String::from("daemon"),
                snapshot: snap,
                token: TokenState::NotNeeded,
                targets,
            },
            &prober,
        )
        .await;

        assert!(result.ok, "{result:?}");
        let connect_names: Vec<&str> = result
            .checks
            .iter()
            .filter(|c| c.name.starts_with("connect:"))
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            connect_names,
            vec![
                "connect:p1:9001",
                "connect:p1:9002",
                "connect:p1:9003",
                "connect:p1:9004",
                "connect:p1:9005",
                "connect:p1:9006",
            ]
        );
        let total = prober.total.load(std::sync::atomic::Ordering::SeqCst);
        let max_active = prober.max_active.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(total, 14, "expected 8 service + 6 connect dials");
        assert!(
            max_active <= MAX_CONCURRENT_DIALS,
            "peak concurrency {max_active} exceeded cap {MAX_CONCURRENT_DIALS}"
        );
        assert!(
            max_active > 1,
            "expected dials to overlap concurrently, peak was {max_active}"
        );
    }
}
