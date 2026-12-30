//! Token-gated remote policy management for hosted Latchet Cloud.
//!
//! These commands (`latchet policy remote pull|check|propose|apply`) talk
//! directly to the hosted control-plane HTTP API using an explicit scoped
//! management API token (`LATCHET_API_TOKEN` or `--token-file`). By design,
//! they never read node identity keys, daemon IPC sockets, or saved node
//! credentials.

use std::fmt;
use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::login::http::{
    HttpError, HttpMethod, Response, Server, MAX_REMOTE_POLICY_RESPONSE_BYTES,
};
use crate::style::Style;

/// Environment variable carrying a scoped Latchet Cloud management API token.
pub const API_TOKEN_ENV: &str = "LATCHET_API_TOKEN";
/// Environment variable overriding the Latchet Cloud API base URL.
pub const API_URL_ENV: &str = "LATCHET_API_URL";
/// Dedicated exit status when the cloud API rejects a stale `--base-version`
/// with `409 policy_stale`.
pub const EXIT_POLICY_STALE: u8 = 3;

const MAX_TOKEN_FILE_BYTES: usize = 4096;
const MAX_SEGMENT_BYTES: usize = 128;
const MAX_NOTE_CHARS: usize = 500;

/// Target organization, network, API server, and scoped bearer token.
pub struct RemoteClient {
    server: Server,
    org: String,
    network: String,
    token: Zeroizing<String>,
}

impl fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClient")
            .field("origin", &self.server.origin())
            .field("org", &self.org)
            .field("network", &self.network)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Failure returned by a remote policy API call.
#[derive(Debug)]
pub enum RemoteError {
    /// HTTP 409 `policy_stale`: the network policy changed since `--base-version`.
    PolicyStale {
        /// Server or default explanation.
        message: String,
        /// Actionable rebase hint.
        hint: String,
    },
    /// Any other CLI, transport, or API error (never contains the raw token).
    Other(ErrorObject),
}

impl From<ErrorObject> for RemoteError {
    fn from(error: ErrorObject) -> Self {
        Self::Other(error)
    }
}

impl RemoteClient {
    /// Builds a client after validating the API URL, org, network, and explicit
    /// management token. Never reads daemon state or node keys.
    pub fn new(
        api_url: Option<&str>,
        org: &str,
        network: Option<&str>,
        token_file: Option<&Path>,
    ) -> Result<Self, ErrorObject> {
        let token = load_api_token(token_file)?;
        Self::with_token(api_url, org, network, token)
    }

    /// Builds a client with an already-loaded token (used by unit tests to avoid
    /// mutating process-wide environment variables).
    pub fn with_token(
        api_url: Option<&str>,
        org: &str,
        network: Option<&str>,
        token: Zeroizing<String>,
    ) -> Result<Self, ErrorObject> {
        validate_token(&token)?;
        let org = validate_path_segment("org", org)?;
        let network_raw = network.ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Missing required --network argument.",
            )
            .with_hint("Pass --network <NETWORK> to name the target network.")
        })?;
        let network = validate_path_segment("network", network_raw)?;
        let url = api_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(naming::login_base());
        let server = Server::parse(url).map_err(|reason| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Invalid --api-url: {reason}."),
            )
            .with_hint("Pass an https:// API URL (or http://localhost:<port> for local testing).")
        })?;
        Ok(Self {
            server,
            org,
            network,
            token,
        })
    }

    fn base_path(&self) -> String {
        format!("/api/v1/orgs/{}/networks/{}", self.org, self.network)
    }

    /// `GET /api/v1/orgs/{org}/networks/{network}/policy` (requires `read` scope).
    pub async fn pull(&self) -> Result<Value, RemoteError> {
        let path = format!("{}/policy", self.base_path());
        self.call(HttpMethod::Get, &path, None).await
    }

    /// `POST /api/v1/orgs/{org}/networks/{network}/policy/draft-check` (requires `read` scope).
    pub async fn check(&self, document: &Value) -> Result<Value, RemoteError> {
        let path = format!("{}/policy/draft-check", self.base_path());
        let payload = serde_json::to_string(&json!({ "document": document })).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Could not encode policy document as JSON: {error}."),
            )
        })?;
        self.call(HttpMethod::Post, &path, Some(&payload)).await
    }

    /// `POST /api/v1/orgs/{org}/networks/{network}/proposals` (requires `propose` scope).
    pub async fn propose(
        &self,
        document: &Value,
        base_version: Option<&str>,
        note: Option<&str>,
    ) -> Result<Value, RemoteError> {
        let payload = build_write_body(document, base_version, note)?;
        let path = format!("{}/proposals", self.base_path());
        self.call(HttpMethod::Post, &path, Some(&payload)).await
    }

    /// `PUT /api/v1/orgs/{org}/networks/{network}/policy` (requires `policy:write` scope).
    pub async fn apply(
        &self,
        document: &Value,
        base_version: Option<&str>,
        note: Option<&str>,
    ) -> Result<Value, RemoteError> {
        let payload = build_write_body(document, base_version, note)?;
        let path = format!("{}/policy", self.base_path());
        self.call(HttpMethod::Put, &path, Some(&payload)).await
    }

    async fn call(
        &self,
        method: HttpMethod,
        path: &str,
        body: Option<&str>,
    ) -> Result<Value, RemoteError> {
        let response = self
            .server
            .request_json(
                method,
                path,
                Some(self.token.as_str()),
                body,
                MAX_REMOTE_POLICY_RESPONSE_BYTES,
            )
            .await
            .map_err(|error| self.map_transport_error(error))?;
        self.decode_response(response)
    }

    fn redact(&self, text: &str) -> String {
        if self.token.is_empty() {
            text.to_owned()
        } else {
            text.replace(self.token.as_str(), "<redacted>")
        }
    }

    fn map_transport_error(&self, error: HttpError) -> RemoteError {
        let obj = match error {
            HttpError::Connect(detail) => ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!(
                    "Could not reach {}: {}.",
                    self.server.origin(),
                    self.redact(&detail)
                ),
            )
            .with_hint("Check network connectivity and --api-url, then retry."),
            HttpError::Tls(detail) => ErrorObject::new(
                ErrorCode::TlsInvalid,
                format!(
                    "TLS handshake with {} failed: {}.",
                    self.server.origin(),
                    self.redact(&detail)
                ),
            )
            .with_hint("Verify --api-url points to a valid HTTPS Latchet Cloud endpoint."),
            HttpError::Timeout => ErrorObject::new(
                ErrorCode::Timeout,
                format!("Request to {} timed out.", self.server.origin()),
            )
            .with_hint("Retry the command or check the status of the hosted API."),
            HttpError::Malformed => ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!(
                    "Received an invalid or oversized HTTP response from {}.",
                    self.server.origin()
                ),
            )
            .with_hint("Verify --api-url points to a Latchet Cloud API server."),
        };
        RemoteError::Other(obj)
    }

    fn decode_response(&self, response: Response) -> Result<Value, RemoteError> {
        let parsed: Option<Value> = serde_json::from_slice(&response.body).ok();
        if (200..300).contains(&response.status) {
            return parsed.ok_or_else(|| {
                RemoteError::Other(
                    ErrorObject::new(
                        ErrorCode::ControlUnavailable,
                        format!(
                            "The API at {} returned a non-JSON success response (HTTP {}).",
                            self.server.origin(),
                            response.status
                        ),
                    )
                    .with_hint("Verify --api-url points to a Latchet Cloud API server."),
                )
            });
        }

        let api_code = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str);
        let api_message = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(|s| self.redact(s));
        let api_hint = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|e| e.get("hint"))
            .and_then(Value::as_str)
            .map(|s| self.redact(s));

        if response.status == 409 && api_code == Some("policy_stale") {
            let message = api_message.unwrap_or_else(|| {
                "The network's policy has changed since the specified --base-version.".to_owned()
            });
            let hint = format!(
                "Run `latchet policy remote pull --org {} --network {}`, merge or rebase your changes, and retry with the latest --base-version.",
                self.org, self.network
            );
            return Err(RemoteError::PolicyStale { message, hint });
        }

        let code = match (response.status, api_code) {
            (401, _) => ErrorCode::Unauthorized,
            (403, _) => ErrorCode::Forbidden,
            (404, _) => ErrorCode::NotFound,
            (429, _) => ErrorCode::RateLimited,
            (400 | 422, Some("policy_test_failed")) => ErrorCode::PolicyTestFailed,
            (400 | 422, Some("invalid_policy")) => ErrorCode::InvalidPolicy,
            (400 | 422, _) => ErrorCode::InvalidRequest,
            (500..=599, _) => ErrorCode::ControlUnavailable,
            _ => ErrorCode::InvalidRequest,
        };
        let message = match (api_code, api_message) {
            (Some(c), Some(m)) => format!("{m} ({c}, HTTP {}).", response.status),
            (_, Some(m)) => format!("{m} (HTTP {}).", response.status),
            _ => format!("The remote API returned HTTP {}.", response.status),
        };
        let hint = match (api_hint, response.status, response.retry_after) {
            (Some(h), _, _) if !h.is_empty() => h,
            (_, 401, _) => {
                "Check that LATCHET_API_TOKEN or --token-file holds a valid, non-expired management API token.".to_owned()
            }
            (_, 403, _) => {
                "Verify the token has the required scope (`read`, `propose`, or `policy:write`) for this organization and network.".to_owned()
            }
            (_, 429, Some(secs)) => format!("Rate limited; retry after {secs} seconds."),
            (_, 429, None) => "Rate limited; wait briefly and retry.".to_owned(),
            _ => "Check the request parameters and retry.".to_owned(),
        };
        Err(RemoteError::Other(
            ErrorObject::new(code, message).with_hint(hint),
        ))
    }
}

fn build_write_body(
    document: &Value,
    base_version: Option<&str>,
    note: Option<&str>,
) -> Result<String, ErrorObject> {
    let mut map = Map::new();
    map.insert("document".to_owned(), document.clone());
    if let Some(version) = base_version {
        let validated = validate_uuid("--base-version", version)?;
        map.insert(
            "base_policy_version_id".to_owned(),
            Value::String(validated),
        );
    }
    if let Some(cleaned) = validate_note(note)? {
        map.insert("note".to_owned(), Value::String(cleaned));
    }
    serde_json::to_string(&Value::Object(map)).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Could not encode request body as JSON: {error}."),
        )
    })
}

/// Loads the management API token from `--token-file` or `LATCHET_API_TOKEN`.
pub fn load_api_token(token_file: Option<&Path>) -> Result<Zeroizing<String>, ErrorObject> {
    if let Some(path) = token_file {
        let file = std::fs::File::open(path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not open token file {}: {error}.", path.display()),
            )
            .with_hint("Check the --token-file path and permissions.")
        })?;
        let mut raw = Vec::new();
        file.take((MAX_TOKEN_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read token file {}: {error}.", path.display()),
                )
                .with_hint("Ensure --token-file points to a readable plain-text token file.")
            })?;
        if raw.len() > MAX_TOKEN_FILE_BYTES {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The token file is too large.",
            )
            .with_hint("Pass a file containing only the management API token."));
        }
        let text = String::from_utf8(raw).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The token file is not valid UTF-8.",
            )
            .with_hint("Pass a plain-text file containing only the management API token.")
        })?;
        let trimmed = Zeroizing::new(text.trim().to_owned());
        validate_token(&trimmed)?;
        return Ok(trimmed);
    }

    match std::env::var(API_TOKEN_ENV) {
        Ok(value) => {
            let trimmed = Zeroizing::new(value.trim().to_owned());
            if trimmed.is_empty() {
                return Err(missing_token_error());
            }
            validate_token(&trimmed)?;
            Ok(trimmed)
        }
        Err(_) => Err(missing_token_error()),
    }
}

fn missing_token_error() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Unauthorized,
        format!("No management API token provided (set {API_TOKEN_ENV} or pass --token-file)."),
    )
    .with_hint(
        "Export a scoped Latchet Cloud API token in LATCHET_API_TOKEN or pass --token-file <PATH>. Remote policy commands never use local node credentials.",
    )
}

fn validate_token(token: &str) -> Result<(), ErrorObject> {
    if token.is_empty() {
        return Err(missing_token_error());
    }
    if token
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b.is_ascii_control())
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The management API token contains invalid control characters.",
        )
        .with_hint("Provide a single-line API token without embedded newlines."));
    }
    Ok(())
}

fn validate_path_segment(label: &str, value: &str) -> Result<String, ErrorObject> {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= MAX_SEGMENT_BYTES
        && trimmed != "."
        && trimmed != ".."
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Invalid --{label} value."),
        )
        .with_hint(format!(
            "Pass a valid {label} slug or UUID without slashes, spaces, or query characters."
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates a canonical hyphenated UUID string (`8-4-4-4-12` hex digits).
pub fn validate_uuid(label: &str, value: &str) -> Result<String, ErrorObject> {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    let ok = bytes.len() == 36
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
    if !ok {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Invalid {label}: expected a UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."),
        )
        .with_hint(
            "Use the `policy_version_id` returned by `latchet policy remote pull` or `check`.",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_note(note: Option<&str>) -> Result<Option<String>, ErrorObject> {
    let Some(raw) = note else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_NOTE_CHARS {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The --note text exceeds {MAX_NOTE_CHARS} characters."),
        )
        .with_hint("Shorten the plain-text note to at most 500 characters."));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Prints a `409 policy_stale` error and returns [EXIT_POLICY_STALE].
pub fn handle_policy_stale(json: bool, message: &str, hint: &str) -> ExitCode {
    if json {
        let value = json!({
            "error": {
                "code": "policy_stale",
                "status": 409,
                "message": message,
                "hint": hint,
            }
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
        );
    } else {
        let style = Style::stderr();
        eprintln!("{} {message}", style.error("error:"));
        eprintln!("{} {hint}", style.info("hint:"));
        eprintln!("{}", style.dim("code: policy_stale"));
    }
    ExitCode::from(EXIT_POLICY_STALE)
}

/// Formats and prints the result of `latchet policy remote pull`.
pub fn print_pull(json: bool, response: &Value, out: Option<&Path>) -> Result<(), ErrorObject> {
    let document = response.get("document").unwrap_or(&Value::Null);
    if let Some(path) = out {
        let rendered = serde_json::to_string_pretty(document).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not format policy document: {error}."),
            )
        })?;
        std::fs::write(path, format!("{rendered}\n")).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not write {}: {error}.", path.display()),
            )
            .with_hint("Check the output directory and write permissions.")
        })?;
        if json {
            print_pretty_json(response);
        } else {
            let gen = response
                .get("generation")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let version = response
                .get("policy_version_id")
                .and_then(Value::as_str)
                .unwrap_or("none");
            println!(
                "wrote {} (generation {}, policy_version_id {})",
                path.display(),
                gen,
                version
            );
        }
        return Ok(());
    }

    if json {
        print_pretty_json(response);
    } else {
        print_pretty_json(document);
    }
    Ok(())
}

/// Formats and prints the result of `latchet policy remote check`.
pub fn print_check(json: bool, response: &Value) {
    if json {
        print_pretty_json(response);
        return;
    }
    let valid = response
        .get("valid")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let generation = response
        .get("generation")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let version = response
        .get("policy_version_id")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let widening = response
        .get("widening")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let widened_count = response
        .get("widened")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let warnings = response
        .get("warnings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tests = response
        .get("tests")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    println!("valid: {}", if valid { "yes" } else { "no" });
    println!("generation: {generation}");
    println!("policy_version_id: {version}");
    println!(
        "widening: {}{}",
        if widening { "yes" } else { "no" },
        if widening {
            format!(" ({widened_count} widened entries)")
        } else {
            String::new()
        }
    );
    if !warnings.is_empty() {
        println!("warnings ({}):", warnings.len());
        for w in warnings {
            let kind = w.get("kind").and_then(Value::as_str).unwrap_or("warning");
            let msg = w.get("message").and_then(Value::as_str).unwrap_or("");
            println!("  - [{kind}] {msg}");
        }
    }
    if !tests.is_empty() {
        let passed = tests
            .iter()
            .filter(|t| t.get("passed").and_then(Value::as_bool) == Some(true))
            .count();
        println!("tests: {passed}/{} passed", tests.len());
    }
}

/// Formats and prints the result of `latchet policy remote propose`.
pub fn print_propose(json: bool, response: &Value) {
    if json {
        print_pretty_json(response);
        return;
    }
    let id = response
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let status = response
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending");
    let widening = response
        .get("widening")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let approval = response
        .get("requires_human_approval")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    println!("proposal: {id}");
    println!("status: {status}");
    println!("widening: {}", if widening { "yes" } else { "no" });
    println!(
        "requires_human_approval: {}",
        if approval { "yes" } else { "no" }
    );
    if let Some(note) = response.get("note").and_then(Value::as_str) {
        if !note.is_empty() {
            println!("note: {note}");
        }
    }
}

/// Formats and prints the result of `latchet policy remote apply`.
pub fn print_apply(json: bool, response: &Value) {
    if json {
        print_pretty_json(response);
        return;
    }
    let generation = response
        .get("generation")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let version = response
        .get("policy_version_id")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let widening = response
        .get("widening")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    println!("applied policy");
    println!("generation: {generation}");
    println!("policy_version_id: {version}");
    println!("widening: {}", if widening { "yes" } else { "no" });
}

fn print_pretty_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = stream.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn validates_uuids_and_segments_and_redacts_token_in_debug() {
        assert_eq!(
            validate_uuid("v", "0196ABCD-0000-7000-8000-000000000001").unwrap(),
            "0196abcd-0000-7000-8000-000000000001"
        );
        assert!(validate_uuid("v", "not-a-uuid").is_err());
        assert!(validate_path_segment("org", "acme-corp").is_ok());
        assert!(validate_path_segment("org", "../etc").is_err());
        assert!(validate_path_segment("org", "a/b").is_err());
        assert!(validate_path_segment("network", "prod?x=1").is_err());

        let client = RemoteClient::with_token(
            Some("https://app.latchet.dev"),
            "acme",
            Some("prod"),
            Zeroizing::new("lat_super_secret_token_999".to_owned()),
        )
        .expect("client");
        let debug = format!("{client:?}");
        assert!(!debug.contains("lat_super_secret_token_999"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    #[test]
    fn rejects_empty_token_and_plain_http_remote_host() {
        assert!(RemoteClient::with_token(
            Some("https://app.latchet.dev"),
            "acme",
            Some("prod"),
            Zeroizing::new(String::new()),
        )
        .is_err());
        assert!(RemoteClient::with_token(
            Some("http://app.latchet.dev"),
            "acme",
            Some("prod"),
            Zeroizing::new("tok".to_owned()),
        )
        .is_err());
        assert!(RemoteClient::with_token(
            Some("https://app.latchet.dev"),
            "acme",
            None,
            Zeroizing::new("tok".to_owned()),
        )
        .is_err());
    }

    #[test]
    fn token_file_is_trimmed_and_validated() {
        let dir =
            std::env::temp_dir().join(format!("latchet-remote-tok-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let good = dir.join("good.tok");
        std::fs::write(&good, "  lat_token_abc123 \r\n").unwrap();
        let loaded = load_api_token(Some(&good)).expect("load");
        assert_eq!(loaded.as_str(), "lat_token_abc123");

        let bad = dir.join("bad.tok");
        std::fs::write(&bad, "line1\nline2").unwrap();
        assert!(load_api_token(Some(&bad)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pull_check_propose_apply_and_stale_conflict_against_mock_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let version_id = "11111111-2222-3333-4444-555555555555";
        let secret = "lat_tok_test_secret";

        let server_task = tokio::spawn(async move {
            // 1. pull (GET /policy)
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await;
            assert!(
                req.starts_with("GET /api/v1/orgs/acme/networks/prod/policy HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(req.contains(&format!("Authorization: Bearer {secret}\r\n")));
            let body = serde_json::to_string(&json!({
                "network_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "generation": 4,
                "policy_version_id": version_id,
                "document": {"rules": [], "tests": [], "endpoints": []}
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            drop(s);

            // 2. check (POST /policy/draft-check)
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await;
            assert!(
                req.starts_with(
                    "POST /api/v1/orgs/acme/networks/prod/policy/draft-check HTTP/1.1\r\n"
                ),
                "{req}"
            );
            let body = serde_json::to_string(&json!({
                "valid": true,
                "network_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "generation": 4,
                "policy_version_id": version_id,
                "widening": false,
                "widened": [],
                "diff": {},
                "warnings": [],
                "tests": []
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            drop(s);

            // 3. propose (POST /proposals with base_policy_version_id)
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await;
            assert!(
                req.starts_with("POST /api/v1/orgs/acme/networks/prod/proposals HTTP/1.1\r\n"),
                "{req}"
            );
            let (_, req_body) = req.split_once("\r\n\r\n").unwrap();
            let parsed_req: Value = serde_json::from_str(req_body).unwrap();
            assert_eq!(parsed_req["base_policy_version_id"], json!(version_id));
            assert_eq!(parsed_req["note"], json!("PR #42"));
            let body = serde_json::to_string(&json!({
                "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "status": "pending",
                "widening": true,
                "requires_human_approval": true,
                "note": "PR #42"
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            drop(s);

            // 4. apply (PUT /policy returning 409 policy_stale)
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await;
            assert!(
                req.starts_with("PUT /api/v1/orgs/acme/networks/prod/policy HTTP/1.1\r\n"),
                "{req}"
            );
            let (_, req_body) = req.split_once("\r\n\r\n").unwrap();
            let parsed_req: Value = serde_json::from_str(req_body).unwrap();
            assert_eq!(parsed_req["base_policy_version_id"], json!(version_id));
            let body = serde_json::to_string(&json!({
                "error": {
                    "code": "policy_stale",
                    "message": "The network's policy has changed since you last read it.",
                    "hint": "Read the current policy again."
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let api_url = format!("http://127.0.0.1:{}", addr.port());
        let client = RemoteClient::with_token(
            Some(&api_url),
            "acme",
            Some("prod"),
            Zeroizing::new(secret.to_owned()),
        )
        .expect("client");
        let doc = json!({"rules": [], "tests": [], "endpoints": []});

        let pulled = client.pull().await.expect("pull");
        assert_eq!(pulled["policy_version_id"], json!(version_id));

        let checked = client.check(&doc).await.expect("check");
        assert_eq!(checked["valid"], json!(true));
        assert_eq!(checked["policy_version_id"], json!(version_id));

        let proposed = client
            .propose(&doc, Some(version_id), Some("PR #42"))
            .await
            .expect("propose");
        assert_eq!(proposed["status"], json!("pending"));

        let err = client
            .apply(&doc, Some(version_id), None)
            .await
            .expect_err("stale apply");
        match err {
            RemoteError::PolicyStale { message, hint } => {
                assert!(message.contains("changed"), "{message}");
                assert!(hint.contains("latchet policy remote pull"), "{hint}");
                assert!(!message.contains(secret));
                assert!(!hint.contains(secret));
            }
            RemoteError::Other(other) => panic!("expected PolicyStale, got {other:?}"),
        }

        server_task.await.expect("server finished");
    }
}
