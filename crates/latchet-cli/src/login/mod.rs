//! `latchet login`: join a network by confirming this machine in a browser.
//!
//! The command asks the sign-in server for a short code, shows the link and
//! the code, and polls until the person confirms (or refuses) in the browser.
//! The server then hands back a one-time join key, and the node starts exactly
//! as `up --join` would start it. The key lives in memory, in a private file
//! when an installer asks for one, and nowhere else: it is never printed or
//! logged. Servers without the sign-in calls (a self-hosted one) answer 404 and
//! the command says to use a join key.

pub mod http;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use latchet_core::node::{Node, NodeConfig};
use latchet_core::state::{self, StateLocation};
use latchet_proto::discovery::JoinCredential;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeName;
use latchet_proto::naming;
use serde_json::{json, Value};

use crate::cli::UpArgs;
use crate::daemon::protocol::{self, Method};
use crate::daemon::view::StatusView;
use crate::sys;
use crate::sys::state_dir::InstalledScope;
use http::{HttpError, Response, Server};

const AUTHORIZE_PATH: &str = "/api/v1/device/authorize";
const TOKEN_PATH: &str = "/api/v1/device/token";
/// Added to the polling interval each time the server says to slow down.
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
/// No wait between polls is longer than this, whatever the server asks for.
const MAX_WAIT: Duration = Duration::from_secs(60);
/// The sign-in code lives at most this long, whatever the server says.
const MAX_LIFETIME: Duration = Duration::from_secs(1800);
/// How many answers in a row may fail before the command gives up.
const MAX_CONSECUTIVE_FAILURES: u32 = 5;
/// Longest value copied out of a server answer.
const MAX_FIELD_BYTES: usize = 1024;
/// Longest network display name shown to the person.
const MAX_DISPLAY_CHARS: usize = 128;

/// What the sign-in server returns for a new request.
#[derive(Clone, PartialEq, Eq)]
pub struct Authorization {
    device_code: String,
    /// The short code shown to the person, such as `BCDF-GHJK`.
    pub user_code: String,
    /// The page where the code is entered.
    pub verification_uri: String,
    /// The same page with the code filled in, when the server offers it.
    pub verification_uri_complete: Option<String>,
    /// Seconds between polls.
    pub interval: Duration,
    /// How long the code stays valid.
    pub expires_in: Duration,
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authorization")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .finish_non_exhaustive()
    }
}

impl Authorization {
    /// The link to show and open: the one with the code filled in if there is one.
    pub fn link(&self) -> &str {
        self.verification_uri_complete
            .as_deref()
            .unwrap_or(&self.verification_uri)
    }
}

/// The approval: a one-time join key and where it leads.
#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    join_key: String,
    /// Name of the network the person chose.
    pub network: String,
    /// Node name the person chose.
    pub node_name: String,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Grant")
            .field("network", &self.network)
            .field("node_name", &self.node_name)
            .finish_non_exhaustive()
    }
}

/// One answer of the token call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenOutcome {
    /// The person approved.
    Granted(Grant),
    /// Not yet.
    Pending,
    /// Polling too fast.
    SlowDown,
    /// The person refused.
    Denied,
    /// The code ran out.
    Expired,
    /// Too many requests; wait this long if the server said how long.
    RateLimited(Option<Duration>),
    /// The call failed; asking again may work.
    Unavailable,
    /// The server answered something this command cannot use.
    Broken,
}

/// The calls the polling loop needs, so tests can run it without a network.
pub(crate) trait Api {
    async fn token(&mut self, device_code: &str) -> TokenOutcome;
    async fn pause(&mut self, duration: Duration);
}

/// Polls until the person decides, the code expires or the server fails.
pub(crate) async fn wait_for_grant<A: Api>(
    api: &mut A,
    authorization: &Authorization,
) -> Result<Grant, ErrorObject> {
    let mut interval = authorization
        .interval
        .clamp(Duration::from_secs(1), MAX_WAIT);
    let lifetime = authorization.expires_in.min(MAX_LIFETIME);
    let mut elapsed = Duration::ZERO;
    let mut wait = interval;
    let mut failures = 0;
    let mut limited = 0;
    while elapsed < lifetime {
        api.pause(wait).await;
        elapsed += wait;
        wait = interval;
        match api.token(&authorization.device_code).await {
            TokenOutcome::Granted(grant) => return Ok(grant),
            TokenOutcome::Pending => {
                failures = 0;
                limited = 0;
            }
            TokenOutcome::SlowDown => {
                interval = (interval + SLOW_DOWN_STEP).min(MAX_WAIT);
                wait = interval;
            }
            TokenOutcome::Denied => return Err(denied()),
            TokenOutcome::Expired => return Err(expired()),
            TokenOutcome::RateLimited(retry_after) => {
                limited += 1;
                if limited >= MAX_CONSECUTIVE_FAILURES {
                    return Err(rate_limited());
                }
                wait = retry_after.unwrap_or(interval).clamp(interval, MAX_WAIT);
            }
            TokenOutcome::Unavailable => {
                failures += 1;
                if failures >= MAX_CONSECUTIVE_FAILURES {
                    return Err(unreachable_server());
                }
            }
            TokenOutcome::Broken => return Err(bad_answer()),
        }
    }
    Err(expired())
}

fn denied() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Forbidden,
        "The sign-in was refused in the browser, so this machine was not added.",
    )
    .with_hint(
        "Run latchet login again and confirm this machine, or ask an administrator to add it.",
    )
}

fn expired() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Timeout,
        "The sign-in code ran out before anyone confirmed it.",
    )
    .with_hint("Run latchet login again and confirm within a few minutes.")
}

fn rate_limited() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::RateLimited,
        "The sign-in server is receiving too many requests from this machine.",
    )
    .with_hint("Wait a minute, then run latchet login again.")
}

fn unreachable_server() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "The sign-in server stopped answering.",
    )
    .with_hint("Check the network connection, then run latchet login again.")
}

fn bad_answer() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "The sign-in server sent an answer this version of latchet cannot read.",
    )
    .with_hint("Update latchet, then run latchet login again.")
}

fn no_device_login() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Unsupported,
        "This server does not offer sign-in in a browser.",
    )
    .with_hint(
        "This server uses join keys; get one from its administrator and run: LATCHET_JOIN=KEY latchet up",
    )
}

fn connect_error(server: &Server, error: &HttpError) -> ErrorObject {
    let origin = server.origin();
    match error {
        HttpError::Tls(_) => ErrorObject::new(
            ErrorCode::TlsInvalid,
            format!("The certificate of {origin} was not accepted."),
        )
        .with_hint("Check the --server address and this machine's clock, then try again."),
        HttpError::Timeout => ErrorObject::new(
            ErrorCode::Timeout,
            format!("{origin} did not answer in time."),
        )
        .with_hint("Check the network connection, then run latchet login again."),
        HttpError::Connect(_) => ErrorObject::new(
            ErrorCode::ControlUnavailable,
            format!("Could not reach the sign-in server at {origin}."),
        )
        .with_hint("Check the network connection and the --server address, then try again."),
        HttpError::Malformed => bad_answer(),
    }
}

/// The error code a server answer carries, when it has a plain one.
fn answer_code(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let code = value.get("error")?.get("code")?.as_str()?;
    (code.len() <= 64
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
    .then(|| code.to_owned())
}

/// A text field from a server answer, kept only if it is short, printable ASCII.
fn field(value: &Value, name: &str) -> Option<String> {
    let text = value.get(name)?.as_str()?;
    (!text.is_empty()
        && text.len() <= MAX_FIELD_BYTES
        && text.bytes().all(|byte| byte.is_ascii_graphic()))
    .then(|| text.to_owned())
}

/// True for a link a browser may be pointed at: https, or http on this machine.
pub fn is_safe_link(link: &str) -> bool {
    let Some((tls, rest)) = link
        .strip_prefix("https://")
        .map(|rest| (true, rest))
        .or_else(|| link.strip_prefix("http://").map(|rest| (false, rest)))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    link.len() <= MAX_FIELD_BYTES
        && link.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'"' | b'\'' | b'<' | b'>' | b'`')
        })
        && !authority.is_empty()
        && !authority.contains('@')
        && (tls || Server::parse(&format!("http://{authority}")).is_ok())
}

fn parse_authorization(body: &[u8]) -> Result<Authorization, ErrorObject> {
    let value: Value = serde_json::from_slice(body).map_err(|_| bad_answer())?;
    let device_code = field(&value, "device_code").ok_or_else(bad_answer)?;
    let user_code = field(&value, "user_code").ok_or_else(bad_answer)?;
    let verification_uri = field(&value, "verification_uri")
        .filter(|link| is_safe_link(link))
        .ok_or_else(bad_answer)?;
    let verification_uri_complete = field(&value, "verification_uri_complete");
    if verification_uri_complete
        .as_deref()
        .is_some_and(|link| !is_safe_link(link))
    {
        return Err(bad_answer());
    }
    let seconds = |name: &str, default: u64| {
        value
            .get(name)
            .and_then(Value::as_u64)
            .map_or(default, |seconds| seconds)
    };
    Ok(Authorization {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        interval: Duration::from_secs(seconds("interval", 5))
            .clamp(Duration::from_secs(1), MAX_WAIT),
        expires_in: Duration::from_secs(seconds("expires_in", 600)).min(MAX_LIFETIME),
    })
}

/// True when `text` can safely be written into an environment file and a command line.
fn is_plain_token(text: &str, extra: &[u8]) -> bool {
    !text.is_empty()
        && text.len() <= MAX_FIELD_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn parse_grant(body: &[u8]) -> Option<Grant> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let join_key = field(&value, "join_key")?;
    let node_name = field(&value, "node_name")?;
    let network = display_text(value.get("network")?.as_str()?)?;
    let key_ok = (join_key.starts_with(naming::JOIN_TOKEN_PREFIX)
        || join_key.starts_with(naming::SHORT_JOIN_KEY_PREFIX))
        && is_plain_token(&join_key, b"._-");
    (key_ok && NodeName::parse(&node_name).is_ok()).then_some(Grant {
        join_key,
        network,
        node_name,
    })
}

/// A name meant for people (the network's display name): any text is fine, so spaces and
/// non-ASCII letters pass, but control characters are dropped so a server cannot steer the
/// terminal, and the length is capped.
fn display_text(text: &str) -> Option<String> {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISPLAY_CHARS)
        .collect();
    (!clean.trim().is_empty()).then_some(clean)
}

/// The answer of the token call, read from the HTTP response.
pub(crate) fn token_outcome(response: &Response) -> TokenOutcome {
    match response.status {
        200 => parse_grant(&response.body).map_or(TokenOutcome::Broken, TokenOutcome::Granted),
        429 => TokenOutcome::RateLimited(response.retry_after.map(Duration::from_secs)),
        400 => match answer_code(&response.body).as_deref() {
            Some("authorization_pending") => TokenOutcome::Pending,
            Some("slow_down") => TokenOutcome::SlowDown,
            Some("access_denied") => TokenOutcome::Denied,
            Some("expired_token") => TokenOutcome::Expired,
            _ => TokenOutcome::Broken,
        },
        500..=599 => TokenOutcome::Unavailable,
        _ => TokenOutcome::Broken,
    }
}

struct HttpApi<'a> {
    server: &'a Server,
}

impl Api for HttpApi<'_> {
    async fn token(&mut self, device_code: &str) -> TokenOutcome {
        let body = json!({ "device_code": device_code }).to_string();
        match self.server.post_json(TOKEN_PATH, &body).await {
            Ok(response) => token_outcome(&response),
            Err(HttpError::Malformed) => TokenOutcome::Broken,
            Err(_) => TokenOutcome::Unavailable,
        }
    }

    async fn pause(&mut self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Cuts text to `limit` characters and drops control characters.
fn clip(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect()
}

/// Longest network ID the sign-in server accepts as a hint.
const NETWORK_HINT_MAX: usize = 64;

/// Checks the text given to `--network`: an ID starts with a letter or digit
/// and contains only letters, digits, dashes and underscores, so nothing odd
/// (or looking like another CLI flag) reaches the request.
pub fn parse_network_hint(raw: &str) -> Result<String, String> {
    if raw
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && raw.len() <= NETWORK_HINT_MAX
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(raw.to_owned())
    } else {
        Err("a network ID starts with a letter or digit and uses letters, digits, dashes and underscores only, up to 64 characters; copy it from the panel".to_owned())
    }
}

/// The request body of the authorize call.
pub fn authorize_body(kind: Option<&str>, network: Option<&str>, name: Option<&str>) -> String {
    let hostname = clip(&latchet_core::control::hostname(), 100);
    let mut body = json!({
        "hostname": if hostname.is_empty() { "unknown".to_owned() } else { hostname },
        "os": clip(&latchet_core::control::platform_os(), 32),
        "arch": clip(&latchet_core::control::platform_arch(), 32),
        "version": clip(naming::PRODUCT_VERSION, 64),
    });
    if let Some(kind) = kind {
        body["kind"] = json!(kind);
    }
    if let Some(network) = network {
        body["network"] = json!(network);
    }
    if let Some(name) = name
        .map(|raw| clip(raw.trim(), 63))
        .filter(|value| !value.is_empty())
    {
        body["name"] = json!(name);
    }
    body.to_string()
}

async fn authorize(
    server: &Server,
    kind: Option<&str>,
    network: Option<&str>,
    name: Option<&str>,
) -> Result<Authorization, ErrorObject> {
    let response = match server
        .post_json(AUTHORIZE_PATH, &authorize_body(kind, network, name))
        .await
    {
        Ok(response) => response,
        Err(error @ (HttpError::Malformed | HttpError::Tls(_) | HttpError::Connect(_))) => {
            if server.looks_like_control_plane().await {
                return Err(no_device_login());
            }
            return Err(connect_error(server, &error));
        }
        Err(error) => return Err(connect_error(server, &error)),
    };
    match response.status {
        200 => parse_authorization(&response.body),
        404 => Err(no_device_login()),
        429 => Err(rate_limited()),
        _ => Err(ErrorObject::new(
            ErrorCode::ControlUnavailable,
            match answer_code(&response.body) {
                Some(code) => format!(
                    "The sign-in server refused the request ({code}, HTTP {}).",
                    response.status
                ),
                None => format!(
                    "The sign-in server answered with an error (HTTP {}).",
                    response.status
                ),
            },
        )
        .with_hint("Try again in a minute; if it keeps failing, check the --server address.")),
    }
}

/// The last line of the sign-in section, printed once the link and code are shown.
pub const WAITING_LINE: &str = "Waiting for you to confirm in the browser...";

/// The lines shown to a person before the wait, link first. The link is on a line
/// of its own, indented, so copying the line copies only the link.
pub fn human_lines(authorization: &Authorization) -> [String; 5] {
    [
        "Open this link to sign in:".to_owned(),
        String::new(),
        format!("    {}", authorization.link()),
        String::new(),
        format!("Your code: {}", authorization.user_code),
    ]
}

/// The first JSON line: where to go and which code to expect.
pub fn pending_json(authorization: &Authorization) -> Value {
    json!({
        "login": "pending",
        "verification_uri": authorization.verification_uri,
        "verification_uri_complete": authorization.verification_uri_complete,
        "user_code": authorization.user_code,
        "expires_in": authorization.expires_in.as_secs(),
    })
}

/// The JSON line once the person approved. It never carries the key.
pub fn approved_json(grant: &Grant) -> Value {
    json!({
        "login": "approved",
        "network": grant.network,
        "node": grant.node_name,
    })
}

/// The options of `latchet login` that are about the sign-in itself.
pub struct LoginOptions<'a> {
    /// Print the link and code without opening a browser.
    pub no_browser: bool,
    /// Where an installer wants the join key saved.
    pub env_file: Option<PathBuf>,
    /// The kind of node the installer says this is.
    pub kind: Option<&'a str>,
    /// The network the installer came from, offered to the person as the default choice.
    pub network: Option<&'a str>,
}

/// What `latchet login` does after the options are known.
pub async fn login_command(
    server: &str,
    options: LoginOptions<'_>,
    mut args: UpArgs,
    state_dir: PathBuf,
    join: Option<String>,
    json_output: bool,
) -> Result<ExitCode, ErrorObject> {
    let LoginOptions {
        no_browser,
        env_file,
        kind,
        network,
    } = options;
    // Asked first: on a device that is in a network already, both a sign-in
    // and a join key add another one.
    let here = if env_file.is_none() && !args.ephemeral {
        running_node(&state_dir, join.is_some()).await?
    } else {
        None
    };
    if let (Some(here), Some(key)) = (&here, &join) {
        only_name_given(&args)?;
        // A key left in the environment looks like one given on purpose, so
        // say what is about to happen before the key is used.
        if !json_output {
            let from_env = std::env::var(naming::JOIN_TOKEN_ENV).is_ok_and(|value| &value == key);
            eprintln!("{}", joining_line(here, key, from_env));
        }
        return join_running(&state_dir, here, key, args.name.as_deref(), json_output).await;
    }
    if join.is_some() || args.join_file.is_some() {
        let with_key =
            sys::state_dir::join_key_command(sys::state_dir::install_scope(&state_dir), &state_dir);
        let hint = if join.is_some()
            && std::env::var_os("LATCHET_JOIN").is_some_and(|v| !v.is_empty())
        {
            if crate::sys::proxy_detect::powershell_default() {
                format!("LATCHET_JOIN is set in your environment. Unset it (`Remove-Item Env:LATCHET_JOIN`) to sign in with a browser, or join with the key: {with_key}")
            } else {
                format!("LATCHET_JOIN is set in your environment. Unset it (`unset LATCHET_JOIN`) to sign in with a browser, or join with the key: {with_key}")
            }
        } else {
            format!("Leave the key out to sign in, or join with the key: {with_key}")
        };
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "latchet login signs in with your account, so it takes no join key.",
        )
        .with_hint(hint));
    }
    let kind = kind.map(sys::node_kind::NodeKind::parse).transpose()?;
    let server = Server::parse(server).map_err(|reason| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The sign-in server address is not usable: {reason}."),
        )
        .with_hint(format!(
            "Pass --server with an https:// address, for example {}.",
            naming::login_base()
        ))
    })?;
    match &here {
        Some(here) => {
            only_name_given(&args)?;
            if !json_output {
                eprintln!("This device is in {here}. Signing in adds another network; it stays in this one too.");
            }
        }
        None => refuse_if_already_a_node(&state_dir, args.ephemeral).await?,
    }
    let installed_service = if here.is_none() && env_file.is_none() && !args.ephemeral {
        sys::state_dir::installed_service_for(&state_dir)
    } else {
        None
    };
    if here.is_none()
        && env_file.is_none()
        && installed_service.is_none()
        && !args.ephemeral
        && !args.tun
        && args.local_proxy.is_none()
        && !state_dir.join(state::NODE_CONFIG_FILE).exists()
        && sys::uninstall::is_elevated()
    {
        args.tun = true;
    }
    crate::cli::check_up_args(&args)?;
    let exit_node_arg = args
        .exit_node
        .as_ref()
        .map(|opt| crate::daemon::settings::ExitNodeStart::parse_flag(opt.as_deref()))
        .transpose()?;
    if exit_node_arg
        .as_ref()
        .is_some_and(crate::daemon::settings::ExitNodeStart::is_enabled)
        && !args.tun
    {
        let saved = if args.ephemeral {
            state::NodePreferences::default()
        } else {
            state::load_preferences(&StateLocation::directory(state_dir.clone()))?
        };
        if !saved.tun {
            return Err(crate::daemon::settings::exit_node_needs_tun());
        }
    }
    if installed_service.is_some() {
        if args.bypass_mark.is_some()
            || args.tun_userspace
            || args.dns == Some(crate::cli::DnsMode::ResolvConf)
            || args.dns_listen.is_some()
            || args.config.is_some()
            || !args.expose.is_empty()
            || !args.forward.is_empty()
            || args.forward_bind.is_some()
            || args.cross_org_dir.is_some()
            || args.state_secret.is_some()
            || args.status_configmap.is_some()
            || args.hostname.is_some()
        {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The installed service can only take --name, --tun, --exit-node, --dns=auto, --local-proxy, --router, --gateway and --relay from login.",
            )
            .with_hint("Put other options in the service start command or use --state-dir with a separate directory."));
        }
        ensure_state_dir_writable(&state_dir)?;
    }

    let authorization = authorize(
        &server,
        kind.map(sys::node_kind::NodeKind::as_str),
        network,
        args.name.as_deref(),
    )
    .await
    .map_err(|error| {
        if error.code != ErrorCode::Unsupported {
            return error;
        }
        // With --env-file the installer is calling, and it is what takes
        // the key.
        let scope = if env_file.is_none() {
            sys::state_dir::install_scope(&state_dir)
        } else if sys::state_dir::user_installer_state_dir().as_deref() == Some(&state_dir) {
            Some(InstalledScope::User)
        } else {
            Some(InstalledScope::System)
        };
        error.with_hint(format!(
            "This server uses join keys; get one from its administrator and run: {}",
            sys::state_dir::join_key_command(scope, &state_dir)
        ))
    })?;
    if json_output {
        println!("{}", pending_json(&authorization));
    } else {
        for line in human_lines(&authorization) {
            eprintln!("{line}");
        }
    }
    if !no_browser
        && sys::browser::available()
        && !sys::browser::open(authorization.link())
        && !json_output
    {
        eprintln!("The browser could not be opened. Open the link above yourself.");
    }
    if !json_output {
        eprintln!("{WAITING_LINE}");
    }

    let grant = wait_for_grant(&mut HttpApi { server: &server }, &authorization).await?;
    if json_output {
        println!("{}", approved_json(&grant));
    } else if env_file.is_none() {
        // With --env-file the installer that called this prints the result.
        eprintln!();
        eprintln!(
            "Confirmed. Joining {} as {}.",
            grant.network, grant.node_name
        );
    }
    // The browser approval decides the final node name; --name was only a hint.
    let name = grant.node_name.clone();
    if let Some(path) = env_file {
        let text = format!(
            "{}={}\n{}={name}\nLATCHET_NETWORK={}\n",
            naming::JOIN_TOKEN_ENV,
            grant.join_key,
            "LATCHET_NAME",
            grant.network
        );
        if !is_plain_token(&name, b"-") {
            return Err(ErrorObject::new(
                ErrorCode::InvalidName,
                "The chosen node name is not a valid node name.",
            )
            .with_hint("Pass --name with lowercase letters, digits and hyphens."));
        }
        sys::private_file::write_new(&path, text.as_bytes()).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "The join key could not be saved to {}: {error}.",
                    path.display()
                ),
            )
            .with_hint("Pass a path that does not exist yet in a directory only you can read.")
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(here) = &here {
        let key = &grant.join_key;
        return join_running(&state_dir, here, key, Some(&name), json_output).await;
    }
    if let Some(scope) = installed_service {
        return register_for_installed_service(scope, args, state_dir, grant, name, json_output)
            .await;
    }
    args.name = Some(name);
    crate::cli::start_up(args, state_dir, Some(grant.join_key), json_output).await
}

/// What is said before a join key adds a network. The key names its server,
/// not its network: one server can have many.
fn joining_line(here: &str, key: &str, from_env: bool) -> String {
    let server = match JoinCredential::parse(key) {
        Ok(JoinCredential::Token(token)) => token
            .endpoints()
            .first()
            .map(|endpoint| format!(" of the server {}:{}", endpoint.host(), endpoint.port())),
        Ok(JoinCredential::Short(short)) => Some(format!(" from {}", short.domain())),
        Err(_) => None,
    };
    let source = if from_env {
        format!(" in {}", naming::JOIN_TOKEN_ENV)
    } else {
        String::new()
    };
    format!(
        "Adding another network with the join key{source}{}. This device stays in {here}.",
        server.unwrap_or_default()
    )
}

/// The networks the running daemon is in, as text, or none when no daemon
/// runs or it is in no network.
///
/// With a join key, a node that is registered and does not answer is an error:
/// only a running one can add the network.
async fn running_node(state_dir: &Path, with_key: bool) -> Result<Option<String>, ErrorObject> {
    let networks = match crate::network_report::list(state_dir).await {
        Ok(networks) => networks,
        // What is wrong is reported by the check for a machine that is a node.
        Err(error) => return no_network_list(state_dir, with_key, error).map(|()| None),
    };
    let names: Vec<String> = networks
        .into_iter()
        .map(|network| network.network.suffix)
        .collect();
    // A node that has never been connected since its start lists no network yet.
    // It must not be taken for one that is in none: a new registration would
    // replace the one it has.
    if names.is_empty() && sys::state_dir::has_registration(state_dir) {
        let status =
            protocol::call_typed_once::<StatusView>(state_dir, Method::Status, json!({})).await;
        if status.is_ok_and(|status| status.control.state == "connecting") {
            return Err(still_connecting());
        }
    }
    Ok((!names.is_empty()).then(|| names.join(", ")))
}

fn still_connecting() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "This device is still connecting to the network it is in.",
    )
    .with_hint(
        "To add another network, run latchet login again once latchet status shows it is connected. If the server of this network is gone for good, leave the network with latchet logout --network NAME --force first.",
    )
}

/// Which failures to ask the daemon for its networks end the command.
fn no_network_list(
    state_dir: &Path,
    with_key: bool,
    error: ErrorObject,
) -> Result<(), ErrorObject> {
    match error.code {
        // What is wrong is reported by the check for a machine that is a node.
        ErrorCode::VersionUnsupported => Err(error),
        // Without this, a key would be refused as if no daemon ran.
        ErrorCode::PermissionDenied if with_key => Err(login_permission_error(state_dir)),
        _ if with_key && sys::state_dir::has_registration(state_dir) => Err(error),
        _ => Ok(()),
    }
}

/// Refuses options that are about the whole device: joining another network
/// must not change how it runs.
fn only_name_given(args: &UpArgs) -> Result<(), ErrorObject> {
    let UpArgs {
        name: _,
        tun,
        dns,
        dns_listen,
        local_proxy,
        tun_userspace,
        ephemeral: _,
        gateway,
        router,
        router_cidrs,
        relay,
        cross_org_dir,
        bypass_mark,
        exit_node,
        join_file,
        config,
        expose,
        forward,
        state_secret,
        state_secret_namespace: _,
        hostname,
        forward_bind,
        status_configmap,
        status_configmap_namespace: _,
    } = args;
    let other = *tun
        || dns.is_some()
        || dns_listen.is_some()
        || local_proxy.is_some()
        || *tun_userspace
        || *gateway
        || *router
        || router_cidrs.is_some()
        || relay.is_some()
        || cross_org_dir.is_some()
        || bypass_mark.is_some()
        || exit_node.is_some()
        || join_file.is_some()
        || config.is_some()
        || !expose.is_empty()
        || !forward.is_empty()
        || state_secret.is_some()
        || hostname.is_some()
        || forward_bind.is_some()
        || status_configmap.is_some();
    if !other {
        return Ok(());
    }
    Err(ErrorObject::new(
        ErrorCode::InvalidArgument,
        "This device is in a network already, so joining another takes only --name.",
    )
    .with_hint("Settings belong to the whole device: change them with latchet set. Publish and forward ports with latchet expose and latchet forward."))
}

/// Hands the join key to the running daemon, which joins the network beside
/// the ones it is in.
async fn join_running(
    state_dir: &Path,
    here: &str,
    key: &str,
    name: Option<&str>,
    json_output: bool,
) -> Result<ExitCode, ErrorObject> {
    let joined: crate::daemon::view::JoinedView = protocol::call_typed_once(
        state_dir,
        Method::Join,
        json!({ "token": key, "name": name }),
    )
    .await?;
    let suffix = &joined.network.suffix;
    if json_output {
        println!(
            "{}",
            json!({
                "login": "joined",
                "network": joined.network,
                "node": joined.node,
                "name": joined.name,
            })
        );
        return Ok(ExitCode::SUCCESS);
    }
    match &joined.name {
        Some(name) => println!("Joined {suffix} as {name}. This device stays in {here}."),
        None => println!("Joined {suffix}. This device stays in {here}."),
    }
    let status: StatusView = protocol::call_typed_once(
        state_dir,
        Method::Status,
        json!({ "network": joined.network.id }),
    )
    .await?;
    for inactive in &status.inactive {
        println!(
            "Not used here: {}",
            crate::network_report::inactive_text(inactive)
        );
    }
    println!("Reach its nodes by their full name, for example NODE.{suffix}. List them with: latchet peers --network {suffix}");
    Ok(ExitCode::SUCCESS)
}

fn login_permission_error(state_dir: &Path) -> ErrorObject {
    let is_system = sys::state_dir::system_state_dir().as_deref() == Some(state_dir);
    let hint = if is_system {
        sys::state_dir::system_login_permission_hint()
    } else {
        String::from(
            "Run as the user that owns that state directory, or pass --state-dir DIRECTORY.",
        )
    };
    ErrorObject::new(
        ErrorCode::PermissionDenied,
        format!(
            "Cannot access or write node identity in {}.",
            state_dir.display()
        ),
    )
    .with_hint(hint)
}

fn ensure_state_dir_writable(state_dir: &Path) -> Result<(), ErrorObject> {
    match sys::state_dir::check_state_dir_writable(state_dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(login_permission_error(state_dir))
        }
        Err(error) => Err(ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The state directory {} is not writable: {error}.",
                state_dir.display()
            ),
        )),
    }
}

/// Registers the node in `state_dir` for an installed system or per-user
/// service, shuts down the temporary registration connection without logging
/// out, and starts (or prompts to start) the service.
async fn register_for_installed_service(
    scope: InstalledScope,
    args: UpArgs,
    state_dir: PathBuf,
    grant: Grant,
    name: String,
    json_output: bool,
) -> Result<ExitCode, ErrorObject> {
    let parsed_name = NodeName::parse(&name).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidName,
            "The chosen node name is not a valid node name.",
        )
        .with_hint("Pass --name with lowercase letters, digits and hyphens.")
    })?;
    let credential = JoinCredential::parse(&grant.join_key).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidJoinToken,
            format!("The sign-in server returned an unusable join key: {error}."),
        )
        .with_hint("Run latchet login again.")
    })?;
    latchet_core::sys::create_private_dir(&state_dir).map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            login_permission_error(&state_dir)
        } else {
            ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "The state directory {} could not be created: {error}.",
                    state_dir.display()
                ),
            )
        }
    })?;
    let location = StateLocation::directory(state_dir.clone());
    let mut unresolved_exit_name: Option<String> = None;
    if args.router
        || args.tun
        || args.exit_node.is_some()
        || args.gateway
        || args.local_proxy.is_some()
        || args.relay.is_some()
    {
        let mut preferences = state::load_preferences(&location)?;
        if args.router {
            preferences.router = true;
        }
        if args.tun {
            preferences.tun = true;
        }
        if let Some(opt) = args.exit_node.as_ref() {
            match crate::daemon::settings::ExitNodeStart::parse_flag(opt.as_deref())? {
                crate::daemon::settings::ExitNodeStart::Keep => {
                    if preferences.exit_node_preference().is_off() {
                        preferences.set_exit_node_preference(state::ExitNodePreference::Auto);
                    }
                }
                crate::daemon::settings::ExitNodeStart::Explicit(
                    crate::daemon::settings::ExitNodeArg::Off,
                ) => {
                    preferences.set_exit_node_preference(state::ExitNodePreference::Off);
                }
                crate::daemon::settings::ExitNodeStart::Explicit(
                    crate::daemon::settings::ExitNodeArg::Auto,
                ) => {
                    preferences.set_exit_node_preference(state::ExitNodePreference::Auto);
                }
                crate::daemon::settings::ExitNodeStart::Explicit(
                    crate::daemon::settings::ExitNodeArg::Peer(peer),
                ) => {
                    if let Ok(key) = latchet_proto::identity::NodeId::from_hex(&peer) {
                        preferences
                            .set_exit_node_preference(state::ExitNodePreference::Pinned(key));
                    } else {
                        unresolved_exit_name = Some(peer);
                    }
                }
            }
        }
        if args.gateway {
            preferences.gateway = true;
        }
        if let Some(addr) = args.local_proxy {
            preferences.local_proxy = Some(addr);
        }
        if let Some(relay) = args.relay {
            preferences.relay = Some(matches!(relay, crate::cli::RelayMode::On));
        }
        state::save_preferences(&location, &preferences)?;
        let given = [
            ("router", args.router),
            ("exit-node", args.exit_node.is_some()),
            ("gateway", args.gateway),
            ("relay", args.relay.is_some()),
        ];
        for (name, _) in given.iter().filter(|(_, given)| *given) {
            state::note_chosen(&location, name)?;
        }
    }

    let config = NodeConfig::new(location.clone())
        .with_daemon(true)
        .with_join(credential)
        .with_name(parsed_name)
        .with_router(args.router);

    let node = Node::start(config).await?;
    let assigned_name = node
        .name()
        .map(|value| value.as_str().to_owned())
        .unwrap_or(name);
    let resolve_exit_result = if let Some(peer_name) = unresolved_exit_name.as_deref() {
        let mut events = node.events();
        let map = if let Some(map) = node.netmap() {
            Some(map)
        } else {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(event) = events.recv().await {
                    if matches!(event, latchet_core::node::NodeEvent::NetmapApplied { .. }) {
                        break;
                    }
                }
            })
            .await;
            node.netmap()
        };
        match map {
            Some(map) => crate::sys::tun_bridge::exit::resolve_exit_router(&map, peer_name)
                .and_then(|(key, _)| {
                    let mut preferences = state::load_preferences(&location)?;
                    preferences.set_exit_node_preference(state::ExitNodePreference::Pinned(key));
                    state::save_preferences(&location, &preferences)
                }),
            None => Err(ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!(
                    "Joined the network, but no network map arrived in time to resolve exit node {peer_name:?}."
                ),
            )
            .with_hint("Run latchet set exit-node <peer> once the service is running.")),
        }
    } else {
        Ok(())
    };
    let _ = node.shutdown().await;
    resolve_exit_result?;

    if !sys::state_dir::has_registration(&state_dir) {
        return Err(ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "Node registration succeeded, but state.json was not written to {}.",
                state_dir.display()
            ),
        )
        .with_hint("Check permissions and free disk space, then run latchet login again."));
    }
    crate::daemon::settle_former_network(&state_dir)?;

    let service_started = tokio::task::spawn_blocking(move || {
        sys::service::try_start_installed_service(scope).is_ok()
    })
    .await
    .unwrap_or(false);

    if json_output {
        println!(
            "{}",
            service_saved_json(&grant, &assigned_name, &state_dir, scope, service_started)
        );
    } else {
        for line in service_login_lines(&assigned_name, &state_dir, scope, service_started) {
            println!("{line}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn service_start_command(scope: InstalledScope, state_dir: &Path) -> String {
    match scope {
        InstalledScope::System => sys::state_dir::system_start_command(),
        InstalledScope::User => sys::state_dir::user_start_command(true, state_dir),
    }
}

/// Human lines printed after `latchet login` saves identity for an installed
/// system or per-user service.
fn service_login_lines(
    assigned_name: &str,
    state_dir: &Path,
    scope: InstalledScope,
    service_started: bool,
) -> Vec<String> {
    let label = match scope {
        InstalledScope::System => "the Latchet system service",
        InstalledScope::User => "the Latchet user service",
    };
    let mut lines = vec![format!(
        "Saved node identity for {assigned_name} in {}.",
        state_dir.display()
    )];
    if service_started {
        lines.push(format!("Started {label}."));
        lines.push(String::from("Check status with: latchet status"));
    } else {
        let start_cmd = service_start_command(scope, state_dir);
        let title = match scope {
            InstalledScope::System => "The Latchet system service",
            InstalledScope::User => "The Latchet user service",
        };
        lines.push(format!(
            "{title} is not running. Start it with: {start_cmd}"
        ));
    }
    lines
}

/// JSON line printed after `latchet login --json` saves identity for an
/// installed service. Never carries the join key.
fn service_saved_json(
    grant: &Grant,
    assigned_name: &str,
    state_dir: &Path,
    scope: InstalledScope,
    service_started: bool,
) -> Value {
    let mut value = json!({
        "login": "saved",
        "network": grant.network,
        "node": assigned_name,
        "state_dir": state_dir.display().to_string(),
        "service_started": service_started,
    });
    if !service_started {
        value["start_command"] = json!(service_start_command(scope, state_dir));
    }
    value
}

/// Stops early when this machine is already a live node, so nobody signs in
/// for nothing. A running daemon whose membership already ended (`node_removed`
/// or `node_expired`) is stopped and its dead identity cleared so re-login can
/// proceed without manual cleanup.
async fn refuse_if_already_a_node(state_dir: &Path, ephemeral: bool) -> Result<(), ErrorObject> {
    match protocol::call_typed_once::<StatusView>(state_dir, Method::Status, json!({})).await {
        Ok(status) => {
            let ended = status.control.state == "failed"
                && matches!(
                    status.control.code.as_deref(),
                    Some("node_removed" | "node_expired")
                );
            if ended {
                let _ = protocol::call_once(state_dir, Method::Down, json!({})).await;
                for _ in 0..30 {
                    if protocol::call_typed_once::<StatusView>(state_dir, Method::Status, json!({}))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if !ephemeral {
                    if let Ok(node_id) = latchet_proto::identity::NodeId::from_hex(&status.node) {
                        let _ = latchet_core::state::clear_identity_if_matches(
                            &latchet_core::state::StateLocation::directory(state_dir.to_path_buf()),
                            node_id,
                        );
                    }
                }
                return Ok(());
            }
            return Err(ErrorObject::new(
                ErrorCode::AlreadyRunning,
                "This machine is already a node.",
            )
            .with_hint("To sign in as a new node, run latchet logout first, then latchet login."));
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            return Err(login_permission_error(state_dir));
        }
        Err(_) => {}
    }
    if !ephemeral {
        if let Some(sdk) = latchet_core::state::active_sdk_process(state_dir) {
            return Err(protocol::sdk_process_running_error(
                state_dir,
                &sdk,
                protocol::SdkCliAction::Login,
            ));
        }
        match sys::state_dir::registration_state(state_dir) {
            Some(true) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "This machine is already a node, and its daemon is not running.",
                )
                .with_hint(
                    "To join another network too, start the daemon first, then run latchet login. To sign in as a new node, run latchet logout first.",
                ));
            }
            None => return Err(login_permission_error(state_dir)),
            Some(false) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct Script {
        answers: VecDeque<TokenOutcome>,
        pauses: Vec<Duration>,
        asked: Vec<String>,
    }

    impl Script {
        fn new(answers: Vec<TokenOutcome>) -> Self {
            Self {
                answers: answers.into(),
                pauses: Vec::new(),
                asked: Vec::new(),
            }
        }
    }

    impl Api for Script {
        async fn token(&mut self, device_code: &str) -> TokenOutcome {
            self.asked.push(device_code.to_owned());
            self.answers.pop_front().unwrap_or(TokenOutcome::Pending)
        }

        async fn pause(&mut self, duration: Duration) {
            self.pauses.push(duration);
        }
    }

    fn authorization() -> Authorization {
        Authorization {
            device_code: "device-code-value".to_owned(),
            user_code: "BCDF-GHJK".to_owned(),
            verification_uri: "https://app.latchet.dev/device".to_owned(),
            verification_uri_complete: Some(
                "https://app.latchet.dev/device?code=BCDF-GHJK".to_owned(),
            ),
            interval: Duration::from_secs(5),
            expires_in: Duration::from_secs(600),
        }
    }

    fn grant() -> Grant {
        Grant {
            join_key: "latchet1_secretsecretsecret".to_owned(),
            network: "acme".to_owned(),
            node_name: "laptop".to_owned(),
        }
    }

    fn secs(values: &[u64]) -> Vec<Duration> {
        values
            .iter()
            .map(|value| Duration::from_secs(*value))
            .collect()
    }

    #[tokio::test]
    async fn pending_then_slow_down_backs_off_then_succeeds() {
        let mut api = Script::new(vec![
            TokenOutcome::Pending,
            TokenOutcome::SlowDown,
            TokenOutcome::Pending,
            TokenOutcome::SlowDown,
            TokenOutcome::Granted(grant()),
        ]);
        let result = wait_for_grant(&mut api, &authorization())
            .await
            .expect("grant");
        assert_eq!(result, grant());
        // Each slow_down adds five seconds to the interval, from the next wait on.
        assert_eq!(api.pauses, secs(&[5, 5, 10, 10, 15]));
        assert!(api.asked.iter().all(|code| code == "device-code-value"));
    }

    #[tokio::test]
    async fn a_refusal_ends_the_wait() {
        let mut api = Script::new(vec![TokenOutcome::Pending, TokenOutcome::Denied]);
        let error = wait_for_grant(&mut api, &authorization())
            .await
            .expect_err("denied");
        assert_eq!(error.code, ErrorCode::Forbidden);
        assert!(error.message.contains("refused"), "{}", error.message);
        assert!(!error.hint.is_empty());
        assert_eq!(api.pauses.len(), 2);
    }

    #[tokio::test]
    async fn an_expired_code_says_to_log_in_again() {
        let mut api = Script::new(vec![TokenOutcome::Expired]);
        let error = wait_for_grant(&mut api, &authorization())
            .await
            .expect_err("expired");
        assert_eq!(error.code, ErrorCode::Timeout);
        assert!(error.hint.contains("latchet login"), "{}", error.hint);
    }

    #[tokio::test]
    async fn the_wait_ends_when_the_lifetime_runs_out() {
        let mut short = authorization();
        short.expires_in = Duration::from_secs(20);
        let mut api = Script::new(Vec::new());
        let error = wait_for_grant(&mut api, &short).await.expect_err("expired");
        assert_eq!(error.code, ErrorCode::Timeout);
        assert_eq!(api.pauses, secs(&[5, 5, 5, 5]));
    }

    #[tokio::test]
    async fn rate_limiting_honours_retry_after_then_gives_up() {
        let mut api = Script::new(vec![
            TokenOutcome::RateLimited(Some(Duration::from_secs(30))),
            TokenOutcome::Pending,
            TokenOutcome::Granted(grant()),
        ]);
        wait_for_grant(&mut api, &authorization())
            .await
            .expect("grant");
        assert_eq!(api.pauses, secs(&[5, 30, 5]));

        let mut api = Script::new(vec![TokenOutcome::RateLimited(None); 5]);
        let error = wait_for_grant(&mut api, &authorization())
            .await
            .expect_err("limited");
        assert_eq!(error.code, ErrorCode::RateLimited);

        // A hostile Retry-After cannot park the command for an hour.
        let mut api = Script::new(vec![
            TokenOutcome::RateLimited(Some(Duration::from_secs(3600))),
            TokenOutcome::Granted(grant()),
        ]);
        wait_for_grant(&mut api, &authorization())
            .await
            .expect("grant");
        assert_eq!(api.pauses, secs(&[5, 60]));
    }

    #[tokio::test]
    async fn failures_in_a_row_stop_the_wait_but_one_is_forgiven() {
        let mut api = Script::new(vec![
            TokenOutcome::Unavailable,
            TokenOutcome::Pending,
            TokenOutcome::Unavailable,
            TokenOutcome::Granted(grant()),
        ]);
        wait_for_grant(&mut api, &authorization())
            .await
            .expect("grant");
        let mut api = Script::new(vec![TokenOutcome::Unavailable; 5]);
        let error = wait_for_grant(&mut api, &authorization())
            .await
            .expect_err("down");
        assert_eq!(error.code, ErrorCode::ControlUnavailable);
        let mut api = Script::new(vec![TokenOutcome::Broken]);
        assert!(wait_for_grant(&mut api, &authorization()).await.is_err());
    }

    fn response(status: u16, body: &str) -> Response {
        Response {
            status,
            retry_after: None,
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn token_answers_map_to_outcomes() {
        let error =
            |code: &str| format!(r#"{{"error":{{"code":"{code}","message":"m","hint":"h"}}}}"#);
        assert_eq!(
            token_outcome(&response(400, &error("authorization_pending"))),
            TokenOutcome::Pending
        );
        assert_eq!(
            token_outcome(&response(400, &error("slow_down"))),
            TokenOutcome::SlowDown
        );
        assert_eq!(
            token_outcome(&response(400, &error("access_denied"))),
            TokenOutcome::Denied
        );
        assert_eq!(
            token_outcome(&response(400, &error("expired_token"))),
            TokenOutcome::Expired
        );
        assert_eq!(
            token_outcome(&response(400, &error("other"))),
            TokenOutcome::Broken
        );
        assert_eq!(token_outcome(&response(502, "")), TokenOutcome::Unavailable);
        let mut limited = response(429, &error("rate_limited"));
        limited.retry_after = Some(9);
        assert_eq!(
            token_outcome(&limited),
            TokenOutcome::RateLimited(Some(Duration::from_secs(9)))
        );
        let granted = token_outcome(&response(
            200,
            r#"{"join_key":"latchet1_abc","network":"acme","node_name":"laptop"}"#,
        ));
        assert!(matches!(granted, TokenOutcome::Granted(grant) if grant.node_name == "laptop"));
    }

    #[test]
    fn a_network_display_name_may_contain_spaces_and_is_cleaned() {
        let body = |network: &str| {
            format!(r#"{{"join_key":"latchet1_abc","network":"{network}","node_name":"laptop"}}"#)
        };
        let granted = token_outcome(&response(200, &body("reauth-net mwqrb1ccd")));
        assert!(
            matches!(granted, TokenOutcome::Granted(grant) if grant.network == "reauth-net mwqrb1ccd")
        );
        let cleaned = token_outcome(&response(200, &body(r"my\u001b[31m net\n")));
        assert!(matches!(cleaned, TokenOutcome::Granted(grant) if grant.network == "my[31m net"));
        assert_eq!(
            token_outcome(&response(200, &body("  "))),
            TokenOutcome::Broken
        );
    }

    #[test]
    fn a_grant_with_odd_characters_is_refused() {
        for body in [
            r#"{"join_key":"latchet1_abc","network":"acme","node_name":"Laptop"}"#,
            r#"{"join_key":"latchet1_abc def","network":"acme","node_name":"laptop"}"#,
            r#"{"join_key":"latchet1_abc","network":"acme","node_name":"lap\ntop"}"#,
            r#"{"join_key":"latchet1_abc","network":"acme","node_name":"Laptop;rm"}"#,
            r#"{"join_key":"notakey","network":"acme","node_name":"laptop"}"#,
            r#"{"join_key":"latchet1_abc","network":"acme"}"#,
        ] {
            assert_eq!(
                token_outcome(&response(200, body)),
                TokenOutcome::Broken,
                "{body}"
            );
        }
    }

    #[test]
    fn the_link_and_code_are_printed_and_the_key_never_is() {
        let authorization = authorization();
        let lines = human_lines(&authorization);
        assert_eq!(lines[0], "Open this link to sign in:");
        assert_eq!(lines[1], "");
        assert_eq!(
            lines[2],
            "    https://app.latchet.dev/device?code=BCDF-GHJK"
        );
        assert_eq!(lines[3], "");
        assert_eq!(lines[4], "Your code: BCDF-GHJK");
        let pending = pending_json(&authorization);
        assert_eq!(pending["login"], "pending");
        assert_eq!(pending["user_code"], "BCDF-GHJK");
        assert!(pending.get("device_code").is_none());

        let grant = grant();
        let approved = approved_json(&grant).to_string();
        assert!(approved.contains("laptop") && approved.contains("acme"));
        let everything = format!(
            "{lines:?} {pending} {approved} {:?} {:?}",
            grant, authorization
        );
        assert!(!everything.contains("secretsecret"), "{everything}");
        assert!(!everything.contains("device-code-value"), "{everything}");
    }

    #[test]
    fn the_plain_link_is_used_when_there_is_no_complete_one() {
        let mut bare = authorization();
        bare.verification_uri_complete = None;
        assert_eq!(bare.link(), "https://app.latchet.dev/device");
    }

    #[test]
    fn authorization_answers_are_checked() {
        let good = r#"{"device_code":"abc","user_code":"BCDF-GHJK","verification_uri":"https://app.latchet.dev/device","verification_uri_complete":"https://app.latchet.dev/device?code=BCDF-GHJK","interval":5,"expires_in":600}"#;
        let parsed = parse_authorization(good.as_bytes()).expect("parse");
        assert_eq!(parsed.interval, Duration::from_secs(5));
        assert_eq!(parsed.expires_in, Duration::from_secs(600));
        let hostile = good.replace("https://app.latchet.dev/device?", "javascript:alert(1)//?");
        assert!(parse_authorization(hostile.as_bytes()).is_err());
        let plain = good.replace(
            "\"https://app.latchet.dev/device\"",
            "\"http://evil.example/device\"",
        );
        assert!(parse_authorization(plain.as_bytes()).is_err());
        let huge = good.replace("600", "99999999");
        assert_eq!(
            parse_authorization(huge.as_bytes())
                .expect("parse")
                .expires_in,
            MAX_LIFETIME
        );
    }

    #[test]
    fn links_for_the_browser_are_https_or_local() {
        assert!(is_safe_link(
            "https://app.latchet.dev/device?code=ABCD-EFGH"
        ));
        assert!(is_safe_link("http://127.0.0.1:8080/device"));
        assert!(!is_safe_link("http://app.latchet.dev/device"));
        assert!(!is_safe_link("https://app.latchet.dev/a b"));
        assert!(!is_safe_link("https://app.latchet.dev/\"&calc"));
        assert!(!is_safe_link("https://user\x40app.latchet.dev/"));
        assert!(!is_safe_link("file:///etc/passwd"));
    }

    #[test]
    fn the_authorize_body_fits_the_server_limits() {
        let body: Value = serde_json::from_str(&authorize_body(None, None, None)).expect("json");
        for (name, limit) in [("hostname", 100), ("os", 32), ("arch", 32), ("version", 64)] {
            let text = body[name].as_str().expect(name);
            assert!(!text.is_empty() && text.len() <= limit, "{name}");
        }
    }

    #[test]
    fn the_authorize_body_carries_a_kind_only_when_given() {
        let plain: Value = serde_json::from_str(&authorize_body(None, None, None)).expect("json");
        assert!(plain.get("kind").is_none());
        let computer: Value =
            serde_json::from_str(&authorize_body(Some("computer"), None, None)).expect("json");
        assert_eq!(computer["kind"], "computer");
        let server: Value =
            serde_json::from_str(&authorize_body(Some("server"), None, None)).expect("json");
        assert_eq!(server["kind"], "server");
    }

    #[tokio::test]
    async fn login_rejects_unknown_kind_with_hint() {
        let args = UpArgs {
            name: None,
            tun: false,
            dns: None,
            dns_listen: None,
            local_proxy: None,
            tun_userspace: false,
            ephemeral: false,
            gateway: false,
            router: false,
            relay: None,
            router_cidrs: None,
            cross_org_dir: None,
            bypass_mark: None,
            exit_node: None,
            join_file: None,
            config: None,
            expose: Vec::new(),
            forward: Vec::new(),
            state_secret: None,
            state_secret_namespace: None,
            hostname: None,
            forward_bind: None,
            status_configmap: None,
            status_configmap_namespace: None,
        };
        let options = LoginOptions {
            no_browser: true,
            env_file: None,
            kind: Some("tablet"),
            network: None,
        };
        let error = login_command(
            "https://app.latchet.dev",
            options,
            args,
            PathBuf::from("/tmp/latchet-test-unknown-kind"),
            None,
            false,
        )
        .await
        .expect_err("unknown kind must fail");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.message.contains("tablet"), "{error:?}");
        assert!(
            error.hint.contains("computer") && error.hint.contains("server"),
            "{error:?}"
        );
    }

    #[test]
    fn the_authorize_body_carries_a_network_only_when_given() {
        let plain: Value = serde_json::from_str(&authorize_body(None, None, None)).expect("json");
        assert!(plain.get("network").is_none());
        let hinted: Value =
            serde_json::from_str(&authorize_body(None, Some("0b6f-AB_9"), None)).expect("json");
        assert_eq!(hinted["network"], "0b6f-AB_9");
    }

    #[test]
    fn the_authorize_body_carries_a_name_only_when_given_and_keeps_hostname() {
        let plain: Value = serde_json::from_str(&authorize_body(None, None, None)).expect("json");
        assert!(plain.get("name").is_none());
        let blank: Value =
            serde_json::from_str(&authorize_body(None, None, Some("   \n\t  "))).expect("json");
        assert!(blank.get("name").is_none());
        let hinted: Value =
            serde_json::from_str(&authorize_body(None, None, Some("prod-db"))).expect("json");
        assert_eq!(hinted["name"], "prod-db");
        assert_eq!(hinted["hostname"], plain["hostname"]);
        let long_raw = format!("  {}\x07  ", "a".repeat(80));
        let clipped: Value =
            serde_json::from_str(&authorize_body(None, None, Some(&long_raw))).expect("json");
        assert_eq!(clipped["name"].as_str().unwrap().len(), 63);
        assert!(!clipped["name"].as_str().unwrap().contains('\x07'));
    }

    #[test]
    fn a_network_hint_must_be_a_plain_id() {
        assert!(parse_network_hint("3f2b8c1e-9d4a-4c6e-8f10-2a7b5d9e0c11").is_ok());
        assert!(parse_network_hint("").is_err());
        assert!(parse_network_hint("a b").is_err());
        assert!(parse_network_hint("a;b").is_err());
        assert!(parse_network_hint("-abc").is_err());
        assert!(parse_network_hint("--env-file").is_err());
        assert!(parse_network_hint(&"a".repeat(65)).is_err());
    }

    #[tokio::test]
    async fn authorize_against_selfhosted_control_tls_returns_unsupported() {
        let identity = latchet_core::tls::Identity::generate().expect("identity");
        let allowed: std::sync::Arc<dyn latchet_core::tls::PeerFilter> =
            std::sync::Arc::new(latchet_core::tls::OnlyKey::new([4u8; 32]));
        let server_cfg = latchet_core::tls::server_config_control(&identity, allowed)
            .expect("control tls config");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        let server = Server::parse(&format!("http://127.0.0.1:{}", addr.port())).expect("server");
        let err = authorize(&server, Some("server"), None, None)
            .await
            .expect_err("self-hosted server must fail login");
        assert_eq!(
            err.code,
            ErrorCode::Unsupported,
            "expected unsupported for self-hosted server, got: {err:?}"
        );
        assert!(
            err.hint.contains("LATCHET_JOIN"),
            "expected join key hint, got: {err:?}"
        );

        let https_server =
            Server::parse(&format!("https://127.0.0.1:{}", addr.port())).expect("https server");
        let https_err = authorize(&https_server, Some("server"), None, None)
            .await
            .expect_err("self-hosted https server must fail login");
        assert_eq!(
            https_err.code,
            ErrorCode::Unsupported,
            "expected unsupported for https self-hosted server, got: {https_err:?}"
        );
        task.abort();
    }

    #[tokio::test]
    async fn authorize_against_plain_ed25519_tls_without_control_alpn_keeps_tls_invalid() {
        let identity = latchet_core::tls::Identity::generate().expect("identity");
        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(latchet_core::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![identity.certificate().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(identity.to_pkcs8().to_vec().into()),
                )
                .expect("plain ed25519 tls config");
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        let https_server =
            Server::parse(&format!("https://127.0.0.1:{}", addr.port())).expect("https server");
        let err = authorize(&https_server, Some("server"), None, None)
            .await
            .expect_err("untrusted plain TLS server must fail");
        assert_eq!(
            err.code,
            ErrorCode::TlsInvalid,
            "plain TLS server without control ALPN must not be misclassified as unsupported: {err:?}"
        );
        task.abort();
    }

    #[test]
    fn no_device_login_points_at_join_keys() {
        let error = no_device_login();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(error.hint.contains("join keys"));
    }

    #[test]
    fn service_login_output_covers_started_and_stopped_services_without_leaking_key() {
        let sys_dir = Path::new("/var/lib/latchet");
        let g = grant();

        let started_lines = service_login_lines("laptop", sys_dir, InstalledScope::System, true);
        let started_text = started_lines.join("\n");
        assert!(started_text.contains("/var/lib/latchet"), "{started_text}");
        assert!(started_text.contains("Started the Latchet system service"));
        assert!(started_text.contains("latchet status"));

        let stopped_lines = service_login_lines("laptop", sys_dir, InstalledScope::System, false);
        let stopped_text = stopped_lines.join("\n");
        assert!(stopped_text.contains("/var/lib/latchet"), "{stopped_text}");
        assert!(stopped_text.contains(&sys::state_dir::system_start_command()));

        let started_json = service_saved_json(&g, "laptop", sys_dir, InstalledScope::System, true);
        assert_eq!(started_json["login"], "saved");
        assert_eq!(started_json["state_dir"], "/var/lib/latchet");
        assert_eq!(started_json["service_started"], true);
        assert!(started_json.get("start_command").is_none());
        assert!(!started_json.to_string().contains(&g.join_key));

        let stopped_json = service_saved_json(&g, "laptop", sys_dir, InstalledScope::System, false);
        assert_eq!(stopped_json["service_started"], false);
        assert_eq!(
            stopped_json["start_command"],
            sys::state_dir::system_start_command()
        );
        assert!(!stopped_json.to_string().contains(&g.join_key));

        let user_dir = Path::new("/home/u/.latchet");
        let user_lines = service_login_lines("laptop", user_dir, InstalledScope::User, false);
        let user_text = user_lines.join("\n");
        assert!(user_text.contains("/home/u/.latchet"), "{user_text}");
        assert!(user_text.contains(&sys::state_dir::user_start_command(true, user_dir)));
    }

    #[test]
    fn a_key_without_access_to_the_daemon_asks_for_administrator_rights() {
        let dir = Path::new("/nonexistent/latchet");
        let denied = || ErrorObject::from_code(ErrorCode::PermissionDenied);
        let error = no_network_list(dir, true, denied()).expect_err("refused");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(error.hint, login_permission_error(dir).hint);
        no_network_list(dir, false, denied()).expect("a sign-in checks this later");
        no_network_list(dir, true, ErrorObject::from_code(ErrorCode::NotRunning))
            .expect("no daemon");
    }

    #[test]
    fn what_is_said_before_a_key_adds_a_network_does_not_show_the_key() {
        use latchet_proto::identity::{ControlEndpoint, JoinSecret, JoinToken, NodeId};
        let key = JoinToken::new(
            ControlEndpoint::parse("control.example:7400").expect("endpoint"),
            NodeId::from_bytes([1; 32]),
            JoinSecret::parse("c2VjcmV0c2VjcmV0c2VjcmV0").expect("secret"),
        )
        .encode();
        let line = joining_line("home-cat", &key, true);
        assert_eq!(
            line,
            "Adding another network with the join key in LATCHET_JOIN of the server control.example:7400. This device stays in home-cat."
        );
        assert!(!joining_line("home-cat", &key, false).contains("LATCHET_JOIN"));
    }

    #[tokio::test]
    async fn login_command_sends_name_hint_and_honors_browser_approved_name() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_server = std::sync::Arc::clone(&captured);
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let is_authorize = req.starts_with("POST /api/v1/device/authorize ");
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    captured_server.lock().unwrap().push(body.to_owned());
                }
                let body = if is_authorize {
                    format!(
                        r#"{{"device_code":"dev123","user_code":"BCDF-GHJK","verification_uri":"http://127.0.0.1:{}/device","verification_uri_complete":"http://127.0.0.1:{}/device?code=BCDF-GHJK","interval":1,"expires_in":60}}"#,
                        addr.port(),
                        addr.port()
                    )
                } else {
                    r#"{"join_key":"latchet1_secretkey","network":"acme","node_name":"edge-eu-1"}"#
                        .to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let dir =
            std::env::temp_dir().join(format!("latchet-login-name-hint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let env_path = dir.join("join.env");

        let args = UpArgs {
            name: Some("temp-box".to_owned()),
            tun: false,
            dns: None,
            dns_listen: None,
            local_proxy: None,
            tun_userspace: false,
            ephemeral: false,
            gateway: false,
            router: false,
            relay: None,
            router_cidrs: None,
            cross_org_dir: None,
            bypass_mark: None,
            exit_node: None,
            join_file: None,
            config: None,
            expose: Vec::new(),
            forward: Vec::new(),
            state_secret: None,
            state_secret_namespace: None,
            hostname: None,
            forward_bind: None,
            status_configmap: None,
            status_configmap_namespace: None,
        };
        let options = LoginOptions {
            no_browser: true,
            env_file: Some(env_path.clone()),
            kind: None,
            network: None,
        };
        let code = login_command(
            &format!("http://127.0.0.1:{}", addr.port()),
            options,
            args,
            dir.clone(),
            None,
            true,
        )
        .await
        .expect("login_command should succeed");
        assert_eq!(code, ExitCode::SUCCESS);

        let bodies = captured.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2, "expected authorize and token calls");
        let auth_json: Value = serde_json::from_str(&bodies[0]).expect("authorize json");
        assert_eq!(auth_json["name"], "temp-box");
        assert!(!auth_json["hostname"].as_str().unwrap_or("").is_empty());

        let env_contents = std::fs::read_to_string(&env_path).expect("env file");
        assert!(
            env_contents.contains("LATCHET_NAME=edge-eu-1\n"),
            "env file must record browser-approved name, got: {env_contents}"
        );
        assert!(
            !env_contents.contains("temp-box"),
            "env file must not override approved name with --name: {env_contents}"
        );

        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
