//! Commands of a device that is in several networks: which of them a command
//! is about, and one answer made of one per network.

use std::path::Path;

use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::daemon::protocol::{self, Method};
use crate::daemon::view::{InactiveView, NetworkStateView, NetworkView, StatusView};
use crate::doctor::Check;

/// What one of several networks answered.
pub(crate) struct Answer<T> {
    pub network: NetworkView,
    pub answer: Result<T, ErrorObject>,
}

/// The answers to a command that reports something.
pub(crate) enum Asked<T> {
    /// The device is in one network, or the command names one.
    One(T),
    /// One answer per network, in the order they were joined.
    Several(Vec<Answer<T>>),
}

/// The networks the daemon is in; none while it waits for its first.
pub(crate) async fn list(state_dir: &Path) -> Result<Vec<NetworkStateView>, ErrorObject> {
    protocol::call_typed_once(state_dir, Method::Networks, json!({})).await
}

/// The parameters with the network a command names.
pub(crate) fn for_network(mut params: Value, named: Option<&str>) -> Value {
    if let Some(network) = named {
        params["network"] = json!(network);
    }
    params
}

async fn call_network<T: DeserializeOwned>(
    state_dir: &Path,
    method: Method,
    named: Option<&str>,
) -> Result<T, ErrorObject> {
    let ask = || protocol::call_typed_once::<T>(state_dir, method, for_network(json!({}), named));
    match ask().await {
        Err(error)
            if method == Method::ListAccessRequests && error.code == ErrorCode::RateLimited =>
        {
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            ask().await
        }
        answer => answer,
    }
}

/// Most per-network IPC requests run at once by one multi-network command.
/// Kept below `daemon::server::MAX_CONNECTIONS` (16) so a single reporting
/// command never starves other CLI calls.
const MAX_CONCURRENT_REQUESTS: usize = 8;

/// Asks the named network, or every one.
///
/// Each network is asked on its own: together the answers could be larger
/// than one frame.
pub(crate) async fn ask<T: DeserializeOwned + Send + 'static>(
    state_dir: &Path,
    method: Method,
    named: Option<&str>,
) -> Result<Asked<T>, ErrorObject> {
    let networks = match named {
        Some(_) => Vec::new(),
        None => list(state_dir).await?,
    };
    if networks.len() < 2 {
        return Ok(Asked::One(call_network(state_dir, method, named).await?));
    }
    let count = networks.len();
    let mut slots: Vec<Option<Answer<T>>> = (0..count).map(|_| None).collect();
    let mut pending = networks.into_iter().enumerate();
    let mut in_flight = tokio::task::JoinSet::new();

    let spawn_one =
        |set: &mut tokio::task::JoinSet<(usize, NetworkView, Result<T, ErrorObject>)>,
         index: usize,
         network: NetworkStateView| {
            let dir = state_dir.to_path_buf();
            set.spawn(async move {
                let answer = call_network(&dir, method, Some(&network.network.id)).await;
                (index, network.network, answer)
            });
        };

    for (index, network) in pending.by_ref().take(MAX_CONCURRENT_REQUESTS) {
        spawn_one(&mut in_flight, index, network);
    }

    while let Some(joined) = in_flight.join_next().await {
        match joined {
            Ok((index, network, answer)) => {
                slots[index] = Some(Answer { network, answer });
            }
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(error) => {
                return Err(ErrorObject::new(
                    ErrorCode::Internal,
                    format!("Network request task failed: {error}"),
                ));
            }
        }
        if let Some((index, network)) = pending.next() {
            spawn_one(&mut in_flight, index, network);
        }
    }

    let answers = slots
        .into_iter()
        .map(|slot| slot.expect("every network request finished"))
        .collect();
    Ok(Asked::Several(answers))
}

/// Formats the answers as JSON: the first network's fields at top level, and
/// `networks` with every network when the device is in several.
pub(crate) fn json_value<T: Default>(asked: &Asked<T>, to_json: impl Fn(&T) -> Value) -> Value {
    match asked {
        Asked::One(view) => to_json(view),
        Asked::Several(answers) => {
            let mut value = match answers.first().map(|first| &first.answer) {
                Some(Ok(view)) => to_json(view),
                _ => to_json(&T::default()),
            };
            let networks: Vec<Value> = answers
                .iter()
                .map(|one| {
                    let mut value = match &one.answer {
                        Ok(view) => to_json(view),
                        Err(error) => json!({ "error": error }),
                    };
                    value["network"] = json!(one.network);
                    value
                })
                .collect();
            value["networks"] = json!(networks);
            value
        }
    }
}

/// Prints the answers. For a program the fields are those of the first
/// network, as they always were, and `networks` has every network.
pub(crate) fn print<T: Default>(
    asked: Asked<T>,
    as_json: bool,
    to_json: impl Fn(&T) -> Value,
    print: impl Fn(&T),
) {
    if as_json {
        crate::cli::print_json(&json_value(&asked, to_json));
        return;
    }
    match asked {
        Asked::One(view) => print(&view),
        Asked::Several(answers) => {
            for (index, one) in answers.iter().enumerate() {
                if index > 0 {
                    println!();
                }
                println!("network {}", one.network.suffix);
                match &one.answer {
                    Ok(view) => print(view),
                    // Not part of the list, so a script reading it does not get it.
                    Err(error) => eprintln!("{}", error.message),
                }
            }
        }
    }
}

/// What doctor says about one of several networks.
pub(crate) fn check(suffix: &str, answer: &Result<StatusView, ErrorObject>) -> Check {
    const NAME: &str = "network";
    let status = match answer {
        Ok(status) => status,
        Err(error) => {
            return Check::fail_with(
                NAME,
                error.code,
                format!("{suffix}: {}", error.message),
                error.hint.clone(),
            )
        }
    };
    if status.control.has_other_key() {
        return Check::fail_with(
            NAME,
            ErrorCode::ServerKeyChanged,
            format!("{suffix} is not connected: its server has another key now."),
            format!(
                "It keeps trying. If its administrator set up a new server, run latchet logout --network {suffix} --force and join with a new key. The other networks work without it."
            ),
        );
    }
    if !status.control.is_registered() {
        let why = match &status.control.error {
            Some(error) => format!(" {}", error.message),
            None => String::new(),
        };
        return Check::fail_with(
            NAME,
            ErrorCode::ControlUnavailable,
            format!("{suffix} is not connected.{why}"),
            String::from(
                "It connects on its own as soon as its server answers. The other networks work without it.",
            ),
        );
    }
    if status.inactive.is_empty() {
        return Check::ok(NAME, format!("{suffix} is connected."));
    }
    let inactive: Vec<String> = status.inactive.iter().map(inactive_text).collect();
    Check::warn(
        NAME,
        format!(
            "{suffix} is connected, but not all of it works here: {}.",
            inactive.join("; ")
        ),
        String::from(
            "Leave the other network, or ask an administrator of one of them to change it.",
        ),
    )
}

/// A line for something of a network that does not work on this device.
pub(crate) fn inactive_text(inactive: &InactiveView) -> String {
    let what = match inactive.kind.as_str() {
        "suffix" => format!("names under {}", inactive.value),
        "route" => format!("route to {}", inactive.value),
        "ipv6" => String::from("IPv6 addresses"),
        "more" => return format!("{} more", inactive.value),
        _ => inactive.value.clone(),
    };
    let why = match &inactive.owner {
        Some(owner) if inactive.reason.as_deref() == Some("exit") => {
            format!("leads to public addresses, which go through the exit node of {owner}")
        }
        None if inactive.reason.as_deref() == Some("limit") => format!(
            "one of more than {} routes; a device in several networks uses no more of one",
            latchet_tun::ownership::MAX_SHARED_ROUTES
        ),
        Some(owner) if inactive.kind == "route" => {
            format!("overlaps a route of {owner}, which was joined first")
        }
        Some(owner) if inactive.kind == "suffix" => {
            format!("the network {owner} has the same or an overlapping suffix and was joined first; use node keys instead of names")
        }
        Some(owner) => format!("used by {owner}, which was joined first"),
        None => String::from("this device needs it itself"),
    };
    format!("{what}: {why}")
}

/// The refusal of a command that would have to pick one of several networks.
pub(crate) fn which_network(networks: &[NetworkStateView], command: &str) -> ErrorObject {
    let names: Vec<&str> = networks
        .iter()
        .map(|network| network.network.suffix.as_str())
        .collect();
    let first = names.first().copied().unwrap_or("SUFFIX");
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("This device is in several networks: {}.", names.join(", ")),
    )
    .with_hint(format!(
        "Run {command} --network {first} to leave one, or {command} --all to leave every one."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inactive_thing_says_who_has_it() {
        let text = |kind: &str, value: &str, owner: Option<&str>| {
            inactive_text(&InactiveView {
                kind: kind.to_owned(),
                value: value.to_owned(),
                owner: owner.map(str::to_owned),
                reason: None,
            })
        };
        assert_eq!(
            text("route", "10.0.0.0/8", Some("home-cat")),
            "route to 10.0.0.0/8: overlaps a route of home-cat, which was joined first"
        );
        assert_eq!(
            text("name", "db.example", Some("home-cat")),
            "db.example: used by home-cat, which was joined first"
        );
        assert_eq!(
            text("name", "control.example", None),
            "control.example: this device needs it itself"
        );
    }

    struct TempSocketDir(std::path::PathBuf);

    impl TempSocketDir {
        fn new(tag: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("l-nr-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp socket dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempSocketDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn ask_runs_per_network_calls_concurrently_and_preserves_order_and_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::sync::{watch, Notify};

        use crate::daemon::server::{serve, Handler, HandlerFuture};
        use crate::sys::socket::Listener;

        struct ConcurrentHandler {
            count: usize,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
            saw_concurrent: Notify,
        }

        struct ArcHandler(Arc<ConcurrentHandler>);

        impl Handler for ArcHandler {
            fn handle(&self, method: Method, params: Value) -> HandlerFuture {
                let inner = Arc::clone(&self.0);
                Box::pin(async move {
                    if method == Method::Networks {
                        let list: Vec<Value> = (0..inner.count)
                            .map(|i| {
                                json!({
                                    "id": format!("net-{i}"),
                                    "suffix": format!("net-{i}"),
                                    "running": true,
                                })
                            })
                            .collect();
                        return Ok(Value::Array(list));
                    }

                    let network = params
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let current = inner.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    inner.max_in_flight.fetch_max(current, Ordering::SeqCst);
                    if current >= 2 {
                        inner.saw_concurrent.notify_waiters();
                    }

                    // Hold the first network until at least two calls overlap so
                    // this proves concurrency and out-of-order completion.
                    if network == "net-0" {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            inner.saw_concurrent.notified(),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    } else if network == "net-1" {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }

                    inner.in_flight.fetch_sub(1, Ordering::SeqCst);

                    if network == "net-3" {
                        return Err(ErrorObject::new(
                            ErrorCode::ControlUnavailable,
                            "net-3 is offline",
                        ));
                    }
                    Ok(json!({ "network_id": network }))
                })
            }
        }

        let dir = TempSocketDir::new("conc");
        let handler = Arc::new(ConcurrentHandler {
            count: 12,
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            saw_concurrent: Notify::new(),
        });
        let listener = Listener::bind(dir.path()).expect("bind socket");
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Arc::new(ArcHandler(Arc::clone(&handler))),
            rx,
        ));

        let asked: Asked<Value> = ask(dir.path(), Method::Stats, None)
            .await
            .expect("multi-network ask succeeds");

        let _ = shutdown.send(true);
        let _ = server.await;

        let peak = handler.max_in_flight.load(Ordering::SeqCst);
        assert!(
            peak >= 2,
            "expected concurrent per-network IPC requests, saw peak {peak}"
        );
        assert!(
            peak <= MAX_CONCURRENT_REQUESTS,
            "peak concurrency {peak} exceeded cap {MAX_CONCURRENT_REQUESTS}"
        );

        let Asked::Several(answers) = asked else {
            panic!("expected Asked::Several for 12 networks");
        };
        assert_eq!(answers.len(), 12);
        for (i, one) in answers.into_iter().enumerate() {
            let expected = format!("net-{i}");
            assert_eq!(one.network.id, expected);
            if i == 3 {
                let err = one.answer.expect_err("net-3 should preserve its error");
                assert_eq!(err.code, ErrorCode::ControlUnavailable);
                assert_eq!(err.message, "net-3 is offline");
            } else {
                let val = one.answer.expect("other networks should succeed");
                assert_eq!(val["network_id"], expected);
            }
        }
    }

    #[tokio::test]
    async fn ask_retries_rate_limited_access_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::sync::watch;

        use crate::daemon::server::{serve, Handler, HandlerFuture};
        use crate::sys::socket::Listener;

        struct RateLimitHandler {
            net0_calls: AtomicUsize,
        }

        impl Handler for RateLimitHandler {
            fn handle(&self, method: Method, params: Value) -> HandlerFuture {
                let result = match method {
                    Method::Networks => Ok(json!([
                        { "id": "net-0", "suffix": "alpha", "running": true },
                        { "id": "net-1", "suffix": "beta", "running": true }
                    ])),
                    Method::ListAccessRequests => {
                        let network = params
                            .get("network")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if network == "net-0" && self.net0_calls.fetch_add(1, Ordering::SeqCst) == 0
                        {
                            Err(ErrorObject::new(ErrorCode::RateLimited, "slow down"))
                        } else {
                            Ok(json!({ "network": network }))
                        }
                    }
                    other => Err(ErrorObject::new(
                        ErrorCode::Unsupported,
                        format!("unexpected method {other:?}"),
                    )),
                };
                Box::pin(async move { result })
            }
        }

        let dir = TempSocketDir::new("rl");
        let handler = Arc::new(RateLimitHandler {
            net0_calls: AtomicUsize::new(0),
        });
        let listener = Listener::bind(dir.path()).expect("bind socket");
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Arc::clone(&handler) as Arc<dyn Handler>,
            rx,
        ));

        let asked: Asked<Value> = ask(dir.path(), Method::ListAccessRequests, None)
            .await
            .expect("retry succeeds");

        let _ = shutdown.send(true);
        let _ = server.await;

        assert_eq!(handler.net0_calls.load(Ordering::SeqCst), 2);
        let Asked::Several(answers) = asked else {
            panic!("expected Asked::Several");
        };
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].network.id, "net-0");
        assert_eq!(answers[0].answer.as_ref().unwrap()["network"], "net-0");
        assert_eq!(answers[1].network.id, "net-1");
        assert_eq!(answers[1].answer.as_ref().unwrap()["network"], "net-1");
    }
}
