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

/// Asks the named network, or every one.
///
/// Each network is asked on its own: together the answers could be larger
/// than one frame.
pub(crate) async fn ask<T: DeserializeOwned>(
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
    let mut answers = Vec::with_capacity(networks.len());
    for network in networks {
        answers.push(Answer {
            answer: call_network(state_dir, method, Some(&network.network.id)).await,
            network: network.network,
        });
    }
    Ok(Asked::Several(answers))
}

/// Prints the answers. For a program the fields are those of the first
/// network, as they always were, and `networks` has every network.
pub(crate) fn print<T: Default>(
    asked: Asked<T>,
    as_json: bool,
    to_json: impl Fn(&T) -> Value,
    print: impl Fn(&T),
) {
    match asked {
        Asked::One(view) if as_json => crate::cli::print_json(&to_json(&view)),
        Asked::One(view) => print(&view),
        Asked::Several(answers) if as_json => {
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
            crate::cli::print_json(&value);
        }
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
}
