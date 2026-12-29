//! Policy diagnostic subcommands (`latchet policy explain|draft-check`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde_json::{json, Value};

use crate::daemon::protocol::{self, Method};
use crate::network_report;

use super::{print_json, NetworkArg};

/// The read-only policy diagnostic subcommands.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Explain whether this node's network map allows an access and whether the port is published.
    Explain {
        /// Source node name, "self", or node id.
        #[arg(value_name = "SRC")]
        src: String,
        /// Destination node name, "self", node id, or routed target.
        #[arg(value_name = "DST")]
        dst: String,
        /// Port to check, such as tcp:5432, udp:53, or icmp.
        #[arg(value_name = "PORT")]
        port: String,
    },
    /// Validate a policy draft against this node's network map, or locally with `--offline`.
    ///
    /// Pass a JSON policy draft file, or `-` (or omit FILE) to read from standard input.
    DraftCheck {
        /// Path to a JSON policy draft file, or `-` for standard input.
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// Validate syntax, schema, and self tests locally without a running daemon.
        #[arg(long)]
        offline: bool,
        /// Path to a JSON node fixture file (`[{"name": "...", "tags": [...]}]`) for offline self tests.
        #[arg(long, value_name = "FILE", requires = "offline")]
        nodes: Option<PathBuf>,
    },
}

pub(super) async fn run_policy_command(
    state_dir: &Path,
    json: bool,
    action: PolicyCommand,
    network: NetworkArg,
) -> Result<ExitCode, ErrorObject> {
    match action {
        PolicyCommand::Explain { src, dst, port } => {
            let view: crate::policy::ExplainView = protocol::call_typed_once(
                state_dir,
                Method::PolicyExplain,
                network_report::for_network(
                    json!({ "src": src, "dst": dst, "port": port }),
                    network.network.as_deref(),
                ),
            )
            .await?;
            print_policy_explain(json, &view);
            Ok(ExitCode::SUCCESS)
        }
        PolicyCommand::DraftCheck {
            file,
            offline,
            nodes,
        } => {
            let view: crate::policy::DraftCheckView = if offline {
                if network.network.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "Cannot combine --network with --offline.",
                    )
                    .with_hint(
                        "Omit --network for offline validation, or omit --offline to check against a running network.",
                    ));
                }
                let bytes = read_policy_draft_bytes(file.as_deref())?;
                let fixture_nodes = match nodes.as_deref() {
                    Some(path) => Some(read_offline_nodes_input(path)?),
                    None => None,
                };
                crate::policy::draft_check_offline(&bytes, fixture_nodes.as_deref())?
            } else {
                let policy = read_policy_draft_input(file.as_deref())?;
                protocol::call_typed_once(
                    state_dir,
                    Method::PolicyDraftCheck,
                    network_report::for_network(
                        json!({ "policy": policy }),
                        network.network.as_deref(),
                    ),
                )
                .await?
            };
            print_policy_draft_check(json, &view);
            Ok(if view.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

pub(super) const MAX_POLICY_DRAFT_BYTES: usize = 1024 * 1024;

pub(super) fn read_policy_draft_bytes(file: Option<&Path>) -> Result<Vec<u8>, ErrorObject> {
    use std::io::Read as _;

    let from_stdin = file.is_none() || file == Some(Path::new("-"));
    let mut bytes = Vec::new();
    let limit = (MAX_POLICY_DRAFT_BYTES as u64) + 1;
    if from_stdin {
        std::io::stdin()
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read policy draft from standard input: {error}."),
                )
                .with_hint("Pass a readable JSON file path or pipe the policy document on stdin.")
            })?;
    } else {
        let path = file.expect("checked non-stdin file");
        let handle = std::fs::File::open(path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not open {}: {error}.", path.display()),
            )
            .with_hint("Check the file path and permissions, or pass `-` to read from stdin.")
        })?;
        handle
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read {}: {error}.", path.display()),
                )
                .with_hint("Check that the path is a readable file.")
            })?;
    }
    validate_policy_draft_raw_bytes(&bytes)?;
    Ok(bytes)
}

pub(super) fn validate_policy_draft_raw_bytes(bytes: &[u8]) -> Result<(), ErrorObject> {
    if bytes.len() > MAX_POLICY_DRAFT_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The policy draft is larger than the {} byte limit.",
                MAX_POLICY_DRAFT_BYTES
            ),
        )
        .with_hint("Pass a smaller JSON policy document."));
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The policy draft input is empty.",
        )
        .with_hint("Pass a JSON policy draft file or pipe JSON to standard input."));
    }
    Ok(())
}

pub(super) fn read_policy_draft_input(file: Option<&Path>) -> Result<Value, ErrorObject> {
    let bytes = read_policy_draft_bytes(file)?;
    parse_policy_draft_bytes(&bytes)
}

pub(super) fn parse_policy_draft_bytes(bytes: &[u8]) -> Result<Value, ErrorObject> {
    validate_policy_draft_raw_bytes(bytes)?;
    serde_json::from_slice::<Value>(bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The policy draft is not valid JSON: {error}."),
        )
        .with_hint("Fix the JSON syntax and run `latchet policy draft-check` again.")
    })
}

pub(super) fn read_offline_nodes_input(
    path: &Path,
) -> Result<Vec<crate::policy::OfflineNode>, ErrorObject> {
    use std::io::Read as _;

    let handle = std::fs::File::open(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not open {}: {error}.", path.display()),
        )
        .with_hint("Check the --nodes fixture file path and permissions.")
    })?;
    let mut bytes = Vec::new();
    let limit = (MAX_POLICY_DRAFT_BYTES as u64) + 1;
    handle
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not read {}: {error}.", path.display()),
            )
            .with_hint("Check that the --nodes path is a readable file.")
        })?;
    parse_offline_nodes_bytes(&bytes)
}

pub(super) fn parse_offline_nodes_bytes(
    bytes: &[u8],
) -> Result<Vec<crate::policy::OfflineNode>, ErrorObject> {
    if bytes.len() > MAX_POLICY_DRAFT_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The offline nodes fixture is larger than the {} byte limit.",
                MAX_POLICY_DRAFT_BYTES
            ),
        )
        .with_hint("Pass a smaller JSON nodes fixture file."));
    }
    crate::policy::parse_offline_nodes(bytes)
}

pub(super) fn format_policy_explain(view: &crate::policy::ExplainView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(network) = &view.network {
        let _ = writeln!(out, "network: {}", network.suffix);
    }
    let verdict = match view.allowed {
        Some(true) => "allowed",
        Some(false) => "denied",
        None => "unknown",
    };
    match view.direction.as_deref() {
        Some(direction) => {
            let _ = writeln!(out, "verdict: {verdict} ({direction})");
        }
        None => {
            let _ = writeln!(out, "verdict: {verdict}");
        }
    }
    let _ = writeln!(out, "query: {} -> {} {}", view.src, view.dst, view.port);
    if let Some(published) = view.published {
        let _ = writeln!(out, "published: {}", if published { "yes" } else { "no" });
    }
    if let Some(route) = view.route.as_deref() {
        match view.via.as_deref() {
            Some(via) => {
                let _ = writeln!(out, "route: {route} (via {via})");
            }
            None => {
                let _ = writeln!(out, "route: {route}");
            }
        }
    }
    let _ = writeln!(out, "reason: {}", view.reason);
    let _ = writeln!(out, "map version: {}", view.map_version);
    out
}

pub(super) fn print_policy_explain(json: bool, view: &crate::policy::ExplainView) {
    if json {
        print_json(view);
        return;
    }
    print!("{}", format_policy_explain(view));
}

pub(super) fn format_policy_draft_check(view: &crate::policy::DraftCheckView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(network) = &view.network {
        let _ = writeln!(out, "network: {}", network.suffix);
    }
    let _ = writeln!(out, "valid: {}", if view.valid { "yes" } else { "no" });
    let widening = match view.widening {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let _ = writeln!(out, "widening: {widening}");
    let _ = writeln!(out, "scope: {}", view.diff.scope);
    if !view.errors.is_empty() {
        let _ = writeln!(out, "errors:");
        for error in &view.errors {
            let _ = writeln!(out, "  - {error}");
        }
    }
    if !view.tests.is_empty() {
        let passed = view
            .tests
            .iter()
            .filter(|test| test.passed == Some(true) && test.pairs > 0)
            .count();
        let unmatched = view
            .tests
            .iter()
            .filter(|test| test.passed.is_none() || test.pairs == 0)
            .count();
        if unmatched > 0 {
            let _ = writeln!(
                out,
                "tests: {passed}/{} passed ({unmatched} matched no pair)",
                view.tests.len()
            );
        } else {
            let _ = writeln!(out, "tests: {passed}/{} passed", view.tests.len());
        }
        for test in &view.tests {
            let status = match test.passed {
                Some(true) if test.pairs > 0 => "pass",
                Some(false) => "fail",
                _ => "unmatched",
            };
            let _ = write!(
                out,
                "  [{status}] {} -> {} {} (expect {}, {} pairs)",
                test.src, test.dst, test.port, test.expect, test.pairs
            );
            if let Some(note) = test.note.as_deref() {
                let _ = write!(out, " -- {note}");
            }
            let _ = writeln!(out);
        }
    }
    let truncated = if view.diff.truncated {
        " (truncated)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "diff: +{} -{}{truncated}",
        view.diff.added.len(),
        view.diff.removed.len()
    );
    for entry in &view.diff.added {
        let _ = writeln!(
            out,
            "  + {} -> {}: {}",
            entry.src,
            entry.dst,
            entry.ports.join(", ")
        );
    }
    for entry in &view.diff.removed {
        let _ = writeln!(
            out,
            "  - {} -> {}: {}",
            entry.src,
            entry.dst,
            entry.ports.join(", ")
        );
    }
    if !view.routes.is_empty() {
        let _ = writeln!(out, "routes:");
        for route in &view.routes {
            let _ = writeln!(out, "  - {route}");
        }
    }
    if !view.endpoints.is_empty() {
        let _ = writeln!(out, "endpoints:");
        for endpoint in &view.endpoints {
            let _ = writeln!(out, "  - {endpoint}");
        }
    }
    if !view.notes.is_empty() {
        let _ = writeln!(out, "notes:");
        for note in &view.notes {
            let _ = writeln!(out, "  - {note}");
        }
    }
    out
}

pub(super) fn print_policy_draft_check(json: bool, view: &crate::policy::DraftCheckView) {
    if json {
        print_json(view);
        return;
    }
    print!("{}", format_policy_draft_check(view));
}
