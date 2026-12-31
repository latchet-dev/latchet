//! Policy engine: validation, self tests, compilation to per-node allow lists,
//! reachability differences and proposals.
//!
//! The engine is a set of pure functions over one policy document and the set of
//! registered nodes. Nothing here reads the clock, the filesystem or the network,
//! so the same inputs always produce the same output; callers pass the current
//! UNIX time explicitly where expiry matters.
//!
//! Rules match node names and tags, never ids or addresses, so a policy survives
//! a node reconnecting with a new address. Access is the union of every matching
//! rule plus the single implicit permission each public ingress contributes, and
//! everything else is denied: a pair that no rule and no ingress relates has no
//! entry at all, which is also what keeps the network map minimised.

#![forbid(unsafe_code)]

mod engine;
mod error;
mod explain;
mod model;
mod ranges;
mod suggest;
mod validate;

pub use engine::{
    compile, compile_applied, diff, first_run_policy, reachability, run_tests, test_outcomes,
    TestOutcome, MAX_DIFF_ENTRIES,
};

/// The pieces the compiler parity test needs to run the previous, pair-table
/// compiler against the current one. They re-export existing internals under
/// test-only names so no production path depends on them.
#[doc(hidden)]
pub mod parity {
    pub use crate::engine::{
        compile_ingress as compile_ingress_for_test, compile_routes as compile_routes_for_test,
    };
    pub use crate::model::NodeIndex;
}
pub use error::PolicyError;
pub use explain::{explain, explain_with_publication};
pub use model::{
    node_names, CompiledIngress, CompiledPolicy, CompiledRoute, IngressChange, IngressSummary,
    NodeAllow, NodeInfo, ObservedAccess, PolicyDiff, PolicyLimits, PolicyWarning, ReachEntry,
    ReachSet, RouteChange, RouteExplain, RouteSummary, Validation, WarningKind, GATEWAY_TAG,
};
pub use suggest::suggest;
pub use validate::{validate_apply, validate_apply_without_nodes, validate_draft};
