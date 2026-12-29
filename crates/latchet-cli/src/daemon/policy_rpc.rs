//! Feature-gated daemon RPC handlers for policy diagnostics.

use latchet_core::node::Node;
#[cfg(not(feature = "policy"))]
use latchet_proto::errors::ErrorCode;
use latchet_proto::errors::ErrorObject;
#[cfg(feature = "policy")]
use serde::Deserialize;
use serde_json::Value;

use super::publications::Publications;

#[cfg(feature = "policy")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyExplainParams {
    src: String,
    dst: String,
    port: String,
}

#[cfg(feature = "policy")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftCheckParams {
    policy: Value,
}

#[cfg(feature = "policy")]
pub(super) fn explain(
    node: &Node,
    params: Value,
    publications: &Publications,
) -> Result<Value, ErrorObject> {
    let params: PolicyExplainParams = super::decode(params)?;
    crate::policy::explain(
        node,
        &params.src,
        &params.dst,
        &params.port,
        &publications.published_ports(),
        |port| publications.all_tcp().is_some_and(|all| all.covers(port)),
    )
}

#[cfg(not(feature = "policy"))]
pub(super) fn explain(
    _node: &Node,
    _params: Value,
    _publications: &Publications,
) -> Result<Value, ErrorObject> {
    Err(ErrorObject::new(
        ErrorCode::Unsupported,
        "This latchet binary was built without the policy diagnostics feature.",
    ))
}

#[cfg(feature = "policy")]
pub(super) fn draft_check(node: &Node, params: Value) -> Result<Value, ErrorObject> {
    let params: PolicyDraftCheckParams = super::decode(params)?;
    crate::policy::draft_check(node, &params.policy)
}

#[cfg(not(feature = "policy"))]
pub(super) fn draft_check(_node: &Node, _params: Value) -> Result<Value, ErrorObject> {
    Err(ErrorObject::new(
        ErrorCode::Unsupported,
        "This latchet binary was built without the policy diagnostics feature.",
    ))
}
