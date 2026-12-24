//! The error type the policy engine reports to the admin side.

use std::fmt;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::limits::MAX_INGRESS_PER_GATEWAY;
use latchet_proto::policy::{Expect, PolicyError as ProtoPolicyError};

/// Why the policy engine refused an operation.
///
/// The variants mirror the wire error codes the admin socket returns, so the
/// caller only has to map one type. Every message names what is wrong in the
/// document; none of them can contain key material because a policy document
/// has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The document, a rule or a test breaks the policy schema.
    InvalidPolicy {
        /// What is wrong and where.
        message: String,
    },
    /// A public ingress declaration is not valid.
    InvalidEndpoint {
        /// What is wrong and which ingress.
        message: String,
    },
    /// Two public ingress declarations conflict.
    EndpointConflict {
        /// Which declarations conflict.
        message: String,
    },
    /// A self test in the document does not hold.
    TestFailed {
        /// Zero-based index of the failing test.
        index: usize,
        /// Source selector of the test, as written.
        src: String,
        /// Destination selector of the test, as written.
        dst: String,
        /// Port of the test, as written.
        port: String,
        /// What the document claimed.
        expected: Expect,
        /// What the policy actually says for that triple.
        actual: bool,
        /// Ready-to-print sentence for the admin error object.
        message: String,
    },
    /// The compiled network map would be larger than one control frame allows.
    NetmapTooLarge {
        /// Which limit was exceeded.
        message: String,
    },
    /// A configured resource limit was reached.
    ResourceLimit {
        /// Which limit was reached.
        message: String,
    },
}

impl PolicyError {
    /// Builds the invalid-policy variant.
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidPolicy {
            message: message.into(),
        }
    }

    /// Builds the invalid-endpoint variant.
    pub(crate) fn endpoint(message: impl Into<String>) -> Self {
        Self::InvalidEndpoint {
            message: message.into(),
        }
    }

    /// The stable error code the admin socket reports.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidPolicy { .. } => ErrorCode::InvalidPolicy,
            Self::InvalidEndpoint { .. } => ErrorCode::InvalidEndpoint,
            Self::EndpointConflict { .. } => ErrorCode::EndpointConflict,
            Self::TestFailed { .. } => ErrorCode::PolicyTestFailed,
            Self::NetmapTooLarge { .. } => ErrorCode::NetmapTooLarge,
            Self::ResourceLimit { .. } => ErrorCode::ResourceLimit,
        }
    }

    /// The message shown to the operator.
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidPolicy { message }
            | Self::InvalidEndpoint { message }
            | Self::EndpointConflict { message }
            | Self::NetmapTooLarge { message }
            | Self::ResourceLimit { message } => message,
            Self::TestFailed { message, .. } => message,
        }
    }

    /// The hint that tells the operator what to do next.
    pub fn hint(&self) -> &'static str {
        self.code().hint()
    }

    /// The wire error object for the admin socket.
    pub fn to_error_object(&self) -> ErrorObject {
        ErrorObject::new(self.code(), self.message())
    }

    /// Renders the test-failure message, which has to name the expected and the
    /// observed outcome to be useful.
    pub(crate) fn test_failed(
        index: usize,
        src: String,
        dst: String,
        port: String,
        expected: Expect,
        actual: bool,
    ) -> Self {
        let expects = expect_text(expected);
        let reality = if actual { "allow" } else { "deny" };
        let message = format!(
            "policy test {index} ({src} -> {dst} : {port}) expects {expects} but the policy says {reality}"
        );
        Self::TestFailed {
            index,
            src,
            dst,
            port,
            expected,
            actual,
            message,
        }
    }
}

fn expect_text(expect: Expect) -> &'static str {
    match expect {
        Expect::Allow => "allow",
        Expect::Deny => "deny",
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for PolicyError {}

impl From<ProtoPolicyError> for PolicyError {
    fn from(error: ProtoPolicyError) -> Self {
        use ProtoPolicyError as P;
        match error {
            P::FileTooLarge { limit, actual } => Self::ResourceLimit {
                message: format!("policy file is {actual} bytes, the limit is {limit} bytes"),
            },
            P::TooManyRules { limit, actual } => Self::ResourceLimit {
                message: format!("policy has {actual} rules, the limit is {limit}"),
            },
            P::TooManyTests { limit, actual } => Self::ResourceLimit {
                message: format!("policy has {actual} self tests, the limit is {limit}"),
            },
            P::TooManyEndpoints { limit, actual } => Self::ResourceLimit {
                message: format!(
                    "policy has {actual} public ingress entries, the limit is {limit}"
                ),
            },
            P::EmptyList { index, field } => {
                Self::invalid(format!("rule {index} has an empty {field} list"))
            }
            P::ListTooLong {
                index,
                field,
                limit,
                actual,
            } => Self::invalid(format!(
                "rule {index} has {actual} {field} entries, the limit is {limit}"
            )),
            P::DuplicateEndpointName { first, second } => Self::EndpointConflict {
                message: format!("endpoints {first} and {second} use the same name"),
            },
            P::EndpointListenConflict { first, second } => Self::EndpointConflict {
                message: format!("endpoints {first} and {second} listen on the same gateway port"),
            },
            P::EndpointGateway { index } | P::EndpointTarget { index } => Self::endpoint(format!(
                "endpoint {index} gateway and target must be node:<name> selectors"
            )),
            P::EndpointListen { index } => Self::endpoint(format!(
                "endpoint {index} listen must be a single tcp:<port> specification"
            )),
            P::EndpointPort { index } => Self::endpoint(format!(
                "endpoint {index} port must be a single tcp:<port> specification"
            )),
            P::EndpointListenRange { index, min, max } => Self::endpoint(format!(
                "endpoint {index} listen port must be between {min} and {max}"
            )),
            P::EndpointNoCidrs { index } => Self::endpoint(format!(
                "endpoint {index} must list at least one allow_cidrs entry"
            )),
            P::EndpointCidrs {
                index,
                limit,
                actual,
            } => Self::endpoint(format!(
                "endpoint {index} has {actual} allow_cidrs entries, the limit is {limit}"
            )),
            P::InvalidPortSpec { index, field } => Self::invalid(format!(
                "rule {index} has an invalid port specification in its {field} list"
            )),
            P::DuplicateEntry { index, field } => {
                Self::invalid(format!("rule {index} has a duplicate entry in its {field} list"))
            }
            P::SharedSelector { place, index } => Self::invalid(format!(
                "{place} {index} uses a shared:<name> selector in src; a shared node can only be a destination"
            )),
            P::TestPortNotSingle { index } => Self::invalid(format!(
                "test {index} port must be one tcp:<port> or udp:<port>, ranges and * are not allowed"
            )),
            P::EndpointSameGateway { index } => Self::endpoint(format!(
                "endpoint {index} target must not be its own gateway"
            )),
            P::EndpointCidrDuplicate { index } => Self::endpoint(format!(
                "endpoint {index} lists the same allow_cidrs entry twice"
            )),
            P::EndpointExpired { index } => {
                Self::endpoint(format!("endpoint {index} expires_at is in the past"))
            }
            P::TooManyIngressOnGateway { index } => Self::endpoint(format!(
                "endpoint {index} would exceed the {MAX_INGRESS_PER_GATEWAY} entries one gateway may serve"
            )),
            P::InvalidJson => {
                Self::invalid("policy is not valid json or contains an unknown member")
            }
            P::AllowListNotCanonical => Self::invalid("allow list is not in canonical merged form"),
            P::TooManyRoutes { limit, actual } => Self::ResourceLimit {
                message: format!("policy has {actual} routes, the limit is {limit}"),
            },
            P::RouteName { index } => Self::invalid(format!(
                "route {index} name must be 1..=63 lowercase letters, digits or hyphens"
            )),
            P::DuplicateRouteName { first, second } => Self::invalid(format!(
                "routes {first} and {second} use the same name"
            )),
            P::RouteVia { index } => Self::invalid(format!(
                "route {index} via must be a node:<name> selector or a list of 1 to 8 of them"
            )),
            P::RouteRouterDuplicate { index } => {
                Self::invalid(format!("route {index} names the same router twice in via"))
            }
            P::RouteNoTargets { index } => {
                Self::invalid(format!("route {index} must name at least one target"))
            }
            P::RouteTooManyTargets {
                index,
                limit,
                actual,
            } => Self::invalid(format!(
                "route {index} has {actual} targets, the limit is {limit}"
            )),
            P::RouteTargetDuplicate { index } => {
                Self::invalid(format!("route {index} lists the same target twice"))
            }
            P::RouteNoPorts { index } => {
                Self::invalid(format!("route {index} must name at least one port"))
            }
            P::RouteTooManyPorts {
                index,
                limit,
                actual,
            } => Self::invalid(format!(
                "route {index} has {actual} port specifications, the limit is {limit}"
            )),
            P::RoutePortInvalid { index } => {
                Self::invalid(format!("route {index} has an invalid port specification"))
            }
            P::RoutePortDuplicate { index } => {
                Self::invalid(format!("route {index} lists the same port specification twice"))
            }
            P::RouteNoSources { index } => {
                Self::invalid(format!("route {index} must name at least one source"))
            }
            P::RouteTooManySources {
                index,
                limit,
                actual,
            } => Self::invalid(format!(
                "route {index} has {actual} source selectors, the limit is {limit}"
            )),
            P::RouteSourceDuplicate { index } => {
                Self::invalid(format!("route {index} lists the same source selector twice"))
            }
        }
    }
}
