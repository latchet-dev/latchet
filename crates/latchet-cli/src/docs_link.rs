//! Links from CLI output to the troubleshooting page.
//!
//! Every error code has a section on that page. The page groups a few codes
//! with the same fix under one heading, and the docs site derives the anchor
//! from the heading text, so those codes need an explicit anchor here. The docs
//! build checks this table and the doctor section list against the page.

use latchet_proto::errors::ErrorCode;
use latchet_proto::naming::docs_base;

/// Codes that share a heading, with the anchor that heading produces.
const GROUPED_ANCHORS: &[(&str, &str)] = &[
    (
        "join_secret_invalid",
        "join_secret_invalid-invalid_join_token",
    ),
    (
        "invalid_join_token",
        "join_secret_invalid-invalid_join_token",
    ),
    (
        "join_secret_expired",
        "join_secret_expired-join_secret_revoked-join_secret_exhausted",
    ),
    (
        "join_secret_revoked",
        "join_secret_expired-join_secret_revoked-join_secret_exhausted",
    ),
    (
        "join_secret_exhausted",
        "join_secret_expired-join_secret_revoked-join_secret_exhausted",
    ),
];

/// Doctor checks that have their own section on the page.
const DOCTOR_SECTIONS: &[&str] = &[
    "token",
    "control",
    "proxy",
    "relay",
    "relay-route",
    "path",
    "policy",
    "services",
    "connect",
    "routes",
    "router",
    "exit-node",
    "tun-access",
    "tun-block",
    "tun-addr",
    "tun-routes",
    "tun-egress",
    "tun-dns",
    "tun-dns-containers",
    "tun-names",
    "tun-ipv6",
    "local-proxy",
    "proxy-app",
];

fn page_url(anchor: &str) -> String {
    format!("{}/troubleshooting#{anchor}", docs_base())
}

/// The troubleshooting section for an error code.
pub fn url_for_code(code: ErrorCode) -> String {
    let wire = code.as_str();
    let anchor = GROUPED_ANCHORS
        .iter()
        .find(|(grouped, _)| *grouped == wire)
        .map_or(wire, |(_, anchor)| *anchor);
    page_url(anchor)
}

/// Checks whose own section explains the failure better than the error code
/// they carry, which is often a generic one such as `invalid_argument`.
fn has_specific_section(base: &str) -> bool {
    base.starts_with("tun-") || base == "local-proxy" || base == "proxy-app"
}

/// The section for a doctor check that did not pass: the check's own section
/// when it has one that is more specific than its code, else the error code's
/// section, else the check's own section when it has one.
pub fn url_for_check(name: &str, code: Option<&str>) -> Option<String> {
    // Names such as `connect:host:80` carry their target after the first colon.
    let base = name.split(':').next().unwrap_or(name);
    let own = DOCTOR_SECTIONS.contains(&base).then(|| page_url(base));
    if has_specific_section(base) && own.is_some() {
        return own;
    }
    if let Some(code) = code.and_then(ErrorCode::parse) {
        return Some(url_for_code(code));
    }
    own
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_code_links_to_its_own_section() {
        assert_eq!(
            url_for_code(ErrorCode::PolicyDenied),
            format!("{}/troubleshooting#policy_denied", docs_base())
        );
    }

    #[test]
    fn grouped_codes_link_to_the_shared_heading() {
        assert_eq!(
            url_for_code(ErrorCode::InvalidJoinToken),
            format!(
                "{}/troubleshooting#join_secret_invalid-invalid_join_token",
                docs_base()
            )
        );
    }

    #[test]
    fn a_check_prefers_its_code_then_its_own_section_then_nothing() {
        assert_eq!(
            url_for_check("connect:db:5432", Some("policy_denied")),
            Some(url_for_code(ErrorCode::PolicyDenied))
        );
        assert_eq!(
            url_for_check("tun-dns", None),
            Some(format!("{}/troubleshooting#tun-dns", docs_base()))
        );
        assert_eq!(
            url_for_check("connect:db:5432", None),
            Some(format!("{}/troubleshooting#connect", docs_base()))
        );
        assert_eq!(url_for_check("router-icmp", None), None);
    }

    #[test]
    fn a_tun_check_links_to_its_own_section_even_with_a_generic_code() {
        for name in [
            "tun-access",
            "tun-block",
            "tun-addr",
            "tun-egress",
            "tun-names",
            "tun-ipv6",
        ] {
            assert_eq!(
                url_for_check(name, Some("invalid_argument")),
                Some(format!("{}/troubleshooting#{name}", docs_base())),
                "{name}"
            );
        }
    }
}
