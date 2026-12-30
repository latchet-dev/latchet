//! Schema drift tests for `docs/spec/policy.schema.json`.
//!
//! Validates serialized `PolicyDocument` structs and representative valid/invalid
//! fixtures against both `PolicyDocument::parse_json` and the checked-in JSON
//! Schema without adding any runtime or dev crate dependencies.

use latchet_proto::identity::NodeName;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::policy::{
    Expect, IngressEndpointSpec, PolicyDocument, PolicyTest, PortSpec, RouteSpec, RouteVia, Rule,
    Selector, UtcTimestamp,
};
use latchet_proto::routes::RouteTarget;

/// Minimal self-contained JSON Schema evaluator for drift-testing
/// `docs/spec/policy.schema.json` without adding any runtime or dev crate.
fn validate_against_schema(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    value: &serde_json::Value,
    path: &str,
) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema node is not an object"))?;

    if let Some(ref_str) = obj.get("$ref").and_then(|v| v.as_str()) {
        let name = ref_str
            .strip_prefix("#/$defs/")
            .ok_or_else(|| format!("{path}: unsupported $ref {ref_str}"))?;
        let target = root
            .get("$defs")
            .and_then(|d| d.get(name))
            .ok_or_else(|| format!("{path}: unresolved $ref {ref_str}"))?;
        return validate_against_schema(root, target, value, path);
    }

    if let Some(one_of) = obj.get("oneOf").and_then(|v| v.as_array()) {
        let matches = one_of
            .iter()
            .filter(|sub| validate_against_schema(root, sub, value, path).is_ok())
            .count();
        if matches != 1 {
            return Err(format!(
                "{path}: expected exactly 1 oneOf match, got {matches}"
            ));
        }
    }

    if let Some(any_of) = obj.get("anyOf").and_then(|v| v.as_array()) {
        let ok = any_of
            .iter()
            .any(|sub| validate_against_schema(root, sub, value, path).is_ok());
        if !ok {
            return Err(format!("{path}: matched none of anyOf"));
        }
    }

    if let Some(not_schema) = obj.get("not") {
        if validate_against_schema(root, not_schema, value, path).is_ok() {
            return Err(format!("{path}: matched forbidden `not` schema"));
        }
    }

    if let Some(expected_type) = obj.get("type").and_then(|v| v.as_str()) {
        let type_ok = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "null" => value.is_null(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_i64() || value.is_u64(),
            other => return Err(format!("{path}: unsupported schema type {other}")),
        };
        if !type_ok {
            return Err(format!("{path}: expected type {expected_type}"));
        }
    }

    if let Some(enum_values) = obj.get("enum").and_then(|v| v.as_array()) {
        if !enum_values.contains(value) {
            return Err(format!("{path}: value {value} not in enum"));
        }
    }

    if let Some(s) = value.as_str() {
        if let Some(min_len) = obj.get("minLength").and_then(|v| v.as_u64()) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!("{path}: string shorter than {min_len}"));
            }
        }
        if let Some(max_len) = obj.get("maxLength").and_then(|v| v.as_u64()) {
            if (s.chars().count() as u64) > max_len {
                return Err(format!("{path}: string longer than {max_len}"));
            }
        }
        if let Some(pattern) = obj.get("pattern").and_then(|v| v.as_str()) {
            if !schema_pattern_matches(pattern, s)? {
                return Err(format!(
                    "{path}: string {s:?} does not match pattern {pattern}"
                ));
            }
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(min_items) = obj.get("minItems").and_then(|v| v.as_u64()) {
            if (arr.len() as u64) < min_items {
                return Err(format!("{path}: array has fewer than {min_items} items"));
            }
        }
        if let Some(max_items) = obj.get("maxItems").and_then(|v| v.as_u64()) {
            if (arr.len() as u64) > max_items {
                return Err(format!("{path}: array has more than {max_items} items"));
            }
        }
        if obj.get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
            for (i, item) in arr.iter().enumerate() {
                if arr[..i].contains(item) {
                    return Err(format!("{path}[{i}]: duplicate item {item}"));
                }
            }
        }
        if let Some(item_schema) = obj.get("items") {
            for (i, item) in arr.iter().enumerate() {
                validate_against_schema(root, item_schema, item, &format!("{path}[{i}]"))?;
            }
        }
    }

    if let Some(map) = value.as_object() {
        if let Some(required) = obj.get("required").and_then(|v| v.as_array()) {
            for req in required {
                let key = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: non-string required key"))?;
                if !map.contains_key(key) {
                    return Err(format!("{path}: missing required field {key:?}"));
                }
            }
        }
        let props = obj.get("properties").and_then(|v| v.as_object());
        let allow_additional = obj
            .get("additionalProperties")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        for (key, field_val) in map {
            if let Some(field_schema) = props.and_then(|p| p.get(key)) {
                validate_against_schema(root, field_schema, field_val, &format!("{path}.{key}"))?;
            } else if !allow_additional {
                return Err(format!("{path}: unknown field {key:?}"));
            }
        }
    }

    Ok(())
}

/// Evaluates the exact pattern definitions declared in `docs/spec/policy.schema.json`.
/// Any change to a pattern string in the schema fails with an unknown-pattern error
/// until the drift test is updated alongside it.
fn schema_pattern_matches(pattern: &str, text: &str) -> Result<bool, String> {
    let valid_port_number = |s: &str| -> bool {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if s.len() > 1 && s.starts_with('0') {
            return false;
        }
        s.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    };
    let valid_ipv4_octet = |s: &str| -> bool {
        if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if s.len() > 1 && s.starts_with('0') {
            return false;
        }
        s.parse::<u16>().is_ok_and(|n| n <= 255)
    };
    let valid_ipv4 = |s: &str| -> bool {
        let parts: Vec<&str> = s.split('.').collect();
        parts.len() == 4 && parts.into_iter().all(valid_ipv4_octet)
    };
    let valid_ipv4_cidr = |s: &str| -> bool {
        let Some((ip, prefix)) = s.split_once('/') else {
            return false;
        };
        if !valid_ipv4(ip) || prefix.is_empty() || prefix.len() > 2 {
            return false;
        }
        if prefix.len() > 1 && prefix.starts_with('0') {
            return false;
        }
        prefix.parse::<u8>().is_ok_and(|p| p <= 32)
    };
    let valid_port_range = |s: &str| -> bool {
        match s.split_once('-') {
            Some((lo, hi)) => valid_port_number(lo) && valid_port_number(hi),
            None => valid_port_number(s),
        }
    };

    let matched = match pattern {
        // NodeName
        "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" => NodeName::parse(text).is_ok(),
        // SourceSelector
        "^(\\*|(?:tag|node):[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$" => {
            text == "*"
                || text
                    .strip_prefix("tag:")
                    .is_some_and(|t| NodeName::parse(t).is_ok())
                || text
                    .strip_prefix("node:")
                    .is_some_and(|n| NodeName::parse(n).is_ok())
        }
        // DestinationSelector
        "^(\\*|(?:tag|node|shared):[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$" => {
            text == "*"
                || text
                    .strip_prefix("tag:")
                    .is_some_and(|t| NodeName::parse(t).is_ok())
                || text
                    .strip_prefix("node:")
                    .is_some_and(|n| NodeName::parse(n).is_ok())
                || text
                    .strip_prefix("shared:")
                    .is_some_and(|n| NodeName::parse(n).is_ok())
        }
        // NodeSelector
        "^node:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" => text
            .strip_prefix("node:")
            .is_some_and(|n| NodeName::parse(n).is_ok()),
        // RulePortSpec
        "^(\\*|(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(?:-(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)$" => {
            text == "*"
                || text
                    .strip_prefix("tcp:")
                    .or_else(|| text.strip_prefix("udp:"))
                    .is_some_and(valid_port_range)
        }
        // RoutePortSpec
        "^(\\*|icmp|(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(?:-(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)$" => {
            text == "*"
                || text == "icmp"
                || text
                    .strip_prefix("tcp:")
                    .or_else(|| text.strip_prefix("udp:"))
                    .is_some_and(valid_port_range)
        }
        // SinglePortSpec
        "^(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$" => {
            text.strip_prefix("tcp:")
                .or_else(|| text.strip_prefix("udp:"))
                .is_some_and(valid_port_number)
        }
        // SingleTcpPortSpec
        "^tcp:(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$" => {
            text.strip_prefix("tcp:").is_some_and(valid_port_number)
        }
        // Ipv4Address
        "^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$" => {
            valid_ipv4(text)
        }
        // Ipv4Cidr
        "^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(?:3[0-2]|[12]?[0-9])$" => {
            valid_ipv4_cidr(text)
        }
        // HostPattern
        "^(?:\\*\\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$" => {
            let host = text.strip_prefix("*.").unwrap_or(text);
            !host.is_empty() && host.split('.').all(|label| NodeName::parse(label).is_ok())
        }
        // HostPattern `not` (all digits and dots)
        "^[0-9.]+$" => !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        // UtcTimestamp
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" => {
            let b = text.as_bytes();
            b.len() == 20
                && b[4] == b'-'
                && b[7] == b'-'
                && b[10] == b'T'
                && b[13] == b':'
                && b[16] == b':'
                && b[19] == b'Z'
                && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
                    .into_iter()
                    .all(|i| b[i].is_ascii_digit())
        }
        other => return Err(format!("unrecognized pattern in policy.schema.json: {other}")),
    };
    Ok(matched)
}

#[test]
fn checked_in_policy_schema_matches_policy_document_and_fixtures() {
    let schema_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/policy.schema.json");
    let schema_text = std::fs::read_to_string(&schema_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", schema_path.display()));
    let schema: serde_json::Value =
        serde_json::from_str(&schema_text).expect("policy.schema.json must be valid JSON");

    // Verify additionalProperties: false on root and every object definition.
    assert_eq!(schema["additionalProperties"], serde_json::json!(false));
    for def_name in ["Rule", "PolicyTest", "IngressEndpoint", "Route"] {
        assert_eq!(
            schema["$defs"][def_name]["additionalProperties"],
            serde_json::json!(false),
            "{def_name} must forbid unknown properties"
        );
    }

    // Verify serialized full PolicyDocument matches the schema (catches struct field drift).
    let full_doc = PolicyDocument {
        rules: vec![Rule {
            src: vec![Selector::parse("tag:agent").unwrap()],
            dst: vec![
                Selector::parse("tag:db").unwrap(),
                Selector::parse("shared:nas-acme").unwrap(),
            ],
            ports: vec![
                PortSpec::parse("tcp:5432").unwrap(),
                PortSpec::parse("udp:8000-8100").unwrap(),
            ],
        }],
        tests: vec![PolicyTest {
            src: Selector::parse("tag:agent").unwrap(),
            dst: Selector::parse("tag:db").unwrap(),
            port: PortSpec::parse("tcp:5432").unwrap(),
            expect: Expect::Allow,
        }],
        endpoints: vec![IngressEndpointSpec {
            name: NodeName::parse("public-api").unwrap(),
            gateway: Selector::parse("node:gw1").unwrap(),
            listen: PortSpec::parse("tcp:8443").unwrap(),
            target: Selector::parse("node:api").unwrap(),
            port: PortSpec::parse("tcp:8080").unwrap(),
            allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: Some(UtcTimestamp::parse("2030-01-01T00:00:00Z").unwrap()),
        }],
        routes: vec![
            RouteSpec {
                name: "corp-lan".to_owned(),
                via: RouteVia::one(Selector::parse("node:router1").unwrap()),
                targets: vec![
                    RouteTarget::parse("10.0.0.0/8").unwrap(),
                    RouteTarget::parse("198.51.100.10").unwrap(),
                    RouteTarget::parse("*.corp.internal").unwrap(),
                ],
                ports: vec![PortSpec::parse("tcp:443").unwrap(), PortSpec::Icmp],
                src: vec![Selector::Any],
            },
            RouteSpec {
                name: "ha-route".to_owned(),
                via: RouteVia::new(vec![
                    Selector::parse("node:router1").unwrap(),
                    Selector::parse("node:router2").unwrap(),
                ]),
                targets: vec![RouteTarget::parse("db.example.com").unwrap()],
                ports: vec![PortSpec::Any],
                src: vec![Selector::parse("tag:app").unwrap()],
            },
        ],
    };
    let serialized = serde_json::to_value(&full_doc).expect("serialize full PolicyDocument");
    assert!(
        PolicyDocument::parse_json(&serde_json::to_vec(&serialized).unwrap()).is_ok(),
        "full_doc must parse and validate"
    );
    if let Err(err) = validate_against_schema(&schema, &schema, &serialized, "$") {
        panic!("serialized PolicyDocument failed schema: {err}");
    }

    // Representative valid fixtures.
    let valid_fixtures = vec![
        (
            "minimal empty document without routes",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "rules, tests, null expires_at, and routes",
            serde_json::json!({
                "rules": [
                    {"src": ["node:laptop"], "dst": ["*"], "ports": ["*"]}
                ],
                "tests": [
                    {"src": "node:laptop", "dst": "tag:db", "port": "udp:53", "expect": "deny"}
                ],
                "endpoints": [
                    {
                        "name": "web",
                        "gateway": "node:gw1",
                        "listen": "tcp:8443",
                        "target": "node:app1",
                        "port": "tcp:8080",
                        "allow_cidrs": ["203.0.113.0/24"],
                        "expires_at": null
                    }
                ],
                "routes": []
            }),
        ),
    ];
    for (label, fixture) in valid_fixtures {
        assert!(
            PolicyDocument::parse_json(&serde_json::to_vec(&fixture).unwrap()).is_ok(),
            "valid fixture {label:?} should pass PolicyDocument::parse_json"
        );
        validate_against_schema(&schema, &schema, &fixture, "$")
            .unwrap_or_else(|e| panic!("valid fixture {label:?} failed schema: {e}"));
    }

    // Representative invalid fixtures: both PolicyDocument::parse_json and the schema must reject them.
    let invalid_fixtures = vec![
        (
            "unknown top-level $schema field",
            serde_json::json!({
                "$schema": "https://docs.latchet.dev/spec/policy.schema.json",
                "rules": [],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "unknown top-level typo field",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": [],
                "extra": true
            }),
        ),
        (
            "missing required endpoints array",
            serde_json::json!({
                "rules": [],
                "tests": []
            }),
        ),
        (
            "unknown field in rule",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"], "action": "allow"}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "empty src array in rule",
            serde_json::json!({
                "rules": [{"src": [], "dst": ["*"], "ports": ["tcp:80"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "duplicate dst selector in rule",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["tag:db", "tag:db"], "ports": ["tcp:5432"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "shared selector in rule src",
            serde_json::json!({
                "rules": [{"src": ["shared:nas"], "dst": ["*"], "ports": ["tcp:80"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "icmp in rule ports",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["*"], "ports": ["icmp"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "port zero in rule ports",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:0"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "leading zero port in rule ports",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:080"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "out of range port 65536",
            serde_json::json!({
                "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:65536"]}],
                "tests": [],
                "endpoints": []
            }),
        ),
        (
            "wildcard port in self test",
            serde_json::json!({
                "rules": [],
                "tests": [{"src": "*", "dst": "tag:db", "port": "*", "expect": "allow"}],
                "endpoints": []
            }),
        ),
        (
            "invalid expect enum in self test",
            serde_json::json!({
                "rules": [],
                "tests": [{"src": "*", "dst": "tag:db", "port": "tcp:80", "expect": "reject"}],
                "endpoints": []
            }),
        ),
        (
            "non-node selector for endpoint gateway",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": [{
                    "name": "web",
                    "gateway": "tag:gw",
                    "listen": "tcp:8443",
                    "target": "node:app",
                    "port": "tcp:8080",
                    "allow_cidrs": ["0.0.0.0/0"]
                }]
            }),
        ),
        (
            "udp port in endpoint listen",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": [{
                    "name": "web",
                    "gateway": "node:gw",
                    "listen": "udp:8443",
                    "target": "node:app",
                    "port": "tcp:8080",
                    "allow_cidrs": ["0.0.0.0/0"]
                }]
            }),
        ),
        (
            "empty route via array",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": [],
                "routes": [{
                    "name": "lan",
                    "via": [],
                    "targets": ["10.0.0.0/8"],
                    "ports": ["tcp:443"],
                    "src": ["*"]
                }]
            }),
        ),
        (
            "all-digits-and-dots route target",
            serde_json::json!({
                "rules": [],
                "tests": [],
                "endpoints": [],
                "routes": [{
                    "name": "lan",
                    "via": "node:gw",
                    "targets": ["999.999.999.999"],
                    "ports": ["tcp:443"],
                    "src": ["*"]
                }]
            }),
        ),
    ];

    for (label, fixture) in invalid_fixtures {
        assert!(
            PolicyDocument::parse_json(&serde_json::to_vec(&fixture).unwrap()).is_err(),
            "invalid fixture {label:?} should fail PolicyDocument::parse_json"
        );
        assert!(
            validate_against_schema(&schema, &schema, &fixture, "$").is_err(),
            "invalid fixture {label:?} should fail policy.schema.json"
        );
    }
}
