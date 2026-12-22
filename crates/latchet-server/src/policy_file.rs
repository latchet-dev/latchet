// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Says where a policy file that does not parse is wrong.
//!
//! The shared parser only reports that the document is invalid. Parsing the
//! same bytes again with serde keeps its line, column and expectation, and the
//! field path is read from the text up to that position.

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::policy::PolicyDocument;

/// Longest parser message repeated to the operator, in characters. It can quote
/// a string from the file, which may be as large as the file.
const MAX_DETAIL_CHARS: usize = 300;

/// The error for a document serde rejects, or `None` when it accepts it and the
/// fault is one only the shared parser checks.
pub(crate) fn explain_parse_error(bytes: &[u8]) -> Option<ErrorObject> {
    let error = serde_json::from_slice::<PolicyDocument>(bytes).err()?;
    let (line, column) = (error.line(), error.column());
    let text = error.to_string();
    let detail: String = text
        .strip_suffix(&format!(" at line {line} column {column}"))
        .unwrap_or(&text)
        .chars()
        .take(MAX_DETAIL_CHARS)
        .collect();
    let line_start: usize = bytes
        .split_inclusive(|byte| *byte == b'\n')
        .take(line.saturating_sub(1))
        .map(<[u8]>::len)
        .sum();
    let path = path_at(&bytes[..bytes.len().min(line_start + column)]);
    let field = if path.is_empty() {
        String::new()
    } else {
        format!(", in {path}")
    };
    Some(
        ErrorObject::new(
            ErrorCode::InvalidPolicy,
            format!("The policy file has an error at line {line}, column {column}{field}: {detail}."),
        )
        .with_hint(
            "Fix that part of the file and run the command again. The file needs the lists rules, tests and endpoints, and ports are written as tcp:5432, tcp:8000-8100, udp:53 or *.",
        ),
    )
}

enum Frame {
    Object { key: String, expects_key: bool },
    Array(usize),
}

fn render(stack: &[Frame]) -> String {
    let mut path = String::new();
    for frame in stack {
        match frame {
            Frame::Object { key, .. } if key.is_empty() => {}
            Frame::Object { key, .. } => {
                if !path.is_empty() {
                    path.push('.');
                }
                path.extend(key.chars().take(64));
            }
            Frame::Array(index) => path.push_str(&format!("[{index}]")),
        }
    }
    path
}

/// The field path of the last token in a JSON prefix, such as
/// `rules[0].ports[0]`. A closing bracket counts as the container it closes.
fn path_at(prefix: &[u8]) -> String {
    let mut stack = Vec::new();
    let mut path = String::new();
    let mut at = 0;
    while at < prefix.len() {
        match prefix[at] {
            b'{' | b'[' => {
                path = render(&stack);
                stack.push(if prefix[at] == b'{' {
                    Frame::Object {
                        key: String::new(),
                        expects_key: true,
                    }
                } else {
                    Frame::Array(0)
                });
            }
            b'}' | b']' => {
                stack.pop();
                path = render(&stack);
            }
            b',' => match stack.last_mut() {
                Some(Frame::Array(index)) => *index += 1,
                Some(Frame::Object { key, expects_key }) => {
                    key.clear();
                    *expects_key = true;
                }
                None => {}
            },
            b'"' => {
                let start = at + 1;
                at = start;
                while at < prefix.len() && prefix[at] != b'"' {
                    at += if prefix[at] == b'\\' { 2 } else { 1 };
                }
                if let Some(Frame::Object { key, expects_key }) = stack.last_mut() {
                    if *expects_key {
                        let end = at.min(prefix.len());
                        *key = String::from_utf8_lossy(&prefix[start..end]).into_owned();
                        *expects_key = false;
                    }
                }
                path = render(&stack);
            }
            byte if byte.is_ascii_whitespace() || byte == b':' => {}
            _ => path = render(&stack),
        }
        at += 1;
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(text: &str) -> String {
        explain_parse_error(text.as_bytes())
            .expect("the document must be rejected")
            .message
    }

    #[test]
    fn a_parse_error_names_the_line_the_field_and_what_was_expected() {
        for (text, expected) in [
            (
                "{\"rules\": [\n {\"src\": [\"*\"], \"dst\": [\"*\"],\n  \"ports\": [\"8080\"]}\n], \"tests\": [], \"endpoints\": []}",
                &["line 3, column ", "in rules[0].ports[0]:", "tcp:5432"][..],
            ),
            (
                "{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"ports\": [\"*\", 8080]}], \"tests\": [], \"endpoints\": []}",
                &["in rules[0].ports[1]:", "port specification"][..],
            ),
            (
                "{\"rules\": [], \"endpoints\": []}",
                &["line 1, column ", ": missing field `tests`."][..],
            ),
            (
                "{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"]}], \"tests\": [], \"endpoints\": []}",
                &["in rules[0]:", "missing field `ports`"][..],
            ),
            (
                "{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"port\": [\"*\"]}], \"tests\": [], \"endpoints\": []}",
                &["in rules[0].port:", "unknown field `port`", "`ports`"][..],
            ),
            (
                "{\"rules\": [],\n \"tests\": [],\n \"endpoints\": [],\n}",
                &["line 4, column 1", "trailing comma"][..],
            ),
        ] {
            let message = message(text);
            for part in expected {
                assert!(message.contains(part), "{part:?} not in {message:?}");
            }
        }
    }

    #[test]
    fn a_document_serde_accepts_is_left_to_the_shared_parser() {
        assert!(
            explain_parse_error(b"{\"rules\": [], \"tests\": [], \"endpoints\": []}").is_none()
        );
    }
}
