//! Runs the vectors the Go implementation is tested with.
//!
//! With `LATCHET_WIRE_INPUTS` set to a file of `parser hex` lines, the second
//! test writes what this implementation makes of each line to
//! `LATCHET_WIRE_OUTPUTS` instead. `scripts/diff-wire.sh` compares that with
//! the Go side over generated inputs.

mod wire_describe;

use std::path::Path;
use wire_describe::describe;

#[test]
fn shared_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../bindings/go/internal/wire/testdata/vectors.txt");
    let text = std::fs::read_to_string(&path).expect("the shared vectors are in the repository");
    let mut checked = 0;
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(3, ' ');
        let (Some(parser), Some(input), Some(expected)) =
            (fields.next(), fields.next(), fields.next())
        else {
            panic!("line {} is not a vector", number + 1);
        };
        let input = hex::decode(input.trim_start_matches('-')).expect("the input is hex");
        assert_eq!(answer(parser, &input), expected, "line {}", number + 1);
        checked += 1;
    }
    assert!(checked > 100, "only {checked} vectors were read");
}

#[test]
fn answer_generated_inputs() {
    let (Ok(inputs), Ok(outputs)) = (
        std::env::var("LATCHET_WIRE_INPUTS"),
        std::env::var("LATCHET_WIRE_OUTPUTS"),
    ) else {
        return;
    };
    let text = std::fs::read_to_string(inputs).expect("the inputs are readable");
    let mut out = String::new();
    for line in text.lines() {
        let (parser, input) = line.split_once(' ').expect("a parser and an input");
        let input = hex::decode(input.trim_start_matches('-')).expect("the input is hex");
        out.push_str(&answer(parser, &input));
        out.push('\n');
    }
    std::fs::write(outputs, out).expect("the outputs are writable");
}

fn answer(parser: &str, input: &[u8]) -> String {
    match describe(parser, input) {
        Some(line) => format!("ok {line}"),
        None => "refused".to_owned(),
    }
}
