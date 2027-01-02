//! Generates the C header from the exported functions.
//!
//! The header is committed so a C or Go user does not need the generator, but
//! it is never edited by hand: this program reads the source of the library,
//! takes every `pub extern "C"` function with its documentation and writes the
//! matching prototypes. A test re-generates the header and fails when the
//! committed file is stale.
//!
//! Usage: `latchet-ffi-header [--print base|packet | --check | --symbols]`.
//! The repository wrapper is `scripts/gen-ffi-header.sh`.

use std::path::PathBuf;
use std::process::ExitCode;

use latchet_ffi::{LATCHET_ABI_VERSION, LATCHET_UDP_MAX_PAYLOAD};

/// One generated header.
///
/// The base header declares what every build of the library exports. The packet
/// header declares the symbols only a library built with the `packet` feature
/// has, so a program that includes the base header alone cannot come to depend
/// on a symbol the base library does not carry.
#[derive(Clone, Copy)]
struct Header {
    /// The library source the declarations are read from, included at compile
    /// time so the generator always sees the code it is shipped with.
    source: &'static str,
    /// Everything before the first declaration.
    preamble: &'static str,
    /// The include guard, closed after the last declaration.
    guard: &'static str,
    /// Where the committed header lives.
    path: &'static str,
}

const BASE: Header = Header {
    source: include_str!("../lib.rs"),
    preamble: BASE_PREAMBLE,
    guard: "LATCHET_H",
    path: concat!(env!("CARGO_MANIFEST_DIR"), "/include/latchet.h"),
};

const PACKET: Header = Header {
    source: include_str!("../packet.rs"),
    preamble: PACKET_PREAMBLE,
    guard: "LATCHET_PACKET_H",
    path: concat!(env!("CARGO_MANIFEST_DIR"), "/include/latchet_packet.h"),
};

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let mode = arguments.next();
    match mode.as_deref() {
        None => {
            for header in [BASE, PACKET] {
                if let Err(error) = write_header(header) {
                    eprintln!("could not write {}: {error}", header.path);
                    return ExitCode::FAILURE;
                }
                println!("wrote {}", header.path);
            }
            ExitCode::SUCCESS
        }
        Some("--print") => match arguments.next().as_deref() {
            Some("base") => {
                print!("{}", generate(BASE));
                ExitCode::SUCCESS
            }
            Some("packet") => {
                print!("{}", generate(PACKET));
                ExitCode::SUCCESS
            }
            _ => usage(),
        },
        Some("--symbols") => {
            // One line per exported function: which artifact has it, then its
            // name. The documentation's symbol list is checked against this.
            for (label, header) in [("base", BASE), ("packet", PACKET)] {
                for export in parse_exports(header.source) {
                    println!("{label} {}", export.name);
                }
            }
            ExitCode::SUCCESS
        }
        Some("--check") => {
            // Both headers are checked before the exit code is decided, so one
            // run reports every stale file.
            let fresh: Vec<bool> = [BASE, PACKET].into_iter().map(check).collect();
            if fresh.iter().all(|fresh| *fresh) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some(_) => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: latchet-ffi-header [--print base|packet | --check | --symbols]");
    ExitCode::FAILURE
}

/// Writes one generated header, creating its directory when needed.
fn write_header(header: Header) -> std::io::Result<()> {
    if let Some(parent) = PathBuf::from(header.path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(header.path, generate(header))
}

/// Compares one committed header with a freshly generated one.
fn check(header: Header) -> bool {
    let committed = match std::fs::read_to_string(header.path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("could not read {}: {error}", header.path);
            return false;
        }
    };
    let generated = generate(header);
    if committed == generated {
        println!("{} matches the source", header.path);
        return true;
    }
    eprintln!(
        "{} is stale; run scripts/gen-ffi-header.sh and commit the result",
        header.path
    );
    for change in difference(&committed, &generated) {
        eprintln!("{change}");
    }
    false
}

/// One line by line report of where two texts differ, bounded so a large drift
/// does not flood the terminal.
fn difference(committed: &str, generated: &str) -> Vec<String> {
    let mut report = Vec::new();
    let mut committed_lines = committed.lines();
    let mut generated_lines = generated.lines();
    let mut line = 1usize;
    loop {
        match (committed_lines.next(), generated_lines.next()) {
            (None, None) => break,
            (Some(left), Some(right)) if left == right => {}
            (left, right) => {
                report.push(format!(
                    "line {line}: committed {left:?}, generated {right:?}"
                ));
                if report.len() >= 20 {
                    report.push("...".to_owned());
                    break;
                }
            }
        }
        line += 1;
    }
    report
}

/// One function the header must declare.
#[derive(Debug, PartialEq, Eq)]
struct Export {
    name: String,
    parameters: Vec<(String, String)>,
    returns: String,
    documentation: Vec<String>,
}

/// Builds one whole header.
fn generate(header: Header) -> String {
    let exports = parse_exports(header.source);
    assert!(
        !exports.is_empty(),
        "the generator found no exported functions; the parser and the source disagree"
    );
    let mut text = String::new();
    // The numbers in the preamble that the library owns are taken from its
    // constants instead of being copied.
    text.push_str(
        &header
            .preamble
            .replace("__UDP_MAX_PAYLOAD__", &LATCHET_UDP_MAX_PAYLOAD.to_string())
            .replace("__ABI_VERSION__", &LATCHET_ABI_VERSION.to_string()),
    );
    for export in &exports {
        text.push_str(&prototype(export));
    }
    text.push_str(&format!(
        "\n#ifdef __cplusplus\n}}\n#endif\n\n#endif /* {} */\n",
        header.guard
    ));
    text
}

/// Renders one declaration with its documentation.
fn prototype(export: &Export) -> String {
    let mut text = String::from("\n");
    if !export.documentation.is_empty() {
        text.push_str("/*\n");
        for line in &export.documentation {
            let cleaned = line.replace('`', "");
            if cleaned.trim().is_empty() {
                text.push_str(" *\n");
            } else if cleaned.trim() == "# Safety" {
                // The Rust convention reads oddly in C; keep the content.
                text.push_str(" * Safety:\n");
            } else {
                text.push_str(&format!(" * {}\n", cleaned.trim_end()));
            }
        }
        text.push_str(" */\n");
    }
    let parameters = if export.parameters.is_empty() {
        "void".to_owned()
    } else {
        export
            .parameters
            .iter()
            .map(|(name, kind)| format!("{kind}{name}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    text.push_str(&format!(
        "{} {}({});\n",
        export.returns, export.name, parameters
    ));
    text
}

/// Finds every exported function, in source order.
fn parse_exports(source: &str) -> Vec<Export> {
    let mut exports = Vec::new();
    let mut offset = 0usize;
    let marker = "extern \"C\" fn ";
    while let Some(found) = source[offset..].find(marker) {
        let start = offset + found;
        offset = start + marker.len();
        let line_start = source[..start].rfind('\n').map_or(0, |index| index + 1);
        let prefix = source[line_start..start].trim();
        if prefix != "pub" && prefix != "pub unsafe" {
            continue;
        }
        let after = &source[offset..];
        let name_length = after
            .find(|character: char| !(character.is_alphanumeric() || character == '_'))
            .unwrap_or(after.len());
        let name = after[..name_length].to_owned();
        if name.is_empty() {
            continue;
        }
        let rest = &after[name_length..];
        let open = match rest.find('(') {
            Some(index) => index,
            None => continue,
        };
        let (parameter_text, signature_tail) = match balanced(rest, open) {
            Some(pair) => pair,
            None => continue,
        };
        // Everything between the parameter list and the body belongs to this
        // declaration; searching further would find the next function's arrow.
        let declaration =
            &signature_tail[..signature_tail.find('{').unwrap_or(signature_tail.len())];
        let returns = match declaration.find("->") {
            Some(index) => declaration[index + 2..].trim().to_owned(),
            None => "()".to_owned(),
        };
        exports.push(Export {
            name,
            parameters: parse_parameters(parameter_text),
            returns: c_type(&returns).map(str::to_owned).unwrap_or_else(|| {
                panic!("the header generator does not know the type {returns:?}")
            }),
            documentation: documentation_before(source, line_start),
        });
    }
    exports
}

/// Returns the text inside the parentheses that open at `open` and the offset
/// just past the closing parenthesis.
fn balanced(text: &str, open: usize) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (index, character) in text.char_indices().filter(|(index, _)| *index >= open) {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&text[open + 1..index], &text[index + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits a parameter list into names and C types.
fn parse_parameters(text: &str) -> Vec<(String, String)> {
    let mut parameters = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut pieces = Vec::new();
    for (index, character) in text.char_indices() {
        match character {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => depth -= 1,
            ',' if depth == 0 => {
                pieces.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        pieces.push(&text[start..]);
    }
    for piece in pieces {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let (name, kind) = match piece.split_once(':') {
            Some(pair) => pair,
            None => panic!("the header generator could not parse the parameter {piece:?}"),
        };
        let kind = c_type(kind.trim())
            .unwrap_or_else(|| panic!("the header generator does not know the type {kind:?}"));
        let name = name.trim().to_owned();
        parameters.push((name, format!("{kind} ")));
    }
    parameters
}

/// Collects the `///` lines directly above a declaration, skipping attributes.
fn documentation_before(source: &str, line_start: usize) -> Vec<String> {
    let before = &source[..line_start];
    let mut lines: Vec<&str> = before.lines().collect();
    while let Some(last) = lines.last() {
        if last.trim_start().starts_with("#[") {
            lines.pop();
        } else {
            break;
        }
    }
    let mut documentation = Vec::new();
    while let Some(last) = lines.last() {
        let trimmed = last.trim_start();
        if let Some(text) = trimmed.strip_prefix("///") {
            documentation.push(text.strip_prefix(' ').unwrap_or(text).to_owned());
            lines.pop();
        } else {
            break;
        }
    }
    documentation.reverse();
    documentation
}

/// The C spelling of a Rust type used in an exported signature.
fn c_type(rust: &str) -> Option<&'static str> {
    Some(match rust {
        "*const c_char" => "const char *",
        "*const *const c_char" => "const char * const *",
        "*mut c_char" => "char *",
        "*mut *mut c_char" => "char **",
        "*mut LatchetNode" => "latchet_node *",
        "*const LatchetOptions" => "const latchet_options *",
        "*mut LatchetStream" => "latchet_stream *",
        "LatchetStream" => "latchet_stream",
        "*mut LatchetEventStream" => "latchet_event_stream *",
        "LatchetEventStream" => "latchet_event_stream",
        "*mut LatchetPacket" => "latchet_packet *",
        "LatchetPacketWrite" => "latchet_packet_write",
        "*mut c_void" => "void *",
        "*const u8" => "const uint8_t *",
        "usize" => "size_t",
        "*mut LatchetListener" => "latchet_listener *",
        "*mut LatchetService" => "latchet_service *",
        "*mut i32" => "int32_t *",
        "*mut u16" => "uint16_t *",
        "*mut u8" => "uint8_t *",
        "*mut u64" => "uint64_t *",
        "*mut usize" => "size_t *",
        "*mut LatchetUdpListener" => "latchet_udp_listener *",
        "*mut LatchetUdpSocket" => "latchet_udp_socket *",
        "LatchetUdpListener" => "latchet_udp_listener",
        "LatchetUdpSocket" => "latchet_udp_socket",
        "LatchetNode" => "latchet_node",
        "LatchetPacket" => "latchet_packet",
        "LatchetListener" => "latchet_listener",
        "LatchetService" => "latchet_service",
        "i32" => "int32_t",
        "u16" => "uint16_t",
        "u32" => "uint32_t",
        "u64" => "uint64_t",
        "()" => "void",
        _ => return None,
    })
}

/// Everything before the first declaration: the file contract and the types.
const BASE_PREAMBLE: &str = r#"/*
 * Latchet C ABI.
 *
 * Generated from crates/latchet-ffi/src/lib.rs by scripts/gen-ffi-header.sh.
 * Do not edit this file by hand.
 *
 * A process links liblatchet_ffi (shared or static), calls latchet_up to join a
 * network, and uses the handles it gets back to publish ports, dial members,
 * forward local ports and start the loopback proxy. Control calls block with a
 * deadline; the data plane is delivered as file descriptors.
 *
 * Threading: the library starts its own runtime and copies data on it. A call
 * may be made from any thread the caller owns; calls are independent, so
 * different threads may use different nodes and handles at the same time.
 *
 * Version: latchet_abi_version() returns the ABI version of the library that
 * is loaded. Compare it with LATCHET_ABI_VERSION before any other call; the two
 * differ when the library and this header do not agree on what the functions
 * take.
 *
 * Errors: every function that can fail returns one of the status codes below
 * and takes out_error as its last parameter. out_error may be null. When it is
 * not, the library sets it to null on success and, when the status is not
 * LATCHET_OK, to a JSON object {"code","message","hint"} that the caller
 * releases with latchet_string_free(). The code is the protocol error code, the
 * message says what happened and the hint says what to do about it. A malformed
 * call (null pointer, invalid UTF-8, unknown handle, unknown flag) returns
 * LATCHET_INVALID_ARGUMENT with the same JSON shape and code "invalid_argument".
 * The error belongs to the call that produced it: there is no per-thread or
 * global error state.
 *
 * Out parameters: an out parameter that is not documented as optional must not
 * be null. It is checked before the operation starts, so a call that fails
 * this way has not joined, published or connected anything.
 *
 * Ownership: every char * this library returns is allocated by the library and
 * must be released with latchet_string_free(). The pointers from
 * latchet_version() and latchet_commit() are static and must not be freed. Handles are opaque integers; release each one
 * with its matching free function and do not use it afterwards. A handle value
 * is never reused: a stale handle is rejected with an error, it never addresses
 * another object. The free functions cannot fail and take no out_error.
 *
 * Data plane: latchet_dial(), latchet_dial_via() and latchet_accept() write the
 * caller's end of a local socket pair as a close-on-exec descriptor. The caller
 * owns that descriptor. Wrapping it in the language's socket type is enough:
 * the operating system then provides deadlines, non-blocking mode and
 * half-close. Closing the descriptor closes the network stream; half-closing it
 * half-closes the stream in the same direction. No bytes cross the ABI per
 * message, and one connection costs one descriptor and one copy task until the
 * descriptor is closed. The same calls can return a latchet_stream handle,
 * which names the stream for latchet_stream_wait_closed() and
 * latchet_stream_end(): the operating system reuses a descriptor number as soon
 * as it is closed, a handle is never reused. A connection that broke off reads
 * as end of file; latchet_stream_end() says whether the peer finished.
 * Pass null for out_stream when the handle is not needed; then there is nothing
 * to release. The data plane calls report LATCHET_UNSUPPORTED on platforms that
 * have no descriptor passing.
 *
 * Shutdown: the node runs its own shutdown. latchet_shutdown() starts it and
 * waits; when the wait times out the shutdown carries on, and calling again
 * waits for that same shutdown. latchet_node_free() does the same with a fixed
 * wait and then releases the handle.
 *
 * UDP: latchet_bind_udp() publishes a port and latchet_dial_udp() opens an
 * association to another member's published port. A datagram has no stream to
 * inherit, so each one crosses the ABI on its own call and is copied into the
 * caller's buffer: latchet_udp_recv_from() reports the sender as JSON,
 * latchet_udp_send_to() takes the sender's key back, and the association calls
 * latchet_udp_recv() and latchet_udp_send() carry one datagram each. A payload
 * over LATCHET_UDP_MAX_PAYLOAD bytes is refused with the frame_too_large code;
 * an association to a port the destination does not publish is refused with
 * port_not_published.
 *
 * Deadlines: timeout_ms is in milliseconds. Zero selects the operation's
 * default deadline; a negative value is rejected; a value above ten minutes is
 * clamped to ten minutes.
 */
#ifndef LATCHET_H
#define LATCHET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The ABI version this header describes; see latchet_abi_version(). */
#define LATCHET_ABI_VERSION __ABI_VERSION__

/* Status codes returned by every function that can fail. */
#define LATCHET_OK 0
#define LATCHET_ERROR 1
#define LATCHET_INVALID_ARGUMENT 2
#define LATCHET_TIMEOUT 3
#define LATCHET_UNSUPPORTED 4

/* Flags for latchet_options.flags. */
#define LATCHET_FLAG_EPHEMERAL 0x1
#define LATCHET_FLAG_GATEWAY 0x2

/* An invalid handle. The library never returns it. */
#define LATCHET_INVALID_HANDLE 0

/* Largest payload one UDP datagram may carry, in bytes. */
#define LATCHET_UDP_MAX_PAYLOAD __UDP_MAX_PAYLOAD__

/* Modes for latchet_set_power_mode(). */
#define LATCHET_POWER_FOREGROUND 1
#define LATCHET_POWER_BACKGROUND 2
#define LATCHET_POWER_SILENT 3

/*
 * Opaque handles. Zero is the invalid value; every other value addresses one
 * object of that kind until it is released with the matching free function.
 */
typedef uint64_t latchet_node;
typedef uint64_t latchet_listener;
typedef uint64_t latchet_service;
typedef uint64_t latchet_udp_listener;
typedef uint64_t latchet_udp_socket;
typedef uint64_t latchet_stream;
typedef uint64_t latchet_event_stream;

/*
 * How to start a node, for latchet_up().
 *
 * Zero the structure, set size to sizeof(latchet_options) and fill in what is
 * needed:
 *
 *     latchet_options options = {0};
 *     options.size = sizeof(options);
 *     options.state_dir = "/var/lib/myapp/latchet";
 *
 * size is how the library tells which members the caller knows, so a later
 * version can add members at the end. A member past the caller's size reads as
 * zero. A structure longer than the library knows is accepted only when the
 * extra bytes are zero; otherwise the call returns LATCHET_UNSUPPORTED.
 *
 * A node must be told where its key lives: set state_dir, or set
 * LATCHET_FLAG_EPHEMERAL to keep the key in memory. Neither, or both, is an
 * error.
 */
typedef struct latchet_options {
    /* sizeof(latchet_options) as the caller compiled it. */
    uint32_t size;
    /* Bitwise or of the LATCHET_FLAG_* values. */
    uint32_t flags;
    /* The join key. Null or empty reads it from the environment. */
    const char *join_token;
    /* The directory that keeps the node key. */
    const char *state_dir;
    /* The requested node name. Null or empty lets the network assign one. */
    const char *name;
    /* Deadline for joining, in milliseconds. Zero selects the default. */
    int32_t timeout_ms;
    /*
     * How long a shutdown waits for the peers to acknowledge data already
     * written, in milliseconds. Zero selects the default of 2000.
     */
    int32_t shutdown_timeout_ms;
} latchet_options;
"#;

/// Everything before the first declaration of the packet header.
const PACKET_PREAMBLE: &str = r#"/*
 * Latchet C ABI, packet mode.
 *
 * Generated from crates/latchet-ffi/src/packet.rs by scripts/gen-ffi-header.sh.
 * Do not edit this file by hand.
 *
 * The functions declared here exist only in a library built with the packet
 * feature (cargo build -p latchet-ffi --features packet). The base library does
 * not export them, so include this header only when linking that build.
 *
 * Packet mode: a system extension that owns the virtual network interface itself
 * calls latchet_packet_attach() with a callback, feeds inbound IP packets with
 * latchet_packet_input() and releases the interface with latchet_packet_detach().
 * latchet_packet_config_json() returns the addresses, routes, resolver address
 * and domain suffix the host has to configure. "routes" never holds the default
 * route. "exit" is {"via": [router names]} when an approved exit route is
 * available, else null; only the host decides to route 0.0.0.0/0 into its
 * interface. It must then keep the library's own sockets outside the tunnel:
 * there is no protect hook, so an Android app excludes itself with
 * addDisallowedApplication, and on iOS the node runs in the packet tunnel
 * provider (not verified on a device). The interface carries IPv4 and, when
 * configured, the /48 overlay IPv6 prefix; exit routes are IPv4 only.
 *
 * The write callback runs on a library thread, one packet at a time; it must not
 * block and must not call latchet_packet_detach(). One node has at most one
 * packet interface attached. One interface can carry several networks: open it
 * with latchet_packet_open() and add the node of each.
 *
 * Detach: when latchet_packet_detach() returns LATCHET_OK the callback is not
 * running and will not be called again, so the caller may release what the
 * callback's context points at. This holds for every caller: a detach that
 * arrives while another is in progress waits for the same end.
 */
#ifndef LATCHET_PACKET_H
#define LATCHET_PACKET_H

#include "latchet.h"

#ifdef __cplusplus
extern "C" {
#endif

/* An opaque handle to one attached packet interface; zero is invalid. */
typedef uint64_t latchet_packet;

/*
 * Packet mode write callback. context is the pointer passed to
 * latchet_packet_attach(), packet points at one whole IP packet and len is its
 * length. Return zero when the packet was taken; any other value means it was
 * dropped.
 */
typedef int32_t (*latchet_packet_write)(void *context, const uint8_t *packet, size_t len);
"#;
