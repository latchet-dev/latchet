//! Tests of the C ABI surface that do not need a network.
//!
//! Everything here goes through the same functions a C or Go caller uses: raw
//! pointers, integer handles and the error object each call hands back. What
//! needs a live network is covered by the lab scenarios; what is covered here
//! is that a malformed call is reported instead of crashing.

use std::ffi::{c_char, CStr, CString};

use latchet_ffi::{
    latchet_abi_version, latchet_accept, latchet_bind_udp, latchet_commit, latchet_dial,
    latchet_dial_udp, latchet_dial_udp_via, latchet_dial_via, latchet_events_close,
    latchet_events_free, latchet_events_next, latchet_events_subscribe, latchet_expose,
    latchet_forward, latchet_listen, latchet_listener_free, latchet_mint_child_key,
    latchet_mint_join_token, latchet_network_changed, latchet_node_free, latchet_ping,
    latchet_revoke_child_key, latchet_routes_json, latchet_service_free, latchet_set_power_mode,
    latchet_shutdown, latchet_status_json, latchet_stream_end, latchet_stream_free,
    latchet_stream_wait_closed, latchet_string_free, latchet_udp_listener_free, latchet_udp_recv,
    latchet_udp_recv_from, latchet_udp_send, latchet_udp_send_to, latchet_udp_socket_free,
    latchet_up, latchet_version, latchet_whois, LatchetEventStream, LatchetListener, LatchetNode,
    LatchetOptions, LatchetService, LatchetStream, LatchetUdpListener, LatchetUdpSocket,
    LATCHET_ABI_VERSION, LATCHET_POWER_BACKGROUND, LATCHET_POWER_FOREGROUND, LATCHET_POWER_SILENT,
    LATCHET_UDP_MAX_PAYLOAD,
};

/// The status codes the header documents.
const OK: i32 = 0;
const ERROR: i32 = 1;
const INVALID_ARGUMENT: i32 = 2;
const UNSUPPORTED: i32 = 4;

/// The `LATCHET_FLAG_EPHEMERAL` value of the header.
const FLAG_EPHEMERAL: u32 = 0x1;

/// A handle that was never returned by this library.
fn unknown_node() -> LatchetNode {
    LatchetNode::from_raw(0xffff_ffff_ffff_fff0)
}

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL in the test text")
}

/// Reads an owned string out and releases it, returning its content.
///
/// # Safety
///
/// The pointer must be null or a string this library returned.
unsafe fn take(pointer: *mut c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    // SAFETY: the caller guarantees the pointer came from this library.
    let text = unsafe { CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: the string is released exactly once here.
    unsafe { latchet_string_free(pointer) };
    text
}

/// Parses and releases the error object a failed call handed back, and
/// resets the slot for the next call.
fn error_of(slot: &mut *mut c_char) -> serde_json::Value {
    assert!(!slot.is_null(), "a failed call must hand back an error");
    // SAFETY: the pointer was written by the library through out_error.
    let text = unsafe { take(*slot) };
    *slot = std::ptr::null_mut();
    serde_json::from_str(&text).expect("the error object is JSON")
}

#[test]
fn the_version_is_a_static_string() {
    // SAFETY: the function returns a static string.
    let text = unsafe { CStr::from_ptr(latchet_version()) }
        .to_string_lossy()
        .into_owned();
    assert!(
        text.starts_with("latchet-ffi "),
        "unexpected version {text:?}"
    );
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    assert!(text.contains(latchet::commit()));

    // SAFETY: the function returns a static string.
    let commit = unsafe { CStr::from_ptr(latchet_commit()) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(commit, latchet::commit());
}

/// A caller compares the loaded library's ABI version with the one in the
/// header it was built against before it calls anything else.
#[test]
fn the_abi_version_is_the_one_the_header_declares() {
    assert_eq!(latchet_abi_version(), LATCHET_ABI_VERSION);
    let header = include_str!("../include/latchet.h");
    assert!(
        header.contains(&format!(
            "#define LATCHET_ABI_VERSION {LATCHET_ABI_VERSION}\n"
        )),
        "the header declares a different ABI version"
    );
}

/// The error of a call is handed to that call's caller. The slot is cleared
/// on success, so a value left over from an earlier failure cannot be mistaken
/// for a new error, and a null slot is allowed.
#[test]
fn the_error_object_belongs_to_the_call() {
    let target = c("db");
    let mut descriptor = 0i32;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: every pointer points to a live local variable.
    unsafe {
        assert_eq!(
            latchet_dial(
                unknown_node(),
                target.as_ptr(),
                5432,
                100,
                std::ptr::null_mut(),
                &mut descriptor,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        let object = error_of(&mut error);
        assert_eq!(object["code"], "invalid_argument");
        assert!(object["message"].is_string());
        assert!(object["hint"].is_string());

        // A caller that does not want the object passes null.
        assert_eq!(
            latchet_dial(
                unknown_node(),
                target.as_ptr(),
                5432,
                100,
                std::ptr::null_mut(),
                &mut descriptor,
                std::ptr::null_mut()
            ),
            INVALID_ARGUMENT
        );

        // A successful call clears a slot the caller did not initialise.
        let stale = c("stale").into_raw();
        let mut slot = stale;
        assert_eq!(
            latchet_stream_wait_closed(LatchetStream::from_raw(0), 100, &mut slot),
            INVALID_ARGUMENT
        );
        assert_ne!(slot, stale, "the slot holds this call's error");
        latchet_string_free(slot);
        drop(CString::from_raw(stale));
    }
}

#[test]
fn every_node_function_rejects_an_unknown_handle() {
    let target = c("db");
    let mut descriptor = 0i32;
    let mut json: *mut c_char = std::ptr::null_mut();
    let mut service = LatchetService::from_raw(0);
    let mut listener = LatchetListener::from_raw(0);
    let mut stream = LatchetStream::from_raw(0);
    let mut local_port = 0u16;
    let mut error: *mut c_char = std::ptr::null_mut();

    // SAFETY: every pointer points to a live local variable; the handles are
    // values this library never returned, which is exactly what is tested.
    unsafe {
        assert_eq!(
            latchet_dial(
                unknown_node(),
                target.as_ptr(),
                5432,
                100,
                &mut stream,
                &mut descriptor,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_listen(unknown_node(), 8000, 100, &mut listener, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_dial_via(
                unknown_node(),
                target.as_ptr(),
                target.as_ptr(),
                5432,
                100,
                &mut stream,
                &mut descriptor,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_accept(
                LatchetListener::from_raw(0),
                100,
                &mut stream,
                &mut descriptor,
                &mut json,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_expose(
                unknown_node(),
                80,
                target.as_ptr(),
                100,
                &mut service,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_forward(
                unknown_node(),
                15432,
                target.as_ptr(),
                5432,
                100,
                &mut service,
                &mut local_port,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_proxy_status(unknown_node(), &mut service, &mut json),
            INVALID_ARGUMENT
        );
        assert_eq!(
            latchet_whois(unknown_node(), target.as_ptr(), &mut json, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_status_json(unknown_node(), &mut json, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_set_power_mode(unknown_node(), LATCHET_POWER_BACKGROUND, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_network_changed(unknown_node(), &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_shutdown(unknown_node(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_stream_wait_closed(LatchetStream::from_raw(0xffff_fff0), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        assert_eq!(
            latchet_stream_end(LatchetStream::from_raw(0xffff_fff0), &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
    }
}

/// Calls the proxy export and returns its status.
fn latchet_proxy_status(
    node: LatchetNode,
    service: &mut LatchetService,
    json: &mut *mut c_char,
) -> i32 {
    let mut socks = std::ptr::null_mut();
    // SAFETY: the pointers point to live local variables.
    unsafe {
        latchet_ffi::latchet_proxy(node, 100, service, json, &mut socks, std::ptr::null_mut())
    }
}

#[test]
fn releasing_an_invalid_handle_does_nothing() {
    for value in [0u64, 1, 42, u64::MAX] {
        // SAFETY: releasing a handle never dereferences anything; unknown
        // handles are ignored, which is what this test relies on.
        unsafe {
            latchet_node_free(LatchetNode::from_raw(value));
            latchet_listener_free(LatchetListener::from_raw(value));
            latchet_service_free(LatchetService::from_raw(value));
            latchet_stream_free(LatchetStream::from_raw(value));
        }
    }
}

/// Starts a node from options and returns the status and the error object.
fn up(options: &LatchetOptions) -> (i32, serde_json::Value) {
    let mut node = LatchetNode::from_raw(0);
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the options and both out pointers are live locals.
    let status = unsafe { latchet_up(options, &mut node, &mut error) };
    let object = if error.is_null() {
        serde_json::Value::Null
    } else {
        error_of(&mut error)
    };
    (status, object)
}

/// A node has to be told where its key lives. Neither a state directory nor
/// the ephemeral flag is an error with the same hint every SDK gives, and it
/// is reported before anything touches the network.
#[test]
fn a_node_without_a_state_location_is_refused() {
    let mut options = LatchetOptions::zeroed();
    options.timeout_ms = 100;
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error["code"], "invalid_argument");
    assert_eq!(
        error["hint"],
        "Pass a state directory, or choose ephemeral explicitly."
    );

    // An empty directory name is no directory.
    let empty = c("");
    options.state_dir = empty.as_ptr();
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(
        error["hint"],
        "Pass a state directory, or choose ephemeral explicitly."
    );

    // Ephemeral and a state directory at the same time is a contradiction.
    let directory = c("/tmp/latchet-ffi-test");
    options.state_dir = directory.as_ptr();
    options.flags = FLAG_EPHEMERAL;
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error["code"], "invalid_argument");
}

#[test]
fn malformed_options_are_rejected() {
    let directory = c("/tmp/latchet-ffi-test");

    // An unknown flag.
    let mut options = LatchetOptions::zeroed();
    options.state_dir = directory.as_ptr();
    options.flags = 0x4000;
    options.timeout_ms = 100;
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error["code"], "invalid_argument");

    // A size that was never set.
    let mut options = LatchetOptions::zeroed();
    options.state_dir = directory.as_ptr();
    options.size = 0;
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error["code"], "invalid_argument");

    // A negative shutdown timeout.
    let mut options = LatchetOptions::zeroed();
    options.state_dir = directory.as_ptr();
    options.shutdown_timeout_ms = -1;
    let (status, error) = up(&options);
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error["code"], "invalid_argument");

    // Null options, and a null out parameter with valid options.
    let mut node = LatchetNode::from_raw(0);
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: null is what is tested; the other pointers are live locals.
    unsafe {
        assert_eq!(
            latchet_up(std::ptr::null(), &mut node, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
        let mut options = LatchetOptions::zeroed();
        options.flags = FLAG_EPHEMERAL;
        assert_eq!(
            latchet_up(&options, std::ptr::null_mut(), &mut error),
            INVALID_ARGUMENT
        );
        let object = error_of(&mut error);
        assert!(
            object["message"]
                .as_str()
                .is_some_and(|message| message.contains("out_node")),
            "the null out parameter is reported before the node starts: {object}"
        );
    }
}

/// A null out parameter is reported before the operation, so nothing is
/// published or connected for a result that could not be handed over.
#[test]
fn a_null_out_parameter_is_reported_before_the_handle_is_looked_up() {
    let target = c("db");
    let mut error: *mut c_char = std::ptr::null_mut();
    let mut descriptor = 0i32;
    // SAFETY: null out parameters are what is tested.
    unsafe {
        assert_eq!(
            latchet_listen(unknown_node(), 8000, 100, std::ptr::null_mut(), &mut error),
            INVALID_ARGUMENT
        );
        assert!(error_of(&mut error)["message"]
            .as_str()
            .is_some_and(|message| message.contains("out_listener")));

        assert_eq!(
            latchet_accept(
                LatchetListener::from_raw(0),
                100,
                std::ptr::null_mut(),
                &mut descriptor,
                std::ptr::null_mut(),
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert!(error_of(&mut error)["message"]
            .as_str()
            .is_some_and(|message| message.contains("out_peer_json")));

        assert_eq!(
            latchet_bind_udp(unknown_node(), 5353, 100, std::ptr::null_mut(), &mut error),
            INVALID_ARGUMENT
        );
        assert!(error_of(&mut error)["message"]
            .as_str()
            .is_some_and(|message| message.contains("out_listener")));

        assert_eq!(
            latchet_expose(
                unknown_node(),
                80,
                target.as_ptr(),
                100,
                std::ptr::null_mut(),
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert!(error_of(&mut error)["message"]
            .as_str()
            .is_some_and(|message| message.contains("out_service")));
    }
}

#[test]
fn minting_validates_its_arguments_before_anything_else() {
    let mut token: *mut c_char = std::ptr::null_mut();
    let mut error: *mut c_char = std::ptr::null_mut();
    let cases = [
        // Not JSON.
        "not json",
        // Not an array.
        "{\"tags\":[\"a\"]}",
        // Empty array.
        "[]",
        // Non-string element.
        "[1]",
    ];
    for tags in cases {
        let tags = c(tags);
        // SAFETY: the string and out pointers are valid; the handle is unknown,
        // but argument validation happens first.
        let status = unsafe {
            latchet_mint_join_token(
                unknown_node(),
                tags.as_ptr(),
                60,
                1,
                100,
                &mut token,
                &mut error,
            )
        };
        assert_eq!(status, INVALID_ARGUMENT, "tags {tags:?}");
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
    }

    let tags = c("[\"agent\"]");
    // Zero ttl and zero uses are rejected.
    for (ttl, uses) in [(0u32, 1u32), (60, 0)] {
        // SAFETY: the string and out pointers are valid.
        let status = unsafe {
            latchet_mint_join_token(
                unknown_node(),
                tags.as_ptr(),
                ttl,
                uses,
                100,
                &mut token,
                &mut error,
            )
        };
        assert_eq!(status, INVALID_ARGUMENT, "ttl {ttl} uses {uses}");
        error_of(&mut error);
    }

    // With valid arguments an unknown node is still rejected.
    // SAFETY: the string and out pointers are valid.
    let status = unsafe {
        latchet_mint_join_token(
            unknown_node(),
            tags.as_ptr(),
            60,
            1,
            100,
            &mut token,
            &mut error,
        )
    };
    assert_eq!(
        status, INVALID_ARGUMENT,
        "an unknown node is still rejected"
    );
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");
}

#[test]
fn mint_child_key_and_revoke_child_key_validate_arguments() {
    let mut json = std::ptr::null_mut();
    let mut error = std::ptr::null_mut();
    let tags = c("[\"agent\"]");

    // Null out_json is rejected.
    // SAFETY: valid C string and out pointers.
    let status = unsafe {
        latchet_mint_child_key(
            unknown_node(),
            tags.as_ptr(),
            60,
            1,
            100,
            std::ptr::null_mut(),
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");

    for bad_tags in ["", "[]", "not json", "[1]"] {
        let bad = c(bad_tags);
        // SAFETY: valid C string and out pointers.
        let status = unsafe {
            latchet_mint_child_key(
                unknown_node(),
                bad.as_ptr(),
                60,
                1,
                100,
                &mut json,
                &mut error,
            )
        };
        assert_eq!(status, INVALID_ARGUMENT, "tags {bad_tags:?}");
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
    }

    // Null key_id is rejected.
    // SAFETY: null pointer tested deliberately.
    let status =
        unsafe { latchet_revoke_child_key(unknown_node(), std::ptr::null(), 100, &mut error) };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");

    // Non-null key_id reaches node lookup and rejects unknown handle.
    let valid = c("k42");
    // SAFETY: valid C string and out pointer.
    let status =
        unsafe { latchet_revoke_child_key(unknown_node(), valid.as_ptr(), 100, &mut error) };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");
}

#[test]
fn a_null_string_argument_is_rejected() {
    let mut descriptor = 0i32;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the out pointers are live; the target is the only null input.
    let status = unsafe {
        latchet_dial(
            unknown_node(),
            std::ptr::null(),
            5432,
            100,
            std::ptr::null_mut(),
            &mut descriptor,
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");
}

#[test]
fn the_status_values_are_the_documented_ones() {
    // The status constants are part of the ABI contract; keep the values
    // stable, and in step with the header.
    let header = include_str!("../include/latchet.h");
    for (name, value) in [
        ("LATCHET_OK", OK),
        ("LATCHET_ERROR", ERROR),
        ("LATCHET_INVALID_ARGUMENT", INVALID_ARGUMENT),
        ("LATCHET_TIMEOUT", 3),
        ("LATCHET_UNSUPPORTED", UNSUPPORTED),
    ] {
        assert!(
            header.contains(&format!("#define {name} {value}\n")),
            "the header does not define {name} as {value}"
        );
    }
    assert_eq!(UNSUPPORTED, 4);
    assert_eq!(OK, 0);
    for (name, value) in [
        ("LATCHET_POWER_FOREGROUND", LATCHET_POWER_FOREGROUND),
        ("LATCHET_POWER_BACKGROUND", LATCHET_POWER_BACKGROUND),
        ("LATCHET_POWER_SILENT", LATCHET_POWER_SILENT),
    ] {
        assert!(
            header.contains(&format!("#define {name} {value}\n")),
            "the header does not define {name} as {value}"
        );
    }
}

#[test]
fn an_unknown_power_mode_is_refused_before_the_handle_is_looked_up() {
    let mut error: *mut c_char = std::ptr::null_mut();
    for mode in [0, 4, -1] {
        // SAFETY: the error slot is a live local; the handle is never used
        // because the mode is checked first.
        let status = unsafe { latchet_set_power_mode(unknown_node(), mode, &mut error) };
        assert_eq!(status, INVALID_ARGUMENT);
        let reported = error_of(&mut error);
        assert_eq!(reported["code"], "invalid_argument");
        assert!(reported["message"]
            .as_str()
            .unwrap()
            .contains("not a power mode"));
    }
}

/// The options structure in the header has the members the library reads, in
/// the same order, so a C caller and the library agree on the layout.
#[test]
fn the_header_declares_the_options_the_library_reads() {
    let header = include_str!("../include/latchet.h");
    let start = header
        .find("typedef struct latchet_options {")
        .expect("the header declares latchet_options");
    let body = &header[start..];
    let body = &body[..body
        .find("} latchet_options;")
        .expect("the end of the struct")];
    let members: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| line.ends_with(';'))
        .collect();
    assert_eq!(
        members,
        [
            "uint32_t size;",
            "uint32_t flags;",
            "const char *join_token;",
            "const char *state_dir;",
            "const char *name;",
            "int32_t timeout_ms;",
            "int32_t shutdown_timeout_ms;",
        ]
    );
    // The same order and types as the Rust definition.
    assert_eq!(std::mem::offset_of!(LatchetOptions, size), 0);
    assert_eq!(std::mem::offset_of!(LatchetOptions, flags), 4);
    assert_eq!(std::mem::offset_of!(LatchetOptions, join_token), 8);
    let pointer = std::mem::size_of::<*const c_char>();
    assert_eq!(std::mem::offset_of!(LatchetOptions, state_dir), 8 + pointer);
    assert_eq!(std::mem::offset_of!(LatchetOptions, name), 8 + 2 * pointer);
    assert_eq!(
        std::mem::offset_of!(LatchetOptions, timeout_ms),
        8 + 3 * pointer
    );
    assert_eq!(
        std::mem::offset_of!(LatchetOptions, shutdown_timeout_ms),
        12 + 3 * pointer
    );
    assert_eq!(std::mem::size_of::<LatchetOptions>(), 16 + 3 * pointer);
}

/// The UDP surface reports a malformed call instead of touching memory it was
/// not given, and the datagram limit is the protocol's.
#[test]
fn every_udp_function_rejects_an_unknown_handle() {
    let peer = c("6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a");
    let mut buffer = [0u8; LATCHET_UDP_MAX_PAYLOAD];
    let mut length = 0usize;
    let mut ended = -1i32;
    let mut json: *mut c_char = std::ptr::null_mut();
    let mut listener = LatchetUdpListener::from_raw(0);
    let mut socket = LatchetUdpSocket::from_raw(0);
    let mut error: *mut c_char = std::ptr::null_mut();

    // SAFETY: every pointer points to a live local variable; the handles are
    // values this library never returned, which is exactly what is tested.
    unsafe {
        assert_eq!(
            latchet_bind_udp(unknown_node(), 5353, 100, &mut listener, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_dial_udp(
                unknown_node(),
                peer.as_ptr(),
                5353,
                100,
                &mut socket,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_udp_recv_from(
                LatchetUdpListener::from_raw(0),
                buffer.as_mut_ptr(),
                buffer.len(),
                100,
                &mut length,
                &mut json,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_udp_send_to(
                LatchetUdpListener::from_raw(0),
                peer.as_ptr(),
                buffer.as_ptr(),
                4,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_udp_recv(
                LatchetUdpSocket::from_raw(0),
                buffer.as_mut_ptr(),
                buffer.len(),
                100,
                &mut length,
                &mut ended,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_udp_send(
                LatchetUdpSocket::from_raw(0),
                buffer.as_ptr(),
                4,
                &mut error
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
    }
}

/// A payload over the protocol limit is refused with the code the other SDKs
/// use, before any handle is looked up or any byte is read.
#[test]
fn an_oversized_udp_payload_is_refused() {
    let peer = c("6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a");
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the length is over the limit, so the null pointer is never read.
    unsafe {
        assert_eq!(
            latchet_udp_send(
                LatchetUdpSocket::from_raw(0),
                std::ptr::null(),
                LATCHET_UDP_MAX_PAYLOAD + 1,
                &mut error,
            ),
            ERROR
        );
        assert_eq!(error_of(&mut error)["code"], "frame_too_large");
        assert_eq!(
            latchet_udp_send_to(
                LatchetUdpListener::from_raw(0),
                peer.as_ptr(),
                std::ptr::null(),
                LATCHET_UDP_MAX_PAYLOAD + 1,
                &mut error,
            ),
            ERROR
        );
        assert_eq!(error_of(&mut error)["code"], "frame_too_large");
    }
    assert_eq!(LATCHET_UDP_MAX_PAYLOAD, 65_507);
}

/// The peer argument of a reply is a node id, so a name is refused with a hint
/// instead of being sent as an address.
#[test]
fn a_udp_reply_peer_must_be_a_node_id() {
    let name = c("db");
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the string is valid and the handle is unknown; the peer is checked
    // before the handle is looked up.
    let status = unsafe {
        latchet_udp_send_to(
            LatchetUdpListener::from_raw(0),
            name.as_ptr(),
            std::ptr::null(),
            0,
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");
}

#[test]
fn releasing_an_invalid_udp_handle_does_nothing() {
    for value in [0u64, 1, 42, u64::MAX] {
        // SAFETY: releasing a handle never dereferences anything; unknown
        // handles are ignored, which is what this test relies on.
        unsafe {
            latchet_udp_listener_free(LatchetUdpListener::from_raw(value));
            latchet_udp_socket_free(LatchetUdpSocket::from_raw(value));
        }
    }
}

/// The packet interface rejects every malformed call without touching the
/// network: an unknown node, a null callback, an unknown handle and a packet
/// that cannot be one.
#[cfg(feature = "packet")]
#[test]
fn the_packet_interface_rejects_malformed_calls() {
    use latchet_ffi::{
        latchet_packet_attach, latchet_packet_config_json, latchet_packet_detach,
        latchet_packet_input, LatchetPacket,
    };

    unsafe extern "C" fn write(
        _context: *mut std::ffi::c_void,
        _packet: *const u8,
        _len: usize,
    ) -> i32 {
        0
    }

    let mut handle = LatchetPacket::from_raw(0);
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the call is made with an unknown node handle; that is what is
    // tested.
    let status = unsafe {
        latchet_packet_attach(
            unknown_node(),
            Some(write),
            std::ptr::null_mut(),
            &mut handle,
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    assert_eq!(error_of(&mut error)["code"], "invalid_argument");

    // A null callback on a node that also does not exist is still an error.
    // SAFETY: same as above.
    let status = unsafe {
        latchet_packet_attach(
            unknown_node(),
            None,
            std::ptr::null_mut(),
            &mut handle,
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    error_of(&mut error);

    // SAFETY: an unknown node handle is rejected before any pointer is read.
    let mut json: *mut c_char = std::ptr::null_mut();
    let status = unsafe { latchet_packet_config_json(unknown_node(), &mut json, &mut error) };
    assert_eq!(status, INVALID_ARGUMENT);
    assert!(json.is_null());
    error_of(&mut error);

    // SAFETY: an unknown handle is rejected before the bytes are read.
    let packet = [0u8; 20];
    let status = unsafe {
        latchet_packet_input(
            LatchetPacket::from_raw(0xffff_ffff_ffff_fff0),
            packet.as_ptr(),
            packet.len(),
            &mut error,
        )
    };
    assert_eq!(status, INVALID_ARGUMENT);
    error_of(&mut error);

    // Detaching a handle that is not attached does nothing and says so with
    // success, so the call is safe to repeat.
    // SAFETY: an unknown handle addresses nothing.
    unsafe {
        assert_eq!(
            latchet_packet_detach(LatchetPacket::from_raw(0xffff_ffff_ffff_fff0), &mut error),
            OK
        );
        assert!(error.is_null());
        assert_eq!(
            latchet_packet_detach(LatchetPacket::from_raw(0), std::ptr::null_mut()),
            OK
        );
    }
}

#[test]
fn events_routes_and_dial_udp_via_reject_invalid_handles_and_arguments() {
    let router = c("gw");
    let target = c("10.0.0.5");
    let mut socket = LatchetUdpSocket::from_raw(0);
    let mut stream = LatchetEventStream::from_raw(0);
    let mut json: *mut c_char = std::ptr::null_mut();
    let mut ended: i32 = 0;
    let mut error: *mut c_char = std::ptr::null_mut();

    // SAFETY: every pointer is either null (intentionally tested) or points to a live local.
    unsafe {
        // Null out parameters are rejected before handle lookup.
        assert_eq!(
            latchet_routes_json(unknown_node(), std::ptr::null_mut(), &mut error),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        assert_eq!(
            latchet_events_subscribe(unknown_node(), std::ptr::null_mut(), &mut error),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        assert_eq!(
            latchet_events_next(
                LatchetEventStream::from_raw(0xffff_ffff_ffff_fff0),
                100,
                std::ptr::null_mut(),
                &mut ended,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        assert_eq!(
            latchet_dial_udp_via(
                unknown_node(),
                router.as_ptr(),
                target.as_ptr(),
                53,
                100,
                std::ptr::null_mut(),
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        // Unknown node / event stream handles are rejected.
        assert_eq!(
            latchet_routes_json(unknown_node(), &mut json, &mut error),
            INVALID_ARGUMENT
        );
        assert!(json.is_null());
        error_of(&mut error);

        assert_eq!(
            latchet_events_subscribe(unknown_node(), &mut stream, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(stream.raw(), 0);
        error_of(&mut error);

        assert_eq!(
            latchet_events_next(
                LatchetEventStream::from_raw(0),
                100,
                &mut json,
                &mut ended,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        assert_eq!(
            latchet_events_next(
                LatchetEventStream::from_raw(0xffff_ffff_ffff_fff0),
                100,
                &mut json,
                &mut ended,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        error_of(&mut error);

        assert_eq!(
            latchet_dial_udp_via(
                unknown_node(),
                router.as_ptr(),
                target.as_ptr(),
                53,
                100,
                &mut socket,
                &mut error,
            ),
            INVALID_ARGUMENT
        );
        assert_eq!(socket.raw(), 0);
        error_of(&mut error);

        // Closing or freeing an unknown or zero event stream handle is a no-op.
        assert_eq!(
            latchet_events_close(LatchetEventStream::from_raw(0), &mut error),
            OK
        );
        assert!(error.is_null());
        assert_eq!(
            latchet_events_close(
                LatchetEventStream::from_raw(0xffff_ffff_ffff_fff0),
                &mut error,
            ),
            OK
        );
        assert!(error.is_null());
        latchet_events_free(LatchetEventStream::from_raw(0));
        latchet_events_free(LatchetEventStream::from_raw(0xffff_ffff_ffff_fff0));
    }
}

#[test]
fn ping_rejects_invalid_arguments_and_unknown_handles() {
    let target = c("db");
    let empty = c("");
    let blank = c("   ");
    let mut error: *mut c_char = std::ptr::null_mut();

    // SAFETY: every pointer points to a live local variable or null where tested.
    unsafe {
        assert_eq!(
            latchet_ping(unknown_node(), target.as_ptr(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_ping(LatchetNode::from_raw(0), target.as_ptr(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_ping(unknown_node(), std::ptr::null(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_ping(unknown_node(), empty.as_ptr(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_ping(unknown_node(), blank.as_ptr(), 100, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");

        assert_eq!(
            latchet_ping(unknown_node(), target.as_ptr(), -1, &mut error),
            INVALID_ARGUMENT
        );
        assert_eq!(error_of(&mut error)["code"], "invalid_argument");
    }
}
