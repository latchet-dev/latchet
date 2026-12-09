#![no_main]
//! Decodes control channel frames and every envelope that can follow one.

use latchet_proto::control::{
    FrameDecoder, PushEvent, Request, Response, ServerFrame, ServerMessage,
};
use libfuzzer_sys::fuzz_target;

fn check_payload(payload: &[u8]) {
    if let Ok(request) = Request::decode(payload) {
        if let Ok(encoded) = request.encode() {
            let again = Request::decode(&encoded).expect("re-encoded request must decode");
            assert_eq!(again, request);
        }
    }
    if let Ok(response) = Response::decode(payload) {
        if let Ok(encoded) = response.encode() {
            let again = Response::decode(&encoded).expect("re-encoded response must decode");
            assert_eq!(again, response);
        }
    }
    if let Ok(event) = PushEvent::decode(payload) {
        if let Ok(encoded) = event.encode() {
            let again = PushEvent::decode(&encoded).expect("re-encoded push event must decode");
            assert_eq!(again, event);
        }
    }
    let message = ServerMessage::decode(payload);
    let frame = ServerFrame::decode(payload);
    match (message, frame) {
        (
            Ok(ServerMessage::Response(Response::Ok { id, result })),
            Ok(ServerFrame::ResponseOk {
                id: frame_id,
                result: raw,
            }),
        ) => {
            assert_eq!(id, frame_id);
            let parsed: serde_json::Value =
                serde_json::from_str(raw.get()).expect("raw result must parse as JSON");
            assert_eq!(parsed, result);
        }
        (
            Ok(ServerMessage::Response(Response::Err { id, error })),
            Ok(ServerFrame::ResponseErr {
                id: frame_id,
                error: frame_error,
            }),
        ) => {
            assert_eq!(id, frame_id);
            assert_eq!(error, frame_error);
        }
        (Ok(ServerMessage::Event(event)), Ok(ServerFrame::Event(frame_event))) => {
            assert_eq!(event, frame_event);
            assert_eq!(
                PushEvent::decode(payload).expect("PushEvent::decode must agree"),
                event
            );
        }
        (Err(_), Err(_)) => {}
        (message, frame) => {
            panic!("ServerMessage::decode ({message:?}) diverged from ServerFrame::decode ({frame:?})");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Exercise unframed payloads directly so mutations reach RawValue envelope
    // branches immediately without needing a matching 4-byte length prefix.
    check_payload(data);

    let mut decoder = FrameDecoder::new();
    if decoder.push(data).is_err() {
        return;
    }
    while let Ok(Some(payload)) = decoder.next_frame() {
        check_payload(&payload);
    }
});
