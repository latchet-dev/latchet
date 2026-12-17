#![no_main]
//! Wire parsers and validators for control channel access request messages.

use latchet_proto::control::{
    AccessRequestRecord, AccessRequestUpdate, ListAccessRequestsResult, PushEvent, Request,
    RequestAccessParams, RequestAccessResult, ServerFrame, validate_access_request_id,
    validate_access_request_target, validate_access_request_text,
};
use latchet_proto::limits::MAX_ACCESS_REQUEST_REASON_LEN;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_access_request_target(text);
        let _ = validate_access_request_id(text);
        let _ = validate_access_request_text(text, MAX_ACCESS_REQUEST_REASON_LEN, "reason");
    }

    if let Ok(request) = Request::decode(data) {
        if request.method == latchet_proto::control::Method::RequestAccess {
            if let Ok(params) = request.decode_params::<RequestAccessParams>() {
                let _ = params.validate();
            }
        }
    }

    if let Ok(params) = serde_json::from_slice::<RequestAccessParams>(data) {
        let _ = params.validate();
    }
    if let Ok(result) = serde_json::from_slice::<RequestAccessResult>(data) {
        let _ = result.validate();
    }
    if let Ok(record) = serde_json::from_slice::<AccessRequestRecord>(data) {
        let _ = record.validate();
    }
    if let Ok(list) = serde_json::from_slice::<ListAccessRequestsResult>(data) {
        let _ = list.validate();
    }
    if let Ok(update) = serde_json::from_slice::<AccessRequestUpdate>(data) {
        let _ = update.validate();
    }
    if let Ok(event) = PushEvent::decode(data) {
        if let Ok(encoded) = event.encode() {
            let again = PushEvent::decode(&encoded).expect("re-encoded push event must decode");
            assert_eq!(again, event);
        }
    }
    let _ = ServerFrame::decode(data);
});
