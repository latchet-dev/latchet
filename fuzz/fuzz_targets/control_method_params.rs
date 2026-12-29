#![no_main]
//! Typed parameters of every control method that takes one.
//!
//! A frame can decode as a request while its params still fail the strict typed
//! schema; the server decodes them individually, so each one gets fuzzed both
//! through the request path and as raw JSON, including the validation the server
//! runs before acting on a method. Any decoded value must re-encode to something
//! that decodes back to the same value.

use latchet_proto::control::{
    EmptyParams, MintChildKeyParams, PeerRelayWakeParams, RegisterParams, ReportEventsParams,
    ReportPathsParams, Request, RequestAccessParams, RevokeChildKeyParams, SetEndpointsParams,
    SetPeerRelayParams, SetServicesParams,
};
use libfuzzer_sys::fuzz_target;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt::Debug;

fn roundtrip<T>(params: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let encoded = serde_json::to_vec(params).expect("a decoded value must encode");
    let again: T = serde_json::from_slice(&encoded).expect("an encoded value must decode");
    assert_eq!(&again, params);
}

macro_rules! check_params {
    ($ty:ty, $data:expr, $request:expr) => {{
        if let Some(request) = $request {
            if let Ok(params) = request.decode_params::<$ty>() {
                roundtrip(&params);
                let _ = params.validate();
            }
        }
        if let Ok(params) = serde_json::from_slice::<$ty>($data) {
            roundtrip(&params);
            let _ = params.validate();
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    let request = Request::decode(data);
    let decoded = request.as_ref().ok();
    match decoded.map(|request| request.method) {
        Some(latchet_proto::control::Method::Register) => {
            check_params!(RegisterParams, data, decoded)
        }
        Some(latchet_proto::control::Method::SetEndpoints) => {
            check_params!(SetEndpointsParams, data, decoded)
        }
        Some(latchet_proto::control::Method::SetServices) => {
            check_params!(SetServicesParams, data, decoded)
        }
        Some(latchet_proto::control::Method::ReportEvents) => {
            check_params!(ReportEventsParams, data, decoded)
        }
        Some(latchet_proto::control::Method::MintChildKey) => {
            check_params!(MintChildKeyParams, data, decoded)
        }
        Some(latchet_proto::control::Method::RevokeChildKey) => {
            check_params!(RevokeChildKeyParams, data, decoded)
        }
        Some(latchet_proto::control::Method::RequestAccess) => {
            check_params!(RequestAccessParams, data, decoded)
        }
        Some(
            latchet_proto::control::Method::ListAccessRequests
            | latchet_proto::control::Method::AcceptSharedPeers,
        ) => {
            if let Some(request) = decoded {
                let _ = request.decode_params::<EmptyParams>();
            }
        }
        Some(latchet_proto::control::Method::SetPeerRelay) => {
            check_params!(SetPeerRelayParams, data, decoded)
        }
        Some(latchet_proto::control::Method::ReportPaths) => {
            check_params!(ReportPathsParams, data, decoded)
        }
        Some(latchet_proto::control::Method::PeerRelayWake) => {
            check_params!(PeerRelayWakeParams, data, decoded)
        }
        _ => {}
    }

    check_params!(RegisterParams, data, None::<&Request>);
    check_params!(SetEndpointsParams, data, None::<&Request>);
    check_params!(SetServicesParams, data, None::<&Request>);
    check_params!(ReportEventsParams, data, None::<&Request>);
    check_params!(MintChildKeyParams, data, None::<&Request>);
    check_params!(RevokeChildKeyParams, data, None::<&Request>);
    check_params!(RequestAccessParams, data, None::<&Request>);
    check_params!(SetPeerRelayParams, data, None::<&Request>);
    check_params!(ReportPathsParams, data, None::<&Request>);
    check_params!(PeerRelayWakeParams, data, None::<&Request>);
});
