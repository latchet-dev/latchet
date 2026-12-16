#![no_main]
//! Results a node parses from the control plane.
//!
//! The node trusts the result frames it gets over the pinned control channel,
//! but a malformed one must fail decoding instead of panicking, and anything
//! that decodes must re-encode to a value that decodes back the same.

use latchet_proto::control::{
    AccessRequestUpdate, ListAccessRequestsResult, MintChildKeyResult, RegisterResult,
    RequestAccessResult,
};
use libfuzzer_sys::fuzz_target;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt::Debug;

fn roundtrip<T>(data: &[u8])
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    if let Ok(value) = serde_json::from_slice::<T>(data) {
        let encoded = serde_json::to_vec(&value).expect("a decoded value must encode");
        let again: T = serde_json::from_slice(&encoded).expect("an encoded value must decode");
        assert_eq!(&again, &value);
    }
}

fuzz_target!(|data: &[u8]| {
    roundtrip::<RegisterResult>(data);
    roundtrip::<MintChildKeyResult>(data);
    if let Ok(value) = serde_json::from_slice::<RequestAccessResult>(data) {
        let encoded = serde_json::to_vec(&value).expect("a decoded value must encode");
        let again: RequestAccessResult =
            serde_json::from_slice(&encoded).expect("an encoded value must decode");
        assert_eq!(again, value);
        let _ = value.validate();
    }
    if let Ok(value) = serde_json::from_slice::<ListAccessRequestsResult>(data) {
        let encoded = serde_json::to_vec(&value).expect("a decoded value must encode");
        let again: ListAccessRequestsResult =
            serde_json::from_slice(&encoded).expect("an encoded value must decode");
        assert_eq!(again, value);
        let _ = value.validate();
    }
    if let Ok(value) = serde_json::from_slice::<AccessRequestUpdate>(data) {
        let encoded = serde_json::to_vec(&value).expect("a decoded value must encode");
        let again: AccessRequestUpdate =
            serde_json::from_slice(&encoded).expect("an encoded value must decode");
        assert_eq!(again, value);
        let _ = value.validate();
    }
});
