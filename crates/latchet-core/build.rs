//! Decides whether the QUIC handshake data carries the key exchange group.
//!
//! The group is a field of quinn-proto's handshake data that only the patched
//! copy in `third_party/quinn-proto` has; the release on crates.io does not. The
//! patched copy declares `links` and a build script, which makes Cargo pass
//! `DEP_LATCHET_QUINN_PROTO_KEY_EXCHANGE_GROUP` to this build script when that
//! copy is the one linked. Looking at the linked crate, not at a directory next
//! to this one, is what keeps a project that depends on this crate by git, with
//! the stock quinn-proto and no patch of its own, building: it gets no variable
//! and the group of a QUIC session is reported as unknown.
//!
//! The congestion controller tells the patched copy when the route below a
//! connection changed. The stock one has no such call.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(patched_quinn_proto)");
    println!("cargo:rerun-if-env-changed=DEP_LATCHET_QUINN_PROTO_KEY_EXCHANGE_GROUP");
    if std::env::var_os("DEP_LATCHET_QUINN_PROTO_KEY_EXCHANGE_GROUP").is_some() {
        println!("cargo:rustc-cfg=patched_quinn_proto");
    }
}
