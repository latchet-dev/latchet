//! Pure Apache-2.0 forwarding core shared by dedicated platform relays
//! (`latchet-relay`) and daemon-hosted peer relays (`latchet-cli`).
//!
//! This crate intentionally stays synchronous and runtime-free: it contains no
//! `tokio`, `rustls`, `quinn`, `serde_json`, or `unsafe` code, and it is never
//! linked by SDK crates (`latchet`, `latchet-ffi`).
#![forbid(unsafe_code)]

pub mod auth;
pub mod clock;
pub mod config;
pub mod cookie;
pub mod engine;
pub mod error;
pub mod fair;
pub mod limit;
pub mod session;

pub use auth::{Authenticator, Grant, TicketMode};
pub use clock::{millis, unix_now, Clock, SystemClock};
pub use config::{check_server_keys, ForwardLimits, SESSION_EXPIRY_SECS};
pub use cookie::{CookieSecret, CookieSource};
pub use engine::{canonical_sockaddr, EngineAction, ForwardEngine, ForwardStats};
pub use error::CoreError;
pub use fair::{
    FairForwardQueue, SendOutcome, DEFAULT_MAX_QUEUED_GLOBAL, DEFAULT_MAX_QUEUED_PER_SESSION,
    DEFAULT_MAX_SOJOURN_MS,
};
pub use limit::{
    NetworkTable, PreAuthLimiter, PreAuthSourceKey, SessionRates, SourceEntry, TokenBucket,
    TotalByteLimiter,
};
pub use session::{Inserted, Session, SessionTable, SourceKey};
