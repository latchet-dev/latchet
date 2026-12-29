//! Latchet command line tool and daemon.
//!
//! Platform specific code lives in `sys`. The rest of the crate is free of
//! `cfg(unix)` / `cfg(windows)`.
#![deny(unsafe_code)]

#[cfg(feature = "audit")]
pub mod audit;
pub mod cli;
pub mod config;
pub mod cross_org;
pub mod daemon;
pub mod docs_link;
pub mod doctor;
pub mod k8s_secret;
pub mod local_proxy;
mod log_limit;
pub mod login;
mod network_report;
#[cfg(feature = "peer-relay")]
pub mod peer_relay;
#[cfg(feature = "policy")]
pub mod policy;
pub mod release;
pub(crate) mod style;
pub mod sys;
mod tls_probe;
pub mod tun;
pub mod tun_check;
pub mod tun_guard;
pub mod tun_names;
pub mod uninstall;
pub mod update;
