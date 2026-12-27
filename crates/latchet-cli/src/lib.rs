//! Latchet command line tool and daemon.
//!
//! Platform specific code lives in `sys`. The rest of the crate is free of
//! `cfg(unix)` / `cfg(windows)`.
#![deny(unsafe_code)]

pub mod audit;
pub mod cli;
pub mod config;
pub mod cross_org;
pub mod daemon;
pub mod docs_link;
pub mod doctor;
pub mod joined;
pub mod k8s_secret;
pub mod local_proxy;
pub mod login;
mod network_report;
pub mod networks;
pub mod peer_relay;
pub mod policy;
pub mod release;
pub mod sys;
pub mod tun;
pub mod tun_check;
pub mod tun_guard;
pub mod tun_names;
pub mod uninstall;
pub mod update;
