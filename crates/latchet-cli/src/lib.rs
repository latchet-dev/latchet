//! Latchet command line tool and daemon.
//!
//! Platform specific code lives in `sys`. The rest of the crate is free of
//! `cfg(unix)` / `cfg(windows)`.
#![deny(unsafe_code)]

#[cfg(unix)]
pub mod tun;
#[cfg(unix)]
pub mod tun_guard;

pub mod audit;
pub mod cli;
pub mod config;
pub mod cross_org;
pub mod daemon;
pub mod docs_link;
pub mod doctor;
pub mod k8s_secret;
pub mod local_proxy;
pub mod login;
pub mod policy;
pub mod sys;
pub mod tun_check;
