// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Self-hostable Latchet control plane.
//!
//! The server owns the network state: registered nodes, join keys, the
//! effective policy, pending proposals and the per-node network map. It is the
//! only place that can change policy, create join keys or remove nodes, and
//! those operations are reachable only through the local admin socket.

#![forbid(unsafe_code)]

pub mod admin;
pub mod audit;
pub mod backup;
pub use latchet_control as control;

#[cfg(test)]
#[path = "control/tests.rs"]
mod control_tests;

pub mod cross_org;
pub mod embedded;
pub mod keys;
pub mod lock;
mod policy_file;
pub use latchet_control::netmap as netmap_changes;
pub mod single_port;
pub mod state;
