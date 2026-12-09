// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Delayed NAT probe echoes.
//!
//! A node learns how long its NAT keeps an idle UDP mapping by opening a
//! spare socket, letting the relay see it with a HELLO, and asking through its
//! authenticated session for one echo to that socket after a delay. The echo
//! arrives only if the spare socket's mapping survived the silence. The node's
//! own session socket is never left idle, so measuring costs it no
//! reachability.
//!
//! The relay keeps a bounded number of pending echoes per session and in total,
//! sends each at most once, and only to the IP address the session itself
//! comes from: a node can reach nothing through this that it could not reach
//! by sending from its own address. An echo is smaller than the request that
//! asked for it.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr};

use latchet_proto::relay::{Nonce, MAX_NAT_PROBE_DELAY_SECS};

use crate::session::SourceAddr;

/// Pending echoes one session may have. A node measures a handful of delays at
/// once.
pub const MAX_PER_SESSION: u8 = 8;
/// Pending echoes across the relay; requests beyond this are dropped.
pub const MAX_TOTAL: usize = 65_536;

/// One echo waiting for its time.
#[derive(Debug, Clone, Copy)]
struct Pending {
    due_ms: u64,
    sequence: u64,
    session: SourceAddr,
    target: SocketAddr,
    nonce: Nonce,
}

// Ordered by due time, then by arrival, which is all the queue needs.
impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        (self.due_ms, self.sequence) == (other.due_ms, other.sequence)
    }
}

impl Eq for Pending {}

impl PartialOrd for Pending {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Pending {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.due_ms, self.sequence).cmp(&(other.due_ms, other.sequence))
    }
}

/// Why a request was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not over UDP, or the target is not on the session's own IP address.
    Target,
    /// The delay is outside 1..=300 seconds.
    Delay,
    /// The session or the relay already holds as many as it may.
    Full,
}

/// An echo that is due now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    /// The session that asked for it.
    pub session: SourceAddr,
    /// Where it goes.
    pub target: SocketAddr,
    /// The request nonce it carries.
    pub nonce: Nonce,
}

/// The pending echoes of a relay.
#[derive(Debug, Default)]
pub struct NatProbes {
    queue: BinaryHeap<Reverse<Pending>>,
    per_session: HashMap<SourceAddr, u8>,
    sequence: u64,
}

impl NatProbes {
    /// Queues one echo for an authenticated UDP session.
    ///
    /// `session_ip` is the address the session comes from as the node sees
    /// it, without the IPv4-mapped form a dual-stack socket reports.
    pub fn request(
        &mut self,
        session: SourceAddr,
        session_ip: IpAddr,
        target: SocketAddr,
        delay_secs: u16,
        nonce: Nonce,
        now_ms: u64,
    ) -> Result<(), Refused> {
        if session.transport() != crate::session::Transport::Udp
            || session_ip != target.ip()
            || target.port() == 0
        {
            return Err(Refused::Target);
        }
        if !(1..=MAX_NAT_PROBE_DELAY_SECS).contains(&delay_secs) {
            return Err(Refused::Delay);
        }
        if self.queue.len() >= MAX_TOTAL {
            return Err(Refused::Full);
        }
        let count = self.per_session.entry(session).or_insert(0);
        if *count >= MAX_PER_SESSION {
            return Err(Refused::Full);
        }
        *count += 1;
        self.sequence = self.sequence.wrapping_add(1);
        self.queue.push(Reverse(Pending {
            due_ms: now_ms.saturating_add(u64::from(delay_secs) * 1000),
            sequence: self.sequence,
            session,
            target,
            nonce,
        }));
        Ok(())
    }

    /// Removes and returns every echo due at `now_ms`.
    pub fn take_due(&mut self, now_ms: u64) -> Vec<Due> {
        let mut due = Vec::new();
        while self
            .queue
            .peek()
            .is_some_and(|Reverse(pending)| pending.due_ms <= now_ms)
        {
            let Some(Reverse(pending)) = self.queue.pop() else {
                break;
            };
            if let Some(count) = self.per_session.get_mut(&pending.session) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.per_session.remove(&pending.session);
                }
            }
            due.push(Due {
                session: pending.session,
                target: pending.target,
                nonce: pending.nonce,
            });
        }
        due
    }

    /// Echoes waiting, for tests and accounting.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// True when nothing is waiting.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "198.51.100.7".parse().unwrap()
    }

    fn udp(text: &str) -> SourceAddr {
        SourceAddr::udp(text.parse().unwrap())
    }

    #[test]
    fn echoes_come_out_once_in_time_order() {
        let mut probes = NatProbes::default();
        let session = udp("198.51.100.7:4000");
        let target: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        probes
            .request(session, ip(), target, 30, [3; 16], 0)
            .unwrap();
        probes
            .request(session, ip(), target, 5, [1; 16], 0)
            .unwrap();
        probes
            .request(session, ip(), target, 10, [2; 16], 0)
            .unwrap();
        assert!(probes.take_due(4_999).is_empty());
        let first = probes.take_due(10_000);
        assert_eq!(
            first.iter().map(|due| due.nonce[0]).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(probes.take_due(29_999), Vec::new());
        assert_eq!(probes.take_due(30_000).len(), 1);
        assert!(probes.is_empty());
        assert!(probes.per_session.is_empty());
    }

    #[test]
    fn only_the_sessions_own_address_over_udp_is_a_target() {
        let mut probes = NatProbes::default();
        let session = udp("198.51.100.7:4000");
        assert_eq!(
            probes.request(
                session,
                ip(),
                "198.51.100.8:5000".parse().unwrap(),
                5,
                [0; 16],
                0
            ),
            Err(Refused::Target)
        );
        assert_eq!(
            probes.request(
                session,
                ip(),
                "198.51.100.7:0".parse().unwrap(),
                5,
                [0; 16],
                0
            ),
            Err(Refused::Target)
        );
        let tcp = SourceAddr::tcp("198.51.100.7:4000".parse().unwrap());
        assert_eq!(
            probes.request(
                tcp,
                ip(),
                "198.51.100.7:5000".parse().unwrap(),
                5,
                [0; 16],
                0
            ),
            Err(Refused::Target)
        );
        assert_eq!(
            probes.request(
                session,
                ip(),
                "198.51.100.7:5000".parse().unwrap(),
                0,
                [0; 16],
                0
            ),
            Err(Refused::Delay)
        );
        assert_eq!(
            probes.request(
                session,
                ip(),
                "198.51.100.7:5000".parse().unwrap(),
                MAX_NAT_PROBE_DELAY_SECS + 1,
                [0; 16],
                0
            ),
            Err(Refused::Delay)
        );
        assert!(probes.is_empty());
    }

    #[test]
    fn a_session_holds_a_bounded_number_and_gets_room_back_when_they_fire() {
        let mut probes = NatProbes::default();
        let session = udp("198.51.100.7:4000");
        let target: SocketAddr = "198.51.100.7:5000".parse().unwrap();
        for _ in 0..MAX_PER_SESSION {
            probes
                .request(session, ip(), target, 1, [0; 16], 0)
                .unwrap();
        }
        assert_eq!(
            probes.request(session, ip(), target, 1, [0; 16], 0),
            Err(Refused::Full)
        );
        // Another session is not affected.
        probes
            .request(
                udp("198.51.100.9:4000"),
                "198.51.100.9".parse().unwrap(),
                "198.51.100.9:1".parse().unwrap(),
                1,
                [0; 16],
                0,
            )
            .unwrap();
        assert_eq!(
            probes.take_due(1_000).len(),
            usize::from(MAX_PER_SESSION) + 1
        );
        probes
            .request(session, ip(), target, 1, [0; 16], 1_000)
            .unwrap();
    }
}
