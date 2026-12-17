//! Bounded per-session Deficit Round Robin (DRR) queue for daemon peer-relay
//! forwarding (`docs/spec/peer-relay.md` §9.1).
//!
//! Keeps forwarding memory strictly bounded (`<= 96` pooled frame slots,
//! `<= 8` packets per sender session) while guaranteeing that one bulk session
//! cannot starve an interactive session when egress cannot keep up.

use std::collections::{HashMap, VecDeque};

use latchet_proto::identity::NetworkId;

use crate::session::SourceKey;

/// Default per-session queue depth (packets).
pub const DEFAULT_MAX_QUEUED_PER_SESSION: usize = 8;
/// Default global queue pool depth (packets; `96 * 1400 B <= 135 KiB`).
pub const DEFAULT_MAX_QUEUED_GLOBAL: usize = 96;
/// Deficit Round Robin quantum in bytes (~1 full MTU frame).
pub const DRR_QUANTUM_BYTES: usize = 1500;
/// Maximum accumulated deficit credit in bytes (`2 * quantum`).
pub const DRR_MAX_DEFICIT_BYTES: usize = DRR_QUANTUM_BYTES * 2;
/// Maximum time a relay frame may sit queued before being dropped as stale (ms).
pub const DEFAULT_MAX_SOJOURN_MS: u64 = 25;
/// Maximum encoded `RECV` frame length for peer relay (`0x27` + 32B src + 1280B payload = 1313 B).
pub const MAX_QUEUED_FRAME_LEN: usize = 1400;

/// Result of attempting to transmit one queued relay frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Datagram accepted by the socket/transport.
    Sent,
    /// Socket or send queue is congested (`WouldBlock` or error); stop draining.
    Congested,
}

/// A queued `0x27 RECV` frame ready to be transmitted.
#[derive(Debug)]
struct QueuedSlot {
    dst_key: SourceKey,
    net: NetworkId,
    payload_len: u64,
    enqueued_ms: u64,
    len: usize,
    buf: [u8; MAX_QUEUED_FRAME_LEN],
}

impl QueuedSlot {
    fn new() -> Self {
        Self {
            dst_key: SourceKey::Udp(std::net::SocketAddr::from(([0, 0, 0, 0], 0))),
            net: NetworkId::from_bytes([0u8; 16]),
            payload_len: 0,
            enqueued_ms: 0,
            len: 0,
            buf: [0u8; MAX_QUEUED_FRAME_LEN],
        }
    }
}

#[derive(Debug, Default)]
struct SessionQueue {
    pkts: VecDeque<usize>,
    deficit: usize,
    active: bool,
}

/// Bounded fair-share Deficit Round Robin forwarding queue.
#[derive(Debug)]
pub struct FairForwardQueue {
    max_per_session: usize,
    max_global: usize,
    max_sojourn_ms: u64,
    slots: Vec<QueuedSlot>,
    free_slots: Vec<usize>,
    sessions: HashMap<SourceKey, SessionQueue>,
    active_order: VecDeque<SourceKey>,
    live_packets: usize,
    dropped_congested: u64,
}

impl Default for FairForwardQueue {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_QUEUED_PER_SESSION,
            DEFAULT_MAX_QUEUED_GLOBAL,
            DEFAULT_MAX_SOJOURN_MS,
        )
    }
}

impl FairForwardQueue {
    /// Creates a bounded DRR queue with explicit per-session, global, and sojourn limits.
    pub fn new(max_per_session: usize, max_global: usize, max_sojourn_ms: u64) -> Self {
        Self {
            max_per_session: max_per_session.max(1),
            max_global: max_global.max(1),
            max_sojourn_ms,
            slots: Vec::new(),
            free_slots: Vec::new(),
            sessions: HashMap::new(),
            active_order: VecDeque::new(),
            live_packets: 0,
            dropped_congested: 0,
        }
    }

    /// Number of packets currently waiting in the queue.
    pub fn len(&self) -> usize {
        self.live_packets
    }

    /// True when no packets are queued.
    pub fn is_empty(&self) -> bool {
        self.live_packets == 0
    }

    /// Total packets dropped due to queue bounds, staleness, or socket/host congestion.
    pub fn dropped_congested(&self) -> u64 {
        self.dropped_congested
    }

    /// Records a congestion drop from outside the queue (e.g. direct yield).
    pub fn record_congested_drop(&mut self, count: u64) {
        self.dropped_congested = self.dropped_congested.saturating_add(count);
    }

    /// Enqueues a rewritten `RECV` frame under `src_key`'s fair-share session queue.
    ///
    /// Returns `true` if queued, or `false` if dropped due to bounds or oversize frame.
    pub fn enqueue(
        &mut self,
        src_key: SourceKey,
        dst_key: SourceKey,
        net: NetworkId,
        frame: &[u8],
        payload_len: u64,
        now_ms: u64,
    ) -> bool {
        if frame.len() > MAX_QUEUED_FRAME_LEN {
            self.dropped_congested = self.dropped_congested.saturating_add(1);
            return false;
        }
        self.purge_stale_session(src_key, now_ms);

        let session_len = self.sessions.get(&src_key).map_or(0, |q| q.pkts.len());
        if session_len >= self.max_per_session {
            self.dropped_congested = self.dropped_congested.saturating_add(1);
            return false;
        }
        if self.live_packets >= self.max_global {
            self.dropped_congested = self.dropped_congested.saturating_add(1);
            return false;
        }

        let slot_idx = if let Some(idx) = self.free_slots.pop() {
            idx
        } else if self.slots.len() < self.max_global {
            let idx = self.slots.len();
            self.slots.push(QueuedSlot::new());
            idx
        } else {
            self.dropped_congested = self.dropped_congested.saturating_add(1);
            return false;
        };

        let slot = &mut self.slots[slot_idx];
        slot.dst_key = dst_key;
        slot.net = net;
        slot.payload_len = payload_len;
        slot.enqueued_ms = now_ms;
        slot.len = frame.len();
        slot.buf[..frame.len()].copy_from_slice(frame);

        let q = self.sessions.entry(src_key).or_default();
        q.pkts.push_back(slot_idx);
        self.live_packets += 1;
        if !q.active {
            q.active = true;
            q.deficit = 0;
            self.active_order.push_back(src_key);
        }
        true
    }

    /// Drains queued frames in Deficit Round Robin order until empty or `send` reports congestion.
    ///
    /// Returns `(forwarded_packets, congested)`.
    pub fn drain<F>(&mut self, now_ms: u64, mut send: F) -> (usize, bool)
    where
        F: FnMut(SourceKey, NetworkId, u64, &[u8]) -> SendOutcome,
    {
        let mut sent_count = 0usize;
        while let Some(src_key) = self.active_order.pop_front() {
            let Some(mut sq) = self.sessions.remove(&src_key) else {
                continue;
            };
            sq.deficit = sq
                .deficit
                .saturating_add(DRR_QUANTUM_BYTES)
                .min(DRR_MAX_DEFICIT_BYTES);

            let mut congested = false;
            while let Some(&slot_idx) = sq.pkts.front() {
                let age = now_ms.saturating_sub(self.slots[slot_idx].enqueued_ms);
                if age > self.max_sojourn_ms {
                    sq.pkts.pop_front();
                    self.free_slots.push(slot_idx);
                    self.live_packets = self.live_packets.saturating_sub(1);
                    self.dropped_congested = self.dropped_congested.saturating_add(1);
                    continue;
                }
                let frame_len = self.slots[slot_idx].len;
                if frame_len > sq.deficit {
                    break;
                }
                sq.pkts.pop_front();
                sq.deficit -= frame_len;
                let dst_key = self.slots[slot_idx].dst_key;
                let net = self.slots[slot_idx].net;
                let payload_len = self.slots[slot_idx].payload_len;
                let outcome = send(
                    dst_key,
                    net,
                    payload_len,
                    &self.slots[slot_idx].buf[..frame_len],
                );
                self.free_slots.push(slot_idx);
                self.live_packets = self.live_packets.saturating_sub(1);
                match outcome {
                    SendOutcome::Sent => {
                        sent_count += 1;
                    }
                    SendOutcome::Congested => {
                        self.dropped_congested = self.dropped_congested.saturating_add(1);
                        congested = true;
                        break;
                    }
                }
            }

            if sq.pkts.is_empty() {
                sq.active = false;
                sq.deficit = 0;
            } else {
                self.active_order.push_back(src_key);
                self.sessions.insert(src_key, sq);
            }

            if congested {
                return (sent_count, true);
            }
        }
        (sent_count, false)
    }

    /// Drops all queued frames (e.g. when the host's own traffic needs the socket).
    pub fn drop_all(&mut self) -> usize {
        let mut dropped = 0usize;
        for (_, mut sq) in self.sessions.drain() {
            while let Some(idx) = sq.pkts.pop_front() {
                self.free_slots.push(idx);
                dropped += 1;
            }
        }
        self.active_order.clear();
        self.live_packets = 0;
        self.dropped_congested = self.dropped_congested.saturating_add(dropped as u64);
        dropped
    }

    /// Invalidate both directions before a transport key can be reused.
    pub fn evict_session(&mut self, key: SourceKey) {
        let slots = &self.slots;
        self.sessions.retain(|src, q| {
            q.pkts.retain(|&idx| {
                if *src == key || slots[idx].dst_key == key {
                    self.free_slots.push(idx);
                    self.live_packets -= 1;
                    false
                } else {
                    true
                }
            });
            !q.pkts.is_empty()
        });
        self.active_order.retain(|k| self.sessions.contains_key(k));
    }

    fn purge_stale_session(&mut self, src_key: SourceKey, now_ms: u64) {
        let Some(sq) = self.sessions.get_mut(&src_key) else {
            return;
        };
        while let Some(&idx) = sq.pkts.front() {
            if now_ms.saturating_sub(self.slots[idx].enqueued_ms) > self.max_sojourn_ms {
                sq.pkts.pop_front();
                self.free_slots.push(idx);
                self.live_packets = self.live_packets.saturating_sub(1);
                self.dropped_congested = self.dropped_congested.saturating_add(1);
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn src(port: u16) -> SourceKey {
        SourceKey::Udp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }

    #[test]
    fn drr_prevents_bulk_session_from_starving_interactive_session() {
        let mut q = FairForwardQueue::default();
        let net = NetworkId::from_bytes([1; 16]);
        let bulk = src(4001);
        let interactive = src(4002);
        let dst_bulk = src(5001);
        let dst_inter = src(5002);

        // Bulk fills its per-session queue (8 * 1313 B frames); excess tail-drops.
        let big = vec![0x27u8; 1313];
        for _ in 0..16 {
            q.enqueue(bulk, dst_bulk, net, &big, 1280, 100);
        }
        assert_eq!(q.len(), DEFAULT_MAX_QUEUED_PER_SESSION);
        assert_eq!(q.dropped_congested(), 8);

        // Interactive session still fits cleanly and gets interleaved fairly.
        let small = vec![0x27u8; 97];
        assert!(q.enqueue(interactive, dst_inter, net, &small, 64, 100));

        let mut order = Vec::new();
        let (sent, congested) = q.drain(101, |dst, _, _, _| {
            order.push(dst);
            SendOutcome::Sent
        });
        assert!(!congested);
        assert_eq!(sent, 9);
        // Bulk goes first for 1 MTU, then interactive immediately in round 1 (not 8th!).
        assert_eq!(order[0], dst_bulk);
        assert_eq!(order[1], dst_inter);
    }

    #[test]
    fn eviction_preserves_unrelated_traffic() {
        let mut q = FairForwardQueue::default();
        for (from, to) in [(1, 2), (2, 1), (2, 3)] {
            q.enqueue(
                src(from),
                src(to),
                NetworkId::from_bytes([2; 16]),
                &[0x27],
                1,
                0,
            );
        }
        q.evict_session(src(1));
        let mut delivered = Vec::new();
        q.drain(1, |dst, _, _, _| {
            delivered.push(dst);
            SendOutcome::Sent
        });
        assert_eq!(delivered, [src(3)]);
    }

    #[test]
    fn congested_send_stops_drain_and_stale_packets_expire() {
        let mut q = FairForwardQueue::default();
        let net = NetworkId::from_bytes([2; 16]);
        let s1 = src(4010);
        let d1 = src(5010);
        let pkt = vec![0x27u8; 200];
        assert!(q.enqueue(s1, d1, net, &pkt, 167, 100));
        assert!(q.enqueue(s1, d1, net, &pkt, 167, 100));

        let (sent, congested) = q.drain(105, |_, _, _, _| SendOutcome::Congested);
        assert_eq!(sent, 0);
        assert!(congested);

        assert_eq!(q.len(), 1);

        // Remaining packet expires past 25ms sojourn.
        let (sent2, congested2) = q.drain(130, |_, _, _, _| SendOutcome::Sent);
        assert_eq!(sent2, 0);
        assert!(!congested2);
        assert_eq!(q.len(), 0);
    }
}
