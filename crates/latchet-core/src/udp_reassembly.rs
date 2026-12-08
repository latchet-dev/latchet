//! Bounded reassembly for fragmented session datagrams.

use std::time::Duration;

use latchet_proto::session::UdpDatagram;
use tokio::time::Instant;

pub(crate) const MAX_FRAGMENTS: usize = 64;
const MAX_PARTIAL: usize = 8;
const MAX_MEMORY: usize = 256 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Pending,
    Complete(Vec<u8>),
    Invalid,
    Limit,
}

#[derive(Default)]
pub struct Reassembler {
    memory: usize,
}

#[derive(Default)]
pub struct Flow {
    partial: Vec<Partial>,
    newest_finished: u64,
    // A recent terminal packet can neither be resurrected nor delivered twice.
    finished: u128,
}

struct Partial {
    packet: u64,
    deadline: Instant,
    payload: Vec<u8>,
    ranges: Box<[(u16, u16); MAX_FRAGMENTS]>,
    fragments: usize,
    received: usize,
}

impl Partial {
    fn charge(total: usize) -> usize {
        // Include the interval table and room for spare slots in the flow vector.
        total + size_of::<[(u16, u16); MAX_FRAGMENTS]>() + 4 * size_of::<Self>()
    }
}

impl Flow {
    fn was_finished(&self, packet: u64) -> bool {
        self.newest_finished
            .checked_sub(packet)
            .is_some_and(|age| age >= u64::from(u128::BITS) || self.finished & (1 << age) != 0)
    }

    fn finish(&mut self, packet: u64) {
        if packet > self.newest_finished {
            let shift = packet - self.newest_finished;
            self.finished = if shift < u64::from(u128::BITS) {
                self.finished << shift
            } else {
                0
            };
            self.newest_finished = packet;
        }
        let age = self.newest_finished - packet;
        if age < u64::from(u128::BITS) {
            self.finished |= 1 << age;
        }
    }
}

impl Reassembler {
    /// Accepts one decoded datagram on a live flow.
    pub fn push(&mut self, flow: &mut Flow, datagram: &UdpDatagram<'_>, now: Instant) -> Outcome {
        let Some(fragment) = datagram.fragment() else {
            return Outcome::Complete(datagram.payload().to_vec());
        };
        let total = usize::from(fragment.total);
        let start = usize::from(fragment.offset);
        let end = start + datagram.payload().len();
        let packet = fragment.packet;
        let index = match flow.partial.iter().position(|part| part.packet == packet) {
            Some(index) => index,
            None => {
                if flow.was_finished(packet) {
                    return Outcome::Invalid;
                }
                let charge = Partial::charge(total);
                if flow.partial.len() == MAX_PARTIAL || self.memory + charge > MAX_MEMORY {
                    flow.finish(packet);
                    return Outcome::Limit;
                }
                self.memory += charge;
                flow.partial.push(Partial {
                    packet,
                    deadline: now + TIMEOUT,
                    payload: vec![0; total],
                    ranges: Box::new([(0, 0); MAX_FRAGMENTS]),
                    fragments: 0,
                    received: 0,
                });
                flow.partial.len() - 1
            }
        };
        let part = &mut flow.partial[index];
        if total != part.payload.len()
            || part.ranges[..part.fragments]
                .iter()
                .any(|&(lo, hi)| start < usize::from(hi) && usize::from(lo) < end)
        {
            self.remove(flow, index);
            return Outcome::Invalid;
        }
        if part.fragments == MAX_FRAGMENTS {
            self.remove(flow, index);
            return Outcome::Limit;
        }
        part.payload[start..end].copy_from_slice(datagram.payload());
        part.ranges[part.fragments] = (fragment.offset, end as u16);
        part.fragments += 1;
        part.received += datagram.payload().len();
        if part.received == total {
            Outcome::Complete(self.remove(flow, index).payload)
        } else {
            Outcome::Pending
        }
    }

    fn remove(&mut self, flow: &mut Flow, index: usize) -> Partial {
        let part = flow.partial.swap_remove(index);
        self.memory -= Partial::charge(part.payload.len());
        flow.finish(part.packet);
        if flow.partial.capacity() > 4 * flow.partial.len() {
            flow.partial.shrink_to_fit();
        }
        part
    }

    /// Releases timed-out packets and returns their count and the next deadline.
    pub fn expire(&mut self, flow: &mut Flow, now: Instant) -> (usize, Option<Instant>) {
        let mut expired = 0;
        let mut next = None;
        let mut index = 0;
        while let Some(part) = flow.partial.get(index) {
            if part.deadline <= now {
                self.remove(flow, index);
                expired += 1;
            } else {
                next = Some(next.map_or(part.deadline, |deadline: Instant| {
                    deadline.min(part.deadline)
                }));
                index += 1;
            }
        }
        (expired, next)
    }

    /// Releases pending packets on a flow that has closed.
    pub fn discard(&mut self, flow: &mut Flow) -> usize {
        let count = flow.partial.len();
        for part in std::mem::take(&mut flow.partial) {
            self.memory -= Partial::charge(part.payload.len());
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::session::UdpFragment;

    fn fragment(packet: u64, offset: u16, total: u16, data: &[u8]) -> UdpDatagram<'_> {
        UdpDatagram::new(
            0,
            false,
            Some(UdpFragment {
                packet,
                offset,
                total,
            }),
            data,
        )
        .unwrap()
    }

    #[test]
    fn reorders_fragments_and_rejects_replays() {
        let now = Instant::now();
        let mut reassembly = Reassembler::default();
        let mut flow = Flow::default();
        let left = fragment(0, 0, 6, b"abc");
        let right = fragment(0, 3, 6, b"def");
        assert_eq!(reassembly.push(&mut flow, &right, now), Outcome::Pending);
        assert_eq!(
            reassembly.push(&mut flow, &left, now),
            Outcome::Complete(b"abcdef".to_vec())
        );
        assert_eq!(reassembly.push(&mut flow, &right, now), Outcome::Invalid);
    }

    #[test]
    fn overlap_discards_the_entire_packet() {
        let now = Instant::now();
        let mut reassembly = Reassembler::default();
        let mut flow = Flow::default();
        assert_eq!(
            reassembly.push(&mut flow, &fragment(0, 0, 6, b"abc"), now),
            Outcome::Pending
        );
        assert_eq!(
            reassembly.push(&mut flow, &fragment(0, 2, 6, b"cdef"), now),
            Outcome::Invalid
        );
        assert_eq!(
            reassembly.push(&mut flow, &fragment(0, 3, 6, b"def"), now),
            Outcome::Invalid
        );
        assert_eq!(reassembly.expire(&mut flow, now + TIMEOUT), (0, None));
    }

    #[test]
    fn caps_partial_packets_per_flow_and_expires_once() {
        let now = Instant::now();
        let mut reassembly = Reassembler::default();
        let mut flow = Flow::default();
        for packet in 0..8 {
            assert_eq!(
                reassembly.push(&mut flow, &fragment(packet, 1, 2, b"b"), now),
                Outcome::Pending
            );
        }
        assert_eq!(
            reassembly.push(&mut flow, &fragment(8, 1, 2, b"b"), now),
            Outcome::Limit
        );
        assert_eq!(reassembly.expire(&mut flow, now), (0, Some(now + TIMEOUT)));
        assert_eq!(reassembly.expire(&mut flow, now + TIMEOUT), (8, None));
        assert_eq!(reassembly.expire(&mut flow, now + TIMEOUT), (0, None));
        assert_eq!(
            reassembly.push(&mut flow, &fragment(0, 0, 2, b"a"), now + TIMEOUT),
            Outcome::Invalid
        );
        assert_eq!(
            reassembly.push(&mut flow, &fragment(9, 1, 2, b"b"), now + TIMEOUT),
            Outcome::Pending
        );
    }

    #[test]
    fn shares_the_connection_memory_budget_between_flows() {
        let now = Instant::now();
        let mut reassembly = Reassembler::default();
        let mut first = Flow::default();
        let mut second = Flow::default();
        for packet in 0..3 {
            assert_eq!(
                reassembly.push(&mut first, &fragment(packet, 0, 65_507, b"a"), now),
                Outcome::Pending
            );
        }
        assert_eq!(
            reassembly.push(&mut second, &fragment(0, 0, 65_507, b"a"), now),
            Outcome::Limit
        );
        reassembly.discard(&mut first);
        assert_eq!(
            reassembly.push(&mut second, &fragment(1, 0, 65_507, b"a"), now),
            Outcome::Pending
        );
    }

    #[test]
    fn caps_fragment_count_at_64() {
        let now = Instant::now();
        let mut reassembly = Reassembler::default();
        let mut flow = Flow::default();
        for offset in 0..64 {
            assert_eq!(
                reassembly.push(&mut flow, &fragment(0, offset, 65, b"a"), now),
                Outcome::Pending
            );
        }
        assert_eq!(
            reassembly.push(&mut flow, &fragment(0, 64, 65, b"b"), now),
            Outcome::Limit
        );
    }
}
