// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The bounded table of aggregated connection events.

use std::collections::{BTreeSet, HashMap};

use latchet_proto::control::{ConnectionEvent, EventDirection, EventResult};
use latchet_proto::identity::NodeId;
use latchet_proto::policy::Proto;

use super::{EventSummary, MAX_EVENT_SUMMARIES, MAX_EVENT_SUMMARIES_PER_NODE};

/// What makes two events one summary, in the order the table is sorted by.
type EventKey = ([u8; 32], [u8; 32], u8, u16, u8);

fn key_of(summary: &EventSummary) -> EventKey {
    (
        *summary.source.as_bytes(),
        *summary.destination.as_bytes(),
        match summary.proto {
            Proto::Tcp => 0,
            Proto::Udp => 1,
        },
        summary.port,
        match summary.result {
            EventResult::Allowed => 0,
            EventResult::Denied => 1,
            EventResult::NotPublished => 2,
        },
    )
}

/// Which node reported each summary and how old each one is, so that room is
/// made without scanning the table.
///
/// Not persisted: after a restart a summary counts against its source node.
#[derive(Debug, Default)]
pub(super) struct EventIndex {
    reporters: HashMap<EventKey, NodeId>,
    /// Every reporter's summaries, the longest unseen first.
    held: HashMap<NodeId, BTreeSet<(u64, EventKey)>>,
}

impl EventIndex {
    /// Aggregates one event reported by `reporter` into the sorted table.
    pub(super) fn note(
        &mut self,
        events: &mut Vec<EventSummary>,
        reporter: NodeId,
        event: &ConnectionEvent,
        now: u64,
    ) {
        if self.reporters.len() != events.len() {
            self.rebuild(events);
        }
        // Both ends of a connection report it; the summary reads from the node
        // that opened it, so an inbound report swaps the two.
        let (source, destination) = match event.dir {
            EventDirection::Outbound => (reporter, event.peer),
            EventDirection::Inbound => (event.peer, reporter),
        };
        // A node's clock running ahead must not make its events the newest.
        let ts = event.ts.min(now);
        let entry = EventSummary {
            source,
            destination,
            proto: event.proto,
            port: event.port,
            result: event.result,
            count: 1,
            last_ts: ts,
        };
        let key = key_of(&entry);
        match events.binary_search_by_key(&key, key_of) {
            Ok(index) => {
                let known = &mut events[index];
                known.count = known.count.saturating_add(1);
                if ts > known.last_ts {
                    if let Some(held) = self
                        .reporters
                        .get(&key)
                        .and_then(|owner| self.held.get_mut(owner))
                    {
                        held.remove(&(known.last_ts, key));
                        held.insert((ts, key));
                    }
                    known.last_ts = ts;
                }
            }
            Err(index) => {
                events.insert(index, entry);
                self.reporters.insert(key, reporter);
                let held = self.held.entry(reporter).or_default();
                held.insert((ts, key));
                if held.len() > MAX_EVENT_SUMMARIES_PER_NODE {
                    self.drop_oldest(events, reporter);
                } else if events.len() > MAX_EVENT_SUMMARIES {
                    // Full although this node is within its share: the node
                    // holding the most gives one up.
                    if let Some(largest) = self
                        .held
                        .iter()
                        .max_by_key(|(_, held)| held.len())
                        .map(|(node, _)| *node)
                    {
                        self.drop_oldest(events, largest);
                    }
                }
            }
        }
    }

    fn drop_oldest(&mut self, events: &mut Vec<EventSummary>, reporter: NodeId) {
        let Some((_, key)) = self.held.get_mut(&reporter).and_then(BTreeSet::pop_first) else {
            return;
        };
        self.reporters.remove(&key);
        if let Ok(index) = events.binary_search_by_key(&key, key_of) {
            events.remove(index);
        }
    }

    fn rebuild(&mut self, events: &[EventSummary]) {
        self.reporters.clear();
        self.held.clear();
        for summary in events {
            let key = key_of(summary);
            self.reporters.insert(key, summary.source);
            self.held
                .entry(summary.source)
                .or_default()
                .insert((summary.last_ts, key));
        }
    }
}
