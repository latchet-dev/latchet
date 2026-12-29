//! Port-range arithmetic for compilation, reachability and proposal diffs.
//!
//! Sets are kept as sorted, disjoint, non-adjacent inclusive ranges instead of
//! expanded port lists: a rule covering 8000-8100 costs one entry in a network
//! map and one line in a diff, not a hundred. Every operation here preserves
//! that shape, so callers never see an expanded range.

use latchet_proto::policy::{AllowList, PortSpec, Proto};

/// One inclusive port range.
pub(crate) type Range = (u16, u16);

/// Every port of both protocols.
pub(crate) const ALL_PORTS: Range = (1, u16::MAX);

/// The ranges of one policy set, split by protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortRanges {
    /// TCP ranges.
    pub tcp: Vec<Range>,
    /// UDP ranges.
    pub udp: Vec<Range>,
}

impl PortRanges {
    /// Builds the canonical ranges of an allow list, or the empty set when the
    /// pair is denied.
    pub(crate) fn from_allow_list(list: Option<&AllowList>) -> Self {
        let Some(list) = list else {
            return Self::default();
        };
        let mut ranges = Self::default();
        for spec in list.as_slice() {
            ranges.push(*spec);
        }
        ranges.canonicalise();
        ranges
    }

    /// Adds one specification, without merging.
    fn push(&mut self, spec: PortSpec) {
        match spec {
            PortSpec::Any => {
                self.tcp.push(ALL_PORTS);
                self.udp.push(ALL_PORTS);
            }
            PortSpec::Tcp { lo, hi } => self.tcp.push((lo, hi)),
            PortSpec::Udp { lo, hi } => self.udp.push((lo, hi)),
            PortSpec::Icmp => {}
        }
    }

    /// Sorts and merges overlapping and adjacent ranges.
    fn canonicalise(&mut self) {
        merge_ranges(&mut self.tcp);
        merge_ranges(&mut self.udp);
    }

    /// Returns the ranges that are in this set but not in the other one.
    pub(crate) fn subtract(&self, other: &Self) -> Self {
        Self {
            tcp: subtract_ranges(&self.tcp, &other.tcp),
            udp: subtract_ranges(&self.udp, &other.udp),
        }
    }

    /// Returns the ranges that are in both sets.
    pub(crate) fn intersect(&self, other: &Self) -> Self {
        self.subtract(&self.subtract(other))
    }

    /// The set as a canonical allow list.
    pub(crate) fn to_allow_list(&self) -> AllowList {
        AllowList::canonicalise(
            self.entries()
                .map(|(proto, lo, hi)| match proto {
                    Proto::Tcp => PortSpec::Tcp { lo, hi },
                    Proto::Udp => PortSpec::Udp { lo, hi },
                })
                .collect(),
        )
    }

    /// Iterates the ranges in canonical order: TCP before UDP, ascending.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (Proto, u16, u16)> + '_ {
        let tcp = self.tcp.iter().map(|&(lo, hi)| (Proto::Tcp, lo, hi));
        let udp = self.udp.iter().map(|&(lo, hi)| (Proto::Udp, lo, hi));
        tcp.chain(udp)
    }
}

/// Sorts and merges overlapping and adjacent ranges in place.
fn merge_ranges(ranges: &mut Vec<Range>) {
    ranges.sort_unstable();
    let mut merged: Vec<Range> = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges.iter() {
        match merged.last_mut() {
            Some((_, last_hi)) if lo <= last_hi.saturating_add(1) => *last_hi = (*last_hi).max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    *ranges = merged;
}

/// Subtracts one canonical range set from another.
fn subtract_ranges(minuend: &[Range], subtrahend: &[Range]) -> Vec<Range> {
    let mut out = Vec::new();
    for &(lo, hi) in minuend {
        let mut start = lo;
        let mut covered = false;
        for &(sub_lo, sub_hi) in subtrahend {
            if sub_hi < start {
                continue;
            }
            if sub_lo > hi {
                break;
            }
            if sub_lo > start {
                out.push((start, sub_lo - 1));
            }
            if sub_hi >= hi {
                covered = true;
                break;
            }
            start = sub_hi + 1;
        }
        if !covered && start <= hi {
            out.push((start, hi));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_joins_overlapping_and_adjacent_ranges() {
        let mut ranges = vec![(9000, 9000), (8000, 8100), (8101, 8200), (1, 2), (3, 3)];
        merge_ranges(&mut ranges);
        assert_eq!(ranges, vec![(1, 3), (8000, 8200), (9000, 9000)]);
    }

    #[test]
    fn subtract_splits_and_trims_ranges() {
        assert_eq!(
            subtract_ranges(&[(8000, 8100)], &[(8050, 8060)]),
            vec![(8000, 8049), (8061, 8100)]
        );
        assert_eq!(subtract_ranges(&[(1, 65535)], &[(1, 65535)]), vec![]);
        assert_eq!(
            subtract_ranges(&[(1, 10)], &[(0, 0), (11, 20)]),
            vec![(1, 10)]
        );
        assert_eq!(subtract_ranges(&[(1, 10)], &[(1, 10), (20, 30)]), vec![]);
        assert_eq!(
            subtract_ranges(&[(1, 65535)], &[(1, 1024), (2000, 3000)]),
            vec![(1025, 1999), (3001, 65535)]
        );
    }

    #[test]
    fn allow_lists_convert_to_ranges_without_expanding() {
        let list = AllowList::canonicalise(vec![
            PortSpec::Tcp { lo: 8000, hi: 8100 },
            PortSpec::Tcp { lo: 9000, hi: 9000 },
            PortSpec::Udp { lo: 53, hi: 53 },
        ]);
        let ranges = PortRanges::from_allow_list(Some(&list));
        assert_eq!(ranges.tcp, vec![(8000, 8100), (9000, 9000)]);
        assert_eq!(ranges.udp, vec![(53, 53)]);
        assert_eq!(
            ranges.entries().collect::<Vec<_>>(),
            vec![
                (Proto::Tcp, 8000, 8100),
                (Proto::Tcp, 9000, 9000),
                (Proto::Udp, 53, 53),
            ]
        );
        let wildcard =
            PortRanges::from_allow_list(Some(&AllowList::canonicalise(vec![PortSpec::Any])));
        assert_eq!(wildcard.tcp, vec![ALL_PORTS]);
        assert_eq!(wildcard.udp, vec![ALL_PORTS]);
    }

    #[test]
    fn subtraction_of_allow_lists_is_canonical() {
        let old =
            PortRanges::from_allow_list(Some(&AllowList::canonicalise(vec![PortSpec::Tcp {
                lo: 8000,
                hi: 8100,
            }])));
        let new =
            PortRanges::from_allow_list(Some(&AllowList::canonicalise(vec![PortSpec::Tcp {
                lo: 8050,
                hi: 8200,
            }])));
        let added = new.subtract(&old);
        assert_eq!(added.tcp, vec![(8101, 8200)]);
        let removed = old.subtract(&new);
        assert_eq!(removed.tcp, vec![(8000, 8049)]);
    }
}
