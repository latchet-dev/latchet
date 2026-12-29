//! Claim mode and the claims that wait for a person.

use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::limits::{
    CLAIM_INTERVAL, MAX_CLAIM_MODE, MAX_PENDING_CLAIMS, MAX_PENDING_CLAIMS_PER_ADDRESS,
    PENDING_LIFETIME,
};

/// One claim that waits for approval.
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    pub spki: Vec<u8>,
    pub address: IpAddr,
    pub first_seen: u64,
    pub last_seen: u64,
    seen: Instant,
}

/// What a claim request of an unapproved key led to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Claimed {
    Pending,
    Full,
    /// Outside claim mode, or sooner than the claim interval: no answer.
    Silent,
}

#[derive(Debug, Default)]
pub(crate) struct Claims {
    open_until: Option<Instant>,
    pending: Vec<Pending>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Claims {
    /// Opens claim mode, never for longer than the limit, with an empty list.
    pub fn open(&mut self, now: Instant, duration: Duration) -> Duration {
        let duration = duration.min(MAX_CLAIM_MODE);
        self.pending.clear();
        self.open_until = Some(now + duration);
        duration
    }

    pub fn close(&mut self) {
        self.open_until = None;
    }

    /// Time claim mode stays open, or `None` when it is closed.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.open_until
            .filter(|until| *until > now)
            .map(|until| until - now)
    }

    fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|entry| now.duration_since(entry.seen) < PENDING_LIFETIME);
    }

    pub fn claim(&mut self, now: Instant, spki: &[u8], address: IpAddr) -> Claimed {
        self.expire(now);
        let address = address.to_canonical();
        if self.remaining(now).is_none() {
            return Claimed::Silent;
        }
        if let Some(entry) = self.pending.iter_mut().find(|entry| entry.spki == spki) {
            if now.duration_since(entry.seen) < CLAIM_INTERVAL {
                return Claimed::Silent;
            }
            entry.seen = now;
            entry.last_seen = unix_now();
            entry.address = address;
            return Claimed::Pending;
        }
        let same = self.pending.iter().filter(|e| e.address == address).count();
        if self.pending.len() >= MAX_PENDING_CLAIMS || same >= MAX_PENDING_CLAIMS_PER_ADDRESS {
            return Claimed::Full;
        }
        let seen_at = unix_now();
        self.pending.push(Pending {
            spki: spki.to_vec(),
            address,
            first_seen: seen_at,
            last_seen: seen_at,
            seen: now,
        });
        Claimed::Pending
    }

    pub fn pending(&mut self, now: Instant) -> &[Pending] {
        self.expire(now);
        &self.pending
    }

    pub fn remove(&mut self, spki: &[u8]) {
        self.pending.retain(|entry| entry.spki != spki);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn claim_mode_is_capped_and_closes_by_itself() {
        let start = Instant::now();
        let mut claims = Claims::default();
        assert_eq!(claims.claim(start, b"a", ADDRESS), Claimed::Silent);
        assert_eq!(
            claims.open(start, Duration::from_secs(3600)),
            MAX_CLAIM_MODE
        );
        assert!(claims.remaining(start + MAX_CLAIM_MODE - SECOND).is_some());
        assert!(claims.remaining(start + MAX_CLAIM_MODE).is_none());
        claims.close();
        assert!(claims.remaining(start).is_none());
    }

    #[test]
    fn a_repeated_claim_refreshes_one_entry_no_faster_than_the_interval() {
        let start = Instant::now();
        let mut claims = Claims::default();
        claims.open(start, MAX_CLAIM_MODE);
        assert_eq!(claims.claim(start, b"a", ADDRESS), Claimed::Pending);
        let early = start + CLAIM_INTERVAL - SECOND;
        assert_eq!(claims.claim(early, b"a", ADDRESS), Claimed::Silent);
        assert_eq!(
            claims.claim(start + CLAIM_INTERVAL, b"a", ADDRESS),
            Claimed::Pending
        );
        assert_eq!(claims.pending(start + CLAIM_INTERVAL).len(), 1);
    }

    #[test]
    fn the_pending_list_is_full_at_the_limit_and_entries_expire() {
        let start = Instant::now();
        let mut claims = Claims::default();
        claims.open(start, MAX_CLAIM_MODE);
        for index in 0..MAX_PENDING_CLAIMS {
            let address = IpAddr::from([192, 0, 2, index as u8]);
            assert_eq!(
                claims.claim(start, &[index as u8], address),
                Claimed::Pending
            );
        }
        assert_eq!(claims.claim(start, b"one more", ADDRESS), Claimed::Full);
        assert_eq!(claims.pending(start).len(), MAX_PENDING_CLAIMS);
        assert_eq!(
            claims.pending(start + PENDING_LIFETIME - SECOND).len(),
            MAX_PENDING_CLAIMS
        );
        assert!(claims.pending(start + PENDING_LIFETIME).is_empty());
    }

    #[test]
    fn one_address_takes_part_of_the_list_and_opening_empties_it() {
        let start = Instant::now();
        let mut claims = Claims::default();
        claims.open(start, MAX_CLAIM_MODE);
        for index in 0..MAX_PENDING_CLAIMS_PER_ADDRESS {
            assert_eq!(
                claims.claim(start, &[index as u8], ADDRESS),
                Claimed::Pending
            );
        }
        // The IPv4-mapped form is the same source.
        let mapped = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(claims.claim(start, b"one more", mapped), Claimed::Full);
        let other = IpAddr::from([192, 0, 2, 1]);
        assert_eq!(claims.claim(start, b"elsewhere", other), Claimed::Pending);
        claims.open(start, MAX_CLAIM_MODE);
        assert!(claims.pending(start).is_empty());
        assert_eq!(claims.claim(start, b"one more", ADDRESS), Claimed::Pending);
    }
}
