//! What one gateway holds only so many of. A slot is returned when its guard is
//! dropped, so no exit path, a cancelled task included, can leak one.

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::oneshot;

use crate::limits::{MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS, SESSIONS_PER_DEVICE};

/// TLS handshakes in progress. When there is no room for a new one, another one
/// ends and the new one takes its place.
#[derive(Debug, Default, Clone)]
pub(crate) struct Handshakes(Arc<Mutex<Unfinished>>);

#[derive(Debug, Default)]
struct Unfinished {
    next: u64,
    /// Oldest first.
    held: VecDeque<Held>,
}

#[derive(Debug)]
struct Held {
    id: u64,
    address: IpAddr,
    /// Dropped with the entry, which tells the session to end.
    _end: oneshot::Sender<()>,
}

#[derive(Debug)]
pub(crate) struct HandshakeSlot {
    owner: Handshakes,
    id: u64,
    /// Resolves when a newer handshake has taken this slot.
    pub ended: oneshot::Receiver<()>,
}

impl Handshakes {
    fn lock(&self) -> MutexGuard<'_, Unfinished> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `approved` lists the addresses of approved devices. Their handshakes are
    /// the last to make room when the gateway as a whole is full. Which of the
    /// others ends is random, so a slow one has a chance at any rate of new
    /// connections.
    pub fn enter(
        &self,
        address: IpAddr,
        approved: impl FnOnce() -> Arc<HashSet<IpAddr>>,
    ) -> HandshakeSlot {
        let address = address.to_canonical();
        let mut unfinished = self.lock();
        let held = &unfinished.held;
        let same = held.iter().filter(|h| h.address == address).count();
        let ends = if same >= MAX_HANDSHAKES_PER_ADDRESS {
            held.iter().position(|h| h.address == address)
        } else if held.len() >= MAX_HANDSHAKES {
            let approved = approved();
            let mut from: Vec<usize> = (0..held.len())
                .filter(|&index| !approved.contains(&held[index].address))
                .collect();
            if from.is_empty() {
                from = (0..held.len()).collect();
            }
            from.get(random_below(from.len())).copied()
        } else {
            None
        };
        if let Some(index) = ends {
            unfinished.held.remove(index);
        }
        let id = unfinished.next;
        unfinished.next += 1;
        let (end, ended) = oneshot::channel();
        unfinished.held.push_back(Held {
            id,
            address,
            _end: end,
        });
        HandshakeSlot {
            owner: self.clone(),
            id,
            ended,
        }
    }
}

/// A number below `limit`, which is small enough that the bias does not matter.
fn random_below(limit: usize) -> usize {
    let mut bytes = [0; 8];
    // Without randomness the first candidate goes.
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return 0;
    }
    (u64::from_le_bytes(bytes) % limit.max(1) as u64) as usize
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        // Nothing to remove if a newer handshake has taken the slot already.
        self.owner.lock().held.retain(|h| h.id != self.id);
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Sessions(Arc<AtomicUsize>);

#[derive(Debug)]
pub(crate) struct SessionSlot(Arc<AtomicUsize>);

impl Sessions {
    pub fn enter(&self) -> Option<SessionSlot> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < SESSIONS_PER_DEVICE).then_some(held + 1)
            })
            .ok()
            .map(|_| SessionSlot(self.0.clone()))
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn ended(slot: &mut HandshakeSlot) -> bool {
        !matches!(
            slot.ended.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        )
    }

    #[test]
    fn an_address_at_its_cap_replaces_its_own_oldest_handshake() {
        let handshakes = Handshakes::default();
        let none = || Arc::new(HashSet::new());
        let mut held: Vec<_> = (0..MAX_HANDSHAKES_PER_ADDRESS)
            .map(|_| handshakes.enter(address(1), none))
            .collect();
        let mut other = handshakes.enter(address(2), none);
        // The IPv4-mapped form is the same source.
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        held.push(handshakes.enter(mapped, none));
        let gone: Vec<_> = held.iter_mut().map(ended).collect();
        assert_eq!(gone, [true, false, false, false, false]);
        assert!(!ended(&mut other));
        // The replaced one holds nothing, so dropping it frees nothing twice.
        drop(held.remove(0));
        assert_eq!(handshakes.lock().held.len(), MAX_HANDSHAKES_PER_ADDRESS + 1);
        drop((held, other));
        assert!(handshakes.lock().held.is_empty());
    }

    #[test]
    fn a_full_gateway_ends_a_random_handshake_of_an_unapproved_address() {
        let approved_set = Arc::new(HashSet::from([address(1)]));
        let approved = || Arc::clone(&approved_set);
        let mut picked = HashSet::new();
        for _ in 0..50 {
            let handshakes = Handshakes::default();
            let mut held: Vec<_> = (0..MAX_HANDSHAKES)
                .map(|index| handshakes.enter(address(1 + index as u8), approved))
                .collect();
            let mut new = handshakes.enter(address(200), approved);
            let gone: Vec<_> = (0..held.len()).filter(|&i| ended(&mut held[i])).collect();
            assert_eq!(gone.len(), 1);
            assert_ne!(gone[0], 0, "the approved address stays");
            assert!(!ended(&mut new));
            assert_eq!(handshakes.lock().held.len(), MAX_HANDSHAKES);
            picked.insert(gone[0]);
        }
        assert!(picked.len() > 1, "not always the same one");
    }

    #[test]
    fn a_gateway_full_of_approved_addresses_still_makes_room() {
        let handshakes = Handshakes::default();
        let approved_set: Arc<HashSet<IpAddr>> = Arc::new((0..=255).map(address).collect());
        let approved = || Arc::clone(&approved_set);
        let mut held: Vec<_> = (0..MAX_HANDSHAKES)
            .map(|index| handshakes.enter(address(index as u8), approved))
            .collect();
        let _new = handshakes.enter(address(200), approved);
        assert_eq!(held.iter_mut().map(ended).filter(|gone| *gone).count(), 1);
        assert_eq!(handshakes.lock().held.len(), MAX_HANDSHAKES);
    }

    #[tokio::test]
    async fn a_cancelled_task_returns_its_session_slot() {
        let sessions = Sessions::default();
        let tasks: Vec<_> = (0..SESSIONS_PER_DEVICE)
            .map(|_| {
                let slot = sessions.enter().expect("slot");
                tokio::spawn(async move {
                    let _slot = slot;
                    std::future::pending::<()>().await;
                })
            })
            .collect();
        assert!(sessions.enter().is_none());
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        assert!(sessions.enter().is_some());
    }
}
