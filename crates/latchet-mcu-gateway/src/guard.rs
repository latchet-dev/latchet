//! Counters whose slots are returned when the guard is dropped, so no exit
//! path, a cancelled task included, can leak one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::limits::{MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS, SESSIONS_PER_DEVICE};

#[derive(Debug, Default, Clone)]
pub(crate) struct Handshakes(Arc<Mutex<(usize, HashMap<IpAddr, usize>)>>);

#[derive(Debug)]
pub(crate) struct HandshakeSlot {
    owner: Handshakes,
    address: IpAddr,
}

impl Handshakes {
    pub fn enter(&self, address: IpAddr) -> Option<HandshakeSlot> {
        let address = address.to_canonical();
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.0 >= MAX_HANDSHAKES {
            return None;
        }
        let per_address = counts.1.get(&address).copied().unwrap_or(0);
        if per_address >= MAX_HANDSHAKES_PER_ADDRESS {
            return None;
        }
        counts.0 += 1;
        counts.1.insert(address, per_address + 1);
        Some(HandshakeSlot {
            owner: self.clone(),
            address,
        })
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        let mut counts = self.owner.0.lock().unwrap_or_else(PoisonError::into_inner);
        counts.0 -= 1;
        if let Some(count) = counts.1.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                counts.1.remove(&self.address);
            }
        }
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

    #[test]
    fn handshakes_are_capped_per_address_and_in_total() {
        let handshakes = Handshakes::default();
        let mut held: Vec<_> = (0..MAX_HANDSHAKES_PER_ADDRESS)
            .map(|_| handshakes.enter(address(1)).expect("slot"))
            .collect();
        assert!(handshakes.enter(address(1)).is_none());
        // The IPv4-mapped form is the same source.
        assert!(handshakes
            .enter("::ffff:192.0.2.1".parse().unwrap())
            .is_none());
        for index in MAX_HANDSHAKES_PER_ADDRESS..MAX_HANDSHAKES {
            held.push(handshakes.enter(address(2 + index as u8)).expect("slot"));
        }
        assert!(handshakes.enter(address(200)).is_none());
        held.clear();
        assert!(handshakes.enter(address(1)).is_some());
        assert!(handshakes.0.lock().unwrap().1.is_empty());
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
