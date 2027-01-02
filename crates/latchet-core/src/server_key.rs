//! The server keys a node trusts.
//!
//! A network may rotate the key that signs its control channel certificate and
//! its relay tickets. The server announces the next key in the network map,
//! signed by the key the node already pins, and switches at a known time. This
//! module holds the pinned key and the announced one, and decides which of them
//! a connection or a relay ticket may present right now.
//!
//! The rules are the same on both sides of the connection:
//!
//! * the pinned key is always accepted;
//! * the announced next key is accepted from one hour before its switch time,
//!   so a node that reconnects while the server is switching is not locked out;
//! * seven days after the switch the old key is never accepted again, even if
//!   it is still pinned: at that point the announcement has had far longer than
//!   the protocol's seven day bound to reach every node.

use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use latchet_proto::identity::NodeId;
use latchet_proto::netmap::{RelayTicket, ServerKeyNext};
use latchet_proto::sign::relay_ticket_signing_input;
use ring::signature::UnparsedPublicKey;

/// How long before the announced switch a node starts accepting the next key.
pub const NEXT_KEY_ACCEPT_WINDOW_SECS: u64 = 60 * 60;
/// How long after the announced switch the old key may still be accepted.
pub const OLD_KEY_ACCEPT_GRACE_SECS: u64 = 7 * 24 * 60 * 60;

/// An announced next server key and the time it takes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextServerKey {
    /// The key that becomes the server identity at `at`.
    pub key: NodeId,
    /// UNIX seconds of the switch.
    pub at: u64,
}

/// The server keys one node trusts.
///
/// Shared by the control client, the node and the path layer: the control client
/// pins the next key as soon as it authenticates the server with it, and the path
/// layer must verify relay tickets signed by either key during the transition.
#[derive(Debug)]
pub struct ServerKeyTrust {
    pinned: RwLock<NodeId>,
    next: RwLock<Option<NextServerKey>>,
    /// The key this node pinned before it followed the rotation.
    ///
    /// It is not accepted for connections any more, but relay tickets that were
    /// issued just before the switch are still signed with it and stay valid for
    /// their whole lifetime. The entry records the key and the switch time, and
    /// is dropped when the relay trust window ends.
    previous: RwLock<Option<(NodeId, u64)>>,
}

impl ServerKeyTrust {
    /// Builds the trust state from the pinned key and an announced next key.
    pub fn new(pinned: NodeId, next: Option<NextServerKey>) -> Arc<Self> {
        Arc::new(Self {
            pinned: RwLock::new(pinned),
            next: RwLock::new(next.filter(|next| next.key != pinned)),
            previous: RwLock::new(None),
        })
    }

    /// The key the node currently pins.
    pub fn pinned(&self) -> NodeId {
        read(&self.pinned)
    }

    /// The announced next key, when there is one.
    pub fn next(&self) -> Option<NextServerKey> {
        read(&self.next)
    }

    /// The keys that may present themselves right now, in preference order.
    pub fn accepted(&self, now: u64) -> Vec<NodeId> {
        let pinned = self.pinned();
        let Some(next) = self.next() else {
            return vec![pinned];
        };
        if next.key == pinned {
            return vec![pinned];
        }
        // Seven days after the switch the old key is dead even if this node is
        // still pinning it: the announcement had its whole grace period.
        if now >= next.at.saturating_add(OLD_KEY_ACCEPT_GRACE_SECS) {
            return vec![next.key];
        }
        // From one hour before the switch the node accepts both keys, so a
        // connection that lands on either side of the switch succeeds.
        if now.saturating_add(NEXT_KEY_ACCEPT_WINDOW_SECS) >= next.at {
            return vec![pinned, next.key];
        }
        vec![pinned]
    }

    /// True when `key` is one of the keys accepted right now.
    pub fn accepts(&self, key: NodeId, now: u64) -> bool {
        self.accepted(now).contains(&key)
    }

    /// The keys a relay ticket may be signed with right now.
    ///
    /// A ticket is signed by whichever server key was current when the map was
    /// built. Besides the keys accepted for connections, the key this node pinned
    /// before the switch stays acceptable for tickets until the relay trust
    /// window ends: a connection that pinned the new key immediately must not
    /// lose a ticket that was issued an instant earlier.
    pub fn ticket_keys(&self, now: u64) -> Vec<NodeId> {
        let mut keys = self.accepted(now);
        if let Some((previous, at)) = read(&self.previous) {
            if now < at.saturating_add(OLD_KEY_ACCEPT_GRACE_SECS) && !keys.contains(&previous) {
                keys.push(previous);
            }
        }
        keys
    }

    /// Verifies a relay ticket against the keys a ticket may carry right now.
    pub fn verifies_ticket(&self, payload: &[u8], signature: &[u8; 64], now: u64) -> bool {
        let input = relay_ticket_signing_input(payload);
        self.ticket_keys(now).into_iter().any(|key| {
            UnparsedPublicKey::new(&ring::signature::ED25519, key.as_bytes())
                .verify(&input, signature)
                .is_ok()
        })
    }

    /// Verifies an announcement: the signature must be from the pinned key over
    /// the announced key and switch time.
    pub fn verifies_announcement(&self, announcement: &ServerKeyNext) -> bool {
        let Ok(signature) = announcement.signature_bytes() else {
            return false;
        };
        let input = ServerKeyNext::signing_input(announcement.key, announcement.at);
        UnparsedPublicKey::new(&ring::signature::ED25519, self.pinned().as_bytes())
            .verify(&input, &signature)
            .is_ok()
    }

    /// Forgets an announced key that the server no longer announces, as one
    /// restored from before the announcement does. `ticket` is from a whole map
    /// without one: it has to be signed by the pinned key, and that key still be
    /// accepted.
    pub fn withdraw(&self, ticket: &RelayTicket, now: u64) -> bool {
        let pinned = self.pinned();
        let (Ok(payload), Ok(signature)) = (ticket.payload_bytes(), ticket.signature()) else {
            return false;
        };
        let signed = UnparsedPublicKey::new(&ring::signature::ED25519, pinned.as_bytes())
            .verify(&relay_ticket_signing_input(&payload), &signature)
            .is_ok();
        signed && self.accepts(pinned, now) && write(&self.next).take().is_some()
    }

    /// Records a verified announcement. Returns true when the stored next key
    /// changed, which is what the node uses to persist it.
    ///
    /// An announcement for the key already pinned is not stored, and a later
    /// announcement never replaces an earlier one for the same key with a
    /// different switch time only because it arrived later: the first verified
    /// switch time is the one that counts.
    pub fn announce(&self, next: NextServerKey) -> bool {
        if next.key == self.pinned() {
            return false;
        }
        let mut slot = write(&self.next);
        match *slot {
            Some(known) if known == next => false,
            Some(known) if known.key == next.key && known.at <= next.at => false,
            _ => {
                *slot = Some(next);
                true
            }
        }
    }

    /// Pins `key` after a connection authenticated it. Returns true when the
    /// pinned key changed.
    ///
    /// The old key is never accepted for a connection again, but it stays usable
    /// for relay tickets until the relay trust window ends, because tickets
    /// issued just before the switch are still in the maps nodes hold.
    pub fn pin(&self, key: NodeId) -> bool {
        let mut pinned = write(&self.pinned);
        if *pinned == key {
            return false;
        }
        let old = *pinned;
        let switch_at = read(&self.next)
            .map(|next| next.at)
            .unwrap_or_else(unix_now);
        *pinned = key;
        *write(&self.previous) = Some((old, switch_at));
        let mut next = write(&self.next);
        if next.is_some_and(|next| next.key == key) {
            *next = None;
        }
        true
    }
}

/// Current UNIX time in seconds.
///
/// The trust rules are expressed in the same clock the protocol uses for
/// tickets and expiry.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn read<T: Copy>(lock: &RwLock<T>) -> T {
    *lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::identity::NodeId;
    use ring::signature::KeyPair;

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).expect("node id")
    }

    fn now() -> u64 {
        unix_now()
    }

    #[test]
    fn the_pinned_key_is_always_accepted() {
        let trust = ServerKeyTrust::new(key(1), None);
        assert_eq!(trust.accepted(now()), vec![key(1)]);
        assert!(trust.accepts(key(1), now()));
        assert!(!trust.accepts(key(2), now()));
    }

    #[test]
    fn the_next_key_is_accepted_from_one_hour_before_the_switch() {
        let current = now();
        let at = current + 7200;
        let trust = ServerKeyTrust::new(key(1), Some(NextServerKey { key: key(2), at }));
        // More than an hour before the switch: only the pinned key.
        assert_eq!(trust.accepted(at - 3601), vec![key(1)]);
        // Exactly one hour before: both.
        assert_eq!(trust.accepted(at - 3600), vec![key(1), key(2)]);
        assert_eq!(trust.accepted(at), vec![key(1), key(2)]);
        // Seven days after the switch the old key is dropped even though it is
        // still pinned.
        assert_eq!(trust.accepted(at + OLD_KEY_ACCEPT_GRACE_SECS), vec![key(2)]);
        assert!(!trust.accepts(key(1), at + OLD_KEY_ACCEPT_GRACE_SECS));
    }

    #[test]
    fn an_announcement_for_the_pinned_key_is_ignored() {
        let trust = ServerKeyTrust::new(key(1), None);
        assert!(!trust.announce(NextServerKey {
            key: key(1),
            at: now() + 60
        }));
        assert_eq!(trust.next(), None);
    }

    #[test]
    fn pinning_the_next_key_drops_the_announcement_and_the_old_key() {
        let at = now() + 7200;
        let trust = ServerKeyTrust::new(key(1), Some(NextServerKey { key: key(2), at }));
        assert!(trust.pin(key(2)));
        assert_eq!(trust.pinned(), key(2));
        assert_eq!(trust.next(), None);
        // The old key is not accepted any more, the new one is.
        assert_eq!(trust.accepted(now()), vec![key(2)]);
        assert!(!trust.accepts(key(1), now()));
        // Pinning the same key again reports no change.
        assert!(!trust.pin(key(2)));
    }

    #[test]
    fn an_announcement_must_be_signed_by_the_pinned_key() {
        // A real signature from the pinned key verifies.
        let pinned = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).expect("key");
        let pinned_id = NodeId::from_slice(pinned.public_key().as_ref()).expect("node id");
        let input = ServerKeyNext::signing_input(key(2), 1_760_000_000);
        let signature = pinned.sign(&input);
        let announcement = ServerKeyNext {
            key: key(2),
            at: 1_760_000_000,
            sig: hex::encode(signature.as_ref()),
        };
        let trust = ServerKeyTrust::new(pinned_id, None);
        assert!(trust.verifies_announcement(&announcement));
        // Another signer, another switch time and a malformed signature are all
        // ignored.
        let other = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).expect("key");
        let other_signature = other.sign(&input);
        let forged = ServerKeyNext {
            sig: hex::encode(other_signature.as_ref()),
            ..announcement.clone()
        };
        assert!(!trust.verifies_announcement(&forged));
        let other_time = ServerKeyNext {
            at: 1_760_000_001,
            ..announcement.clone()
        };
        assert!(!trust.verifies_announcement(&other_time));
        let malformed = ServerKeyNext {
            sig: "zz".to_owned(),
            ..announcement.clone()
        };
        assert!(!trust.verifies_announcement(&malformed));
    }

    #[test]
    fn the_previous_key_stays_usable_for_tickets_after_pinning() {
        let at = now() - 10;
        let current =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).expect("key");
        let next = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).expect("key");
        let current_id = NodeId::from_slice(current.public_key().as_ref()).expect("node id");
        let next_id = NodeId::from_slice(next.public_key().as_ref()).expect("node id");
        let trust = ServerKeyTrust::new(current_id, Some(NextServerKey { key: next_id, at }));
        assert!(trust.pin(next_id));
        // Connections: the old key is refused at once.
        assert_eq!(trust.accepted(now()), vec![next_id]);
        assert!(!trust.accepts(current_id, now()));
        // Tickets: one issued an instant before the switch is still signed with
        // the old key and must stay usable while the relay trusts the old key.
        let payload = b"a pre-switch relay ticket";
        let input = relay_ticket_signing_input(payload);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(current.sign(&input).as_ref());
        assert!(trust.verifies_ticket(payload, &signature, now()));
        signature.copy_from_slice(next.sign(&input).as_ref());
        assert!(trust.verifies_ticket(payload, &signature, now()));
        // Seven days after the switch the old key is dropped everywhere.
        let after = at + OLD_KEY_ACCEPT_GRACE_SECS;
        signature.copy_from_slice(current.sign(&input).as_ref());
        assert!(!trust.verifies_ticket(payload, &signature, after));
        assert_eq!(trust.ticket_keys(after), vec![next_id]);
    }

    #[test]
    fn a_ticket_verifies_with_either_accepted_key() {
        let at = now() + 7200;
        let current =
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).expect("key");
        let next = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[2u8; 32]).expect("key");
        let current_id = NodeId::from_slice(current.public_key().as_ref()).expect("node id");
        let next_id = NodeId::from_slice(next.public_key().as_ref()).expect("node id");
        let trust = ServerKeyTrust::new(current_id, Some(NextServerKey { key: next_id, at }));
        let payload = b"a relay ticket payload";
        let input = relay_ticket_signing_input(payload);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(current.sign(payload).as_ref());
        assert!(!trust.verifies_ticket(payload, &signature, at - 100));
        signature.copy_from_slice(current.sign(&input).as_ref());
        assert!(trust.verifies_ticket(payload, &signature, at - 100));
        signature.copy_from_slice(next.sign(&input).as_ref());
        // A ticket from the next key is accepted inside the window...
        assert!(trust.verifies_ticket(payload, &signature, at - 3600));
        // ...but not before it.
        assert!(!trust.verifies_ticket(payload, &signature, at - 3601));
    }
}
