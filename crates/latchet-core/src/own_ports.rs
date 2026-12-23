//! The local TCP ports this process listens on for its own user.
//!
//! A forward or a local proxy opens connections into the network under this
//! node's identity. When every local port is published, those listeners have to
//! stay out: a peer that reached one would act as this node towards the others.

#[cfg(feature = "daemon")]
use std::collections::HashMap;
#[cfg(feature = "daemon")]
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Listeners per port: the same port can be open on several addresses.
#[cfg(feature = "daemon")]
static PORTS: Mutex<Option<HashMap<u16, usize>>> = Mutex::new(None);

#[cfg(feature = "daemon")]
fn ports() -> MutexGuard<'static, Option<HashMap<u16, usize>>> {
    PORTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks one port as this process's own until it is dropped.
///
/// Claim a named port before binding it, so there is no moment at which the
/// listener exists without the mark.
pub(crate) struct OwnPort {
    #[cfg(feature = "daemon")]
    port: u16,
}

impl OwnPort {
    pub(crate) fn claim(port: u16) -> Self {
        #[cfg(feature = "daemon")]
        {
            *ports()
                .get_or_insert_with(HashMap::new)
                .entry(port)
                .or_insert(0) += 1;
            Self { port }
        }
        #[cfg(not(feature = "daemon"))]
        {
            let _ = port;
            Self {}
        }
    }
}

#[cfg(feature = "daemon")]
impl Drop for OwnPort {
    fn drop(&mut self) {
        if let Some(ports) = ports().as_mut() {
            if let Some(count) = ports.get_mut(&self.port) {
                *count -= 1;
                if *count == 0 {
                    ports.remove(&self.port);
                }
            }
        }
    }
}

/// True while this process listens on the port for its own user.
#[cfg(feature = "daemon")]
pub(crate) fn is_own(port: u16) -> bool {
    ports()
        .as_ref()
        .is_some_and(|ports| ports.contains_key(&port))
}

#[cfg(all(test, feature = "daemon"))]
mod tests {
    use super::*;

    #[test]
    fn a_port_stays_own_until_its_last_listener_is_gone() {
        let first = OwnPort::claim(1);
        let second = OwnPort::claim(1);
        drop(first);
        assert!(is_own(1));
        drop(second);
        assert!(!is_own(1));
    }
}
