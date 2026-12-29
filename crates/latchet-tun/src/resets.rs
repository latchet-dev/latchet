//! Ends the connections to an address before its route goes.
//!
//! A program that is not told goes on sending on an open connection, and once
//! the route is gone that takes another way out of the machine. Whoever takes a
//! route away therefore asks the packet loop for resets first.

use std::net::IpAddr;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::mpsc;

/// Longest a route waits for the resets, so that a packet loop that is stuck
/// does not keep it.
const RESET_WAIT: Duration = Duration::from_secs(1);

/// The side of whoever takes routes away.
#[derive(Clone)]
pub struct Resets(mpsc::Sender<Reset>);

/// One request to the packet loop. Dropping it says that the resets were written.
pub struct Reset {
    gone: Box<dyn Fn(IpAddr) -> bool + Send>,
    _written: std_mpsc::Sender<()>,
}

/// Connects whoever takes routes away to the packet loop.
pub fn channel() -> (Resets, mpsc::Receiver<Reset>) {
    // More than one: routes, addresses and the exit can go at the same time.
    let (sender, requests) = mpsc::channel(8);
    (Resets(sender), requests)
}

impl Resets {
    /// Resets every TCP connection to the addresses `gone` says yes to, and
    /// waits until the resets were written. Without a packet loop, or with one
    /// that is stuck, it returns all the same. It blocks the thread.
    pub fn reset(&self, gone: impl Fn(IpAddr) -> bool + Send + 'static) {
        let (_written, written) = std_mpsc::channel();
        let gone = Box::new(gone);
        if self.0.try_send(Reset { gone, _written }).is_err() {
            return;
        }
        let wait = || {
            let _ = written.recv_timeout(RESET_WAIT);
        };
        match Handle::try_current().map(|runtime| runtime.runtime_flavor()) {
            // The packet loop can need the very thread this one is on.
            Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(wait),
            _ => wait(),
        }
    }
}

impl Reset {
    /// Whether the connections to this address end.
    pub fn covers(&self, address: IpAddr) -> bool {
        (self.gone)(address)
    }
}
