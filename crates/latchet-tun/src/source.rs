//! Tells the traffic of this host from what it only passes on.
//!
//! A kernel that forwards packets also puts those of other machines into the
//! device, and a peer would take them for this node's own. A new flow is
//! therefore only taken from an address of this host. Containers whose traffic
//! the host translates to its own address have one.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Shortest time between two listings. Shorter than the second after which a
/// first SYN is sent again, so that one from a new address is taken then.
const LIST_GAP: Duration = Duration::from_millis(500);
/// Age at which the list is read again although it has the address: the host
/// may have given it up since, and another machine may have it now.
const LIST_AGE: Duration = Duration::from_secs(60);
/// Shortest time between two warnings.
const WARN_GAP: Duration = Duration::from_secs(600);

/// The addresses this host sends from.
///
/// The device's own are asked for each time. The others are listed in the
/// background, because a listing can wait for the kernel for a second or more:
/// an address that is not known yet is refused and has them listed again.
pub struct HostSources {
    device: Box<dyn Fn(IpAddr) -> bool + Send>,
    shared: Arc<Shared>,
    lister: JoinHandle<()>,
}

struct Shared {
    known: Mutex<Known>,
    /// Asks for a listing. One that is asked for during another one follows it.
    wanted: Notify,
}

struct Known {
    addresses: HashSet<IpAddr>,
    listed: Instant,
    /// The last address refused since the last listing began.
    missed: Option<IpAddr>,
}

impl Shared {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl HostSources {
    /// `device` knows the addresses of the device itself, `list` lists those of
    /// every interface. Needs a tokio runtime.
    pub fn new(
        device: impl Fn(IpAddr) -> bool + Send + 'static,
        list: impl Fn() -> io::Result<Vec<IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        let shared = Arc::new(Shared {
            known: Mutex::new(Known {
                addresses: HashSet::new(),
                listed: Instant::now(),
                missed: None,
            }),
            wanted: Notify::new(),
        });
        Self {
            device: Box::new(device),
            lister: tokio::spawn(keep_listed(Arc::clone(&shared), Arc::new(list))),
            shared,
        }
    }

    /// Whether this host sends from `source`. Never blocks.
    pub(crate) fn has(&self, source: IpAddr) -> bool {
        if (self.device)(source) {
            return true;
        }
        // A host that has no address yet sends from it.
        if source.is_unspecified() {
            return false;
        }
        let mut known = self.shared.known();
        let own = known.addresses.contains(&source);
        if !own {
            known.missed = Some(source);
        }
        if !own || known.listed.elapsed() >= LIST_AGE {
            self.shared.wanted.notify_one();
        }
        own
    }
}

impl Drop for HostSources {
    fn drop(&mut self) {
        self.lister.abort();
    }
}

async fn keep_listed(
    shared: Arc<Shared>,
    list: Arc<dyn Fn() -> io::Result<Vec<IpAddr>> + Send + Sync>,
) {
    let mut warned: Option<Instant> = None;
    loop {
        let missed = shared.known().missed.take();
        let begun = Instant::now();
        let list = Arc::clone(&list);
        match tokio::task::spawn_blocking(move || list()).await {
            Ok(Ok(addresses)) => {
                let addresses: HashSet<IpAddr> = addresses.into_iter().collect();
                let foreign = missed.filter(|source| !addresses.contains(source));
                {
                    let mut known = shared.known();
                    known.addresses = addresses;
                    known.listed = begun;
                }
                if let Some(source) = foreign {
                    if warned.is_none_or(|at| at.elapsed() >= WARN_GAP) {
                        warned = Some(begun);
                        warn!(
                            %source,
                            "traffic of another machine was not carried: TUN mode only carries traffic of the machine it runs on. Install Latchet on the other machine. If it is a container on this one, let this host masquerade its traffic, as Docker does by default"
                        );
                    }
                }
            }
            Ok(Err(error)) => debug!(%error, "the addresses of this host could not be listed"),
            Err(error) => debug!(%error, "the listing of the addresses of this host ended"),
        }
        tokio::time::sleep(LIST_GAP).await;
        shared.wanted.notified().await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The addresses a test gives the host, to change while it runs.
    pub(crate) type Interfaces = Arc<Mutex<Vec<IpAddr>>>;

    /// A host whose device has `device` and whose other interfaces have what
    /// the returned list holds.
    pub(crate) fn host(device: &[IpAddr], others: &[IpAddr]) -> (HostSources, Interfaces) {
        let device = device.to_vec();
        let interfaces: Interfaces = Arc::new(Mutex::new(others.to_vec()));
        let listed = Arc::clone(&interfaces);
        let sources = HostSources::new(
            move |source| device.contains(&source),
            move || Ok(listed.lock().expect("interfaces").clone()),
        );
        (sources, interfaces)
    }

    /// Waits until a listing that was asked for before must have ended.
    pub(crate) async fn listed() {
        tokio::time::sleep(LIST_GAP + Duration::from_millis(200)).await;
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[tokio::test]
    async fn the_addresses_of_the_host_and_no_others() {
        let own = [ip("192.0.2.10"), ip("2001:db8::10"), ip("127.0.0.1")];
        let (sources, _) = host(&[ip("100.127.1.1")], &own);
        assert!(sources.has(ip("100.127.1.1")), "before anything is listed");
        listed().await;
        for source in own {
            assert!(sources.has(source), "{source}");
        }
        for source in ["192.0.2.11", "2001:db8::11", "0.0.0.0", "::"] {
            assert!(!sources.has(ip(source)), "{source}");
        }
    }

    #[tokio::test]
    async fn a_new_address_is_taken_after_one_refusal() {
        let (sources, interfaces) = host(&[], &[ip("192.0.2.10")]);
        listed().await;
        let moved = ip("198.51.100.7");
        *interfaces.lock().expect("interfaces") = vec![moved];
        assert!(!sources.has(moved));
        listed().await;
        assert!(sources.has(moved));
        assert!(!sources.has(ip("192.0.2.10")), "the host gave it up");
    }

    #[tokio::test]
    async fn a_failed_listing_keeps_the_list() {
        let own = ip("192.0.2.10");
        let fails = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failing = Arc::clone(&fails);
        let sources = HostSources::new(
            |_| false,
            move || match failing.load(std::sync::atomic::Ordering::SeqCst) {
                true => Err(io::Error::other("no list")),
                false => Ok(vec![own]),
            },
        );
        listed().await;
        fails.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!sources.has(ip("192.0.2.11")));
        listed().await;
        assert!(sources.has(own));
    }

    #[tokio::test]
    async fn many_refusals_do_not_list_more_often() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&count);
        let sources = HostSources::new(
            |_| false,
            move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Vec::new())
            },
        );
        let begun = Instant::now();
        while begun.elapsed() < LIST_GAP * 3 {
            assert!(!sources.has(ip("192.0.2.11")));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let count = count.load(std::sync::atomic::Ordering::SeqCst);
        assert!((2..=4).contains(&count), "{count} listings");
    }
}
