//! TUN device adapter for the device independent packet stack.
//!
//! This is the only place that talks to a TUN device. It creates the device
//! with this node's overlay address as a host address, and exposes it as
//! a stream of whole IP packets for the platform independent stack in the
//! tun crate. Managed hosts files and route teardown belong to the daemon
//! lifecycle, not to this adapter.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tun::Tun;

use crate::tun::RouteTool;

/// The route tool of this host.
#[cfg(target_os = "macos")]
pub const ROUTE_TOOL: RouteTool = RouteTool::Bsd;
/// The route tool of this host.
#[cfg(not(target_os = "macos"))]
pub const ROUTE_TOOL: RouteTool = RouteTool::Ip;

/// The name to ask the kernel for.
///
/// macOS only creates `utun` devices and picks the unit number itself; the
/// name the bridge would like is ignored there.
fn device_name(wanted: &str) -> &str {
    if cfg!(target_os = "macos") {
        "utun"
    } else {
        wanted
    }
}

/// How to create the TUN device.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name. The kernel appends a number when it is taken.
    pub name: String,
    /// Address of this node inside the overlay; must be one of its own overlay
    /// addresses. It is configured as a host address (`/32`), so the kernel
    /// adds no route for a whole subnet: the bridge routes each peer by itself.
    pub address: Ipv4Addr,
    /// Interface MTU, which bounds the size of one IP packet.
    pub mtu: usize,
}

impl TunConfig {
    /// The configuration of the device for a node with the given overlay
    /// address.
    pub fn new(address: Ipv4Addr, mtu: usize) -> Self {
        Self {
            name: String::from("latchet0"),
            address,
            mtu,
        }
    }
}

/// A TUN device whose read and write calls move exactly one IP packet.
///
/// The device must be opened inside a tokio runtime; packet reads are driven
/// by tokio's reactor.
pub struct TunDevice {
    tun: Tun,
}

impl TunDevice {
    /// Creates and configures the TUN device.
    ///
    /// Requires permission to create a network interface (CAP_NET_ADMIN on
    /// Linux, root on macOS). Errors from the kernel are returned unchanged so
    /// the caller can tell "no permission" from "no device support".
    pub fn open(config: &TunConfig) -> io::Result<Self> {
        let mtu = i32::try_from(config.mtu)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MTU does not fit in i32"))?;
        let tun = Tun::builder()
            .name(device_name(&config.name))
            .address(IpAddr::V4(config.address), 32)
            .mtu(mtu)
            .up()
            .build_one()?;
        Ok(Self { tun })
    }

    /// The interface name the kernel assigned.
    pub fn name(&self) -> &str {
        self.tun.name()
    }
}

impl AsyncRead for TunDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tun).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tun).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tun).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tun).poll_shutdown(cx)
    }
}

impl latchet_tun::IpPacketIo for TunDevice {}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use crate::tun::ResolvBlock;

    /// systemd-resolved owns /etc/resolv.conf through a symlink; managing the
    /// block must write through the link and leave it a link, or the machine
    /// keeps a frozen copy of its name servers after the restore.
    #[test]
    fn a_symlinked_resolver_file_stays_a_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "latchet-resolv-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let target = dir.join("stub-resolv.conf");
        let original = "nameserver 127.0.0.53\noptions edns0\n";
        std::fs::write(&target, original).expect("target");
        let link = dir.join("resolv.conf");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let block = ResolvBlock::new(&link);
        assert!(block
            .write(
                Ipv4Addr::new(100, 127, 255, 53),
                &latchet_tun::dns::Domains {
                    search: vec![String::from("latchet.internal")],
                    route: Vec::new()
                }
            )
            .expect("write"));
        let is_link = |path: &std::path::Path| {
            std::fs::symlink_metadata(path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        };
        assert!(is_link(&link), "writing the block replaced the link");
        assert!(std::fs::read_to_string(&target)
            .expect("read")
            .contains("nameserver 100.127.255.53"));

        assert!(block.remove().expect("remove"));
        assert!(is_link(&link), "restoring the file replaced the link");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), original);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
