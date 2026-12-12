//! The Unix TUN device: `/dev/net/tun` on Linux, `utun` on macOS.
//!
//! Managed hosts files and route teardown belong to the daemon lifecycle, not
//! to this adapter.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tun::Tun;

use latchet_proto::errors::{ErrorCode, ErrorObject};

use crate::tun::RouteTool;

/// The route tool of this host.
#[cfg(target_os = "macos")]
pub const ROUTE_TOOL: RouteTool = RouteTool::Bsd;
/// The route tool of this host.
#[cfg(not(target_os = "macos"))]
pub const ROUTE_TOOL: RouteTool = RouteTool::Ip;

/// The hosts file whose managed block names the peers.
pub fn default_hosts_path() -> PathBuf {
    PathBuf::from("/etc/hosts")
}

/// The resolver file `--dns=resolv-conf` edits exists here.
pub const RESOLVER_FILE: bool = true;

/// What to do when an action of TUN mode was refused for lack of permission.
pub const PERMISSION_HINT: &str =
    "Run the command as root, or start the daemon without --tun to use the library API instead.";

/// How to get TUN mode back after the daemon fell back for lack of permission.
#[cfg(target_os = "macos")]
pub const FALLBACK_PERMISSION_HINT: &str = "Start the daemon with sudo.";
/// How to get TUN mode back after the daemon fell back for lack of permission.
#[cfg(not(target_os = "macos"))]
pub const FALLBACK_PERMISSION_HINT: &str =
    "Start the daemon as root or with the CAP_NET_ADMIN capability.";

/// How to get TUN mode back after the device failed without a hint of its own.
#[cfg(target_os = "macos")]
pub const FALLBACK_DEVICE_HINT: &str = "Start the daemon again; macOS creates the utun device.";
/// How to get TUN mode back after the device failed without a hint of its own.
#[cfg(not(target_os = "macos"))]
pub const FALLBACK_DEVICE_HINT: &str = "Check that this system provides /dev/net/tun.";

/// True when the local kernel can terminate the TCP flows of the device
/// (the system-stack mode).
pub const SYSTEM_STACK: bool = true;

/// The error for a device that could not be created for another reason than
/// permission.
pub fn open_failure(error: &io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The TUN device could not be created: {error}."),
    )
    .with_hint(
        "Check that the system provides /dev/net/tun and that TUN support is enabled in the kernel.",
    )
}

/// Whether the device `name` still exists, when this system can tell.
///
/// A Linux TUN device removed under an open descriptor does not wake a reader
/// waiting on it, so the bridge asks the kernel's interface list instead. macOS
/// does not let another program remove a utun device.
pub fn device_present(name: &str) -> Option<bool> {
    if cfg!(target_os = "linux") {
        Some(std::path::Path::new("/sys/class/net").join(name).exists())
    } else {
        None
    }
}

/// The name to ask the kernel for.
///
/// macOS only creates `utun` devices and picks the unit number itself; the
/// name the bridge would like is ignored there. Linux numbers the device when
/// the name ends in `%d`: the wanted name without its trailing digits becomes
/// the stem, so the first daemon on a host still gets `latchet0` and a second
/// one `latchet1` instead of failing on a name that is taken.
fn device_name(wanted: &str) -> String {
    if cfg!(target_os = "macos") {
        String::from("utun")
    } else {
        let stem = wanted.trim_end_matches(|c: char| c.is_ascii_digit());
        if stem.is_empty() || stem.len() == wanted.len() {
            wanted.to_owned()
        } else {
            format!("{stem}%d")
        }
    }
}

/// How to create the TUN device.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name. On Linux a trailing number is the first free one.
    pub name: String,
    /// The adapter address of the local address block. It is configured as a
    /// host address (`/32`), so the kernel adds no route for a subnet: the
    /// bridge routes the block by itself.
    pub address: Ipv4Addr,
    /// Interface MTU, which bounds the size of one IP packet.
    pub mtu: usize,
}

impl TunConfig {
    /// The configuration of the device with the given adapter address.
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
            .name(&device_name(&config.name))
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

    #[test]
    fn the_hosts_file_is_the_system_one() {
        assert_eq!(
            super::default_hosts_path(),
            std::path::PathBuf::from("/etc/hosts")
        );
    }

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
