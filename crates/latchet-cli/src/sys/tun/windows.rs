//! The Windows TUN device: a Wintun adapter.
//!
//! The adapter is created when TUN mode starts and removed when it stops;
//! Wintun also removes it when the process exits without stopping. Its address
//! and MTU are set with `netsh` and only for the running system (`store=active`),
//! so nothing about the adapter outlives it. A reader thread waits on the
//! adapter's receive event and hands whole packets to the async side through a
//! bounded queue; sending puts a packet straight on the send ring.

use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::{info, warn};
use windows_sys::core::GUID;

use latchet_proto::errors::{ErrorCode, ErrorObject};

use super::netsh;
use super::wintun::{self, Received};
use crate::tun::{CommandRunner, RouteTool, SystemRunner};

/// The route tool of this host.
pub const ROUTE_TOOL: RouteTool = RouteTool::Netsh;

/// Whether the device gets its address only when the routes into it exist.
pub const ADDRESS_AFTER_ROUTES: bool = false;

/// The system-stack mode needs an inbound listener on the adapter, which the
/// Windows firewall blocks on an unidentified network; TUN mode runs the
/// userspace stack instead.
pub const SYSTEM_STACK: bool = false;

/// Windows has no resolver file for `--dns=resolv-conf` to edit.
pub const RESOLVER_FILE: bool = false;

/// What to do when an action of TUN mode was refused for lack of permission.
pub const PERMISSION_HINT: &str =
    "Run the command from a PowerShell opened as Administrator, or start the daemon without --tun.";

/// How to get TUN mode back after the daemon fell back for lack of permission.
pub fn fallback_permission_hint() -> String {
    String::from("Start the daemon from a PowerShell opened as Administrator.")
}

/// Hint when opening the state directory failed with permission denied.
pub fn state_dir_permission_hint(
    _state_dir: &std::path::Path,
    _error: &io::Error,
) -> Option<String> {
    None
}

/// How to get TUN mode back after the device failed without a hint of its own.
pub const FALLBACK_DEVICE_HINT: &str =
    "Run the installer again with -Tun. It puts a checked wintun.dll next to latchet.exe.";

/// The adapter keeps one GUID, so Windows sees the same network every time
/// instead of adding a new network profile at each start.
const ADAPTER_GUID: GUID = GUID {
    data1: 0x1d40_3430,
    data2: 0x58af,
    data3: 0x4f34,
    data4: [0xb0, 0xd7, 0x75, 0x22, 0xe2, 0x70, 0x1b, 0x6d],
};

/// The adapter type Windows shows next to the name.
const TUNNEL_TYPE: &str = "Latchet";

/// Bytes in each of the two packet rings of the adapter. 1 MiB holds several
/// hundred full packets, enough to ride out a busy packet loop without
/// keeping more memory than the queues of the userspace stack.
const RING_CAPACITY: u32 = 0x10_0000;

/// Packets queued between the reader thread and the packet loop.
const READ_QUEUE: usize = 256;

/// Creates `path` for writing, and fails when anything is already there, a
/// link included. The new file inherits the directory's access list, which is
/// what the system's own hosts file has.
pub fn create_world_readable(path: &std::path::Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// The hosts file whose managed block names the peers.
pub fn default_hosts_path() -> PathBuf {
    super::system_directory().join(r"drivers\etc\hosts")
}

/// The error for a device that could not be created for another reason than
/// permission.
pub fn open_failure(error: &io::Error) -> ErrorObject {
    if error.kind() == io::ErrorKind::AlreadyExists {
        return ErrorObject::new(
            ErrorCode::IoError,
            format!("The TUN adapter could not be created: {error}."),
        )
        .with_hint("Stop the other `latchet up --tun` first (a scheduled task or service may be running it), then start this one again.");
    }
    if matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData
    ) {
        return ErrorObject::new(
            ErrorCode::IoError,
            format!("The TUN adapter could not be created: {error}."),
        )
        .with_hint(
            "Run the installer again with -Tun. It puts a checked wintun.dll next to latchet.exe.",
        );
    }
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The TUN adapter could not be created: {error}."),
    )
    .with_hint("Check that no other program holds a network adapter named latchet0, then start the daemon again.")
}

/// Whether the adapter `name` still exists, when this system can tell. A
/// removed or disabled Wintun adapter ends the reader thread, which ends the
/// packet loop by itself.
pub fn device_present(_name: &str) -> Option<bool> {
    None
}

/// How to create the TUN device.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// The adapter name Windows shows.
    pub name: String,
    /// The adapter address of the local address block, configured as a host
    /// address; the bridge routes the block by itself.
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

/// A Wintun adapter whose read and write calls move exactly one IP packet.
pub struct TunDevice {
    packets: mpsc::Receiver<Vec<u8>>,
    reader: Option<std::thread::JoinHandle<()>>,
    // Dropped after the reader: the reader must be gone before the session
    // ends.
    device: Arc<wintun::Device>,
    // Dropped last: another daemon may create the adapter only once this one
    // has closed it.
    _lock: wintun::InstanceLock,
}

impl TunDevice {
    /// Creates and configures the adapter.
    ///
    /// Needs Administrator rights. A missing wintun.dll is reported as
    /// `NotFound`, a refused adapter as `PermissionDenied`.
    pub fn open(config: &TunConfig) -> io::Result<Self> {
        // Another TUN daemon owns the adapter and its resolver rule; cleaning
        // up here would take its name resolution away. A failure below drops
        // the lock again.
        let lock = wintun::lock_instance()?;
        // A run that was killed leaves its resolver rule behind (the adapter,
        // its routes and its suffix went with the process). Remove it before
        // anything else, so a start that fails below still cleans up.
        if let Err(error) = crate::sys::nrpt::remove_stale(&SystemRunner, &super::powershell()) {
            warn!(%error, "a resolver rule of an earlier run could not be removed");
        }
        // With the lock held no other daemon has the adapter: one that still
        // exists was left by a run that was killed. Windows keeps it until it
        // is asked for again, and the failed create removes it.
        let device = super::create_past_leftover(|| {
            wintun::Device::create(&config.name, TUNNEL_TYPE, &ADAPTER_GUID, RING_CAPACITY)
        })?;
        info!(
            adapter = %device.alias(),
            index = device.index(),
            driver = %device.driver_version(),
            "Wintun adapter created"
        );
        configure(&SystemRunner, device.index(), config)?;
        let device = Arc::new(device);
        let (sender, packets) = mpsc::channel(READ_QUEUE);
        let reading = Arc::clone(&device);
        let reader = std::thread::Builder::new()
            .name(String::from("latchet-wintun"))
            .spawn(move || read_packets(&reading, &sender))?;
        Ok(Self {
            packets,
            reader: Some(reader),
            device,
            _lock: lock,
        })
    }

    /// The interface alias Windows assigned.
    pub fn name(&self) -> &str {
        self.device.alias()
    }
}

/// Sets the MTU and the host address of the adapter for the running system.
///
/// Duplicate address detection is off: the address is this node's own and
/// unique by construction, and waiting for detection would delay the first
/// packets by seconds.
fn configure(runner: &dyn CommandRunner, index: u32, config: &TunConfig) -> io::Result<()> {
    for args in configure_commands(index, config) {
        let output = runner.run(&netsh(), &args)?;
        if !output.success {
            let detail = if output.stdout.trim().is_empty() {
                output.stderr.trim().to_owned()
            } else {
                output.stdout.trim().to_owned()
            };
            return Err(io::Error::other(format!(
                "netsh {} failed: {detail}",
                args.join(" ")
            )));
        }
    }
    Ok(())
}

/// The `netsh` calls that configure the adapter.
fn configure_commands(index: u32, config: &TunConfig) -> Vec<Vec<String>> {
    let interface = index.to_string();
    vec![
        vec![
            String::from("interface"),
            String::from("ipv4"),
            String::from("set"),
            String::from("subinterface"),
            interface.clone(),
            format!("mtu={}", config.mtu),
            String::from("store=active"),
        ],
        vec![
            String::from("interface"),
            String::from("ipv4"),
            String::from("set"),
            String::from("interface"),
            interface.clone(),
            String::from("dadtransmits=0"),
            String::from("store=active"),
        ],
        vec![
            String::from("interface"),
            String::from("ipv4"),
            String::from("add"),
            String::from("address"),
            interface,
            config.address.to_string(),
            String::from("255.255.255.255"),
            String::from("store=active"),
        ],
    ]
}

/// The reader thread: moves packets from the receive ring to the queue until
/// the device stops or the queue is closed.
fn read_packets(device: &wintun::Device, sender: &mpsc::Sender<Vec<u8>>) {
    loop {
        match device.receive() {
            Ok(Received::Packet(packet)) => {
                if sender.blocking_send(packet).is_err() {
                    return;
                }
            }
            Ok(Received::Empty) => {
                if !device.wait() {
                    return;
                }
            }
            Err(error) => {
                warn!(%error, "the Wintun adapter stopped delivering packets");
                return;
            }
        }
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        self.device.stop();
        self.packets.close();
        // Drain so a reader blocked on a full queue sees the closed queue.
        while self.packets.try_recv().is_ok() {}
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl AsyncRead for TunDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().packets.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                // A packet larger than the buffer is cut, as a read from a
                // Unix TUN device would cut it.
                let length = packet.len().min(buf.remaining());
                buf.put_slice(&packet[..length]);
                Poll::Ready(Ok(()))
            }
            // The reader stopped: report end of file, which ends the loop.
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TunDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.device.send(buf).map(|()| buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl latchet_tun::IpPacketIo for TunDevice {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_refused_library_points_to_the_installer() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::InvalidData] {
            let error = open_failure(&io::Error::new(kind, "wintun.dll"));
            assert!(error.hint.contains("Run the installer again"));
            assert!(!error.hint.contains("copy"));
        }
    }

    #[test]
    fn the_hosts_file_is_under_the_windows_directory() {
        let path = default_hosts_path();
        assert!(path.starts_with(super::super::system_directory()));
        assert!(path.ends_with(r"drivers\etc\hosts"));
    }

    #[test]
    fn the_adapter_is_configured_for_the_running_system_only() {
        let config = TunConfig::new(Ipv4Addr::new(100, 64, 0, 7), 1280);
        let commands = configure_commands(12, &config);
        assert_eq!(commands.len(), 3);
        for args in &commands {
            assert_eq!(args.last().map(String::as_str), Some("store=active"));
            assert!(args.contains(&String::from("12")));
        }
        assert!(commands[0].contains(&String::from("mtu=1280")));
        assert!(commands[2].contains(&String::from("100.64.0.7")));
        assert!(commands[2].contains(&String::from("255.255.255.255")));
    }
}
