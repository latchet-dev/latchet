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

/// Creates `path` for writing, readable by everyone whatever the umask, and
/// fails when anything is already there, a link included, so nothing is
/// written through a link that appeared in between. A hosts file has to be
/// world readable: every program resolves names through it.
pub fn create_world_readable(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    Ok(file)
}

/// The resolver file `--dns=resolv-conf` edits exists here.
pub const RESOLVER_FILE: bool = true;

/// What to do when an action of TUN mode was refused for lack of permission.
pub const PERMISSION_HINT: &str =
    "Run the command as root, or start the daemon without --tun to use the library API instead.";

/// How to get TUN mode back after the daemon fell back for lack of permission.
#[cfg(target_os = "macos")]
pub fn fallback_permission_hint() -> String {
    String::from("Start the daemon with sudo.")
}

/// True when running inside a Linux container image (Docker or Podman).
#[cfg(not(target_os = "macos"))]
pub fn in_container() -> bool {
    std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
}

/// macOS has no Linux container marker files.
#[cfg(target_os = "macos")]
pub fn in_container() -> bool {
    false
}

/// Bit 12 (`CAP_NET_ADMIN`) in `/proc/self/status` capability bitmasks.
#[cfg(not(target_os = "macos"))]
const CAP_NET_ADMIN_MASK: u64 = 1 << 12;

/// Parses effective root status and whether `CAP_NET_ADMIN` is present in the
/// bounding set from `/proc/self/status`.
#[cfg(not(target_os = "macos"))]
fn proc_cap_info(status: &str) -> (bool, bool) {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::split_whitespace)
    };
    let euid_is_root = field("Uid:")
        .and_then(|mut ids| ids.nth(1))
        .is_some_and(|id| id == "0");
    let cap_net_admin_in_bnd = field("CapBnd:")
        .and_then(|mut caps| caps.next())
        .and_then(|hex| {
            // Take the low 64 bits so future kernels with wider capability
            // masks never fail to parse CAP_NET_ADMIN (bit 12).
            let low = hex
                .len()
                .checked_sub(16)
                .and_then(|start| hex.get(start..))
                .unwrap_or(hex);
            u64::from_str_radix(low, 16).ok()
        })
        .is_some_and(|mask| (mask & CAP_NET_ADMIN_MASK) != 0);
    (euid_is_root, cap_net_admin_in_bnd)
}

/// Hint when opening the state directory fails with permission denied inside
/// a container: either uid 0 with dropped capabilities against the non-root
/// `/var/lib/latchet` directory, or the default non-root `latchet` user
/// (uid 10001) against an unwritable mount or custom `--state-dir`.
#[cfg(not(target_os = "macos"))]
pub fn state_dir_permission_hint(state_dir: &std::path::Path, error: &io::Error) -> Option<String> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    state_dir_permission_hint_for(state_dir, error.kind(), in_container(), &status)
}

#[cfg(not(target_os = "macos"))]
fn state_dir_permission_hint_for(
    state_dir: &std::path::Path,
    kind: io::ErrorKind,
    container: bool,
    proc_status: &str,
) -> Option<String> {
    if !container || kind != io::ErrorKind::PermissionDenied {
        return None;
    }
    let (euid_is_root, _) = proc_cap_info(proc_status);
    if euid_is_root {
        if state_dir == std::path::Path::new("/var/lib/latchet") {
            return Some(String::from(
                "With --user 0 --cap-drop ALL --cap-add NET_ADMIN, /var/lib/latchet is owned by the non-root latchet user. Set -e LATCHET_STATE_DIR=/var/lib/latchet-tun and mount the volume at /var/lib/latchet-tun instead.",
            ));
        }
        return None;
    }
    Some(String::from(
        "This container runs as user latchet (uid 10001). Mount a named volume at /var/lib/latchet (the default LATCHET_STATE_DIR), or chown the state directory to 10001:10001.",
    ))
}

/// Hint when opening the state directory failed with permission denied.
#[cfg(target_os = "macos")]
pub fn state_dir_permission_hint(
    _state_dir: &std::path::Path,
    _error: &io::Error,
) -> Option<String> {
    None
}

/// How to get TUN mode back after the daemon fell back for lack of permission.
///
/// The service the install script sets up has no capabilities until it is
/// installed with `--tun`, so for that service the way back is to run the
/// script again; inside a container, TUN needs uid 0 with `CAP_NET_ADMIN` and
/// `/dev/net/tun`; anywhere else the daemon needs the capability itself.
#[cfg(not(target_os = "macos"))]
pub fn fallback_permission_hint() -> String {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let drop_in = std::fs::read_to_string(INSTALLER_DROP_IN).unwrap_or_default();
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    permission_hint_for(
        std::env::var_os("INVOCATION_ID").is_some(),
        &cgroup,
        &drop_in,
        latchet_proto::naming::download_base(),
        in_container(),
        &status,
    )
}

/// The drop-in the install script writes for its system unit.
#[cfg(not(target_os = "macos"))]
const INSTALLER_DROP_IN: &str = "/etc/systemd/system/latchet.service.d/installer.conf";

/// The first words of the line the install script puts at the top of its
/// drop-in; `scripts/get.sh` writes the same line.
#[cfg(not(target_os = "macos"))]
const INSTALLER_MARK: &str = "# Written by the Latchet install script";

/// The hint for a daemon that has (`under_systemd`) or lacks an invocation id
/// from systemd, whose `/proc/self/cgroup` reads `cgroup`, whose unit has
/// the drop-in `drop_in`, and that may be running inside a container.
#[cfg(not(target_os = "macos"))]
fn permission_hint_for(
    under_systemd: bool,
    cgroup: &str,
    drop_in: &str,
    download_base: &str,
    container: bool,
    proc_status: &str,
) -> String {
    // Running the script again replaces the unit and the binary, so only a
    // unit it wrote is sent there; a hand-written or packaged one is not.
    // The script cannot give a user unit the capability. This takes precedence
    // over container detection so systemd-in-container installs keep getting
    // the installer hint.
    let installed_service = under_systemd
        && drop_in.lines().any(|line| line.starts_with(INSTALLER_MARK))
        && cgroup.lines().any(|line| {
            let path = line.rsplit(':').next().unwrap_or("");
            path.ends_with("/latchet.service")
                && !path.contains("/user.slice/")
                && !path.contains("/user@")
        });
    // A unit that already grants the capability gains nothing from another run
    // of the script: the machine or container around it refuses the device.
    let granted = drop_in
        .lines()
        .any(|line| line.starts_with("AmbientCapabilities=") && line.contains("CAP_NET_ADMIN"));
    if installed_service && granted {
        return format!(
            "The service already has the permission, so this machine or container does not allow TUN. Give it CAP_NET_ADMIN and /dev/net/tun (for Docker: --cap-add NET_ADMIN --device /dev/net/tun), then run: {} set tun on",
            crate::sys::state_dir::sudo_latchet()
        );
    }
    if installed_service {
        return format!(
            "Run the install script again with --tun: curl -fsSL {download_base} | sh -s -- --tun"
        );
    }
    if container {
        let (euid_is_root, has_net_admin_bnd) = proc_cap_info(proc_status);
        if !euid_is_root && has_net_admin_bnd {
            return String::from(
                "This container runs as a non-root user, so CAP_NET_ADMIN (--cap-add NET_ADMIN) does not take effect. Run with --user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun -e LATCHET_STATE_DIR=/var/lib/latchet-tun.",
            );
        }
        return String::from(
            "Grant CAP_NET_ADMIN and pass /dev/net/tun: run the container with --user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true --device /dev/net/tun -e LATCHET_STATE_DIR=/var/lib/latchet-tun.",
        );
    }
    String::from("Start the daemon as root or with the CAP_NET_ADMIN capability.")
}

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
    open_failure_for(error, in_container())
}

fn open_failure_for(error: &io::Error, container: bool) -> ErrorObject {
    let hint = if container {
        "Pass the host TUN device into the container (--device /dev/net/tun, or devices: [\"/dev/net/tun\"] in Compose), and check that /dev/net/tun exists on the host."
    } else {
        "Check that the system provides /dev/net/tun and that TUN support is enabled in the kernel."
    };
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The TUN device could not be created: {error}."),
    )
    .with_hint(hint)
}

/// Whether the device `name` still exists, when this system can tell.
///
/// A Linux TUN device removed under an open descriptor does not wake a reader
/// waiting on it, so the bridge asks the kernel's interface list instead. macOS
/// does not let another program remove a utun device. Without sysfs (a
/// minimal container or chroot) there is no list to ask, and a healthy device
/// must not count as gone.
pub fn device_present(name: &str) -> Option<bool> {
    if cfg!(target_os = "linux") {
        device_listed(std::path::Path::new("/sys/class/net"), name)
    } else {
        None
    }
}

/// Whether `name` is in the interface list `net`, when the list is there.
fn device_listed(net: &std::path::Path, name: &str) -> Option<bool> {
    net.is_dir().then(|| net.join(name).exists())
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

/// Whether the device gets its address only when the routes into it exist, see
/// [crate::tun::device_address].
pub const ADDRESS_AFTER_ROUTES: bool = cfg!(target_os = "linux");

impl TunDevice {
    /// Creates and configures the TUN device.
    ///
    /// Requires permission to create a network interface (CAP_NET_ADMIN on
    /// Linux, root on macOS). Errors from the kernel are returned unchanged so
    /// the caller can tell "no permission" from "no device support".
    pub fn open(config: &TunConfig) -> io::Result<Self> {
        let mtu = i32::try_from(config.mtu)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MTU does not fit in i32"))?;
        let mut builder = Tun::builder().name(&device_name(&config.name)).mtu(mtu);
        if !ADDRESS_AFTER_ROUTES {
            builder = builder.address(IpAddr::V4(config.address), 32);
        }
        let tun = builder.up().build_one()?;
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
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_installed_service_is_told_to_run_the_installer_with_tun() {
        let service = "0::/system.slice/latchet.service\n";
        let installed =
            "# Written by the Latchet install script; it replaces this file.\n[Service]\n";
        let script = "Run the install script again with --tun: curl -fsSL https://get.example | sh -s -- --tun";
        assert_eq!(
            super::permission_hint_for(true, service, installed, "https://get.example", false, ""),
            script
        );
        // A custom slice whose name merely starts with "user" is still the
        // system unit.
        assert_eq!(
            super::permission_hint_for(
                true,
                "0::/users.slice/latchet.service\n",
                installed,
                "https://get.example",
                false,
                "",
            ),
            script
        );
        // A unit that already has the capability is not sent back to the script.
        let granted = "# Written by the Latchet install script; it replaces this file.\n[Service]\nAmbientCapabilities=CAP_NET_ADMIN\n";
        let hint =
            super::permission_hint_for(true, service, granted, "https://get.example", false, "");
        assert!(!hint.contains("install script"), "{hint}");
        assert!(hint.ends_with("sudo latchet set tun on"), "{hint}");
        // Another service, a user unit, a unit the script did not write, or
        // no systemd at all: the capability.
        // The user manager's unit name is split so it does not read as a
        // mail address.
        let user_unit = concat!(
            "0::/user.slice/user-1000.slice/user",
            "@1000.service/app.slice/latchet.service\n"
        );
        for (systemd, cgroup, drop_in) in [
            (true, "0::/system.slice/other.service\n", installed),
            (true, user_unit, installed),
            (
                true,
                concat!("0::/user", "@1000.service/latchet.service\n"),
                installed,
            ),
            (false, service, installed),
            (true, "0::/\n", installed),
            (true, service, ""),
            (true, service, "[Service]\nExecStart=/usr/bin/latchet up\n"),
        ] {
            assert_eq!(
                super::permission_hint_for(
                    systemd,
                    cgroup,
                    drop_in,
                    "https://get.example",
                    false,
                    "",
                ),
                "Start the daemon as root or with the CAP_NET_ADMIN capability."
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_container_without_tun_privilege_gets_docker_flags_in_its_hint() {
        let non_root_with_bnd = "Uid:\t10001\t10001\t10001\t10001\nCapBnd:\t0000000000001000\n";
        let hint = super::permission_hint_for(
            false,
            "",
            "",
            "https://get.example",
            true,
            non_root_with_bnd,
        );
        assert!(hint.contains("non-root"), "{hint}");
        assert!(hint.contains("CAP_NET_ADMIN"), "{hint}");
        assert!(hint.contains("--user 0"), "{hint}");
        assert!(hint.contains("--cap-add NET_ADMIN"), "{hint}");
        assert!(
            hint.contains("LATCHET_STATE_DIR=/var/lib/latchet-tun"),
            "{hint}"
        );
        assert!(!hint.contains("without --tun"), "{hint}");
        for platform in ["Linux", "macOS", "Windows"] {
            assert!(!hint.contains(platform), "{hint}");
        }

        // Wider-than-64-bit CapBnd still detects bit 12.
        let wide_bnd = "Uid:\t10001\t10001\t10001\t10001\nCapBnd:\t000000010000000000001000\n";
        let hint = super::permission_hint_for(false, "", "", "https://get.example", true, wide_bnd);
        assert!(hint.contains("non-root"), "{hint}");

        let root_no_cap = "Uid:\t0\t0\t0\t0\nCapBnd:\t0000000000000000\n";
        let hint =
            super::permission_hint_for(false, "", "", "https://get.example", true, root_no_cap);
        assert!(!hint.contains("non-root"), "{hint}");
        assert!(hint.contains("CAP_NET_ADMIN"), "{hint}");
        assert!(hint.contains("--cap-add NET_ADMIN"), "{hint}");
        assert!(hint.contains("--device /dev/net/tun"), "{hint}");
        assert!(!hint.contains("without --tun"), "{hint}");
        for platform in ["Linux", "macOS", "Windows"] {
            assert!(!hint.contains(platform), "{hint}");
        }

        // An installer-managed systemd unit inside a container keeps the installer hint.
        let installed =
            "# Written by the Latchet install script; it replaces this file.\n[Service]\n";
        let hint = super::permission_hint_for(
            true,
            "0::/system.slice/latchet.service\n",
            installed,
            "https://get.example",
            true,
            root_no_cap,
        );
        assert_eq!(
            hint,
            "Run the install script again with --tun: curl -fsSL https://get.example | sh -s -- --tun"
        );
        assert!(!hint.contains("CAP_NET_ADMIN"), "{hint}");

        let open_err =
            super::open_failure_for(&std::io::Error::from(std::io::ErrorKind::NotFound), true);
        assert!(
            open_err.hint.contains("--device /dev/net/tun"),
            "{}",
            open_err.hint
        );

        let state_hint = super::state_dir_permission_hint_for(
            std::path::Path::new("/var/lib/latchet"),
            std::io::ErrorKind::PermissionDenied,
            true,
            "Uid:\t0\t0\t0\t0\nCapBnd:\t0000000000001000\n",
        )
        .expect("container root on /var/lib/latchet gets a hint");
        assert!(state_hint.contains("/var/lib/latchet-tun"), "{state_hint}");
        assert!(super::state_dir_permission_hint_for(
            std::path::Path::new("/var/lib/latchet"),
            std::io::ErrorKind::PermissionDenied,
            false,
            "Uid:\t0\t0\t0\t0\n",
        )
        .is_none());
        assert!(super::state_dir_permission_hint_for(
            std::path::Path::new("/var/lib/latchet-tun"),
            std::io::ErrorKind::PermissionDenied,
            true,
            "Uid:\t0\t0\t0\t0\n",
        )
        .is_none());

        let nonroot_hint = super::state_dir_permission_hint_for(
            std::path::Path::new("/state"),
            std::io::ErrorKind::PermissionDenied,
            true,
            "Uid:\t10001\t10001\t10001\t10001\n",
        )
        .expect("non-root container on unwritable state dir gets a hint");
        assert!(nonroot_hint.contains("10001"), "{nonroot_hint}");
        assert!(nonroot_hint.contains("/var/lib/latchet"), "{nonroot_hint}");
    }

    use std::net::Ipv4Addr;

    use crate::tun::ResolvBlock;

    /// Runs under the umask 077 a daemon started from a private shell has: the
    /// test starts itself again through `sh -c 'umask 077; exec ...'`.
    #[test]
    fn a_new_hosts_file_is_world_readable_and_a_dangling_link_is_not_followed() {
        use std::net::IpAddr;
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "LATCHET_TEST_UMASK_CHILD";
        const NAME: &str =
            "sys::tun::unix::tests::a_new_hosts_file_is_world_readable_and_a_dangling_link_is_not_followed";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("umask 077 && exec \"$0\" --exact \"$1\" --test-threads=1")
                .arg(std::env::current_exe().expect("test binary"))
                .arg(NAME)
                .env(CHILD, "1")
                .status()
                .expect("run the test under umask 077");
            assert!(status.success(), "the test failed under umask 077");
            return;
        }
        let dir = std::env::temp_dir().join(format!("latchet-hosts-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("directory");
        let entry = [(IpAddr::from([100, 127, 64, 9]), String::from("b.example"))];

        let hosts = dir.join("hosts");
        crate::tun::HostsBlock::new(hosts.clone())
            .write(&entry)
            .expect("a new hosts file");
        let mode = std::fs::metadata(&hosts)
            .expect("hosts")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);

        let outside = dir.join("outside");
        let link = dir.join("linked-hosts");
        std::os::unix::fs::symlink(&outside, &link).expect("link");
        assert!(crate::tun::HostsBlock::new(link.clone())
            .write(&entry)
            .is_err());
        assert!(!outside.exists(), "nothing is created through the link");

        std::fs::write(&outside, "127.0.0.1 localhost\n").expect("target");
        crate::tun::HostsBlock::new(link.clone())
            .write(&entry)
            .expect("an existing link target is written through");
        assert!(std::fs::symlink_metadata(&link)
            .expect("link")
            .file_type()
            .is_symlink());
        assert!(std::fs::read_to_string(&outside)
            .expect("target")
            .contains("b.example"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// The resolver file follows the same rules as the hosts file: a new one
    /// is world readable under umask 077, and a dangling link is not followed.
    #[test]
    fn a_new_resolver_file_is_world_readable_and_a_dangling_link_is_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "LATCHET_TEST_UMASK_CHILD";
        const NAME: &str =
            "sys::tun::unix::tests::a_new_resolver_file_is_world_readable_and_a_dangling_link_is_not_followed";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("umask 077 && exec \"$0\" --exact \"$1\" --test-threads=1")
                .arg(std::env::current_exe().expect("test binary"))
                .arg(NAME)
                .env(CHILD, "1")
                .status()
                .expect("run the test under umask 077");
            assert!(status.success(), "the test failed under umask 077");
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("latchet-resolv-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("directory");
        let domains = latchet_tun::dns::Domains {
            search: vec![String::from("latchet.internal")],
            route: Vec::new(),
            all_domains: false,
        };
        let answerer = Ipv4Addr::new(100, 127, 255, 53);

        let resolv = dir.join("resolv.conf");
        let block = ResolvBlock::new(&resolv).with_instance("aaaaaaaa");
        assert!(block
            .write(answerer, &domains)
            .expect("a new resolver file"));
        let mode = std::fs::metadata(&resolv)
            .expect("resolver file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);

        let outside = dir.join("outside");
        let link = dir.join("linked-resolv.conf");
        std::os::unix::fs::symlink(&outside, &link).expect("link");
        let linked = ResolvBlock::new(&link).with_instance("aaaaaaaa");
        assert!(!linked.write(answerer, &domains).expect("left alone"));
        assert!(linked.conflict().is_some());
        assert!(!outside.exists(), "nothing is created through the link");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_device_is_not_reported_gone_without_an_interface_list() {
        let dir = std::env::temp_dir().join(format!("latchet-sysfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(super::device_listed(&dir, "latchet0"), None);
        std::fs::create_dir_all(dir.join("latchet0")).expect("interface");
        assert_eq!(super::device_listed(&dir, "latchet0"), Some(true));
        assert_eq!(super::device_listed(&dir, "latchet1"), Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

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
                    route: Vec::new(),
                    all_domains: false,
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
