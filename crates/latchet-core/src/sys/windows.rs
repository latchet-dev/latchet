//! Windows implementation: protected access control lists, no POSIX modes.

use std::ffi::{c_void, OsStr};
use std::fs;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;

#[cfg(feature = "daemon")]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::Notify;
#[cfg(feature = "daemon")]
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
#[cfg(feature = "daemon")]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION,
    IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AddAccessAllowedAceEx, CreateWellKnownSid, EqualSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACL,
    ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{temporary_path, Ipv6AddressFlags};
#[cfg(feature = "daemon")]
use super::{validate_icmp_payload, IcmpEchoError, IcmpEchoOutcome, IcmpProbeOutcome, IcmpSupport};

const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / size_of::<u32>();
const ACL_WORDS: usize = (size_of::<ACL>()
    + 2 * (size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + SECURITY_MAX_SID_SIZE as usize))
    / size_of::<u32>();

#[repr(C)]
struct UserBuffer {
    user: TOKEN_USER,
    sid: [u32; SID_WORDS],
}

fn check_bool(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns empty IPv6 flag sets on Windows where procfs is absent; candidate
/// ranking still enforces scope sorting and per-family reservation.
pub(crate) fn ipv6_address_flags() -> Ipv6AddressFlags {
    Ipv6AddressFlags::default()
}

fn with_private_sids<T>(f: impl FnOnce(PSID, PSID) -> io::Result<T>) -> io::Result<T> {
    let mut token = null_mut();
    // SAFETY: GetCurrentProcess yields a valid pseudo-handle and token is a
    // writable out parameter. On success OpenProcessToken returns a new handle.
    let token = unsafe {
        check_bool(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        OwnedHandle::from_raw_handle(token)
    };
    let mut user = UserBuffer {
        user: TOKEN_USER::default(),
        sid: [0; SID_WORDS],
    };
    let mut system = [0u32; SID_WORDS];
    let mut user_length = 0;
    let mut system_length = SECURITY_MAX_SID_SIZE;
    // SAFETY: The live token has TOKEN_QUERY. Both aligned buffers are writable
    // for their supplied lengths and large enough for the Win32 token user and
    // max-size SID. On success the SID pointers remain valid inside this call.
    unsafe {
        check_bool(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            (&mut user as *mut UserBuffer).cast(),
            size_of::<UserBuffer>() as u32,
            &mut user_length,
        ))?;
        check_bool(CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            system.as_mut_ptr().cast(),
            &mut system_length,
        ))?;
    }
    f(user.user.User.Sid, system.as_mut_ptr().cast())
}

fn private_acl(inherit: u32) -> io::Result<[u32; ACL_WORDS]> {
    let mut storage = [0u32; ACL_WORDS];
    let acl = storage.as_mut_ptr().cast::<ACL>();
    with_private_sids(|user, system| {
        // SAFETY: The aligned ACL buffer fits the header and two maximal ACEs,
        // and at most two are added (user and SYSTEM, or SYSTEM and
        // Administrators). Every SID buffer is valid and aligned for this call;
        // AddAccessAllowedAceEx copies the SIDs into the ACL, which keeps no
        // pointers into them.
        unsafe {
            check_bool(InitializeAcl(
                acl,
                size_of_val(&storage) as u32,
                ACL_REVISION,
            ))?;
            check_bool(AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                inherit,
                FILE_ALL_ACCESS,
                user,
            ))?;
            if EqualSid(user, system) == 0 {
                check_bool(AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inherit,
                    FILE_ALL_ACCESS,
                    system,
                ))?;
            } else {
                // A daemon running as SYSTEM is the installed service; its
                // administrators manage it the way root's sudoers do on Unix.
                // Only an elevated token carries the group enabled, so a
                // filtered (non-elevated) shell is still refused.
                let mut admins = [0u32; SID_WORDS];
                let mut admins_length = SECURITY_MAX_SID_SIZE;
                check_bool(CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    null_mut(),
                    admins.as_mut_ptr().cast(),
                    &mut admins_length,
                ))?;
                check_bool(AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inherit,
                    FILE_ALL_ACCESS,
                    admins.as_mut_ptr().cast(),
                ))?;
            }
        }
        Ok(())
    })?;
    Ok(storage)
}

fn with_private_attributes<T>(
    inherit: u32,
    f: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let acl = private_acl(inherit)?;
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let descriptor = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
    // SAFETY: The descriptor is writable for a SECURITY_DESCRIPTOR. Its DACL
    // points into the live ACL buffer, which outlives the synchronous create.
    unsafe {
        check_bool(InitializeSecurityDescriptor(
            descriptor,
            SECURITY_DESCRIPTOR_REVISION,
        ))?;
        check_bool(SetSecurityDescriptorDacl(
            descriptor,
            1,
            acl.as_ptr().cast(),
            0,
        ))?;
        check_bool(SetSecurityDescriptorControl(
            descriptor,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        ))?;
    }
    f(&mut SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    })
}

fn wide_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<_> = name.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path contains a NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn set_private_acl(path: &Path, inherit: u32) -> io::Result<()> {
    let path = wide_name(path.as_os_str())?;
    let acl = private_acl(inherit)?;
    // SAFETY: The path is NUL-terminated by wide_name and the initialized ACL
    // lives across the call. The API copies its contents into the object's DACL.
    let result = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl.as_ptr().cast(),
            null_mut(),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

/// Creates a local-only daemon pipe with a protected DACL.
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub fn create_private_pipe(options: &ServerOptions, name: &str) -> io::Result<NamedPipeServer> {
    with_private_attributes(0, |attributes| {
        // SAFETY: Both the descriptor and its DACL are live through this
        // synchronous call. Tokio passes the attributes to CreateNamedPipeW.
        unsafe {
            options.create_with_security_attributes_raw(
                name,
                (attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
    })
}

/// Reuse port groups do not exist on this platform.
///
/// The caller falls back to one socket, which is the behaviour this platform
/// has always had: nothing here runs on it.
pub(crate) fn set_reuse_port(_socket: &socket2::Socket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reuse port groups are not supported on this platform",
    ))
}

/// Makes Windows fail an oversized send instead of fragmenting it.
///
/// The path socket carries QUIC, whose path MTU probes only mean something when
/// a packet larger than the link is refused rather than split on the way out.
/// An IPv6 socket also gets the IPv4 option for IPv4-mapped destinations; a
/// refusal of that one is ignored.
pub(crate) fn forbid_fragmentation(socket: &socket2::Socket, ipv6: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, IP_DONTFRAGMENT, SOCKET,
    };

    fn set(raw: SOCKET, level: i32, option: i32) -> io::Result<()> {
        let value: u32 = 1;
        // SAFETY: raw is a live socket owned by the caller for the call, both
        // options take a DWORD, and Winsock copies size_of::<u32>() bytes from
        // value without keeping the pointer.
        let result = unsafe {
            setsockopt(
                raw,
                level,
                option,
                (&value as *const u32).cast(),
                size_of::<u32>() as i32,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    let raw = socket.as_raw_socket() as SOCKET;
    let v4 = set(raw, IPPROTO_IP, IP_DONTFRAGMENT);
    if !ipv6 {
        return v4;
    }
    set(raw, IPPROTO_IPV6, IPV6_DONTFRAG)
}

/// Socket marks do not exist on this platform.
#[cfg(feature = "daemon")]
pub(crate) fn set_socket_mark<S: std::os::windows::io::AsSocket>(
    _socket: &S,
    _mark: u32,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "socket marks are only supported on Linux",
    ))
}

/// Checks whether Windows unprivileged ICMP (`IcmpCreateFile`) is available.
#[cfg(feature = "daemon")]
pub fn probe_unprivileged_icmp() -> IcmpSupport {
    // SAFETY: `IcmpCreateFile` takes no pointers and returns either a valid
    // ICMP handle or `INVALID_HANDLE_VALUE`; a valid handle is closed at once.
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        return IcmpSupport {
            supported: false,
            reason: Some(format!("IcmpCreateFile failed ({error})")),
            fix_hint: Some(String::from(
                "Check Windows Firewall and IP Helper service permissions for outbound ICMP echo.",
            )),
        };
    }
    // SAFETY: `handle` was returned by `IcmpCreateFile` and is closed once.
    unsafe {
        IcmpCloseHandle(handle);
    }
    IcmpSupport {
        supported: true,
        reason: None,
        fix_hint: None,
    }
}

/// Sends one ICMPv4 echo request using Windows' unprivileged `IcmpSendEcho2`.
#[cfg(feature = "daemon")]
pub fn send_icmp_echo(
    target: std::net::Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
    timeout: std::time::Duration,
) -> Result<IcmpEchoOutcome, IcmpEchoError> {
    match send_icmp_probe(target, id, seq, None, payload, timeout)? {
        IcmpProbeOutcome::Reply { rtt, payload } => Ok(IcmpEchoOutcome { rtt, payload }),
        IcmpProbeOutcome::TimeExceeded { .. } => Err(IcmpEchoError::Unreachable),
    }
}

/// Sends one ICMPv4 echo or TTL-limited traceroute probe using Windows' unprivileged
/// `IcmpSendEcho2` with optional `IP_OPTION_INFORMATION.Ttl`.
#[cfg(feature = "daemon")]
pub fn send_icmp_probe(
    target: std::net::Ipv4Addr,
    _id: u16,
    _seq: u16,
    ttl: Option<u8>,
    payload: &[u8],
    timeout: std::time::Duration,
) -> Result<IcmpProbeOutcome, IcmpEchoError> {
    if ttl == Some(0) {
        return Err(IcmpEchoError::Unreachable);
    }
    validate_icmp_payload(payload)?;
    // SAFETY: `IcmpCreateFile` takes no pointers; we close the handle on all paths.
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        return Err(IcmpEchoError::Unsupported);
    }
    struct IcmpHandle(HANDLE);
    impl Drop for IcmpHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from `IcmpCreateFile` and is closed once.
            unsafe {
                IcmpCloseHandle(self.0);
            }
        }
    }
    let handle = IcmpHandle(handle);

    let dest = u32::from_ne_bytes(target.octets());
    // Win32 requires at least sizeof(ICMP_ECHO_REPLY) + payload + 8 bytes + IO_STATUS_BLOCK.
    let reply_bytes = size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64;
    let reply_words = reply_bytes.div_ceil(size_of::<u64>());
    let mut reply_buf = vec![0u64; reply_words];
    let timeout_ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
    let req_ptr = if payload.is_empty() {
        null_mut()
    } else {
        payload.as_ptr().cast::<c_void>()
    };
    let options = ttl.map(|ttl_val| IP_OPTION_INFORMATION {
        Ttl: ttl_val,
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: null_mut(),
    });
    let options_ptr = options.as_ref().map_or(null_mut(), |opt| {
        opt as *const IP_OPTION_INFORMATION as *mut IP_OPTION_INFORMATION
    });
    let started = std::time::Instant::now();
    // SAFETY: `handle.0` is live for the synchronous call (`event` and
    // `apcroutine` are null); `req_ptr` points to `payload.len()` readable bytes
    // (or null when len is 0); `options_ptr` points to a live stack struct or
    // null; `reply_buf` is 8-byte aligned and writable for `reply_words * 8` bytes.
    let count = unsafe {
        IcmpSendEcho2(
            handle.0,
            null_mut(),
            None,
            null_mut(),
            dest,
            req_ptr,
            payload.len() as u16,
            options_ptr,
            reply_buf.as_mut_ptr().cast::<c_void>(),
            (reply_words * size_of::<u64>()) as u32,
            timeout_ms,
        )
    };
    if count == 0 {
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let code = unsafe { GetLastError() };
        if code == IP_REQ_TIMED_OUT {
            return Err(IcmpEchoError::Timeout);
        }
        return Err(IcmpEchoError::Unreachable);
    }
    // SAFETY: `count > 0` means Windows wrote at least one `ICMP_ECHO_REPLY`
    // at the start of the aligned `reply_buf`.
    let reply = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    let measured = std::time::Duration::from_millis(u64::from(reply.RoundTripTime));
    let rtt = measured.max(started.elapsed().min(timeout));
    if reply.Status == IP_TTL_EXPIRED_TRANSIT {
        let hop = std::net::Ipv4Addr::from(reply.Address.to_ne_bytes());
        return Ok(IcmpProbeOutcome::TimeExceeded { hop, rtt });
    }
    if reply.Status != IP_SUCCESS {
        if reply.Status == IP_REQ_TIMED_OUT {
            return Err(IcmpEchoError::Timeout);
        }
        return Err(IcmpEchoError::Unreachable);
    }
    let data_len = usize::from(reply.DataSize);
    if data_len > latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD {
        return Err(IcmpEchoError::Unreachable);
    }
    let buf_start = reply_buf.as_ptr() as usize;
    let buf_end = buf_start + reply_words * size_of::<u64>();
    let echoed = if data_len == 0 {
        Vec::new()
    } else {
        let data_addr = reply.Data as usize;
        if data_addr < buf_start || data_addr.saturating_add(data_len) > buf_end {
            return Err(IcmpEchoError::Unreachable);
        }
        // SAFETY: `reply.Data` lies strictly inside `reply_buf` for `data_len` bytes.
        unsafe { std::slice::from_raw_parts(reply.Data.cast::<u8>(), data_len) }.to_vec()
    };
    Ok(IcmpProbeOutcome::Reply {
        rtt,
        payload: echoed,
    })
}

/// Creates a protected directory and repairs the DACL of an existing one.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let name = wide_name(path.as_os_str())?;
    let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    match with_private_attributes(inherit, |attributes| {
        // SAFETY: The path is NUL-terminated and attributes plus their backing
        // descriptor and DACL are live for the full CreateDirectoryW call.
        check_bool(unsafe { CreateDirectoryW(name.as_ptr(), attributes) })
    }) {
        Ok(()) => Ok(()),
        Err(error)
            if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) && path.is_dir() =>
        {
            set_private_acl(&path, inherit)
        }
        Err(error) => Err(error),
    }
}

/// Locks down the DACL of an existing key before reading it.
///
/// The file may have been created outside this program (a restored backup or
/// provisioning tooling) with the inherited, readable DACL.
pub(crate) fn secure_existing_node_key(path: &Path) -> io::Result<()> {
    match set_private_acl(path, 0) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Creates a new key with a protected DACL from its first open.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = wide_name(path.as_os_str())?;
    let mut file = with_private_attributes(0, |attributes| {
        // SAFETY: The NUL-terminated path and the descriptor in attributes are
        // live through CreateFileW. A successful call transfers one new handle.
        unsafe {
            let handle = CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(fs::File::from(OwnedHandle::from_raw_handle(handle)))
        }
    })?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Replaces a file atomically: temporary file, flush, rename.
///
/// A directory handle cannot be opened for flushing on Windows, so the rename is
/// as durable as the file system makes it; the data itself is flushed first.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = temporary_path(path);
    // The temporary file gets the private access list from its first open, the
    // same as a new key, instead of whatever the folder passes on. A leftover
    // from a crash is removed first so it cannot keep its old access list.
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let result = (|| {
        write_new_private(&temporary, bytes)?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Windows has no POSIX permission bits; the access list decides instead.
pub fn file_mode(_path: &Path) -> io::Result<Option<u32>> {
    Ok(None)
}

/// Windows has no portable way to read the resident set size without a system
/// dependency, so callers report it as unknown rather than as zero.
#[cfg(feature = "daemon")]
pub fn process_rss_bytes() -> Option<u64> {
    None
}

/// Wakes the path layer when an interface or a unicast address changes.
///
/// Windows runs the registered callbacks on its own threads. Each call only
/// leaves a wake-up in the shared `Notify`: the notification row is never
/// read, because the path layer re-reads the addresses itself.
pub(crate) struct NetworkMonitor {
    notify: Arc<Notify>,
    /// The context pointer handed to Windows: one strong count of `notify`,
    /// released only after every registration is cancelled.
    context: usize,
    /// Registration handles, kept as integers so the monitor can move between
    /// threads with the task that owns it.
    handles: Vec<usize>,
}

/// Callback for interface changes (an adapter connecting or disconnecting).
unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

/// Callback for unicast address changes (an address added or removed).
unsafe extern "system" fn address_changed(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

fn wake(context: *const c_void) {
    // SAFETY: `context` is the pointer Arc::into_raw produced in open(). The
    // strong count it stands for is released in Drop only after
    // CancelMibChangeNotify2 returned for every registration, and Windows
    // runs no callback of a cancelled registration after that call returns.
    let notify = unsafe { &*context.cast::<Notify>() };
    notify.notify_one();
}

impl NetworkMonitor {
    /// Registers for interface and address changes of both families.
    pub(crate) fn open() -> io::Result<Self> {
        let notify = Arc::new(Notify::new());
        let context = Arc::into_raw(Arc::clone(&notify)) as usize;
        // From here on Drop cancels what was registered and releases the
        // context, including on the error returns below.
        let mut monitor = Self {
            notify,
            context,
            handles: Vec::with_capacity(2),
        };
        let mut handle: HANDLE = null_mut();
        // SAFETY: the callback matches the documented signature, the context
        // outlives the registration (see `wake`), and `handle` is a writable
        // slot that lives across the call.
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                context as *const c_void,
                false,
                &mut handle,
            )
        };
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        monitor.handles.push(handle as usize);
        let mut handle: HANDLE = null_mut();
        // SAFETY: as above, for the unicast address callback.
        let status = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                context as *const c_void,
                false,
                &mut handle,
            )
        };
        if status != NO_ERROR {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        monitor.handles.push(handle as usize);
        Ok(monitor)
    }

    /// Waits for the next change notification.
    pub(crate) async fn changed(&mut self) -> io::Result<()> {
        self.notify.notified().await;
        Ok(())
    }

    /// Nothing to discard: `Notify` keeps at most one pending wake-up, so a
    /// burst of callbacks already collapses into one check.
    pub(crate) fn discard_pending(&mut self) {}
}

impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            // SAFETY: each handle came from a successful registration above
            // and is cancelled exactly once; the call waits for a callback
            // that is already running to return.
            unsafe {
                CancelMibChangeNotify2(handle as HANDLE);
            }
        }
        // SAFETY: the pointer came from Arc::into_raw in open() and no
        // registration can use it any more, so the count is released once.
        unsafe {
            drop(Arc::from_raw(self.context as *const Notify));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{GetAce, GetSecurityDescriptorControl, ACE_HEADER};
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

    use crate::state::{load_or_create_identity, StateLocation};

    struct NamedDescriptor(*mut c_void);

    impl Drop for NamedDescriptor {
        fn drop(&mut self) {
            // SAFETY: GetNamedSecurityInfoW transferred this allocation to us.
            unsafe { LocalFree(self.0) };
        }
    }

    fn assert_private_acl(name: &OsStr, protected: bool) {
        let name = wide_name(name).expect("object name");
        let mut acl = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: The object name is NUL-terminated and both output slots are
        // writable. On success the returned descriptor owns the DACL buffer.
        let result = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(
            result,
            ERROR_SUCCESS,
            "read DACL: {}",
            io::Error::from_raw_os_error(result as i32)
        );
        let descriptor = NamedDescriptor(descriptor);
        assert!(!acl.is_null(), "a null DACL grants unrestricted access");
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: The descriptor is the live allocation from the query above.
        // The output slots hold the control and revision values Win32 writes.
        check_bool(unsafe {
            GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision)
        })
        .expect("get security descriptor flags");
        assert_eq!(control & SE_DACL_PROTECTED != 0, protected);
        with_private_sids(|user, system| {
            // SAFETY: The DACL is non-null and belongs to the live descriptor.
            // GetAce returns a pointer into the DACL and we check each type
            // before reading its mask and the SID embedded at SidStart.
            unsafe {
                let same_sid = EqualSid(user, system) != 0;
                let count = (*acl).AceCount;
                assert_eq!(count, if same_sid { 1 } else { 2 });
                let mut users = 0;
                let mut systems = 0;
                for index in 0..count {
                    let mut ace = null_mut();
                    check_bool(GetAce(acl, index.into(), &mut ace))?;
                    assert_eq!(
                        u32::from((*ace.cast::<ACE_HEADER>()).AceType),
                        ACCESS_ALLOWED_ACE_TYPE
                    );
                    let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                    assert_eq!((*ace).Mask, FILE_ALL_ACCESS);
                    let sid = (&raw mut (*ace).SidStart).cast();
                    users += u8::from(EqualSid(sid, user) != 0);
                    systems += u8::from(EqualSid(sid, system) != 0);
                }
                assert_eq!((users, systems), (1, 1));
            }
            Ok(())
        })
        .expect("check allowed SIDs");
    }

    fn state_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("latchet-acl-{}-{label}", std::process::id()))
    }

    #[test]
    fn fresh_state_directory_and_key_have_protected_acls() {
        let dir = state_dir("fresh");
        load_or_create_identity(&StateLocation::directory(dir.clone())).expect("create identity");
        let inherited = dir.join("inherits-acl");
        fs::write(&inherited, []).expect("create ordinary child file");
        assert_private_acl(dir.as_os_str(), true);
        assert_private_acl(dir.join("node.key").as_os_str(), true);
        assert_private_acl(inherited.as_os_str(), false);
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[test]
    fn starting_with_a_key_created_elsewhere_repairs_the_directory_and_key_acls() {
        let dir = state_dir("provisioned");
        fs::create_dir_all(&dir).expect("create directory with the inherited DACL");
        let key = dir.join("node.key");
        fs::write(&key, [17u8; 32]).expect("write key with the inherited DACL");
        let location = StateLocation::directory(dir.clone());
        let node_key = load_or_create_identity(&location)
            .expect("load existing identity")
            .node_key();
        assert_private_acl(dir.as_os_str(), true);
        assert_private_acl(key.as_os_str(), true);
        assert_eq!(
            node_key,
            load_or_create_identity(&location)
                .expect("restart")
                .node_key()
        );
        assert_private_acl(dir.as_os_str(), true);
        assert_private_acl(key.as_os_str(), true);
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[tokio::test]
    async fn daemon_pipe_has_a_protected_acl() {
        let name = format!(r"\\.\pipe\latchet-acl-test-{}", std::process::id());
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(true)
            .reject_remote_clients(true);
        let _pipe = create_private_pipe(&options, &name).expect("create daemon pipe");
        assert_private_acl(OsStr::new(&name), true);
    }
}
