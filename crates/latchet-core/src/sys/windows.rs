//! Windows implementation: protected access control lists, no POSIX modes.

use std::ffi::{c_void, OsStr};
use std::fs;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
#[cfg(feature = "daemon")]
use std::os::windows::io::IntoRawHandle;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;

#[cfg(feature = "daemon")]
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(feature = "daemon")]
use windows_sys::Win32::Foundation::{GetLastError, GENERIC_READ};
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
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
#[cfg(feature = "daemon")]
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::CopySid;
use windows_sys::Win32::Security::{
    AddAccessAllowedAceEx, CreateWellKnownSid, EqualSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, IsWellKnownSid, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED,
    TOKEN_QUERY, TOKEN_USER,
};
#[cfg(feature = "daemon")]
use windows_sys::Win32::Security::{CheckTokenMembership, RevertToSelf};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
#[cfg(feature = "daemon")]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA};
#[cfg(feature = "daemon")]
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{temporary_path, Ipv6AddressFlags};
#[cfg(feature = "daemon")]
use super::{validate_icmp_payload, IcmpEchoError, IcmpEchoOutcome, IcmpProbeOutcome, IcmpSupport};

const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / size_of::<u32>();
const ACL_WORDS: usize = (size_of::<ACL>()
    + 3 * (size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + SECURITY_MAX_SID_SIZE as usize))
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

fn private_acl(inherit: u32, operator: Option<&OperatorSid>) -> io::Result<[u32; ACL_WORDS]> {
    with_private_sids(|user, system| build_private_acl(inherit, user, system, operator))
}

fn build_private_acl(
    inherit: u32,
    user: PSID,
    system: PSID,
    operator: Option<&OperatorSid>,
) -> io::Result<[u32; ACL_WORDS]> {
    let mut storage = [0u32; ACL_WORDS];
    let acl = storage.as_mut_ptr().cast::<ACL>();
    // SAFETY: The aligned ACL buffer fits the header and three maximal ACEs,
    // and at most three are added (user and SYSTEM, or SYSTEM, Administrators
    // and the operator). Every SID buffer is valid and aligned for this call;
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
            // The account that installed the service controls it from a
            // normal shell. Only a service honours the record: a daemon of
            // one user already belongs to that user alone.
            if let Some(operator) = operator {
                check_bool(AddAccessAllowedAceEx(
                    acl,
                    ACL_REVISION,
                    inherit,
                    OPERATOR_PIPE_ACCESS,
                    operator.sid.as_ptr().cast_mut().cast(),
                ))?;
            }
        }
    }
    Ok(storage)
}

/// What the operator account may do with the daemon pipe: connect, read and
/// write. It leaves out FILE_APPEND_DATA, which on a pipe is
/// FILE_CREATE_PIPE_INSTANCE: with it the account could serve an instance of
/// its own and receive the connections of administrators.
const OPERATOR_PIPE_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// The account that may control the installed service without administrator
/// rights, as the Windows installer recorded it.
///
/// Only the SID of one local, domain or Microsoft Entra account is accepted:
/// well-known groups such as Everyone, Users or INTERACTIVE, and any text
/// that is not exactly a SID, are refused.
pub struct OperatorSid {
    sid: [u32; SID_WORDS],
}

impl OperatorSid {
    /// Parses the recorded SID, or returns `None` when it is not an account SID.
    pub fn parse(text: &str) -> Option<Self> {
        if !is_account_sid(text) {
            return None;
        }
        let wide = wide_name(OsStr::new(text)).ok()?;
        let mut converted = null_mut();
        // SAFETY: The text is NUL-terminated and the out slot is writable. On
        // success the API returns a LocalAlloc'ed SID that is freed below.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut converted) } == 0 {
            return None;
        }
        let mut sid = [0u32; SID_WORDS];
        // SAFETY: The converted SID is valid, the destination is an aligned
        // buffer of the maximal SID size, and the allocation is freed once.
        let copied = unsafe {
            let copied = CopySid(size_of_val(&sid) as u32, sid.as_mut_ptr().cast(), converted);
            LocalFree(converted);
            copied
        };
        (copied != 0).then_some(Self { sid })
    }
}

/// True for the text form of one account SID and nothing else.
///
/// Local and domain accounts are S-1-5-21 followed by three sub-authorities
/// and a relative ID; Microsoft Entra accounts are S-1-12-1 followed by four
/// numbers. Relative IDs below 1000 other than the built-in Administrator
/// name groups and service accounts.
pub fn is_account_sid(text: &str) -> bool {
    let (rest, domain) = if let Some(rest) = text.strip_prefix("S-1-5-21-") {
        (rest, true)
    } else if let Some(rest) = text.strip_prefix("S-1-12-1-") {
        (rest, false)
    } else {
        return false;
    };
    let mut numbers = [0u32; 4];
    let mut count = 0;
    for part in rest.split('-') {
        let canonical = !part.is_empty()
            && part.len() <= 10
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'));
        let Some(number) = canonical.then(|| part.parse::<u32>().ok()).flatten() else {
            return false;
        };
        if count == numbers.len() {
            return false;
        }
        numbers[count] = number;
        count += 1;
    }
    count == numbers.len() && (!domain || numbers[3] == 500 || numbers[3] >= 1000)
}

fn with_private_attributes<T>(
    inherit: u32,
    operator: Option<&OperatorSid>,
    f: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let acl = private_acl(inherit, operator)?;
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
    let acl = private_acl(inherit, None)?;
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

/// Whether SYSTEM or the Administrators group owns `path`.
///
/// Any account can create folders in the shared application data folder, so a
/// system folder there is only trusted when an administrator made it.
pub fn owned_by_administrators(path: &Path) -> io::Result<bool> {
    let path = wide_name(path.as_os_str())?;
    let mut owner: PSID = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The path is NUL-terminated by wide_name and both out parameters
    // are writable. On success owner points into the returned descriptor, which
    // is read before LocalFree releases it.
    unsafe {
        let result = GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let trusted = IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        LocalFree(descriptor.cast());
        Ok(trusted)
    }
}

/// Creates a local-only daemon pipe with a protected DACL.
///
/// A daemon running as SYSTEM also grants `operator`, the account that
/// installed it, read and write access to the pipe.
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub fn create_private_pipe(
    options: &ServerOptions,
    name: &str,
    operator: Option<&OperatorSid>,
) -> io::Result<NamedPipeServer> {
    with_private_attributes(0, operator, |attributes| {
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

/// Whether the client of a pipe runs with administrator rights.
///
/// Call it after a request was read: the system only tells who the client is
/// once it has sent something.
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub fn pipe_client_is_administrator(pipe: &NamedPipeServer) -> io::Result<bool> {
    let mut administrators = [0u32; SID_WORDS];
    let mut length = SECURITY_MAX_SID_SIZE;
    // SAFETY: The buffer is aligned, writable and as large as `length` says.
    unsafe {
        check_bool(CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            administrators.as_mut_ptr().cast(),
            &mut length,
        ))?;
    }
    // SAFETY: The pipe handle is live. No await point and no early return lie
    // between taking the identity of the client on this thread and giving it
    // back, and the check only reads the SID.
    unsafe {
        check_bool(ImpersonateNamedPipeClient(pipe.as_raw_handle()))?;
        let mut member = 0;
        // Without a token it checks the one this thread has now. An account
        // that is an administrator but runs without those rights has the group
        // for refusals only, which does not count.
        let checked =
            CheckTokenMembership(null_mut(), administrators.as_mut_ptr().cast(), &mut member);
        let error = io::Error::last_os_error();
        if RevertToSelf() == 0 {
            // The thread would go on with the rights of the client.
            std::process::abort();
        }
        if checked == 0 {
            return Err(error);
        }
        Ok(member != 0)
    }
}

/// Opens a daemon pipe as a client.
///
/// The access asked for is read and write data only. GENERIC_WRITE would
/// also ask for FILE_CREATE_PIPE_INSTANCE, which the operator account is not
/// granted. The daemon may only identify the client, not act as it.
#[cfg(feature = "daemon")]
fn open_pipe_handle(name: &str) -> io::Result<OwnedHandle> {
    let wide = wide_name(OsStr::new(name))?;
    // SAFETY: The name is NUL-terminated, no security attributes or template
    // are passed, and a valid handle is owned by the OwnedHandle at once.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | FILE_WRITE_DATA,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        if !served_by_daemon(&handle)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "another account serves the pipe of this daemon",
            ));
        }
        Ok(handle)
    }
}

/// Whether SYSTEM, an administrator or this account created a pipe.
///
/// Any account can create a pipe of any name while no daemon has it, and would
/// be sent join keys. Nobody can make an account the owner that is not theirs.
#[cfg(feature = "daemon")]
fn served_by_daemon(pipe: &OwnedHandle) -> io::Result<bool> {
    let mut owner: PSID = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The handle is live and was opened with READ_CONTROL, which
    // GENERIC_READ has, and both out parameters are writable. On success owner
    // points into the returned descriptor, which is read before LocalFree
    // releases it.
    unsafe {
        let result = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let trusted = with_private_sids(|user, _| {
            Ok(IsWellKnownSid(owner, WinLocalSystemSid) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || EqualSid(owner, user) != 0)
        });
        LocalFree(descriptor.cast());
        trusted
    }
}

/// Connects to a daemon pipe; needs a Tokio runtime.
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub fn open_daemon_pipe(name: &str) -> io::Result<NamedPipeClient> {
    let handle = open_pipe_handle(name)?;
    // SAFETY: The handle is an open pipe client opened for overlapped I/O,
    // and ownership passes to the client, which closes it.
    unsafe { NamedPipeClient::from_raw_handle(handle.into_raw_handle()) }
}

/// Opens and closes a daemon pipe, to learn whether it exists and admits
/// this account, without a runtime.
#[cfg(feature = "daemon")]
#[doc(hidden)]
pub fn probe_daemon_pipe(name: &str) -> io::Result<()> {
    open_pipe_handle(name).map(drop)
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

/// Whether [bind_to_interface] works here.
#[cfg(feature = "daemon")]
pub(crate) const BINDS_TO_INTERFACE: bool = true;

/// Keeps what a socket sends with one address family on one interface, whatever
/// the routing table says; index zero undoes it. A socket of the other family
/// is left alone.
///
/// Windows uses `IP_UNICAST_IF` (interface index in network byte order) for
/// IPv4 and `IPV6_UNICAST_IF` (interface index in host byte order) for IPv6.
/// Dual-stack IPv6 sockets (`IPV6_V6ONLY == 0`) take part in both, so
/// IPv4-mapped sends follow the interface of IPv4. The socket family is read via
/// `SO_PROTOCOL_INFOW` rather than `getsockname`, because `getsockname` fails
/// on unbound `TcpSocket`s on Windows.
#[cfg(feature = "daemon")]
pub(crate) fn bind_to_interface<S: std::os::windows::io::AsSocket>(
    socket: &S,
    ipv6: bool,
    index: u32,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        getsockopt, setsockopt, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        IPV6_V6ONLY, IP_UNICAST_IF, SOCKET, SOL_SOCKET, SO_PROTOCOL_INFOW, WSAPROTOCOL_INFOW,
    };

    fn set_u32(raw: SOCKET, level: i32, option: i32, value: u32) -> io::Result<()> {
        // SAFETY: `raw` is a live socket owned by the caller for this call, and
        // `value` is a readable 4-byte DWORD that Winsock copies synchronously.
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

    let raw = socket.as_socket().as_raw_socket() as SOCKET;
    let mut info = std::mem::MaybeUninit::<WSAPROTOCOL_INFOW>::zeroed();
    let mut info_len = size_of::<WSAPROTOCOL_INFOW>() as i32;
    // SAFETY: `raw` is a live socket and `info` is a writable buffer of size
    // `info_len` for `SO_PROTOCOL_INFOW`.
    let result = unsafe {
        getsockopt(
            raw,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            info.as_mut_ptr().cast(),
            &mut info_len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getsockopt` succeeded and initialized `WSAPROTOCOL_INFOW`.
    let family = unsafe { info.assume_init() }.iAddressFamily;
    if family != i32::from(AF_INET) && family != i32::from(AF_INET6) {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let is_ipv6 = family == i32::from(AF_INET6);
    if ipv6 {
        return if is_ipv6 {
            set_u32(raw, IPPROTO_IPV6, IPV6_UNICAST_IF, index)
        } else {
            Ok(())
        };
    }
    if is_ipv6 {
        let mut v6only: u32 = 1;
        let mut opt_len = size_of::<u32>() as i32;
        // SAFETY: `raw` is a live IPv6 socket and `v6only` is a writable DWORD.
        let got = unsafe {
            getsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&mut v6only as *mut u32).cast(),
                &mut opt_len,
            )
        };
        if got != 0 || v6only != 0 {
            return Ok(());
        }
    }
    set_u32(raw, IPPROTO_IP, IP_UNICAST_IF, index.to_be())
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

/// Discovers the host OS's configured DNS nameservers on Windows via
/// `GetAdaptersAddresses`.
#[cfg(feature = "daemon")]
pub(crate) fn system_nameservers() -> Vec<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is writable for `size` bytes and `size` is updated with
    // the required length if the initial buffer is too small.
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut size,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW && size <= 1024 * 1024 {
        buf.resize(size as usize, 0);
        // SAFETY: `buf` was resized to `size` bytes as requested by Windows.
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
    }
    if rc != NO_ERROR {
        return Vec::new();
    }

    let mut servers = Vec::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !adapter.is_null() {
        // SAFETY: `adapter` walks the valid linked list populated inside `buf`.
        let current = unsafe { &*adapter };
        if current.OperStatus == IfOperStatusUp {
            let mut dns = current.FirstDnsServerAddress;
            while !dns.is_null() {
                // SAFETY: `dns` walks the valid DNS server linked list inside `buf`.
                let entry = unsafe { &*dns };
                let sa = entry.Address.lpSockaddr;
                if !sa.is_null() {
                    // SAFETY: `sa` points to a valid sockaddr of length `iSockaddrLength`.
                    let family = unsafe { (*sa).sa_family };
                    let ip = if family == AF_INET
                        && entry.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
                    {
                        // SAFETY: `sa` is a valid `SOCKADDR_IN` of sufficient length.
                        let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                        // SAFETY: `S_addr` is valid for an IPv4 sockaddr.
                        let raw = unsafe { sin.sin_addr.S_un.S_addr };
                        Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
                    } else if family == AF_INET6
                        && entry.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN6>()
                    {
                        // SAFETY: `sa` is a valid `SOCKADDR_IN6` of sufficient length.
                        let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                        // SAFETY: `Byte` is valid for an IPv6 sockaddr.
                        let bytes = unsafe { sin6.sin6_addr.u.Byte };
                        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
                    } else {
                        None
                    };
                    if let Some(ip) = ip {
                        if !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
                dns = entry.Next;
            }
        }
        adapter = current.Next;
    }
    servers
}

/// Creates a protected directory and repairs the DACL of an existing one.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let name = wide_name(path.as_os_str())?;
    let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    match with_private_attributes(inherit, None, |attributes| {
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
    let mut file = with_private_attributes(0, None, |attributes| {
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
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_private(path, bytes)?;
    sync_parent(path)
}

/// Does nothing: a directory handle cannot be opened for flushing on Windows,
/// so a rename is as durable as the file system makes it.
pub fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// The first half of [`write_atomic_private`]: an error means that `path` still
/// has its old contents. The data itself is flushed before the rename.
pub fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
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
        let _pipe = create_private_pipe(&options, &name, None).expect("create daemon pipe");
        assert_private_acl(OsStr::new(&name), true);
    }

    const ACCOUNT: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    #[test]
    fn only_the_text_of_one_account_sid_is_accepted() {
        for good in [
            ACCOUNT,
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-0-0-0-4294967295",
            "S-1-12-1-3456789012-1234567890-2345678901-3456789012",
        ] {
            assert!(is_account_sid(good), "{good}");
            assert!(OperatorSid::parse(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "garbage",
            "S-1-1-0",
            "S-1-5-4",
            "S-1-5-11",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-32-545",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3-501",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1001-5",
            "S-1-12-1-1-2-3",
            "S-1-5-21-1004336348-1177238915-682003330-1001;(A;;GA;;;WD)",
            "S-1-5-21-1-2-3-1001)(A;;GA;;;WD",
            "D:(A;;GA;;;WD)",
            "WD",
            "s-1-5-21-1-2-3-1001",
            " S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001\n",
            "S-1-5-21-1-2-3-1001\0",
            "S-1-5-21-01-2-3-1001",
            "S-1-5-21-+1-2-3-1001",
            "S-1-5-21-4294967296-2-3-1001",
            "S-1-5-21-1--3-1001",
            "S-1-5-21-0x1-2-3-1001",
        ] {
            assert!(!is_account_sid(bad), "{bad:?}");
            assert!(OperatorSid::parse(bad).is_none(), "{bad:?}");
        }
    }

    fn dacl_sddl(acl: &[u32; ACL_WORDS]) -> String {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let descriptor = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>();
        let mut text = null_mut();
        let mut length = 0;
        // SAFETY: The descriptor is writable and points into the ACL buffer,
        // which lives across the calls. The returned string is LocalAlloc'ed,
        // NUL-terminated, `length` characters long and freed once.
        unsafe {
            check_bool(InitializeSecurityDescriptor(
                descriptor,
                SECURITY_DESCRIPTOR_REVISION,
            ))
            .expect("initialize descriptor");
            check_bool(SetSecurityDescriptorDacl(
                descriptor,
                1,
                acl.as_ptr().cast(),
                0,
            ))
            .expect("set DACL");
            check_bool(SetSecurityDescriptorControl(
                descriptor,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            ))
            .expect("protect DACL");
            check_bool(ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut length,
            ))
            .expect("descriptor to text");
            let wide = std::slice::from_raw_parts(text, length as usize);
            let sddl = String::from_utf16_lossy(wide)
                .trim_end_matches('\0')
                .to_owned();
            LocalFree(text.cast());
            sddl
        }
    }

    fn well_known(kind: i32) -> [u32; SID_WORDS] {
        let mut sid = [0u32; SID_WORDS];
        let mut length = SECURITY_MAX_SID_SIZE;
        // SAFETY: The aligned buffer holds a maximal SID.
        check_bool(unsafe {
            CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut length)
        })
        .expect("well-known SID");
        sid
    }

    #[test]
    fn the_service_pipe_admits_system_administrators_and_the_operator_only() {
        let mut system = well_known(WinLocalSystemSid);
        let operator = OperatorSid::parse(ACCOUNT).expect("operator SID");
        let acl = build_private_acl(
            0,
            system.as_mut_ptr().cast(),
            system.as_mut_ptr().cast(),
            Some(&operator),
        )
        .expect("service ACL");
        let sddl = dacl_sddl(&acl);
        // The text form of the operator's mask depends on the Windows version,
        // so the mask itself is checked on the ACE.
        assert!(
            sddl.starts_with("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;")
                && sddl.ends_with(&format!(";;;{ACCOUNT})"))
                && sddl.matches("(A;;").count() == 3,
            "{sddl}"
        );
        // SAFETY: The ACL buffer was initialized above and holds three ACEs;
        // each is checked to be an allowed ACE before its mask is read.
        unsafe {
            let header = acl.as_ptr().cast::<ACL>().cast_mut();
            assert_eq!((*header).AceCount, 3);
            let mut ace = null_mut();
            check_bool(GetAce(header, 2, &mut ace)).expect("operator ACE");
            assert_eq!(
                u32::from((*ace.cast::<ACE_HEADER>()).AceType),
                ACCESS_ALLOWED_ACE_TYPE
            );
            assert_eq!((*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask, 0x0012_008B);
        }
        // FILE_APPEND_DATA on a pipe is FILE_CREATE_PIPE_INSTANCE.
        assert_eq!(OPERATOR_PIPE_ACCESS & 0x4, 0);
        for broad in [";WD)", ";BU)", ";AU)", ";IU)", ";S-1-1-0)", ";S-1-5-11)"] {
            assert!(!sddl.contains(broad), "{sddl}");
        }
        let without = build_private_acl(
            0,
            system.as_mut_ptr().cast(),
            system.as_mut_ptr().cast(),
            None,
        )
        .expect("service ACL without operator");
        assert_eq!(
            dacl_sddl(&without).to_ascii_uppercase(),
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
        );
    }

    #[test]
    fn a_daemon_of_one_user_ignores_the_operator() {
        let mut system = well_known(WinLocalSystemSid);
        let mut user = well_known(windows_sys::Win32::Security::WinBuiltinUsersSid);
        let operator = OperatorSid::parse(ACCOUNT).expect("operator SID");
        let acl = build_private_acl(
            0,
            user.as_mut_ptr().cast(),
            system.as_mut_ptr().cast(),
            Some(&operator),
        )
        .expect("user ACL");
        assert_eq!(
            dacl_sddl(&acl).to_ascii_uppercase(),
            "D:P(A;;FA;;;BU)(A;;FA;;;SY)"
        );
    }

    /// A pipe whose only entry grants this account what the operator gets.
    fn operator_only_pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        };
        let sddl = with_private_sids(|user, _| {
            let mut text = null_mut();
            // SAFETY: The SID is valid for this call; the returned string is
            // LocalAlloc'ed, NUL-terminated and freed once.
            unsafe {
                check_bool(ConvertSidToStringSidW(user, &mut text))?;
                let mut length = 0;
                while *text.add(length) != 0 {
                    length += 1;
                }
                let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
                LocalFree(text.cast());
                Ok(format!("D:P(A;;{OPERATOR_PIPE_ACCESS:#x};;;{sid})"))
            }
        })?;
        let wide = wide_name(OsStr::new(&sddl))?;
        let mut descriptor = null_mut();
        // SAFETY: The SDDL text is NUL-terminated; the descriptor returned is
        // LocalAlloc'ed and freed after the synchronous create.
        unsafe {
            check_bool(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ))?;
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let mut options = ServerOptions::new();
            options
                .first_pipe_instance(first)
                .reject_remote_clients(true);
            let result = options.create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            );
            LocalFree(descriptor);
            result
        }
    }

    #[tokio::test]
    async fn the_operator_grant_lets_the_client_in_but_not_serve_the_pipe() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ClientOptions;
        let name = format!(r"\\.\pipe\latchet-operator-test-{}", std::process::id());
        let server = operator_only_pipe(&name, true).expect("create pipe");
        // GENERIC_WRITE asks for FILE_CREATE_PIPE_INSTANCE too, which the grant leaves out.
        let refused = ClientOptions::new().open(&name).expect_err("GENERIC_WRITE");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        probe_daemon_pipe(&name).expect("probe with the operator grant");
        let next = operator_only_pipe(&name, false);
        assert_eq!(
            next.expect_err("a second instance").kind(),
            io::ErrorKind::PermissionDenied
        );
        let server = {
            drop(server);
            operator_only_pipe(&name, true).expect("create pipe again")
        };
        let mut client = open_daemon_pipe(&name).expect("open with the operator grant");
        server.connect().await.expect("connect");
        let mut server = server;
        client.write_all(b"ping").await.expect("client write");
        let mut buffer = [0u8; 4];
        server.read_exact(&mut buffer).await.expect("server read");
        server.write_all(b"pong").await.expect("server write");
        client.read_exact(&mut buffer).await.expect("client read");
        assert_eq!(&buffer, b"pong");
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_socket_of_either_family_is_bound_to_an_interface_and_unbound() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            getsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
        };

        fn read_u32(raw: SOCKET, level: i32, option: i32) -> u32 {
            let mut value: u32 = 0;
            let mut len = size_of::<u32>() as i32;
            let result = unsafe {
                getsockopt(
                    raw,
                    level,
                    option,
                    (&mut value as *mut u32).cast(),
                    &mut len,
                )
            };
            assert_eq!(
                result,
                0,
                "getsockopt failed: {}",
                io::Error::last_os_error()
            );
            value
        }

        let index = if_addrs::get_if_addrs()
            .expect("interfaces")
            .into_iter()
            .find(|interface| interface.is_loopback())
            .and_then(|interface| interface.index)
            .expect("loopback index");

        let v4 = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind v4");
        let raw_v4 = v4.as_raw_socket() as SOCKET;
        bind_to_interface(&v4, false, index).expect("bind v4 to interface");
        assert_eq!(read_u32(raw_v4, IPPROTO_IP, IP_UNICAST_IF), index);
        bind_to_interface(&v4, false, 0).expect("unbind v4");
        assert_eq!(read_u32(raw_v4, IPPROTO_IP, IP_UNICAST_IF), 0);

        let v6 = std::net::UdpSocket::bind("[::]:0").expect("bind v6");
        let raw_v6 = v6.as_raw_socket() as SOCKET;
        bind_to_interface(&v6, true, index).expect("bind v6 to interface");
        assert_eq!(read_u32(raw_v6, IPPROTO_IPV6, IPV6_UNICAST_IF), index);
        bind_to_interface(&v6, true, 0).expect("unbind v6");
        assert_eq!(read_u32(raw_v6, IPPROTO_IPV6, IPV6_UNICAST_IF), 0);
        // What the caller goes by; a card whose IPv6 is off answers the same.
        let refused = bind_to_interface(&v6, true, u32::from(u16::MAX)).expect_err("no such card");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);

        // A dual-stack UDP socket follows the interface of each family.
        let dual = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .expect("dual socket");
        dual.set_only_v6(false).expect("dual stack");
        let raw_dual = dual.as_raw_socket() as SOCKET;
        bind_to_interface(&dual, true, index).expect("bind dual for IPv6");
        assert_eq!(read_u32(raw_dual, IPPROTO_IPV6, IPV6_UNICAST_IF), index);
        assert_eq!(read_u32(raw_dual, IPPROTO_IP, IP_UNICAST_IF), 0);
        bind_to_interface(&dual, false, index).expect("bind dual for IPv4");
        assert_eq!(read_u32(raw_dual, IPPROTO_IPV6, IPV6_UNICAST_IF), index);
        assert_eq!(read_u32(raw_dual, IPPROTO_IP, IP_UNICAST_IF), index);
        bind_to_interface(&dual, true, 0).expect("unbind dual for IPv6");
        assert_eq!(read_u32(raw_dual, IPPROTO_IPV6, IPV6_UNICAST_IF), 0);
        assert_eq!(read_u32(raw_dual, IPPROTO_IP, IP_UNICAST_IF), index);
        bind_to_interface(&dual, false, 0).expect("unbind dual for IPv4");
        assert_eq!(read_u32(raw_dual, IPPROTO_IP, IP_UNICAST_IF), 0);

        // Unbound TCP sockets (as created by egress::connect_one) must bind cleanly.
        let tcp_v4 = tokio::net::TcpSocket::new_v4().expect("tcp v4");
        bind_to_interface(&tcp_v4, false, index).expect("bind unbound tcp v4");
        assert_eq!(
            read_u32(tcp_v4.as_raw_socket() as SOCKET, IPPROTO_IP, IP_UNICAST_IF),
            index
        );
        let tcp_v6 = tokio::net::TcpSocket::new_v6().expect("tcp v6");
        bind_to_interface(&tcp_v6, true, index).expect("bind unbound tcp v6");
        assert_eq!(
            read_u32(
                tcp_v6.as_raw_socket() as SOCKET,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF
            ),
            index
        );
    }
}
