//! The calls into wintun.dll, the layer-3 adapter driver of the WireGuard
//! project.
//!
//! wintun.dll is loaded at run time from the directory of the executable only,
//! never from the current directory or `PATH`, and only when its SHA-256 is
//! that of the pinned Wintun build (`super::pin`), so a TUN daemon running as
//! Administrator cannot be made to load a planted copy. The library exports a small C API (`wintun.h`); this module
//! wraps the eleven functions TUN mode needs and nothing else.

use std::ffi::c_void;
use std::io;

use windows_sys::core::{BOOL, GUID};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToIndex,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    AddSIDToBoundaryDescriptor, CreateBoundaryDescriptorW, CreateEventW, CreateMutexW,
    CreatePrivateNamespaceW, DeleteBoundaryDescriptor, OpenPrivateNamespaceW, SetEvent,
    WaitForMultipleObjects, INFINITE,
};

type RawFunction = unsafe extern "system" fn() -> isize;
type Adapter = *mut c_void;
type Session = *mut c_void;

type CreateAdapterFn = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Adapter;
type CloseAdapterFn = unsafe extern "system" fn(Adapter);
type GetAdapterLuidFn = unsafe extern "system" fn(Adapter, *mut NET_LUID_LH);
type StartSessionFn = unsafe extern "system" fn(Adapter, u32) -> Session;
type EndSessionFn = unsafe extern "system" fn(Session);
type GetReadWaitEventFn = unsafe extern "system" fn(Session) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(Session, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(Session, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(Session, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(Session, *const u8);
type GetRunningDriverVersionFn = unsafe extern "system" fn() -> u32;

/// The machine-wide lock of TUN mode, held while this process has the adapter.
///
/// The adapter has one fixed GUID and the resolver rules one fixed comment, so
/// a second TUN daemon could only fail to create its adapter, after it had
/// removed the rules of the first. The lock makes a second instance stop
/// before it touches anything. It goes with the adapter: a daemon whose TUN
/// mode failed, or that fell back to the local proxy, does not keep another
/// daemon from running TUN mode.
///
/// The mutex lives in a private namespace whose boundary is the
/// Administrators group and whose security descriptor admits only
/// Administrators and SYSTEM. A name in the global namespace would let any
/// local user create the mutex first, with a descriptor that denies the
/// daemon, and keep TUN mode off for good.
pub struct InstanceLock {
    handle: HANDLE,
}

// SAFETY: the handle is only closed, once, in `drop`; a mutex handle may be
// closed from any thread, and a mutex never acquired has no owning thread.
unsafe impl Send for InstanceLock {}
// SAFETY: nothing reads or changes the handle through a shared reference.
unsafe impl Sync for InstanceLock {}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // SAFETY: the handle came from `CreateMutexW` in `lock_instance` and
        // is closed only here.
        unsafe { CloseHandle(self.handle) };
    }
}

/// Takes the machine-wide lock of TUN mode; it is released when the returned
/// lock is dropped.
pub fn lock_instance() -> io::Result<InstanceLock> {
    open_private_namespace()?;
    let name = wide("latchet-tun-ns\\lock");
    let descriptor = security_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: `name` is NUL-terminated and `attributes` points at a live
    // descriptor; both outlive the call.
    let handle = unsafe { CreateMutexW(&attributes, BOOL::from(false), name.as_ptr()) };
    // SAFETY: reads the calling thread's last error, right after the call.
    let error = unsafe { GetLastError() };
    // SAFETY: the block came from `security_descriptor`, is freed once and the
    // mutex keeps no pointer into it.
    unsafe { LocalFree(descriptor) };
    // Only Administrators and SYSTEM reach this namespace, so a mutex that
    // exists and cannot be opened belongs to the other of the two, which is
    // still a running instance.
    if handle.is_null() && error == ERROR_ACCESS_DENIED {
        return Err(already_running());
    }
    if handle.is_null() {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if error == ERROR_ALREADY_EXISTS {
        // SAFETY: closes the handle opened just above and not used again.
        unsafe { CloseHandle(handle) };
        return Err(already_running());
    }
    Ok(InstanceLock { handle })
}

fn already_running() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "another latchet TUN instance is already running on this machine",
    )
}

/// Administrators and SYSTEM only: the descriptor of the namespace and of the
/// mutex in it. The caller frees the block with `LocalFree`.
fn security_descriptor() -> io::Result<PSECURITY_DESCRIPTOR> {
    let text = wide("D:(A;;GA;;;BA)(A;;GA;;;SY)");
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the string is NUL-terminated; on success `descriptor` is a
    // LocalAlloc block owned by the caller. The size output is not wanted.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(descriptor)
}

/// Creates the private namespace `latchet-tun-ns`, or opens it when another
/// process created it, and keeps it open for the rest of the process. The
/// lock is taken again after every adapter, so the namespace is opened once.
fn open_private_namespace() -> io::Result<()> {
    static OPEN: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    let mut open = OPEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if *open {
        return Ok(());
    }
    open_private_namespace_now()?;
    *open = true;
    Ok(())
}

fn open_private_namespace_now() -> io::Result<()> {
    let boundary_name = wide("latchet-tun-boundary");
    let prefix = wide("latchet-tun-ns");
    let admins = wide("S-1-5-32-544");

    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: the string is NUL-terminated; on success `sid` is a LocalAlloc
    // block that is freed below.
    if unsafe { ConvertStringSidToSidW(admins.as_ptr(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = match security_descriptor() {
        Ok(descriptor) => descriptor,
        Err(error) => {
            // SAFETY: `sid` came from the conversion above and is freed once.
            unsafe { LocalFree(sid) };
            return Err(error);
        }
    };
    let result = namespace_from(&boundary_name, &prefix, sid, descriptor);
    // SAFETY: both blocks came from the conversion calls above, are freed once
    // and are not used afterwards; the namespace keeps no pointer into them.
    unsafe {
        LocalFree(sid);
        LocalFree(descriptor);
    }
    result
}

fn namespace_from(
    boundary_name: &[u16],
    prefix: &[u16],
    sid: PSID,
    descriptor: PSECURITY_DESCRIPTOR,
) -> io::Result<()> {
    // SAFETY: the name is NUL-terminated; a null reserved argument is the
    // documented value.
    let mut boundary = unsafe { CreateBoundaryDescriptorW(boundary_name.as_ptr(), 0) };
    if boundary.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `boundary` is the live descriptor from above and `sid` a valid
    // SID that outlives the call; the SID is copied into the descriptor.
    let added = unsafe { AddSIDToBoundaryDescriptor(&mut boundary, sid) };
    let result = if added == 0 {
        Err(io::Error::last_os_error())
    } else {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // The creator can exit between the two calls, so a failed open is
        // retried as a create.
        let mut outcome = Err(io::Error::from(io::ErrorKind::NotFound));
        for _ in 0..3 {
            // SAFETY: `attributes` and the boundary descriptor outlive the call
            // and `prefix` is NUL-terminated. The namespace handle is
            // deliberately never closed: the namespace has to stay open as long
            // as the lock is held.
            let created =
                unsafe { CreatePrivateNamespaceW(&attributes, boundary, prefix.as_ptr()) };
            if !created.is_null() {
                outcome = Ok(());
                break;
            }
            // SAFETY: reads the calling thread's last error, right after the call.
            let error = unsafe { GetLastError() };
            if error != ERROR_ALREADY_EXISTS {
                outcome = Err(io::Error::from_raw_os_error(error as i32));
                break;
            }
            // SAFETY: same live descriptor and NUL-terminated prefix as above.
            let opened = unsafe { OpenPrivateNamespaceW(boundary, prefix.as_ptr()) };
            if !opened.is_null() {
                outcome = Ok(());
                break;
            }
            let failure = io::Error::last_os_error();
            let gone = failure.kind() == io::ErrorKind::NotFound;
            outcome = Err(failure);
            if !gone {
                break;
            }
        }
        outcome
    };
    // SAFETY: closes the descriptor created above, once; the namespace does not
    // refer to it after creation.
    unsafe { DeleteBoundaryDescriptor(boundary) };
    result
}

/// The file name of the library, looked up next to the executable.
pub const LIBRARY: &str = "wintun.dll";

/// The largest packet the ring carries.
const MAX_PACKET: usize = 0xFFFF;

/// The loaded library and the functions TUN mode calls.
struct Library {
    module: HMODULE,
    create_adapter: CreateAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
    get_running_driver_version: GetRunningDriverVersionFn,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

impl Library {
    fn load() -> io::Result<Self> {
        let path = std::env::current_exe()?
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "latchet.exe has no folder"))?
            .join(LIBRARY);
        // The file is read, checked and then loaded by the same full path. The
        // installer puts it in a folder only Administrators can write for a
        // system install; for a per-user install the folder belongs to the user
        // whose rights the daemon has anyway.
        let expected = super::pin::expected().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN mode has no pinned wintun.dll for this architecture",
            )
        })?;
        let bytes = std::fs::read(&path).map_err(|error| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{LIBRARY} could not be read from the folder of latchet.exe ({error})"),
            )
        })?;
        super::pin::verify(&bytes, expected)?;
        let name = wide(&path.display().to_string());
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
        // call; the flags restrict the library's own imports to its folder and
        // System32.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{LIBRARY} could not be loaded from the folder of latchet.exe ({error})"),
            ));
        }
        macro_rules! function {
            ($name:literal, $type:ty) => {{
                // SAFETY: `module` is the library loaded above and the name is a
                // NUL-terminated ASCII string.
                let address = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                match address {
                    // SAFETY: the exported function has exactly this signature
                    // in wintun.h, with the stdcall ("system") convention.
                    Some(address) => unsafe { std::mem::transmute::<RawFunction, $type>(address) },
                    None => {
                        // SAFETY: the module came from LoadLibraryExW and no
                        // function of it is in use yet.
                        unsafe { FreeLibrary(module) };
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "{LIBRARY} has no function {}; install Wintun 0.14 or newer",
                                $name
                            ),
                        ));
                    }
                }
            }};
        }
        Ok(Self {
            module,
            create_adapter: function!("WintunCreateAdapter", CreateAdapterFn),
            close_adapter: function!("WintunCloseAdapter", CloseAdapterFn),
            get_adapter_luid: function!("WintunGetAdapterLUID", GetAdapterLuidFn),
            start_session: function!("WintunStartSession", StartSessionFn),
            end_session: function!("WintunEndSession", EndSessionFn),
            get_read_wait_event: function!("WintunGetReadWaitEvent", GetReadWaitEventFn),
            receive_packet: function!("WintunReceivePacket", ReceivePacketFn),
            release_receive_packet: function!("WintunReleaseReceivePacket", ReleaseReceivePacketFn),
            allocate_send_packet: function!("WintunAllocateSendPacket", AllocateSendPacketFn),
            send_packet: function!("WintunSendPacket", SendPacketFn),
            get_running_driver_version: function!(
                "WintunGetRunningDriverVersion",
                GetRunningDriverVersionFn
            ),
        })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: every adapter and session of this library was closed before
        // the library is dropped (the device owns them in that order).
        unsafe { FreeLibrary(self.module) };
    }
}

/// An adapter with a running session: the open device.
///
/// Dropping it ends the session and closes the adapter, which removes an
/// adapter this process created. Wintun also removes it when the process
/// exits without closing it.
pub struct Device {
    library: Library,
    adapter: Adapter,
    session: Session,
    read_event: HANDLE,
    /// Set to stop a reader that waits for packets.
    quit: HANDLE,
    index: u32,
    alias: String,
}

// SAFETY: the session functions of Wintun are safe to call from several
// threads (one reader and any number of senders), and the handles are plain
// kernel object handles.
unsafe impl Send for Device {}
// SAFETY: as above; no method takes `&mut self` through a shared reference.
unsafe impl Sync for Device {}

/// What one receive call found.
pub enum Received {
    /// One packet.
    Packet(Vec<u8>),
    /// The ring is empty; wait and try again.
    Empty,
}

impl Device {
    /// Creates the adapter and starts a session with a ring of `capacity`
    /// bytes (a power of two from 128 KiB to 64 MiB).
    pub fn create(name: &str, tunnel_type: &str, guid: &GUID, capacity: u32) -> io::Result<Self> {
        let library = Library::load()?;
        let wide_name = wide(name);
        let wide_type = wide(tunnel_type);
        // SAFETY: both strings are NUL-terminated and outlive the call; the
        // GUID is a valid reference.
        let adapter =
            unsafe { (library.create_adapter)(wide_name.as_ptr(), wide_type.as_ptr(), guid) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `adapter` is a live adapter handle and `luid` is writable.
        unsafe { (library.get_adapter_luid)(adapter, &mut luid) };
        let mut index = 0u32;
        // SAFETY: `luid` was filled in above and `index` is writable.
        let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        let mut alias_buffer = [0u16; IF_MAX_STRING_SIZE as usize + 1];
        // SAFETY: the buffer holds the length passed, in characters.
        let alias_status = unsafe {
            ConvertInterfaceLuidToAlias(&luid, alias_buffer.as_mut_ptr(), alias_buffer.len())
        };
        if status != 0 || alias_status != 0 {
            let code = if status != 0 { status } else { alias_status };
            // SAFETY: the adapter was created above and is not used elsewhere.
            unsafe { (library.close_adapter)(adapter) };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let length = alias_buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(alias_buffer.len());
        let alias = String::from_utf16_lossy(&alias_buffer[..length]);
        // SAFETY: `adapter` is live; the capacity is checked by the driver.
        let session = unsafe { (library.start_session)(adapter, capacity) };
        if session.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: the adapter was created above and has no session.
            unsafe { (library.close_adapter)(adapter) };
            return Err(error);
        }
        // SAFETY: `session` is live; the event belongs to it and must not be
        // closed by the caller.
        let read_event = unsafe { (library.get_read_wait_event)(session) };
        // SAFETY: plain manual-reset event without a name or security
        // attributes.
        let quit = unsafe {
            CreateEventW(
                std::ptr::null(),
                BOOL::from(true),
                BOOL::from(false),
                std::ptr::null(),
            )
        };
        if quit.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: the session and the adapter were created above.
            unsafe {
                (library.end_session)(session);
                (library.close_adapter)(adapter);
            }
            return Err(error);
        }
        Ok(Self {
            library,
            adapter,
            session,
            read_event,
            quit,
            index,
            alias,
        })
    }

    /// The interface index of the adapter.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The interface alias (the name Windows shows) of the adapter.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// The version of the loaded driver, as `major.minor`.
    pub fn driver_version(&self) -> String {
        // SAFETY: takes no arguments; the library is loaded.
        let version = unsafe { (self.library.get_running_driver_version)() };
        format!("{}.{}", version >> 16, version & 0xffff)
    }

    /// Takes the next packet from the receive ring.
    pub fn receive(&self) -> io::Result<Received> {
        let mut size = 0u32;
        // SAFETY: the session is live until `self` is dropped.
        let packet = unsafe { (self.library.receive_packet)(self.session, &mut size) };
        if packet.is_null() {
            // SAFETY: reads the calling thread's last error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(Received::Empty);
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let length = (size as usize).min(MAX_PACKET);
        // SAFETY: Wintun hands out `size` readable bytes at `packet`, valid
        // until the packet is released below.
        let bytes = unsafe { std::slice::from_raw_parts(packet, length) }.to_vec();
        // SAFETY: `packet` came from the receive call above and is released
        // exactly once.
        unsafe { (self.library.release_receive_packet)(self.session, packet) };
        Ok(Received::Packet(bytes))
    }

    /// Waits until a packet may be in the ring or [Device::stop] was called.
    /// Returns false after a stop.
    pub fn wait(&self) -> bool {
        let handles = [self.read_event, self.quit];
        // SAFETY: both handles stay open while `self` lives.
        let result =
            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), BOOL::from(false), INFINITE) };
        result == WAIT_OBJECT_0
    }

    /// Wakes a reader blocked in [Device::wait] for good.
    pub fn stop(&self) {
        // SAFETY: `quit` is the event created with the device.
        unsafe { SetEvent(self.quit) };
    }

    /// Puts one packet on the send ring. A full ring drops the packet, as a
    /// full device queue does on other systems.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        // SAFETY: the session is live; the size is within the driver's limit.
        let slot =
            unsafe { (self.library.allocate_send_packet)(self.session, packet.len() as u32) };
        if slot.is_null() {
            // SAFETY: reads the calling thread's last error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_BUFFER_OVERFLOW {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // SAFETY: Wintun reserved `packet.len()` writable bytes at `slot`; the
        // two regions cannot overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), slot, packet.len());
            (self.library.send_packet)(self.session, slot);
        }
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: the reader thread was stopped and joined by the owner before
        // the last reference went away, so nothing uses the session anymore.
        unsafe {
            (self.library.end_session)(self.session);
            (self.library.close_adapter)(self.adapter);
            CloseHandle(self.quit);
        }
    }
}
