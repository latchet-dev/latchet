//! Name lookups that tell a name that does not exist from a resolver that did
//! not answer. The standard library reports both as the same error.

use std::io;
use std::net::Ipv4Addr;

/// The IPv4 addresses the system's resolver has for a name, in its order.
///
/// None means that the name does not exist or has no IPv4 address; an error,
/// that no server gave an answer. The call blocks for as long as the system
/// waits for its servers.
#[cfg(unix)]
pub fn lookup_ipv4(name: &str) -> io::Result<Vec<Ipv4Addr>> {
    // A name without an IPv4 address. libc has no constant for it on Linux,
    // and there a name with only IPv6 addresses has one more code.
    const NO_ADDRESS: &[libc::c_int] = if cfg!(target_os = "linux") {
        &[-5, -9]
    } else {
        &[7]
    };
    let name = std::ffi::CString::new(name)?;
    // SAFETY: addrinfo is a C struct of integers and pointers; all zero is the
    // state the standard asks for in the hints.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_INET;
    // One entry for each address instead of one for each protocol.
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: the name is terminated, the hints and the place for the result
    // outlive the call, and a null service is allowed.
    let code = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut list) };
    if code == libc::EAI_NONAME || NO_ADDRESS.contains(&code) {
        return Ok(Vec::new());
    }
    if code != 0 {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    let mut found = Vec::new();
    let mut next = list;
    while !next.is_null() {
        // SAFETY: the entries stay valid until the list is freed below, and an
        // AF_INET entry points to a sockaddr_in.
        let entry = unsafe { &*next };
        if entry.ai_family == libc::AF_INET && !entry.ai_addr.is_null() {
            // SAFETY: as above; the read makes no demand on the alignment.
            let address: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned(entry.ai_addr.cast()) };
            found.push(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)));
        }
        next = entry.ai_next;
    }
    // SAFETY: the list came from getaddrinfo and nothing refers to it any more.
    unsafe { libc::freeaddrinfo(list) };
    Ok(found)
}

/// The IPv4 addresses the system's resolver has for a name, in its order.
///
/// None means that the name does not exist or has no IPv4 address; an error,
/// that no server gave an answer.
#[cfg(windows)]
pub fn lookup_ipv4(name: &str) -> io::Result<Vec<Ipv4Addr>> {
    use std::net::{IpAddr, ToSocketAddrs};
    // WSAHOST_NOT_FOUND and WSANO_DATA.
    const NO_ADDRESS: [i32; 2] = [11001, 11004];
    match (name, 0u16).to_socket_addrs() {
        Ok(found) => Ok(found
            .filter_map(|address| match address.ip() {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            })
            .collect()),
        Err(error) => match error.raw_os_error() {
            Some(code) if NO_ADDRESS.contains(&code) => Ok(Vec::new()),
            _ => Err(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_name_has_its_address() {
        let found = lookup_ipv4("localhost").expect("answer");
        assert!(found.contains(&Ipv4Addr::LOCALHOST), "{found:?}");
    }

    #[test]
    fn a_name_with_a_zero_byte_is_an_error() {
        assert!(lookup_ipv4("a\0b").is_err());
    }
}
