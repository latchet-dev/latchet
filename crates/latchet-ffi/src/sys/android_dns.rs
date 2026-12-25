//! Android's resolver can retry truncated UDP answers over TCP. Serve that
//! connection locally, using the same ownership check as UDP on every query.

use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use latchet::Node;
use latchet_tun::{Responder, TcpFlow};
use tokio::io::unix::AsyncFd;
use tokio::sync::Semaphore;

#[link(name = "android")]
extern "C" {
    fn android_res_nsend(network: u64, msg: *const u8, len: usize, flags: u32) -> i32;
    fn android_res_nresult(fd: i32, rcode: *mut i32, answer: *mut u8, len: usize) -> i32;
}

async fn system_answer(question: Vec<u8>) -> Option<Vec<u8>> {
    // SAFETY: the NDK copies the question before returning. Network zero
    // selects the default network for our UID, excluded from the VPN.
    let fd = unsafe { android_res_nsend(0, question.as_ptr(), question.len(), 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: a successful call hands the caller a new owned descriptor.
    // OwnedFd keeps it open and stable until into_inner removes registration.
    let fd = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fd)) }.ok()?;
    fd.readable().await.ok()?.retain_ready();
    let mut answer = vec![0; u16::MAX as usize];
    let mut code = 0;
    // SAFETY: nresult consumes the ready descriptor, and both output
    // buffers remain writable for the duration of the call.
    let len = unsafe {
        android_res_nresult(
            fd.into_inner().into_raw_fd(),
            &mut code,
            answer.as_mut_ptr(),
            answer.len(),
        )
    };
    if !(12..=i32::from(u16::MAX)).contains(&len) {
        return None;
    }
    answer.truncate(len as usize);
    answer[..2].copy_from_slice(&question[..2]);
    Some(answer)
}

pub(crate) async fn serve_dns(
    flow: TcpFlow,
    resolver: Arc<Mutex<Responder>>,
    node: Arc<Node>,
    exiting: Arc<AtomicBool>,
    limit: Arc<Semaphore>,
) {
    crate::packet::serve_dns_tcp(flow, resolver, node, exiting, limit, system_answer).await;
}
