//! Android's resolver can retry truncated UDP answers over TCP. Serve that
//! connection locally, using the same ownership check as UDP on every query.

use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_tun::exit_names::{ExitNames, Reply};
use latchet_tun::{dns, lock_responder, Responder, TcpFlow};
use tokio::io::{unix::AsyncFd, AsyncReadExt, AsyncWriteExt};

#[link(name = "android")]
extern "C" {
    fn android_res_nsend(network: u64, msg: *const u8, len: usize, flags: u32) -> i32;
    fn android_res_nresult(fd: i32, rcode: *mut i32, answer: *mut u8, len: usize) -> i32;
}

async fn system_answer(question: &[u8]) -> Option<Vec<u8>> {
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

async fn exchange(
    flow: &mut TcpFlow,
    resolver: &Mutex<Responder>,
    exit_names: &Arc<ExitNames>,
) -> Option<()> {
    let len = usize::from(flow.read_u16().await.ok()?);
    if len > dns::MAX_MESSAGE {
        return None;
    }
    let mut query = vec![0; len];
    flow.read_exact(&mut query).await.ok()?;
    let now = latchet_tun::now_ms();
    let taken = exit_names.reply(&lock_responder(resolver), &query, now);
    let answer = match taken {
        Some(Reply::Now(answer)) => answer?,
        Some(Reply::Later(later)) => later.await?,
        None => {
            let mut answer = lock_responder(resolver).packet_answer(&query, now)?;
            if answer[3] & 15 == 5 {
                // Send only the normalized question produced by the responder.
                answer[2..4].copy_from_slice(&[1, 0]);
                answer = system_answer(&answer).await?;
            }
            answer
        }
    };
    flow.write_u16(answer.len() as u16).await.ok()?;
    flow.write_all(&answer).await.ok()
}

pub(crate) async fn serve_dns(
    mut flow: TcpFlow,
    resolver: Arc<Mutex<Responder>>,
    exit_names: Arc<ExitNames>,
) {
    while let Ok(Some(())) = tokio::time::timeout(
        Duration::from_secs(15),
        exchange(&mut flow, &resolver, &exit_names),
    )
    .await
    {}
    let _ = flow.shutdown().await;
}
