//! The local socket pair that carries one network stream.
//!
//! The data plane hands the caller a file descriptor because that lets the
//! caller's language runtime provide deadlines, half-close and non-blocking
//! mode. On platforms without descriptor passing the same verbs report that
//! they are unsupported instead of pretending.

use std::sync::atomic::AtomicBool;

/// What the library's end of a pair knows about how the stream went.
#[derive(Debug, Default)]
pub(crate) struct Ending {
    /// The caller was not told the end of the answer. A socket pair cannot carry
    /// a reset: the caller only reads an end of file, so this says which kind.
    pub(crate) broken: AtomicBool,
    /// The caller takes no more of the answer.
    pub(crate) left: AtomicBool,
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{pair, RustEnd};

#[cfg(not(unix))]
mod stub;
#[cfg(not(unix))]
pub(crate) use stub::{pair, RustEnd};

#[cfg(feature = "packet")]
pub(crate) type ExitDnsFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>>;

#[cfg(feature = "packet")]
pub(crate) type ExitDnsForwarder =
    std::sync::Arc<dyn Fn(Vec<u8>) -> Option<ExitDnsFuture> + Send + Sync>;

#[cfg(all(feature = "packet", target_os = "android"))]
mod android_dns;
#[cfg(all(feature = "packet", target_os = "android"))]
pub(crate) use android_dns::serve_dns;

// Other packet hosts install split DNS when not in exit mode, and forward
// refused TCP DNS queries over STREAM_DNS_QUERY_VIA when exit mode is active.
#[cfg(all(feature = "packet", not(target_os = "android")))]
pub(crate) async fn serve_dns(
    mut flow: latchet_tun::TcpFlow,
    resolver: std::sync::Arc<std::sync::Mutex<latchet_tun::Responder>>,
    exit_forward: ExitDnsForwarder,
) {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for _ in 0..8 {
        let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(5), flow.read_u16()).await
        else {
            break;
        };
        let len = usize::from(len);
        if !(latchet_proto::session::MIN_DNS_MESSAGE_LEN..=latchet_proto::limits::MAX_DNS_QUERY_LEN)
            .contains(&len)
        {
            break;
        }
        let mut query = vec![0u8; len];
        if tokio::time::timeout(Duration::from_secs(5), flow.read_exact(&mut query))
            .await
            .is_err()
        {
            break;
        }
        let Some(local) =
            latchet_tun::lock_responder(&resolver).packet_answer(&query, latchet_tun::now_ms())
        else {
            break;
        };
        let answer = if latchet_tun::dns::is_refused(&local) {
            match exit_forward(query.clone()) {
                Some(forward) => {
                    match tokio::time::timeout(Duration::from_secs(5), forward).await {
                        Ok(Some(wire)) => wire,
                        _ => match latchet_tun::dns::servfail_reply(&query) {
                            Some(sf) => sf,
                            None => break,
                        },
                    }
                }
                None => local,
            }
        } else {
            local
        };
        let Ok(reply_len) = u16::try_from(answer.len()) else {
            break;
        };
        if flow.write_u16(reply_len).await.is_err() || flow.write_all(&answer).await.is_err() {
            break;
        }
    }
    let _ = flow.shutdown().await;
}
