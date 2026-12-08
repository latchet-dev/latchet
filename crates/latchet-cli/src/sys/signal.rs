//! Process shutdown signals.
//!
//! The daemon stops on the termination signals the platform provides so that a
//! service manager or a shell can end it without leaving a socket or a TUN
//! device behind.

/// Resolves when the process is asked to stop.
pub async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(stream) => stream,
            Err(_) => {
                // Without a signal handler the second source is never ready;
                // the interrupt case below still stops the daemon.
                return std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
