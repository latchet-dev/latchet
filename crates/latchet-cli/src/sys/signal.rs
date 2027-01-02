//! Process shutdown signals.
//!
//! The daemon stops on the termination signals the platform provides so that a
//! service manager or a shell can end it without leaving a socket or a TUN
//! device behind.

/// Resolves when the process is asked to stop. A signal that arrives while
/// nothing is waiting here is lost, so a daemon waits once for its whole life.
pub async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // Closing the terminal stops the daemon too, unless it was started to
        // outlive it, as nohup does.
        let hangup = (!latchet_sys::hangup_ignored())
            .then(|| signal(SignalKind::hangup()).ok())
            .flatten();
        let hung_up = async {
            match hangup {
                Some(mut hangup) => {
                    hangup.recv().await;
                }
                None => std::future::pending().await,
            }
        };
        let terminated = async {
            match signal(SignalKind::terminate()) {
                Ok(mut terminate) => {
                    terminate.recv().await;
                }
                // Without a handler the other sources still stop the daemon.
                Err(_) => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminated => {}
            _ = hung_up => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_shutdown};
        // Not the logoff event: a service gets that whenever any user logs off.
        let (close, system_shutdown) = (ctrl_close(), ctrl_shutdown());
        let closed = async {
            match close {
                Ok(mut close) => {
                    close.recv().await;
                }
                Err(_) => std::future::pending().await,
            }
        };
        let shutting_down = async {
            match system_shutdown {
                Ok(mut system_shutdown) => {
                    system_shutdown.recv().await;
                }
                Err(_) => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = closed => {}
            _ = shutting_down => {}
        }
    }
}

/// Keeps this process running when its terminal goes away, as it does when the
/// session runs through the node that is being removed. Must be called in the
/// tokio runtime.
pub fn ignore_hangup() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // A handler stays in place after its stream is dropped.
        let _ = signal(SignalKind::hangup());
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[tokio::test]
    async fn a_hangup_does_not_end_the_process() {
        super::ignore_hangup();
        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}
