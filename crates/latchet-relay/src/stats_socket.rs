// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Read-only owner-only Unix domain socket exporting local relay statistics.
//!
//! Each accepted connection receives one compact JSON snapshot followed by a
//! newline and is closed immediately without reading any input from the client.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::relay_stats::RelayStatsSnapshot;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixSocket};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::error::RelayError;

/// Maximum concurrent readers served by the statistics socket.
const MAX_STATS_CONNECTIONS: usize = 16;

/// Write deadline for one reader so a stalled local client cannot pin a task.
const STATS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Binds an owner-only (`0600`) Unix listener for read-only relay statistics.
///
/// Refuses to overwrite a non-socket file or a socket with a live listener;
/// replaces a stale socket left behind by an earlier crash.
pub(crate) fn bind_stats_socket(path: &Path) -> Result<UnixListener, RelayError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            return Err(RelayError::StatsSocket {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "path exists and is not a unix socket",
                ),
            });
        }
        if StdUnixStream::connect(path).is_ok() {
            return Err(RelayError::StatsSocket {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process is already listening on this statistics socket",
                ),
            });
        }
        fs::remove_file(path).map_err(|source| RelayError::StatsSocket {
            path: path.to_path_buf(),
            source,
        })?;
    }
    let failed = |source| RelayError::StatsSocket {
        path: path.to_path_buf(),
        source,
    };
    let socket = UnixSocket::new_stream().map_err(failed)?;
    socket.bind(path).map_err(failed)?;
    // The mode comes before listen: until then the kernel refuses every connection.
    let listener = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .and_then(|()| socket.listen(1024))
        .map_err(|source| {
            let _ = fs::remove_file(path);
            failed(source)
        })?;
    info!(path = %path.display(), "relay statistics socket ready");
    Ok(listener)
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serves read-only statistics snapshots until shutdown and removes the socket
/// file on exit.
pub(crate) async fn serve_stats_socket<F>(
    listener: UnixListener,
    path: PathBuf,
    snapshot: F,
    mut shutdown: watch::Receiver<bool>,
) where
    F: Fn() -> RelayStatsSnapshot + Send + Sync + 'static,
{
    let snapshot = Arc::new(snapshot);
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        let (mut stream, _) = match accepted {
            Ok(pair) => pair,
            Err(error) => {
                warn!(%error, "relay statistics socket accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let current = active.fetch_add(1, Ordering::AcqRel) + 1;
        if current > MAX_STATS_CONNECTIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            debug!("dropped a statistics socket client above the concurrency cap");
            continue;
        }
        let guard = ActiveGuard(Arc::clone(&active));
        let snapshot = Arc::clone(&snapshot);
        tokio::spawn(async move {
            let _guard = guard;
            let payload = match snapshot().encode() {
                Ok(bytes) => bytes,
                Err(error) => {
                    warn!(%error, "could not encode relay statistics snapshot");
                    return;
                }
            };
            let write = tokio::time::timeout(STATS_WRITE_TIMEOUT, async {
                stream.write_all(&payload).await?;
                stream.shutdown().await
            })
            .await;
            // Drain any already-buffered client bytes without waiting so Linux
            // does not turn the close into ECONNRESET while the reader is still
            // consuming the snapshot. The bytes are discarded without parsing.
            let mut discard = [0u8; 512];
            for _ in 0..8 {
                match stream.try_read(&mut discard) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            if let Ok(Err(error)) = write {
                debug!(%error, "statistics socket write ended");
            }
        });
    }
    let _ = fs::remove_file(&path);
}
