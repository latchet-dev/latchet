// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Whether Docker runs on this machine, for the hint `doctor` gives about the
//! containers that cannot see the host's resolver.

/// True when the Docker daemon's socket exists on this machine.
///
/// The check is only a hint source: a socket path that exists says that
/// containers are likely, never that the daemon is healthy.
pub fn present() -> bool {
    #[cfg(unix)]
    {
        ["/var/run/docker.sock", "/run/docker.sock"]
            .iter()
            .any(|path| std::path::Path::new(path).exists())
    }
    #[cfg(not(unix))]
    {
        false
    }
}
