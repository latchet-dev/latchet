import Foundation

// The only file that knows which operating system it runs on. Everything else
// calls these functions.

/// A Linux duplex transfer stalled with bytes queued and EPOLLIN disabled.
/// Give writes their own epoll registration so they cannot disarm reads.
/// Both descriptors share the same half-close.
func writeChannel(fd: Int32, queue: DispatchQueue, reader: DispatchIO) throws -> DispatchIO {
    #if os(Linux)
    let copy = fcntl(fd, F_DUPFD_CLOEXEC, 0)
    guard copy >= 0 else {
        throw LatchetError.io("The socket could not be duplicated for writing", errno: errno)
    }
    return DispatchIO(type: .stream, fileDescriptor: copy, queue: queue) { _ in
        sysClose(copy)
    }
    #else
    return reader
    #endif
}

/// Half-closes (0 read, 1 write) or fully closes (2) a socket without
/// releasing the descriptor.
@discardableResult
func sysShutdown(_ fd: Int32, _ how: Int32) -> Int32 {
    shutdown(fd, how)
}

func sysClose(_ fd: Int32) {
    _ = close(fd)
}

/// Makes a write to a socket the peer has closed fail with an error instead of
/// ending the process with SIGPIPE.
func preventSigpipe(_ fd: Int32) {
    #if canImport(Darwin)
    var one: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    #endif
}

/// Linux has no per-socket switch, so the process ignores SIGPIPE once, as
/// every network program does. Darwin sets it per socket in `preventSigpipe`.
let ignoreSigpipeOnce: Void = {
    #if !canImport(Darwin)
    signal(SIGPIPE, SIG_IGN)
    #endif
}()

/// Keeps the state directory out of device and cloud backups, so that a restore
/// cannot put one node key on two devices.
///
/// A folder the system gave the app holds other data too, so it is left alone.
func excludeFromBackup(_ directory: URL) {
    #if canImport(Darwin)
    let path = directory.standardizedFileURL.path
    let shared = [FileManager.SearchPathDirectory.documentDirectory, .applicationSupportDirectory, .libraryDirectory]
        .flatMap { FileManager.default.urls(for: $0, in: .userDomainMask) }
        .map(\.standardizedFileURL.path) + [NSHomeDirectory()]
    let appGroup = directory.standardizedFileURL.deletingLastPathComponent().lastPathComponent == "AppGroup"
    if appGroup || shared.contains(path) { return }
    var url = directory
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? url.setResourceValues(values)
    #endif
}

extension NSLock {
    /// Runs `body` with the lock held.
    func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }
}
