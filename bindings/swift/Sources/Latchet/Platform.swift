import Foundation

// The only file that knows which operating system it runs on. Everything else
// calls these functions.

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

/// Where a node keeps its key when the caller names no directory: the app's
/// Application Support directory on Apple platforms, the XDG data directory
/// (`$XDG_DATA_HOME/latchet`, else `~/.local/share/latchet`) elsewhere.
func platformStateDirectory() throws -> URL {
    #if canImport(Darwin)
    let base = try FileManager.default.url(
        for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
    )
    return base.appendingPathComponent("Latchet", isDirectory: true)
    #else
    let env = ProcessInfo.processInfo.environment
    if let data = env["XDG_DATA_HOME"], !data.isEmpty {
        return URL(fileURLWithPath: data).appendingPathComponent("latchet", isDirectory: true)
    }
    let home = env["HOME"].flatMap { $0.isEmpty ? nil : $0 } ?? NSHomeDirectory()
    return URL(fileURLWithPath: home).appendingPathComponent(".local/share/latchet", isDirectory: true)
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
