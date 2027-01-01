import CLatchet
import Dispatch
import Foundation

/// Owns a socket and its DispatchIO channels.
///
/// Reads are buffered by one chunk at a time: at most one read of `chunkSize`
/// bytes is outstanding, so a slow consumer holds back the sender instead of
/// filling memory. Each descriptor is closed exactly once, by its channel's
/// cleanup handler, after `close()` stopped every operation.
final class FdStream: @unchecked Sendable {
    static let chunkSize = 64 * 1024

    // Not private so the tests can read the socket options set on it.
    let fd: Int32
    private let queue: DispatchQueue
    private let io: DispatchIO
    private var writer: DispatchIO?
    private let lock = NSLock()

    private var closed = false
    private var buffer: [Data] = []
    private var readOutstanding = false
    private var opBytes = 0
    private var endOfStream = false
    private var failure: LatchetError?
    private var waiter: CheckedContinuation<Data?, Error>?
    private var waiterMax = 0
    /// Asked at the end of the stream: a socket pair reads end of file also
    /// when the connection broke off. It must not block.
    private let brokenOff: @Sendable () -> LatchetError?

    init(fd: Int32, brokenOff: @escaping @Sendable () -> LatchetError? = { nil }) {
        self.brokenOff = brokenOff
        _ = ignoreSigpipeOnce
        preventSigpipe(fd)
        self.fd = fd
        let descriptor = fd
        let queue = DispatchQueue(label: "dev.latchet.io")
        self.queue = queue
        self.io = DispatchIO(type: .stream, fileDescriptor: fd, queue: queue) { _ in
            sysClose(descriptor)
        }
        // Hand over data as soon as any arrives, not when a chunk is full.
        io.setLimit(lowWater: 1)
        io.setLimit(highWater: FdStream.chunkSize)
    }

    deinit {
        close()
    }

    var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    /// The next bytes, at most `max`; nil at the end of the stream.
    func read(upTo max: Int) async throws -> Data? {
        if max < 1 {
            throw LatchetError.invalid("The read size must be positive.", hint: "Pass the largest number of bytes to return.")
        }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
            lock.lock()
            if let data = takeBuffered(max) {
                lock.unlock()
                continuation.resume(returning: data)
            } else if closed {
                lock.unlock()
                continuation.resume(throwing: LatchetError.closed("connection"))
            } else if let failure {
                lock.unlock()
                continuation.resume(throwing: failure)
            } else if endOfStream {
                lock.unlock()
                continuation.resume(returning: nil)
            } else if waiter != nil {
                lock.unlock()
                continuation.resume(throwing: LatchetError.invalid(
                    "Another read is already waiting on this connection.",
                    hint: "Wait for the first read to finish before starting the next one."
                ))
            } else {
                waiter = continuation
                waiterMax = max
                if !readOutstanding { startRead() }
                lock.unlock()
            }
        }
    }

    /// Writes all of `data`; returns when the system has accepted it.
    func write(_ data: Data) async throws {
        if data.isEmpty { return }
        let channel = try lock.locked { () throws -> DispatchIO in
            if closed { throw LatchetError.closed("connection") }
            if let writer { return writer }
            let channel = try writeChannel(fd: fd, queue: queue, reader: io)
            writer = channel
            return channel
        }
        let payload = withBytes(data) { pointer, count in
            DispatchData(bytes: UnsafeRawBufferPointer(start: pointer, count: count))
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            channel.write(offset: 0, data: payload, queue: queue) { done, _, error in
                guard done else { return }
                if error == 0 {
                    continuation.resume()
                } else if error == ECANCELED {
                    continuation.resume(throwing: LatchetError.closed("connection"))
                } else {
                    continuation.resume(throwing: LatchetError.io("The connection could not be written", errno: error))
                }
            }
        }
    }

    /// Half-closes one direction (0 read, 1 write).
    func shutdown(_ how: Int32) throws {
        // Under the lock so a concurrent close cannot hand the descriptor
        // number to someone else between the check and the call.
        lock.lock()
        defer { lock.unlock() }
        if closed { throw LatchetError.closed("connection") }
        if sysShutdown(fd, how) != 0 {
            throw LatchetError.io("The connection could not be half-closed", errno: errno)
        }
    }

    /// Stops every operation and releases the descriptor. Safe to repeat.
    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let pending = waiter
        waiter = nil
        // Wake blocked operations first: closing a descriptor does not stop an
        // operation that is already waiting on it.
        sysShutdown(fd, 2)
        let writing = writer
        writer = nil
        lock.unlock()
        if let writing, writing !== io { writing.close(flags: .stop) }
        io.close(flags: .stop)
        pending?.resume(throwing: LatchetError.closed("connection"))
    }

    // MARK: reading (lock held)

    private func takeBuffered(_ max: Int) -> Data? {
        guard !buffer.isEmpty else { return nil }
        let first = buffer[0]
        if first.count <= max {
            buffer.removeFirst()
            return first
        }
        buffer[0] = first.subdata(in: max..<first.count)
        return first.subdata(in: 0..<max)
    }

    private func startRead() {
        readOutstanding = true
        opBytes = 0
        io.read(offset: 0, length: FdStream.chunkSize, queue: queue) { [weak self] done, data, error in
            self?.onRead(done: done, data: data, error: error)
        }
    }

    private func onRead(done: Bool, data: DispatchData?, error: Int32) {
        var chunk = Data()
        if let data, data.count > 0 {
            chunk.reserveCapacity(data.count)
            data.enumerateBytes { bytes, _, _ in chunk.append(bytes) }
        }
        lock.lock()
        if !chunk.isEmpty {
            buffer.append(chunk)
            opBytes += chunk.count
        }
        if done {
            readOutstanding = false
            if error != 0 {
                if !closed { failure = LatchetError.io("The connection could not be read", errno: error) }
            } else if opBytes == 0 {
                endOfStream = true
                // Not after close(), which releases the handle that is asked.
                if !closed { failure = brokenOff() }
            }
        }
        var wake: (CheckedContinuation<Data?, Error>, Result<Data?, Error>)?
        if let pending = waiter {
            if let data = takeBuffered(waiterMax) {
                wake = (pending, .success(data))
            } else if let failure {
                wake = (pending, .failure(failure))
            } else if endOfStream {
                wake = (pending, .success(nil))
            } else if closed {
                wake = (pending, .failure(LatchetError.closed("connection")))
            } else if done && !readOutstanding {
                // The read ended with nothing to report; ask again.
                startRead()
            }
            if wake != nil { waiter = nil }
        }
        lock.unlock()
        if let (pending, result) = wake { pending.resume(with: result) }
    }
}

/// The bytes a connection delivers, as an `AsyncSequence` of chunks.
///
/// The sequence ends when the peer half-closes, and throws if the connection
/// fails or breaks off. Cancelling the task that iterates it does
/// not interrupt a read in flight: close the socket to stop one.
public struct ByteChunks: AsyncSequence {
    public typealias Element = Data

    let socket: LatchetSocket
    let maxLength: Int

    public struct AsyncIterator: AsyncIteratorProtocol {
        let socket: LatchetSocket
        let maxLength: Int

        public mutating func next() async throws -> Data? {
            try await socket.read(upTo: maxLength)
        }
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(socket: socket, maxLength: maxLength)
    }
}

/// One network connection.
///
/// The connection is a local socket the library connects to the encrypted
/// stream. Reads are an `AsyncSequence` (`chunks`) or `read(upTo:)`; writes are
/// `async` (`write`). Half-close with `shutdownWrite()`.
///
/// Ownership: the socket owns its descriptor and its library handle until
/// `close()`, which releases both exactly once and wakes any read or write that
/// is waiting. Close every socket you receive, even after the peer closed. A
/// socket that is dropped without `close()` closes itself.
public final class LatchetSocket: @unchecked Sendable {
    private let native: NativeStream
    private let stream: FdStream
    private let lock = NSLock()
    private var released = false

    /// The member on the other end. Exact for accepted connections; a dialled
    /// one carries the target you named.
    public let peer: Peer
    /// The remote port for a dialled connection, the published port for an accepted one.
    public let port: Int

    init(native: NativeStream, peer: Peer, port: Int) {
        self.native = native
        let handle = native.stream
        self.stream = FdStream(fd: native.fd) {
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_stream_end(handle, &error)
            do {
                try check(status, error)
                return nil
            } catch {
                return error as? LatchetError
            }
        }
        self.peer = peer
        self.port = port
    }

    deinit {
        close()
    }

    public var isClosed: Bool { stream.isClosed }

    /// The next bytes the peer sent, at most `max`; nil when the peer
    /// half-closed. It throws when the connection broke off first. Only one read
    /// may wait at a time.
    public func read(upTo max: Int = 65536) async throws -> Data? {
        try await stream.read(upTo: max)
    }

    /// Everything the peer sends until it half-closes.
    public func readToEnd() async throws -> Data {
        var all = Data()
        while let chunk = try await stream.read(upTo: FdStream.chunkSize) {
            all.append(chunk)
        }
        return all
    }

    /// What the peer sends, as chunks, until the end of the stream.
    public var chunks: ByteChunks { ByteChunks(socket: self, maxLength: FdStream.chunkSize) }

    /// Sends `data` to the peer. It returns when the system has taken all of
    /// it, so a slow peer makes the call wait.
    public func write(_ data: Data) async throws {
        try await stream.write(data)
    }

    /// Half-closes: the peer reads the end of the stream, while this side can
    /// still read what the peer has left to send.
    public func shutdownWrite() throws {
        try stream.shutdown(1)
    }

    /// Half-closes the read direction.
    public func shutdownRead() throws {
        try stream.shutdown(0)
    }

    /// Waits until the peer has acknowledged everything written on the write
    /// side. Call `shutdownWrite()` first, then this, then `close()`: it tells
    /// you the peer received your data, not that you have read the peer's reply
    /// — keep reading until `nil` (EOF) before closing the connection or
    /// shutting down the node. It fails once the socket is closed.
    public func waitClosed(timeout: TimeInterval? = nil) async throws {
        if isClosed { throw LatchetError.closed("connection") }
        let handle = native.stream
        let ms = timeoutMillis(timeout, fallback: maxTimeoutMs)
        try await blocking {
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_stream_wait_closed(handle, ms, &error)
            try check(status, error)
        }
    }

    /// Closes both directions and releases the descriptor and the library
    /// handle. Safe to repeat.
    public func close() {
        lock.lock()
        let first = !released
        released = true
        lock.unlock()
        guard first else { return }
        stream.close()
        var error: UnsafeMutablePointer<CChar>?
        checkClose(latchet_stream_close(native.stream, &error), error, "stream")
    }
}
