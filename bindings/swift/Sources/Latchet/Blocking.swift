import Foundation

/// The bookkeeping of one blocking native call that an async caller waits for.
///
/// The native call cannot be interrupted. When the caller is cancelled first,
/// the caller returns at once and the call finishes on its own thread; its
/// result goes to `release` so a stream, a node or a handle that arrives late
/// is closed instead of leaked.
private final class BlockingCall<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var abandoned = false
    private let release: @Sendable (T) -> Void

    init(release: @escaping @Sendable (T) -> Void) {
        self.release = release
    }

    /// Returns false when the caller was cancelled before the call started, in
    /// which case it must not start.
    func attach(_ continuation: CheckedContinuation<T, Error>) -> Bool {
        lock.lock()
        if abandoned {
            lock.unlock()
            continuation.resume(throwing: CancellationError())
            return false
        }
        self.continuation = continuation
        lock.unlock()
        return true
    }

    func abandon() {
        lock.lock()
        abandoned = true
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(throwing: CancellationError())
    }

    func finish(_ result: Result<T, Error>) {
        lock.lock()
        if abandoned {
            lock.unlock()
            if case .success(let value) = result { release(value) }
            return
        }
        let waiting = continuation
        continuation = nil
        lock.unlock()
        waiting?.resume(with: result)
    }
}

/// Runs a blocking native call on a thread of its own and suspends the caller
/// until it is done.
///
/// A thread per call, not the Dispatch pool: an idle listener holds its thread
/// for as long as it waits, and the pool would run out of workers. Calls are
/// control-plane operations, so the cost of a thread is small next to the
/// network round trip.
func blocking<T: Sendable>(
    release: @escaping @Sendable (T) -> Void = { _ in },
    _ work: @escaping @Sendable () throws -> T
) async throws -> T {
    let call = BlockingCall<T>(release: release)
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
            if call.attach(continuation) {
                Thread.detachNewThread {
                    call.finish(Result { try work() })
                }
            }
        }
    } onCancel: {
        call.abandon()
    }
}

/// Monotonic nanoseconds, for deadlines.
func monotonicNanos() -> UInt64 {
    DispatchTime.now().uptimeNanoseconds
}
