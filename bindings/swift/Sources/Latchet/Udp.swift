import CLatchet
import Foundation

/// The largest payload one datagram may carry, in bytes.
public let maxUdpPayload = Int(LATCHET_UDP_MAX_PAYLOAD)

/// A datagram and the member that sent it.
public struct Datagram: Sendable {
    public let data: Data
    public let peer: Peer
}

private func checkSize(_ length: Int) throws {
    if length > maxUdpPayload {
        throw LatchetError(
            status: LATCHET_ERROR, code: "frame_too_large",
            detail: "The datagram is \(length) bytes, over the \(maxUdpPayload) byte protocol limit.",
            hint: "Send at most \(maxUdpPayload) bytes per datagram."
        )
    }
}

private func timeoutError() -> LatchetError {
    LatchetError(
        status: LATCHET_TIMEOUT, code: "timeout", detail: "No datagram arrived in time.",
        hint: "Wait longer, or check that the sender can reach this port."
    )
}

/// Waits for a result in slices the library accepts, until `timeout` runs out.
/// A nil timeout waits until the handle is closed.
private func receiveWithin<T: Sendable>(
    _ timeout: TimeInterval?,
    closed: () -> Bool,
    call: @escaping @Sendable (Int32) throws -> T
) async throws -> T {
    let deadline: UInt64? = timeout.map { monotonicNanos() &+ UInt64(max(0, $0) * 1_000_000_000) }
    while true {
        let slice: Int32
        if let deadline {
            let now = monotonicNanos()
            if now >= deadline { throw timeoutError() }
            slice = Int32(min(Int64(maxTimeoutMs), max(1, Int64((deadline - now) / 1_000_000))))
        } else {
            slice = maxTimeoutMs
        }
        do {
            return try await blocking { try call(slice) }
        } catch let error as LatchetError {
            if closed() || error.code == "cancelled" { throw LatchetError.closed("UDP handle") }
            // The library's own slice ran out; the caller's deadline decides.
            if error.isTimeout { continue }
            throw error
        }
    }
}

/// A UDP port published to the network. Datagrams are unreliable and unordered;
/// ones that arrive while nobody receives are dropped once the queue is full.
public final class UdpListener: @unchecked Sendable, Releasable {
    private weak var node: Node?
    private let handle: latchet_udp_listener
    private let lock = NSLock()
    private var closed = false

    /// The published port.
    public let port: Int

    init(node: Node, handle: latchet_udp_listener, port: Int) {
        self.node = node
        self.handle = handle
        self.port = port
    }

    deinit {
        close()
    }

    private var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    /// Waits for the next datagram. With the default nil `timeout` it waits
    /// until one arrives or the listener closes (then it throws the `closed`
    /// code); a finite one throws the `timeout` code when it runs out.
    public func recvFrom(timeout: TimeInterval? = nil) async throws -> Datagram {
        if isClosed { throw LatchetError.closed("UDP listener") }
        let handle = self.handle
        return try await receiveWithin(timeout, closed: { self.isClosed }) { slice in
            var buffer = [UInt8](repeating: 0, count: maxUdpPayload + 1)
            var length = 0
            var peer: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let status = buffer.withUnsafeMutableBufferPointer {
                latchet_udp_recv_from(handle, $0.baseAddress, $0.count, slice, &length, &peer, &error)
            }
            let peerJSON = takeString(peer)
            try check(status, error)
            return Datagram(data: Data(buffer[0..<length]), peer: Peer(json: peerJSON))
        }
    }

    /// Sends one datagram back to a member that has sent to this port. A member
    /// that has not is reported as `not_found`; a payload over `maxUdpPayload`
    /// as `frame_too_large`. A datagram lost on the way is not reported.
    public func sendTo(_ peer: Peer, _ data: Data) throws {
        if isClosed { throw LatchetError.closed("UDP listener") }
        if peer.key.isEmpty {
            throw LatchetError.invalid("The peer has no key.", hint: "Pass the peer a receive returned.")
        }
        try checkSize(data.count)
        var error: UnsafeMutablePointer<CChar>?
        let status = peer.key.withCString { key in
            withBytes(data) { pointer, count in latchet_udp_send_to(handle, key, pointer, count, &error) }
        }
        try check(status, error)
    }

    /// Unpublishes the port. A receive that is waiting fails with the code `closed`.
    public func close() {
        lock.lock()
        let first = !closed
        closed = true
        lock.unlock()
        guard first else { return }
        var error: UnsafeMutablePointer<CChar>?
        checkClose(latchet_udp_listener_close(handle, &error), error, "UDP listener")
        node?.forget(self)
    }
}

/// A UDP association opened via `Node.dialUdp` or `Node.dialUdpVia`.
public final class UdpSocket: @unchecked Sendable, Releasable {
    private weak var node: Node?
    private let handle: latchet_udp_socket
    private let lock = NSLock()
    private var closed = false

    /// The member the association leads to, as the caller named it.
    public let peer: Peer

    init(node: Node, handle: latchet_udp_socket, peer: Peer) {
        self.node = node
        self.handle = handle
        self.peer = peer
    }

    deinit {
        close()
    }

    private var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    /// Sends one datagram. A payload over `maxUdpPayload` is refused with
    /// `frame_too_large`; one the path cannot carry is dropped without an
    /// error, as UDP allows.
    public func send(_ data: Data) throws {
        if isClosed { throw LatchetError.closed("UDP socket") }
        try checkSize(data.count)
        var error: UnsafeMutablePointer<CChar>?
        let status = withBytes(data) { pointer, count in latchet_udp_send(handle, pointer, count, &error) }
        try check(status, error)
    }

    /// Waits for the next datagram. Returns nil once the association ended or
    /// was closed; throws the `timeout` code when a finite `timeout` runs out.
    public func recv(timeout: TimeInterval? = nil) async throws -> Data? {
        if isClosed { return nil }
        let handle = self.handle
        do {
            return try await receiveWithin(timeout, closed: { self.isClosed }) { slice -> Data? in
                var buffer = [UInt8](repeating: 0, count: maxUdpPayload + 1)
                var length = 0
                var ended: Int32 = 0
                var error: UnsafeMutablePointer<CChar>?
                let status = buffer.withUnsafeMutableBufferPointer {
                    latchet_udp_recv(handle, $0.baseAddress, $0.count, slice, &length, &ended, &error)
                }
                try check(status, error)
                return ended != 0 ? nil : Data(buffer[0..<length])
            }
        } catch let error as LatchetError where error.code == "closed" {
            return nil
        }
    }

    /// Releases the association. A receive that is waiting returns nil.
    public func close() {
        lock.lock()
        let first = !closed
        closed = true
        lock.unlock()
        guard first else { return }
        var error: UnsafeMutablePointer<CChar>?
        checkClose(latchet_udp_socket_close(handle, &error), error, "UDP socket")
        node?.forget(self)
    }
}
