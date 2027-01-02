import CLatchet
import Foundation

/// Entry point of the library.
public enum Latchet {
    /// The deadline, in seconds, that control calls get when none is given.
    public static let defaultTimeout: TimeInterval = 30

    /// The version of the native library, for diagnostics.
    public static var version: String {
        String(cString: latchet_version())
    }

    /// The short git commit identifier of this build, for diagnostics.
    public static var commit: String {
        String(cString: latchet_commit())
    }

    /// Joins a network and returns the running node.
    ///
    /// A node has to be told where its key lives: pass `stateDirectory` to keep
    /// the key (and with it the node's name and identity) across runs, or
    /// `ephemeral: true` to keep it in memory. Neither, or both, fails with
    /// `invalid_argument` before anything touches the network.
    ///
    /// `joinKey` is a credential: keep it out of source code and logs. When it
    /// is nil the library reads the `LATCHET_JOIN` environment variable.
    ///
    /// The call suspends until the node is registered and has a network map.
    /// Cancelling it releases the node as soon as it does come up, so a
    /// cancelled join cannot leave a node running.
    public static func up(
        joinKey: String? = nil,
        stateDirectory: URL? = nil,
        name: String? = nil,
        ephemeral: Bool = false,
        gateway: Bool = false,
        timeout: TimeInterval = Latchet.defaultTimeout,
        shutdownTimeout: TimeInterval = 0
    ) async throws -> Node {
        if latchet_abi_version() != UInt32(LATCHET_ABI_VERSION) {
            throw LatchetError(
                status: LATCHET_ERROR, code: "abi_mismatch",
                detail: "The native library and the Swift package were built from different versions.",
                hint: "Rebuild the library and the package from the same release."
            )
        }
        if shutdownTimeout < 0 {
            throw LatchetError.invalid(
                "shutdownTimeout must not be negative.",
                hint: "Pass how long close may wait for in-flight data, or zero for the default."
            )
        }
        if ephemeral && stateDirectory != nil {
            throw LatchetError.invalid(
                "A node is either ephemeral or keeps a state directory, not both.",
                hint: "Pass a state directory, or set the ephemeral flag, but not both."
            )
        }
        if !ephemeral && stateDirectory == nil {
            throw LatchetError.invalid(
                "The node has no state directory and was not made ephemeral.",
                hint: "Pass a state directory, or choose ephemeral explicitly."
            )
        }
        var statePath: String?
        if let directory = stateDirectory {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
            )
            excludeFromBackup(directory)
            statePath = directory.path
        }
        let flags: UInt32 = (ephemeral ? UInt32(LATCHET_FLAG_EPHEMERAL) : 0) | (gateway ? UInt32(LATCHET_FLAG_GATEWAY) : 0)
        let ms = timeoutMillis(timeout, fallback: maxTimeoutMs)
        let shutdownMs: Int32 = shutdownTimeout == 0 ? 0 : timeoutMillis(shutdownTimeout, fallback: 1)
        let path = statePath
        let handle: latchet_node = try await blocking(release: { Node.release($0) }) {
            var node: latchet_node = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = withOptionalCString(joinKey) { join in
                withOptionalCString(path) { state in
                    withOptionalCString(name) { label in
                        var options = latchet_options()
                        options.size = UInt32(MemoryLayout<latchet_options>.size)
                        options.flags = flags
                        options.join_token = join
                        options.state_dir = state
                        options.name = label
                        options.timeout_ms = ms
                        options.shutdown_timeout_ms = shutdownMs
                        return latchet_up(&options, &node, &error)
                    }
                }
            }
            try check(status, error)
            return node
        }
        return Node(handle: handle, defaultTimeout: timeout)
    }
}

private func withOptionalCString<R>(_ text: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    guard let text else { return body(nil) }
    return text.withCString { body($0) }
}

/// Something a node closes when it closes itself.
protocol Releasable: AnyObject {
    func close()
}

/// A running member of a network.
///
/// A node is safe to use from several tasks and threads. `shutdown()` stops it
/// and releases everything it started: listeners, UDP ports, forwards and the
/// proxy. Sockets it already handed out end when it stops but are still yours
/// to close. A node that is dropped without being shut down stops itself in the
/// background.
public final class Node: @unchecked Sendable {
    let handle: latchet_node
    private let defaultTimeout: TimeInterval
    private let lock = NSLock()
    private let closeLock = NSLock()
    private var closed = false
    private var services: [latchet_service] = []
    private var children: [ObjectIdentifier: Releasable] = [:]

    init(handle: latchet_node, defaultTimeout: TimeInterval) {
        self.handle = handle
        self.defaultTimeout = defaultTimeout
    }

    deinit {
        if let work = takeEverything() {
            Thread.detachNewThread { work() }
        }
    }

    public var isClosed: Bool { lock.locked { closed } }

    private func ensureOpen() throws {
        if isClosed { throw LatchetError.closed("node") }
    }

    private func ms(_ timeout: TimeInterval?) -> Int32 {
        timeoutMillis(timeout ?? defaultTimeout, fallback: maxTimeoutMs)
    }

    /// Stops the node and everything it started, and waits up to the shutdown
    /// timeout (two seconds by default) for the peers to acknowledge data
    /// already written. Safe to call more than once; only the first call does
    /// the work, and the others wait for it.
    public func shutdown() async {
        // Once we own the handles, cancellation must not skip their release.
        await withCheckedContinuation { done in
            Thread.detachNewThread {
                self.close()
                done.resume()
            }
        }
    }

    /// `shutdown()` for code that cannot wait: it blocks the calling thread for
    /// up to a few seconds, so call it off the main thread.
    public func close() {
        closeLock.locked { takeEverything()?() }
    }

    private func takeEverything() -> (@Sendable () -> Void)? {
        lock.lock()
        if closed {
            lock.unlock()
            return nil
        }
        closed = true
        let owned = Array(children.values)
        let held = services
        children.removeAll()
        services.removeAll()
        lock.unlock()
        let handle = self.handle
        return {
            // UDP receives and accepts that are already waiting wake up when
            // their handle is released, so release those before the node.
            // Event streams stay open: the node reports how it stopped, and
            // each stream ends by itself once its last event was read.
            for item in owned where !(item is EventSubscription) { item.close() }
            for service in held {
                var error: UnsafeMutablePointer<CChar>?
                checkClose(latchet_service_close(service, &error), error, "service")
            }
            Node.release(handle)
        }
    }

    /// Stops a node nobody is going to use again, for example a join that was cancelled.
    static func release(_ handle: latchet_node) {
        var closeError: UnsafeMutablePointer<CChar>?
        checkClose(latchet_node_close(handle, &closeError), closeError, "node")
    }

    func forget(_ item: Releasable) {
        lock.locked { _ = children.removeValue(forKey: ObjectIdentifier(item)) }
    }

    private func adopt(_ item: Releasable) {
        let stillOpen = lock.locked { () -> Bool in
            if closed { return false }
            children[ObjectIdentifier(item)] = item
            return true
        }
        if !stillOpen { item.close() }
    }

    private func remember(_ service: latchet_service) {
        let stillOpen = lock.locked { () -> Bool in
            if closed { return false }
            services.append(service)
            return true
        }
        if !stillOpen { latchet_service_free(service) }
    }

    // MARK: TCP

    /// Opens a TCP connection to a port another member published.
    ///
    /// `target` is a member name, a name with the network suffix or a node id.
    /// Cancelling the call closes the connection as soon as
    /// it is established, so nothing is left open.
    public func dial(_ target: String, port: Int, timeout: TimeInterval? = nil) async throws -> LatchetSocket {
        try ensureOpen()
        try requireTarget(target)
        try requirePort(port, "destination")
        let handle = self.handle
        let deadline = ms(timeout)
        let native: NativeStream = try await blocking(release: { $0.discard() }) {
            var stream: latchet_stream = 0
            var fd: Int32 = -1
            var error: UnsafeMutablePointer<CChar>?
            let status = target.withCString { latchet_dial(handle, $0, UInt16(port), deadline, &stream, &fd, &error) }
            try check(status, error)
            return NativeStream(stream: stream, fd: fd, peerJSON: nil)
        }
        return LatchetSocket(native: native, peer: Peer(name: target), port: port)
    }

    /// Same as `dial(_:port:timeout:)` for an address written `name:port`, for example `api:8000`.
    public func dial(_ address: String, timeout: TimeInterval? = nil) async throws -> LatchetSocket {
        let (host, port) = try splitAddress(address)
        return try await dial(host, port: port, timeout: timeout)
    }

    /// Opens a TCP connection to a target outside the network through a router
    /// member. The route has to be in this node's route list and the router has
    /// to serve it; either failure is reported before a stream is opened.
    public func dialVia(router: String, target: String, port: Int, timeout: TimeInterval? = nil) async throws -> LatchetSocket {
        try ensureOpen()
        if router.trimmingCharacters(in: .whitespaces).isEmpty {
            throw LatchetError.invalid("The router must not be empty.", hint: "Pass the name of the member that routes the connection.")
        }
        try requireTarget(target)
        try requirePort(port, "destination")
        let handle = self.handle
        let deadline = ms(timeout)
        let native: NativeStream = try await blocking(release: { $0.discard() }) {
            var stream: latchet_stream = 0
            var fd: Int32 = -1
            var error: UnsafeMutablePointer<CChar>?
            let status = router.withCString { via in
                target.withCString { latchet_dial_via(handle, via, $0, UInt16(port), deadline, &stream, &fd, &error) }
            }
            try check(status, error)
            return NativeStream(stream: stream, fd: fd, peerJSON: nil)
        }
        return LatchetSocket(native: native, peer: Peer(name: target), port: port)
    }

    /// Publishes a TCP port to the network. The port is published before this
    /// returns and withdrawn when the listener or the node is closed.
    public func listen(port: Int) async throws -> Listener {
        try ensureOpen()
        try requirePort(port, "published")
        let handle = self.handle
        let deadline = maxTimeoutMs
        let listener: latchet_listener = try await blocking(release: { latchet_listener_free($0) }) {
            var listener: latchet_listener = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_listen(handle, UInt16(port), deadline, &listener, &error)
            try check(status, error)
            return listener
        }
        let result = Listener(node: self, handle: listener, port: port)
        adopt(result)
        return result
    }

    /// Publishes `overlayPort` and forwards every connection to a local
    /// service, given as a literal `IP:PORT` such as `127.0.0.1:8000`. The
    /// node owns the service; stopping the node stops it.
    public func expose(overlayPort: Int, localAddress: String) async throws {
        try ensureOpen()
        try requirePort(overlayPort, "published")
        let handle = self.handle
        let deadline = maxTimeoutMs
        let service: latchet_service = try await blocking(release: { latchet_service_free($0) }) {
            var service: latchet_service = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = localAddress.withCString { latchet_expose(handle, UInt16(overlayPort), $0, deadline, &service, &error) }
            try check(status, error)
            return service
        }
        remember(service)
    }

    /// Listens on `127.0.0.1:localPort` and forwards every connection to
    /// `target`:`port` inside the network, so a local tool can reach a member
    /// without knowing about Latchet. Pass 0 to let the system choose a port.
    /// Returns the port that is listening. The listener is loopback only. The
    /// node owns the forward; stopping the node stops it.
    @discardableResult
    public func forward(localPort: Int = 0, to target: String, port: Int) async throws -> Int {
        try ensureOpen()
        if localPort < 0 || localPort > 65535 {
            throw LatchetError.invalid("The local port is out of range.", hint: "Pass 0 or a port between 1 and 65535.")
        }
        try requireTarget(target)
        try requirePort(port, "destination")
        let handle = self.handle
        let deadline = maxTimeoutMs
        let (service, bound): (latchet_service, UInt16) = try await blocking(release: { latchet_service_free($0.0) }) {
            var service: latchet_service = 0
            var bound: UInt16 = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = target.withCString {
                latchet_forward(handle, UInt16(localPort), $0, UInt16(port), deadline, &service, &bound, &error)
            }
            try check(status, error)
            return (service, bound)
        }
        remember(service)
        return Int(bound)
    }

    /// Same as `forward(localPort:to:port:)` for a target written `name:port`.
    @discardableResult
    public func forward(localPort: Int = 0, to address: String) async throws -> Int {
        let (host, port) = try splitAddress(address)
        return try await forward(localPort: localPort, to: host, port: port)
    }

    /// Starts the loopback proxy: an HTTP CONNECT and SOCKS5 listener on
    /// 127.0.0.1 that sends connections into the network. Hand it to an
    /// existing HTTP client; see `LoopbackProxy`. The node owns it.
    public func proxy() async throws -> LoopbackProxy {
        try ensureOpen()
        let handle = self.handle
        let deadline = maxTimeoutMs
        let (service, http, socks): (latchet_service, String, String) = try await blocking(
            release: { latchet_service_free($0.0) }
        ) {
            var service: latchet_service = 0
            var http: UnsafeMutablePointer<CChar>?
            var socks: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_proxy(handle, deadline, &service, &http, &socks, &error)
            let httpText = takeString(http)
            let socksText = takeString(socks)
            try check(status, error)
            return (service, httpText ?? "", socksText ?? "")
        }
        remember(service)
        return LoopbackProxy(httpURL: http, socks5URL: socks)
    }

    // MARK: UDP

    /// Publishes a UDP port. A datagram only arrives when this node's policy allows the sender.
    public func bindUdp(port: Int) async throws -> UdpListener {
        try ensureOpen()
        try requirePort(port, "published")
        let handle = self.handle
        let deadline = maxTimeoutMs
        let listener: latchet_udp_listener = try await blocking(release: { latchet_udp_listener_free($0) }) {
            var listener: latchet_udp_listener = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_bind_udp(handle, UInt16(port), deadline, &listener, &error)
            try check(status, error)
            return listener
        }
        let result = UdpListener(node: self, handle: listener, port: port)
        adopt(result)
        return result
    }

    /// Opens a UDP association to a port another member published.
    public func dialUdp(_ target: String, port: Int, timeout: TimeInterval? = nil) async throws -> UdpSocket {
        try ensureOpen()
        try requireTarget(target)
        try requirePort(port, "destination")
        let handle = self.handle
        let deadline = ms(timeout)
        let socket: latchet_udp_socket = try await blocking(release: { latchet_udp_socket_free($0) }) {
            var socket: latchet_udp_socket = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = target.withCString { latchet_dial_udp(handle, $0, UInt16(port), deadline, &socket, &error) }
            try check(status, error)
            return socket
        }
        let result = UdpSocket(node: self, handle: socket, peer: Peer(name: target))
        adopt(result)
        return result
    }

    /// Opens a UDP association to an external target through a router member.
    /// The route must be in this node's route list and served by the router.
    public func dialUdpVia(router: String, target: String, port: Int, timeout: TimeInterval? = nil) async throws -> UdpSocket {
        try ensureOpen()
        if router.trimmingCharacters(in: .whitespaces).isEmpty {
            throw LatchetError.invalid("The router must not be empty.", hint: "Pass the name of the member that routes the datagrams.")
        }
        try requireTarget(target)
        try requirePort(port, "destination")
        let handle = self.handle
        let deadline = ms(timeout)
        let socket: latchet_udp_socket = try await blocking(release: { latchet_udp_socket_free($0) }) {
            var socket: latchet_udp_socket = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = router.withCString { via in
                target.withCString { latchet_dial_udp_via(handle, via, $0, UInt16(port), deadline, &socket, &error) }
            }
            try check(status, error)
            return socket
        }
        let result = UdpSocket(node: self, handle: socket, peer: Peer(name: target))
        adopt(result)
        return result
    }

    // MARK: Information

    /// Finds the member behind a local address (`IP:PORT`) of an exposed connection.
    /// `local` is the address the service accepted the connection on; with both
    /// addresses the answer is for exactly this connection.
    public func whois(_ address: String, local: String? = nil) async throws -> Peer {
        try ensureOpen()
        let handle = self.handle
        let json: String? = try await blocking {
            var peer: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let ends = local.map { "\(address) \($0)" } ?? address
            let status = ends.withCString { latchet_whois(handle, $0, &peer, &error) }
            let text = takeString(peer)
            try check(status, error)
            return text
        }
        return Peer(json: json)
    }

    /// Mints a shorter lived, narrower join key for a child node and returns its
    /// token, optional `keyId`, and optional `expiresAt`.
    ///
    /// Store `keyId` (for example `"k42"`) to revoke an unused child key with
    /// `revokeChildKey(_:)` if the child fails to boot or is cancelled. The
    /// `token` is a credential: keep it out of logs.
    public func mintChildKey(tags: [String], ttl: TimeInterval, maxUses: Int = 1) async throws -> ChildKey {
        try ensureOpen()
        if tags.isEmpty {
            throw LatchetError.invalid("At least one tag is required.", hint: "Pass the tags the child node should get.")
        }
        if ttl <= 0 {
            throw LatchetError.invalid("The lifetime must be positive.", hint: "Pass the lifetime of the child node in seconds.")
        }
        if maxUses < 1 {
            throw LatchetError.invalid("maxUses must be at least 1.", hint: "Pass 1 unless the token should be shared.")
        }
        let tagsJSON = String(decoding: try JSONSerialization.data(withJSONObject: tags), as: UTF8.self)
        let seconds = UInt32(min(max(ttl, 1), Double(Int32.max)))
        let uses = UInt32(min(maxUses, Int(Int32.max)))
        let handle = self.handle
        let deadline = timeoutMillis(defaultTimeout, fallback: maxTimeoutMs)
        let json: String = try await blocking {
            var payload: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let status = tagsJSON.withCString { latchet_mint_child_key(handle, $0, seconds, uses, deadline, &payload, &error) }
            let text = takeSecretString(payload)
            try check(status, error)
            return text ?? ""
        }
        return try ChildKey(json: json)
    }

    /// Mints a shorter lived, narrower join key for a child node.
    ///
    /// Prefer `mintChildKey(tags:ttl:maxUses:)` when you need `keyId` for
    /// revocation or `expiresAt` for lifecycle tracking.
    public func mintJoinToken(tags: [String], ttl: TimeInterval, maxUses: Int = 1) async throws -> String {
        try await mintChildKey(tags: tags, ttl: ttl, maxUses: maxUses).token
    }

    /// Revokes an unused child join key previously minted by this node.
    ///
    /// Revoking a key blocks further joins with that key and immediately frees
    /// its unused delegation slot. Child nodes that already joined remain
    /// connected. Calling `revokeChildKey(_:)` more than once for the same
    /// `keyId` succeeds idempotently.
    public func revokeChildKey(_ keyId: String) async throws {
        try ensureOpen()
        let handle = self.handle
        let deadline = timeoutMillis(defaultTimeout, fallback: maxTimeoutMs)
        try await blocking {
            var error: UnsafeMutablePointer<CChar>?
            let status = keyId.withCString { latchet_revoke_child_key(handle, $0, deadline, &error) }
            try check(status, error)
        }
    }

    /// A snapshot of the node: control state, identity, visible peers and their paths.
    public func status() async throws -> Status {
        try ensureOpen()
        let handle = self.handle
        let json: String = try await blocking {
            var text: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_status_json(handle, &text, &error)
            let result = takeString(text)
            try check(status, error)
            return result ?? ""
        }
        return try Status(json: json)
    }

    /// The name the control plane assigned to this node (may carry a numeric suffix if the requested name was taken).
    public func name() async throws -> String? {
        try await status().name
    }

    /// The members this node can see.
    public func peers() async throws -> [PeerStatus] {
        try await status().peers
    }

    /// The routes advertised by router members and visible to this node.
    public func routes() async throws -> [RouteInfo] {
        try ensureOpen()
        let handle = self.handle
        let json: String = try await blocking {
            var text: UnsafeMutablePointer<CChar>?
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_routes_json(handle, &text, &error)
            let result = takeString(text)
            try check(status, error)
            return result ?? "[]"
        }
        return try RouteInfo.parseList(json: json)
    }

    /// Tells the node whether the app is in the foreground, in the background,
    /// or silently suspended. Call it from the app's lifecycle callbacks
    /// (scene phase changes in SwiftUI, `didEnterBackground` and
    /// `willEnterForeground` in UIKit). A node that is never told keeps the
    /// desktop behaviour.
    ///
    /// In `.foreground` and `.background` the node stops probing members it has
    /// no open connection traffic with and refreshes its relay session only as
    /// often as the network's NAT needs, which saves radio wake-ups. In
    /// `.background` it also closes connections that carry nothing. In
    /// `.silent` it notifies the control plane to mark this node paused,
    /// disconnects cleanly, and stops all timers so nothing is sent until
    /// `.foreground` or `.background` is set again, which reconnects at once
    /// without backoff. The call returns immediately.
    public func setPowerMode(_ mode: PowerMode) throws {
        try ensureOpen()
        let rawMode: Int32
        switch mode {
        case .foreground: rawMode = Int32(LATCHET_POWER_FOREGROUND)
        case .background: rawMode = Int32(LATCHET_POWER_BACKGROUND)
        case .silent: rawMode = Int32(LATCHET_POWER_SILENT)
        }
        var error: UnsafeMutablePointer<CChar>?
        let status = latchet_set_power_mode(handle, rawMode, &error)
        try check(status, error)
    }

    /// Round trips a small encrypted message to another member.
    ///
    /// This opens the session to the peer if there is none, checking the path,
    /// the peer identity, and that the peer answers without requiring a
    /// published port. `target` is a member name, a suffixed name, or a node id.
    public func ping(_ target: String, timeout: TimeInterval = 30) async throws {
        try ensureOpen()
        try requireTarget(target)
        let handle = self.handle
        let deadline = timeoutMillis(timeout, fallback: maxTimeoutMs)
        try await blocking {
            var error: UnsafeMutablePointer<CChar>?
            let status = target.withCString { latchet_ping(handle, $0, deadline, &error) }
            try check(status, error)
        }
    }

    /// Reports lifecycle changes for the node (`.stateChanged`, `.reconnecting`,
    /// `.reconnected`, `.resumed`, `.peerChanged`).
    ///
    /// Events are driven by the bounded native event stream without periodic
    /// `status()` polling while idle. A process freeze (such as an app suspended
    /// in the background) is detected by a wall-clock jump and reported as
    /// `.resumed(pausedMs:)`.
    public func events(interval: TimeInterval = 1) -> AsyncThrowingStream<NodeEvent, Error> {
        Node.makeEventStream(
            interval: interval,
            subscribe: { try await self.subscribeEventStream() },
            next: { subscription, timeoutMs in try await Node.nextEventJSON(subscription, timeoutMs: timeoutMs) },
            closeStream: { subscription in subscription.close() },
            fetchStatus: { try await self.status() },
            isNodeClosed: { self.isClosed }
        )
    }

    /// Subscribes to the node's bounded native event stream (`netmap`,
    /// `netmap_rejected`, `control`, `path`, `connection`, `udp_drop`,
    /// `ingress`, `shutdown_incomplete`, `lagged`).
    ///
    /// Events are pulled on demand as the caller iterates, so memory stays
    /// bounded and a slow reader receives `NativeEvent(kind: "lagged", missed: ...)`
    /// from the native stream. When the node shuts down, the stream delivers the
    /// events of that shutdown and then ends.
    public func nativeEvents() -> AsyncThrowingStream<NativeEvent, Error> {
        Node.makeNativeEventStream(
            subscribe: { try await self.subscribeEventStream() },
            next: { subscription, timeoutMs in try await Node.nextEventJSON(subscription, timeoutMs: timeoutMs) },
            closeStream: { subscription in subscription.close() },
            isNodeClosed: { self.isClosed }
        )
    }

    private func subscribeEventStream() async throws -> EventSubscription {
        try ensureOpen()
        let nodeHandle = self.handle
        let streamHandle: latchet_event_stream = try await blocking(release: { latchet_events_free($0) }) {
            var stream: latchet_event_stream = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_events_subscribe(nodeHandle, &stream, &error)
            try check(status, error)
            return stream
        }
        let subscription = EventSubscription(node: self, handle: streamHandle)
        adopt(subscription)
        if isClosed {
            subscription.close()
            throw LatchetError.closed("node")
        }
        return subscription
    }

    private static func nextEventJSON(_ subscription: EventSubscription, timeoutMs: Int32) async throws -> String? {
        let streamHandle = subscription.handle
        return try await blocking {
            var text: UnsafeMutablePointer<CChar>?
            var ended: Int32 = 0
            var error: UnsafeMutablePointer<CChar>?
            let status = latchet_events_next(streamHandle, timeoutMs, &text, &ended, &error)
            let payload = takeString(text)
            try check(status, error)
            return ended != 0 ? nil : payload
        }
    }

    static func makeNativeEventStream<S: Sendable>(
        subscribe: @escaping @Sendable () async throws -> S,
        next: @escaping @Sendable (S, Int32) async throws -> String?,
        closeStream: @escaping @Sendable (S) -> Void,
        isNodeClosed: @escaping @Sendable () -> Bool
    ) -> AsyncThrowingStream<NativeEvent, Error> {
        let puller = NativeEventPuller(
            subscribe: subscribe,
            next: next,
            closeStream: closeStream,
            isNodeClosed: isNodeClosed
        )
        return AsyncThrowingStream {
            try await puller.next()
        }
    }

    static func makeEventStream<S: Sendable>(
        interval: TimeInterval = 1,
        subscribe: @escaping @Sendable () async throws -> S,
        next: @escaping @Sendable (S, Int32) async throws -> String?,
        closeStream: @escaping @Sendable (S) -> Void,
        fetchStatus: @escaping @Sendable () async throws -> Status,
        isNodeClosed: @escaping @Sendable () -> Bool,
        nowMs: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) -> AsyncThrowingStream<NodeEvent, Error> {
        let puller = LifecycleEventPuller(
            interval: interval,
            subscribe: subscribe,
            next: next,
            closeStream: closeStream,
            fetchStatus: fetchStatus,
            isNodeClosed: isNodeClosed,
            nowMs: nowMs
        )
        return AsyncThrowingStream {
            try await puller.next()
        }
    }
}

private final class NativeEventPuller<S: Sendable>: @unchecked Sendable {
    private let subscribe: @Sendable () async throws -> S
    private let nextRaw: @Sendable (S, Int32) async throws -> String?
    private let isNodeClosed: @Sendable () -> Bool
    private let slot: EventStreamSlot<S>
    private var subscription: S?
    private var finished = false

    init(
        subscribe: @escaping @Sendable () async throws -> S,
        next: @escaping @Sendable (S, Int32) async throws -> String?,
        closeStream: @escaping @Sendable (S) -> Void,
        isNodeClosed: @escaping @Sendable () -> Bool
    ) {
        self.subscribe = subscribe
        self.nextRaw = next
        self.isNodeClosed = isNodeClosed
        self.slot = EventStreamSlot(closeStream: closeStream)
    }

    deinit {
        slot.cancel()
    }

    func next() async throws -> NativeEvent? {
        if finished || Task.isCancelled {
            slot.cancel()
            return nil
        }
        let sub: S
        if let existing = subscription {
            sub = existing
        } else {
            do {
                let opened = try await subscribe()
                guard slot.install(opened) else {
                    finished = true
                    return nil
                }
                subscription = opened
                sub = opened
            } catch {
                finished = true
                slot.cancel()
                if isNodeClosed() || Task.isCancelled || (error as? LatchetError)?.code == "closed" {
                    return nil
                }
                throw error
            }
        }

        while !Task.isCancelled {
            let raw: String?
            do {
                raw = try await withTaskCancellationHandler {
                    try await nextRaw(sub, maxTimeoutMs)
                } onCancel: {
                    slot.cancel()
                }
            } catch let error as LatchetError {
                if error.isTimeout && !Task.isCancelled {
                    continue
                }
                finished = true
                slot.cancel()
                if isNodeClosed() || Task.isCancelled || error.code == "closed" || error.code == "cancelled" {
                    return nil
                }
                throw error
            } catch is CancellationError {
                finished = true
                slot.cancel()
                return nil
            } catch {
                finished = true
                slot.cancel()
                if isNodeClosed() || Task.isCancelled { return nil }
                throw error
            }
            guard let json = raw else {
                finished = true
                slot.cancel()
                return nil
            }
            return try NativeEvent.parse(json: json)
        }
        finished = true
        slot.cancel()
        return nil
    }
}

private final class LifecycleEventPuller<S: Sendable>: @unchecked Sendable {
    private let waitMs: Int32
    private let gapMs: Int64
    private let subscribe: @Sendable () async throws -> S
    private let nextRaw: @Sendable (S, Int32) async throws -> String?
    private let fetchStatus: @Sendable () async throws -> Status
    private let isNodeClosed: @Sendable () -> Bool
    private let nowMs: @Sendable () -> Int64
    private let slot: EventStreamSlot<S>

    private var subscription: S?
    private var previous: Status?
    private var wasDown = false
    private var pending: [NodeEvent] = []
    private var finished = false

    init(
        interval: TimeInterval,
        subscribe: @escaping @Sendable () async throws -> S,
        next: @escaping @Sendable (S, Int32) async throws -> String?,
        closeStream: @escaping @Sendable (S) -> Void,
        fetchStatus: @escaping @Sendable () async throws -> Status,
        isNodeClosed: @escaping @Sendable () -> Bool,
        nowMs: @escaping @Sendable () -> Int64
    ) {
        let clampedInterval = max(interval, 0.25)
        let intervalMs = Int64((clampedInterval * 1000).rounded())
        self.waitMs = Int32(min(max(intervalMs, 250), Int64(maxTimeoutMs)))
        self.gapMs = max(intervalMs * 5, 5_000)
        self.subscribe = subscribe
        self.nextRaw = next
        self.fetchStatus = fetchStatus
        self.isNodeClosed = isNodeClosed
        self.nowMs = nowMs
        self.slot = EventStreamSlot(closeStream: closeStream)
    }

    deinit {
        slot.cancel()
    }

    func next() async throws -> NodeEvent? {
        if !pending.isEmpty {
            return pending.removeFirst()
        }
        if finished || Task.isCancelled {
            slot.cancel()
            return nil
        }

        if subscription == nil {
            do {
                let opened = try await subscribe()
                guard slot.install(opened) else {
                    finished = true
                    return nil
                }
                subscription = opened
                let initial = try await fetchStatus()
                previous = initial
                pending.append(.stateChanged(previous: nil, state: initial.state, status: initial))
                if initial.state == "reconnecting" {
                    pending.append(.reconnecting(attempt: initial.attempt, delayMs: initial.delayMs))
                }
                return pending.removeFirst()
            } catch {
                finished = true
                slot.cancel()
                if isNodeClosed() || Task.isCancelled || (error as? LatchetError)?.code == "closed" {
                    return nil
                }
                throw error
            }
        }

        guard let sub = subscription else { return nil }

        while !Task.isCancelled {
            var timedOut = false
            var raw: String?
            // Take the wall-clock timestamp right before the native wait so
            // work in the caller's loop body never counts as a process freeze.
            let startedMs = nowMs()
            do {
                raw = try await withTaskCancellationHandler {
                    try await nextRaw(sub, waitMs)
                } onCancel: {
                    slot.cancel()
                }
            } catch let error as LatchetError {
                if error.isTimeout && !Task.isCancelled {
                    timedOut = true
                } else {
                    finished = true
                    slot.cancel()
                    if isNodeClosed() || Task.isCancelled || error.code == "closed" || error.code == "cancelled" {
                        return nil
                    }
                    throw error
                }
            } catch is CancellationError {
                finished = true
                slot.cancel()
                return nil
            } catch {
                finished = true
                slot.cancel()
                if isNodeClosed() || Task.isCancelled { return nil }
                throw error
            }

            let elapsed = nowMs() - startedMs
            // Wall time keeps running while the process is frozen; a monotonic clock may not.
            let resumed = elapsed > gapMs
            if resumed {
                let paused = max(Int(elapsed - Int64(waitMs)), 0)
                pending.append(.resumed(pausedMs: paused))
            }

            if timedOut {
                if !resumed {
                    continue
                }
            } else if raw == nil {
                finished = true
                slot.cancel()
                return pending.isEmpty ? nil : pending.removeFirst()
            }

            let shouldRefresh: Bool
            if let json = raw {
                let event = try NativeEvent.parse(json: json)
                shouldRefresh = resumed || event.kind == "control" || event.kind == "netmap" || event.kind == "lagged"
            } else {
                shouldRefresh = resumed
            }
            if shouldRefresh {
                let current: Status
                do {
                    current = try await fetchStatus()
                } catch {
                    finished = true
                    slot.cancel()
                    if isNodeClosed() || Task.isCancelled || (error as? LatchetError)?.code == "closed" {
                        return pending.isEmpty ? nil : pending.removeFirst()
                    }
                    throw error
                }
                if previous == nil || previous?.state != current.state {
                    pending.append(.stateChanged(previous: previous?.state, state: current.state, status: current))
                    if current.state == "reconnecting" {
                        pending.append(.reconnecting(attempt: current.attempt, delayMs: current.delayMs))
                    }
                    if current.state != "registered" && previous != nil { wasDown = true }
                    if current.state == "registered" && wasDown {
                        wasDown = false
                        pending.append(.reconnected(current))
                    }
                }
                if let before = previous {
                    var old: [String: Bool] = [:]
                    for peer in before.peers { old[peer.peer.key] = peer.online }
                    for peer in current.peers {
                        let was = old[peer.peer.key]
                        if was != peer.online && (was != nil || peer.online) {
                            pending.append(.peerChanged(peer.peer, online: peer.online))
                        }
                    }
                }
                previous = current
            }

            if !pending.isEmpty {
                return pending.removeFirst()
            }
        }
        finished = true
        slot.cancel()
        return nil
    }
}

private final class EventSubscription: @unchecked Sendable, Releasable {
    private weak var node: Node?
    let handle: latchet_event_stream
    private let lock = NSLock()
    private var closed = false

    init(node: Node, handle: latchet_event_stream) {
        self.node = node
        self.handle = handle
    }

    deinit {
        close()
    }

    func close() {
        let first = lock.locked { () -> Bool in
            let was = closed
            closed = true
            return !was
        }
        guard first else { return }
        var error: UnsafeMutablePointer<CChar>?
        checkClose(latchet_events_close(handle, &error), error, "event stream")
        node?.forget(self)
    }
}

private final class EventStreamSlot<S: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private let closeStream: @Sendable (S) -> Void
    private var subscription: S?
    private var cancelled = false

    init(closeStream: @escaping @Sendable (S) -> Void) {
        self.closeStream = closeStream
    }

    func install(_ sub: S) -> Bool {
        let shouldClose = lock.locked { () -> Bool in
            if cancelled { return true }
            subscription = sub
            return false
        }
        if shouldClose {
            closeStream(sub)
            return false
        }
        return true
    }

    func cancel() {
        let sub = lock.locked { () -> S? in
            cancelled = true
            let current = subscription
            subscription = nil
            return current
        }
        if let sub {
            closeStream(sub)
        }
    }
}

/// A published TCP port that accepts connections from the network.
public final class Listener: @unchecked Sendable, Releasable {
    private weak var node: Node?
    private let handle: latchet_listener
    private let lock = NSLock()
    private var closed = false

    /// The published port.
    public let port: Int

    init(node: Node, handle: latchet_listener, port: Int) {
        self.node = node
        self.handle = handle
        self.port = port
    }

    deinit {
        close()
    }

    public var isClosed: Bool { lock.locked { closed } }

    /// Waits for the next connection. Throws `LatchetError` with the code
    /// `closed` when the listener is closed while waiting. Only one accept may
    /// wait on a listener at a time.
    public func accept() async throws -> LatchetSocket {
        let handle = self.handle
        while true {
            if isClosed { throw LatchetError.closed("listener") }
            do {
                let native: NativeStream = try await blocking(release: { $0.discard() }) {
                    var stream: latchet_stream = 0
                    var fd: Int32 = -1
                    var peer: UnsafeMutablePointer<CChar>?
                    var error: UnsafeMutablePointer<CChar>?
                    let status = latchet_accept(handle, maxTimeoutMs, &stream, &fd, &peer, &error)
                    let peerJSON = takeString(peer)
                    try check(status, error)
                    return NativeStream(stream: stream, fd: fd, peerJSON: peerJSON)
                }
                return LatchetSocket(native: native, peer: Peer(json: native.peerJSON), port: port)
            } catch let error as LatchetError {
                if isClosed { throw LatchetError.closed("listener") }
                // A long wait is normal for an idle listener; the library needs
                // a deadline, so wait again instead of reporting it.
                if error.isTimeout { continue }
                throw error
            }
        }
    }

    /// The accepted connections as a sequence; it ends when the listener is closed.
    public var connections: AsyncThrowingStream<LatchetSocket, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                while !Task.isCancelled && !self.isClosed {
                    do {
                        continuation.yield(try await self.accept())
                    } catch {
                        if self.isClosed || error is CancellationError {
                            continuation.finish()
                        } else {
                            continuation.finish(throwing: error)
                        }
                        return
                    }
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    /// Stops publishing the port. Connections already accepted stay open until they are closed.
    public func close() {
        let first = lock.locked { () -> Bool in
            let was = closed
            closed = true
            return !was
        }
        guard first else { return }
        var error: UnsafeMutablePointer<CChar>?
        checkClose(latchet_listener_close(handle, &error), error, "listener")
        node?.forget(self)
    }
}
