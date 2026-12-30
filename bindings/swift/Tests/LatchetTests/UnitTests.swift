import Foundation
import XCTest

@testable import Latchet

/// Checks that need no network: parsing, argument checks and the descriptor
/// stream over a local socket pair.
final class UnitTests: XCTestCase {
    func testErrorsCarryCodeMessageAndHint() {
        let json = #"{"code":"port_not_published","message":"The port is not published.","hint":"Ask the owner."}"#
        let error = LatchetError(status: 1, json: json)
        XCTAssertEqual(error.code, "port_not_published")
        XCTAssertEqual(error.detail, "The port is not published.")
        XCTAssertEqual(error.hint, "Ask the owner.")
        XCTAssertFalse(error.isRetryable)
        XCTAssertTrue(LatchetError(status: 3, json: #"{"code":"timeout","message":"m","hint":"h"}"#).isTimeout)
        XCTAssertEqual(LatchetError(status: 1, json: nil).code, "unknown")
        XCTAssertEqual(LatchetError(status: 1, json: "not json").code, "unknown")
        XCTAssertTrue(error.description.contains("Ask the owner."))
    }

    func testPeerAndStatusParse() throws {
        let peer = Peer(json: #"{"key":"k","name":"n","tags":["t"],"ip6":"fd81:a0f3:8d5a::2"}"#)
        XCTAssertEqual(peer, Peer(key: "k", name: "n", tags: ["t"], ip6: "fd81:a0f3:8d5a::2"))
        XCTAssertEqual(Peer(json: nil), Peer())
        let status = try Status(json: """
            {"state":"reconnecting","node_id":"id","name":"me","ip6":"fd81:a0f3:8d5a::1","network":{"id":"n1","suffix":"lab-net","name":"lab"},
             "map_version":3,"peers":[{"key":"p","name":"q","tags":[],"ip6":"fd81:a0f3:8d5a::3","online":true,"path":"relay","rtt_ms":12,"services":[{"proto":"tcp","port":5432,"available":true},{"proto":"udp","port":5353},{"proto":"tcp","port":8080,"available":false}]},{"key":"p2","name":"r","shared":true,"tags":[],"ip6":"fd81:a0f3:8d5a::4","online":false,"paused":true,"path":null,"rtt_ms":null,"services":[]}],
             "stats":{"udp_send_dropped":2},"attempt":4,"delay_ms":500,"code":"network"}
            """)
        XCTAssertEqual(status.state, "reconnecting")
        XCTAssertEqual(status.network, Network(id: "n1", suffix: "lab-net", name: "lab"))
        XCTAssertEqual(status.peers.first?.rttMs, 12)
        XCTAssertEqual(status.peers.first?.path, "relay")
        XCTAssertEqual(status.peers.first?.paused, false)
        XCTAssertEqual(status.peers.first?.services, [
            PeerService(proto: "tcp", port: 5432, available: true),
            PeerService(proto: "udp", port: 5353, available: nil),
            PeerService(proto: "tcp", port: 8080, available: false),
        ])
        XCTAssertEqual(status.peers.last?.paused, true)
        XCTAssertEqual(status.peers.last?.services, [])
        XCTAssertEqual(status.peers.map(\.peer.shared), [false, true])
        // Source-compatibility check: omitting `services` defaults to [].
        let compat = PeerStatus(peer: peer, online: true, path: nil, rttMs: nil)
        XCTAssertEqual(compat.services, [])
        XCTAssertEqual(status.stats.udpSendDropped, 2)
        XCTAssertEqual(status.code, "network")
        XCTAssertThrowsError(try Status(json: "{"))
    }

    func testAFailedStatusCarriesTheReason() throws {
        let status = try Status(json: """
            {"state":"failed","error":{"code":"node_removed","message":"m","hint":"h"},"node_id":"id","name":"me",
             "ip6":"fd81:a0f3:8d5a::1","network":null,"map_version":3,"peers":[],"stats":{}}
            """)
        XCTAssertEqual(status.state, "failed")
        XCTAssertEqual(status.code, "node_removed")
    }

    func testRoutesAndNativeEventsParse() throws {
        let routes = try RouteInfo.parseList(
            json: #"[{"name":"corp","via":"aa","targets":["10.0.0.0/8"],"ports":["53","443"],"standby":["bb"]}]"#
        )
        XCTAssertEqual(routes, [RouteInfo(name: "corp", via: "aa", targets: ["10.0.0.0/8"], ports: ["53", "443"], standby: ["bb"])])

        let path = try NativeEvent.parse(json: #"{"kind":"path","peer":"aa","path":"direct","rtt_ms":12}"#)
        XCTAssertEqual(path.kind, "path")
        XCTAssertEqual(path.peer, "aa")
        XCTAssertEqual(path.path, "direct")
        XCTAssertEqual(path.rttMs, 12)
        XCTAssertNil(path.fallbackReason)

        let relayed = try NativeEvent.parse(
            json: #"{"kind":"path","peer":"aa","path":"relay-tcp:r1","rtt_ms":28,"fallback_reason":"udp_blocked"}"#
        )
        XCTAssertEqual(relayed.kind, "path")
        XCTAssertEqual(relayed.peer, "aa")
        XCTAssertEqual(relayed.path, "relay-tcp:r1")
        XCTAssertEqual(relayed.rttMs, 28)
        XCTAssertEqual(relayed.fallbackReason, "udp_blocked")

        let conn = try NativeEvent.parse(
            json: #"{"kind":"connection","peer":"aa","proto":"tcp","port":443,"result":"allowed","ts":1700000000}"#
        )
        XCTAssertEqual(conn.kind, "connection")
        XCTAssertEqual(conn.peer, "aa")
        XCTAssertEqual(conn.proto, "tcp")
        XCTAssertEqual(conn.port, 443)
        XCTAssertEqual(conn.result, "allowed")
        XCTAssertEqual(conn.ts, 1700000000)

        let drop = try NativeEvent.parse(
            json: #"{"kind":"udp_drop","reason":"udp_receive_dropped","peer":null,"port":53,"ts":1700000001}"#
        )
        XCTAssertEqual(drop.kind, "udp_drop")
        XCTAssertEqual(drop.reason, "udp_receive_dropped")
        XCTAssertNil(drop.peer)
        XCTAssertEqual(drop.port, 53)
        XCTAssertEqual(drop.ts, 1700000001)

        let dropWithPeer = try NativeEvent.parse(
            json: #"{"kind":"udp_drop","reason":"udp_send_dropped","peer":"aa","port":5353,"ts":1700000002}"#
        )
        XCTAssertEqual(dropWithPeer.kind, "udp_drop")
        XCTAssertEqual(dropWithPeer.reason, "udp_send_dropped")
        XCTAssertEqual(dropWithPeer.peer, "aa")
        XCTAssertEqual(dropWithPeer.port, 5353)

        let incomplete = try NativeEvent.parse(
            json: #"{"kind":"shutdown_incomplete","undelivered_bytes":512,"streams":1}"#
        )
        XCTAssertEqual(incomplete.kind, "shutdown_incomplete")
        XCTAssertEqual(incomplete.undeliveredBytes, 512)
        XCTAssertEqual(incomplete.streams, 1)

        let lagged = try NativeEvent.parse(json: #"{"kind":"lagged","missed":4}"#)
        XCTAssertEqual(lagged.kind, "lagged")
        XCTAssertEqual(lagged.missed, 4)
    }

    func testChildKeyParsesAndRedacts() throws {
        let key = try ChildKey(json: #"{"token":"latchet1.secret-child-token","key_id":"k42","expires_at":1700000000}"#)
        XCTAssertEqual(key.token, "latchet1.secret-child-token")
        XCTAssertEqual(key.keyId, "k42")
        XCTAssertEqual(key.expiresAt, 1_700_000_000)
        XCTAssertFalse(key.description.contains("secret-child-token"))
        XCTAssertFalse(key.debugDescription.contains("secret-child-token"))
        XCTAssertTrue(key.description.contains("<redacted>"))
        XCTAssertTrue(key.description.contains("k42"))

        let legacy = try ChildKey(json: #"{"token":"latchet1.legacy","key_id":null,"expires_at":null}"#)
        XCTAssertEqual(legacy.token, "latchet1.legacy")
        XCTAssertNil(legacy.keyId)
        XCTAssertNil(legacy.expiresAt)
    }

    func testNativeEventStreamPullsOnDemandAndDeliversLagged() async throws {
        final class PullCounter: @unchecked Sendable {
            private let lock = NSLock()
            var pulls = 0
            var closed = false

            func nextPull() -> Int {
                lock.lock()
                defer { lock.unlock() }
                let current = pulls
                pulls += 1
                return current
            }

            func markClosed() {
                lock.lock()
                closed = true
                lock.unlock()
            }
        }

        let state = PullCounter()
        let stream = Node.makeNativeEventStream(
            subscribe: { 1 },
            next: { _, _ in
                switch state.nextPull() {
                case 0:
                    return #"{"kind":"path","peer":"aa","path":"direct","rtt_ms":9}"#
                case 1:
                    return #"{"kind":"lagged","missed":5}"#
                default:
                    return nil
                }
            },
            closeStream: { _ in state.markClosed() },
            isNodeClosed: { false }
        )

        var iterator = stream.makeAsyncIterator()
        XCTAssertEqual(state.pulls, 0, "nativeEvents() must not pull ahead before the reader awaits")
        let first = try await iterator.next()
        XCTAssertEqual(first?.kind, "path")
        XCTAssertEqual(state.pulls, 1, "reading one event must pull only once so backpressure reaches the native queue")
        let second = try await iterator.next()
        XCTAssertEqual(second?.kind, "lagged")
        XCTAssertEqual(second?.missed, 5)
        let end = try await iterator.next()
        XCTAssertNil(end)
        XCTAssertTrue(state.closed, "ending iteration must close the native event stream handle")
    }

    func testLifecycleEventStreamEmitsResumedWithoutIdlePolling() async throws {
        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            var statusCalls = 0
            var step = 0
            var clockMs: Int64 = 1_000
            var closed = false

            func nextStep() -> Int {
                lock.lock()
                defer { lock.unlock() }
                let current = step
                step += 1
                return current
            }

            func advance(by ms: Int64) {
                lock.lock()
                clockMs += ms
                lock.unlock()
            }

            func now() -> Int64 {
                lock.lock()
                defer { lock.unlock() }
                return clockMs
            }

            func recordStatus() {
                lock.lock()
                statusCalls += 1
                lock.unlock()
            }

            func markClosed() {
                lock.lock()
                closed = true
                lock.unlock()
            }
        }

        let state = Counter()
        let initial = try Status(
            json: #"{"state":"registered","node_id":"id","name":"me","ip6":"fd00::1","network":null,"map_version":1,"peers":[],"stats":{},"attempt":0,"delay_ms":0,"code":null}"#
        )
        let stream = Node.makeEventStream(
            interval: 0.25,
            subscribe: { 1 },
            next: { _, _ in
                switch state.nextStep() {
                case 0:
                    state.advance(by: 250)
                    throw LatchetError(status: 3, json: #"{"code":"timeout","message":"idle","hint":""}"#)
                case 1:
                    // Simulate an 8-second process freeze.
                    state.advance(by: 8_000)
                    throw LatchetError(status: 3, json: #"{"code":"timeout","message":"idle","hint":""}"#)
                default:
                    return nil
                }
            },
            closeStream: { _ in state.markClosed() },
            fetchStatus: {
                state.recordStatus()
                return initial
            },
            isNodeClosed: { false },
            nowMs: { state.now() }
        )

        var collected: [NodeEvent] = []
        for try await event in stream {
            collected.append(event)
        }

        XCTAssertEqual(state.statusCalls, 2, "idle timeouts must not poll status(); only initial and post-resume refresh should")
        XCTAssertTrue(state.closed, "ending iteration must close the native event stream handle")
        XCTAssertEqual(collected.count, 2)
        if case .stateChanged(_, let st, _) = collected[0] {
            XCTAssertEqual(st, "registered")
        } else {
            XCTFail("expected initial stateChanged")
        }
        if case .resumed(let pausedMs) = collected[1] {
            XCTAssertGreaterThanOrEqual(pausedMs, 5_000)
        } else {
            XCTFail("expected resumed after freeze")
        }
    }

    func testLifecycleEventStreamDoesNotEmitResumedOnSlowLoopBody() async throws {
        final class State: @unchecked Sendable {
            private let lock = NSLock()
            var step = 0
            var clockMs: Int64 = 1_000

            func nextStep() -> Int {
                lock.lock()
                defer { lock.unlock() }
                let current = step
                step += 1
                return current
            }

            func advance(by ms: Int64) {
                lock.lock()
                clockMs += ms
                lock.unlock()
            }

            func now() -> Int64 {
                lock.lock()
                defer { lock.unlock() }
                return clockMs
            }
        }

        let state = State()
        let initial = try Status(
            json: #"{"state":"registered","node_id":"id","name":"me","ip6":"fd00::1","network":null,"map_version":1,"peers":[],"stats":{},"attempt":0,"delay_ms":0,"code":null}"#
        )
        let reconnecting = try Status(
            json: #"{"state":"reconnecting","node_id":"id","name":"me","ip6":"fd00::1","network":null,"map_version":1,"peers":[],"stats":{},"attempt":1,"delay_ms":500,"code":"network"}"#
        )
        let statusIndex = State()
        let stream = Node.makeEventStream(
            interval: 0.25,
            subscribe: { 1 },
            next: { _, _ in
                switch state.nextStep() {
                case 0:
                    state.advance(by: 10)
                    return #"{"kind":"control","state":"reconnecting","attempt":1,"delay_ms":500,"code":"network"}"#
                case 1:
                    state.advance(by: 250)
                    throw LatchetError(status: 3, json: #"{"code":"timeout","message":"idle","hint":""}"#)
                default:
                    return nil
                }
            },
            closeStream: { _ in },
            fetchStatus: {
                statusIndex.nextStep() == 0 ? initial : reconnecting
            },
            isNodeClosed: { false },
            nowMs: { state.now() }
        )

        var collected: [NodeEvent] = []
        for try await event in stream {
            collected.append(event)
            // Simulate a slow caller loop body taking longer than gapMs (5s).
            state.advance(by: 10_000)
        }

        XCTAssertFalse(
            collected.contains { if case .resumed = $0 { return true } else { return false } },
            "a slow loop body between waits must not be reported as .resumed: \(collected)"
        )
        XCTAssertEqual(collected.count, 3)
    }

    func testLifecycleEventStreamRefreshesStatusAfterLaggedEvent() async throws {
        final class State: @unchecked Sendable {
            private let lock = NSLock()
            var statusCalls = 0
            var step = 0

            func nextStep() -> Int {
                lock.lock()
                defer { lock.unlock() }
                let current = step
                step += 1
                return current
            }

            func nextStatusCall() -> Int {
                lock.lock()
                defer { lock.unlock() }
                statusCalls += 1
                return statusCalls
            }
        }

        let state = State()
        let initial = try Status(
            json: #"{"state":"registered","node_id":"id","name":"me","ip6":"fd00::1","network":null,"map_version":1,"peers":[{"key":"p1","name":"api","tags":[],"ip6":"fd00::2","online":false,"path":null,"rtt_ms":null}],"stats":{},"attempt":0,"delay_ms":0,"code":null}"#
        )
        let afterLag = try Status(
            json: #"{"state":"reconnecting","node_id":"id","name":"me","ip6":"fd00::1","network":null,"map_version":2,"peers":[{"key":"p1","name":"api","tags":[],"ip6":"fd00::2","online":true,"path":"direct","rtt_ms":4}],"stats":{},"attempt":2,"delay_ms":500,"code":"network"}"#
        )
        let stream = Node.makeEventStream(
            interval: 0.25,
            subscribe: { 1 },
            next: { _, _ in
                switch state.nextStep() {
                case 0:
                    return #"{"kind":"lagged","missed":7}"#
                default:
                    return nil
                }
            },
            closeStream: { _ in },
            fetchStatus: {
                state.nextStatusCall() == 1 ? initial : afterLag
            },
            isNodeClosed: { false },
            nowMs: { 1_000 }
        )

        var collected: [NodeEvent] = []
        for try await event in stream {
            collected.append(event)
        }

        XCTAssertEqual(state.statusCalls, 2, "lagged event must re-read status()")
        XCTAssertEqual(collected.count, 4)
        if case .stateChanged(let prev, let cur, _) = collected[1] {
            XCTAssertEqual(prev, "registered")
            XCTAssertEqual(cur, "reconnecting")
        } else {
            XCTFail("expected stateChanged after lagged event")
        }
        if case .reconnecting(let attempt, let delayMs) = collected[2] {
            XCTAssertEqual(attempt, 2)
            XCTAssertEqual(delayMs, 500)
        } else {
            XCTFail("expected reconnecting after lagged event")
        }
        if case .peerChanged(let peer, let online) = collected[3] {
            XCTAssertEqual(peer.key, "p1")
            XCTAssertTrue(online)
        } else {
            XCTFail("expected peerChanged after lagged event")
        }
    }

    func testAddressesSplitAtTheLastColon() throws {
        XCTAssertEqual(try splitAddress("api:8000").host, "api")
        XCTAssertEqual(try splitAddress("api:8000").port, 8000)
        XCTAssertEqual(try splitAddress("[fd00::1]:80").host, "fd00::1")
        XCTAssertEqual(try splitAddress("[fd00::1]:80").port, 80)
        XCTAssertThrowsError(try splitAddress("api"))
        XCTAssertThrowsError(try splitAddress("api:http"))
        XCTAssertThrowsError(try splitAddress(":80"))
    }

    func testProxyUrlGivesAnAddressAndCredentials() {
        let proxy = LoopbackProxy(httpURL: "http://tok:en@127.0.0.1:4321", socks5URL: "socks5://tok:en@127.0.0.1:4322")
        XCTAssertEqual(proxy.host, "127.0.0.1")
        XCTAssertEqual(proxy.port, 4321)
        XCTAssertEqual(proxy.username, "tok")
        XCTAssertEqual(proxy.password, "en")
        XCTAssertEqual(proxy.authorization, "Basic " + Data("tok:en".utf8).base64EncodedString())
        XCTAssertFalse(proxy.description.contains("tok"))
    }

    func testTimeoutsAreClampedToWhatTheLibraryTakes() {
        XCTAssertEqual(timeoutMillis(0.001, fallback: 5), 1)
        XCTAssertEqual(timeoutMillis(0, fallback: 5), 1)
        XCTAssertEqual(timeoutMillis(3600, fallback: 5), maxTimeoutMs)
        XCTAssertEqual(timeoutMillis(nil, fallback: 7), 7)
        XCTAssertEqual(timeoutMillis(.infinity, fallback: 7), 7)
        XCTAssertEqual(timeoutMillis(1.5, fallback: 7), 1500)
    }

    /// A phone app writes to sockets the other side has dropped all the time.
    /// The write has to fail with an error; a signal here would end the app.
    func testWritingToAClosedPeerFailsInsteadOfRaisingSigpipe() async throws {
        let (a, b) = try pair()
        defer { a.close() }
        #if canImport(Darwin)
        var option: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        XCTAssertEqual(getsockopt(a.fd, SOL_SOCKET, SO_NOSIGPIPE, &option, &length), 0)
        XCTAssertEqual(option, 1, "SO_NOSIGPIPE is set on every stream descriptor")
        #endif
        b.close()
        try await Task.sleep(nanoseconds: 200_000_000)
        var failed = false
        for _ in 0..<20 where !failed {
            do {
                try await a.write(Data(repeating: 1, count: 4096))
            } catch is LatchetError {
                failed = true
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(failed, "a write to a closed peer reports an error")
    }

    // MARK: the descriptor stream

    private func pair() throws -> (FdStream, FdStream) {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, streamSocketType, 0, &fds), 0)
        return (FdStream(fd: fds[0]), FdStream(fd: fds[1]))
    }

    func testBytesCrossTheStreamBothWays() async throws {
        let (a, b) = try pair()
        defer { a.close(); b.close() }
        try await a.write(Data("ping".utf8))
        var got = Data()
        while got.count < 4, let chunk = try await b.read(upTo: 1024) { got.append(chunk) }
        XCTAssertEqual(String(decoding: got, as: UTF8.self), "ping")
        try await b.write(Data("pong".utf8))
        let back = try await a.read(upTo: 2)
        XCTAssertEqual(back?.count, 2, "a read returns at most what was asked for")
        let rest = try await a.read(upTo: 1024)
        XCTAssertEqual(rest?.count, 2)
    }

    func testALargeWriteArrivesWholeAndHalfCloseEndsTheReader() async throws {
        let (a, b) = try pair()
        defer { a.close(); b.close() }
        let data = payload(1024 * 1024)
        let writer = Task {
            try await a.write(data)
            try a.shutdown(1)
        }
        var received = Data()
        while let chunk = try await b.read(upTo: 64 * 1024) { received.append(chunk) }
        try await writer.value
        XCTAssertEqual(received, data)
        let again = try await b.read(upTo: 10)
        XCTAssertNil(again, "the end of the stream stays the end")
        // The other direction still works after a half-close.
        try await b.write(Data("still".utf8))
        let reply = try await a.read(upTo: 10)
        XCTAssertEqual(reply.map { String(decoding: $0, as: UTF8.self) }, "still")
    }

    func testFullDuplexEchoAcrossManyReadChunks() async throws {
        let (client, server) = try pair()
        defer { client.close(); server.close() }
        let data = payload(1024 * 1024)
        let echo = Task {
            while let chunk = try await server.read(upTo: 8192) {
                try await server.write(chunk)
            }
            try server.shutdown(1)
        }
        let writer = Task {
            try await client.write(data)
            try client.shutdown(1)
        }
        var received = Data()
        while let chunk = try await client.read(upTo: 65536) { received.append(chunk) }
        try await writer.value
        try await echo.value
        XCTAssertEqual(received, data)
    }

    func testClosingWakesAReadThatIsWaiting() async throws {
        let (a, b) = try pair()
        defer { b.close() }
        let waiting = Task { () -> String in
            do {
                _ = try await a.read(upTo: 10)
                return "data"
            } catch let error as LatchetError {
                return error.code
            } catch {
                return "\(error)"
            }
        }
        try await Task.sleep(nanoseconds: 300_000_000)
        a.close()
        let outcome = await waiting.value
        XCTAssertEqual(outcome, "closed")
        do {
            try await a.write(Data("x".utf8))
            XCTFail("a closed stream refuses writes")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "closed")
        }
        XCTAssertThrowsError(try a.shutdown(1))
        a.close()
    }

    func testClosingReleasesTheDescriptor() async throws {
        let before = openDescriptors()
        for _ in 0..<50 {
            let (a, b) = try pair()
            try await a.write(Data("x".utf8))
            _ = try await b.read(upTo: 1)
            a.close()
            b.close()
        }
        try await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertLessThanOrEqual(openDescriptors() - before, 2, "descriptors before \(before), after \(openDescriptors())")
    }

    func testADroppedStreamClosesItself() async throws {
        let before = openDescriptors()
        for _ in 0..<20 {
            var fds: [Int32] = [0, 0]
            XCTAssertEqual(socketpair(AF_UNIX, streamSocketType, 0, &fds), 0)
            _ = FdStream(fd: fds[0])
            _ = FdStream(fd: fds[1])
        }
        try await Task.sleep(nanoseconds: 500_000_000)
        XCTAssertLessThanOrEqual(openDescriptors() - before, 2)
    }
}
