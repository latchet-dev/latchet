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
        let peer = Peer(json: #"{"key":"k","name":"n","tags":["t"],"ip":"10.0.0.2"}"#)
        XCTAssertEqual(peer, Peer(key: "k", name: "n", tags: ["t"], ip: "10.0.0.2"))
        XCTAssertEqual(Peer(json: nil), Peer())
        let status = try Status(json: """
            {"state":"reconnecting","node_id":"id","name":"me","ip":"10.0.0.1","network":{"id":"n1","suffix":"lab"},
             "map_version":3,"peers":[{"key":"p","name":"q","tags":[],"ip":"10.0.0.3","online":true,"path":"relay","rtt_ms":12},{"key":"p2","name":"r","tags":[],"ip":"10.0.0.4","online":false,"paused":true,"path":null,"rtt_ms":null}],
             "stats":{"udp_send_dropped":2},"attempt":4,"delay_ms":500,"code":"network"}
            """)
        XCTAssertEqual(status.state, "reconnecting")
        XCTAssertEqual(status.network, Network(id: "n1", suffix: "lab"))
        XCTAssertEqual(status.peers.first?.rttMs, 12)
        XCTAssertEqual(status.peers.first?.path, "relay")
        XCTAssertEqual(status.peers.first?.paused, false)
        XCTAssertEqual(status.peers.last?.paused, true)
        XCTAssertEqual(status.stats.udpSendDropped, 2)
        XCTAssertEqual(status.code, "network")
        XCTAssertThrowsError(try Status(json: "{"))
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

    func testTheDefaultStateDirectoryIsNamedAfterTheLibrary() throws {
        let directory = try platformStateDirectory()
        XCTAssertEqual(directory.lastPathComponent.lowercased(), "latchet")
    }

    #if canImport(Darwin)
    func testTheDefaultStateDirectoryIsLatchetInApplicationSupport() throws {
        let directory = try Latchet.defaultStateDirectory()
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false
        )
        XCTAssertEqual(directory.standardizedFileURL.path, support.appendingPathComponent("Latchet").standardizedFileURL.path)
        XCTAssertTrue(directory.path.contains("Application Support/Latchet"), directory.path)
    }

    /// Without a state directory the node keeps its key in Application Support,
    /// private to the user, and finds it again on the next run.
    func testAnUnnamedStateDirectoryIsCreatedPrivateInApplicationSupport() async throws {
        try XCTSkipIf(ProcessInfo.processInfo.environment["LATCHET_LAB"] == nil, "needs the lab network")
        let directory = try Latchet.defaultStateDirectory()
        let existed = FileManager.default.fileExists(atPath: directory.path)
        // A run leaves the machine as it found it: only a directory this test
        // created is removed again.
        defer { if !existed { try? FileManager.default.removeItem(at: directory) } }
        try XCTSkipIf(existed, "a Latchet state directory is already there; not touching it")
        let node = try await Latchet.up(name: "swiftdefault", timeout: 90)
        let first = try await node.status()
        node.close()
        var info = stat()
        XCTAssertEqual(stat(directory.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o700, "the state directory is private to the user")
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertFalse(files.isEmpty, "the node key is stored there")
        let again = try await Latchet.up(name: "swiftdefault", timeout: 90)
        let second = try await again.status()
        again.close()
        XCTAssertEqual(first.nodeId, second.nodeId, "the same identity after a restart")
    }
    #endif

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
