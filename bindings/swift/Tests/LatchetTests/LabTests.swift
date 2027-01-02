import Foundation
import XCTest

@testable import Latchet

/// The nodes the network tests share. Two ephemeral members: one serves, one
/// is the client.
actor LabNodes {
    static let shared = LabNodes()

    private var started: Task<(server: Node, client: Node), Error>?

    func nodes() async throws -> (server: Node, client: Node) {
        if started == nil {
            started = Task {
                let server = try await Latchet.up(name: "swiftsrv", ephemeral: true, timeout: 90)
                let client = try await Latchet.up(name: "swiftcli", ephemeral: true, timeout: 90)
                return (server, client)
            }
        }
        return try await started!.value
    }

    func stop() async {
        guard let started, let nodes = try? await started.value else { return }
        await nodes.client.shutdown()
        await nodes.server.shutdown()
    }
}

/// The network tests: they join the lab network and talk to a real control
/// plane, relay and Rust echo node. They only run when LATCHET_LAB is set, the
/// join key is in LATCHET_JOIN, and the scenario passes the peers' ports.
final class LabTests: XCTestCase {
    private var echoTarget: String { environment("LATCHET_ECHO_TARGET", "rustecho") }
    private var echoPort: Int { environmentInt("LATCHET_ECHO_PORT", 9100) }

    override func setUpWithError() throws {
        try XCTSkipIf(
            ProcessInfo.processInfo.environment["LATCHET_LAB"] == nil,
            "set LATCHET_LAB=1 inside the lab to run the network tests"
        )
    }

    override class func tearDown() {
        let done = DispatchSemaphore(value: 0)
        Task {
            await LabNodes.shared.stop()
            done.signal()
        }
        _ = done.wait(timeout: .now() + 30)
    }

    func testConcurrentShutdownReleasesStateDirectory() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let node = try await Latchet.up(stateDirectory: directory, name: "swiftrestart")
        let connection = try await node.dial(echoTarget, port: echoPort)
        defer { connection.close() }
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { await node.shutdown() }
            group.addTask { await node.shutdown() }
            try await group.next()
            let restarted = try await Latchet.up(stateDirectory: directory)
            await restarted.shutdown()
        }
    }

    func testNativeEventsReportTheShutdown() async throws {
        let node = try await Latchet.up(name: "swiftstop", ephemeral: true, timeout: 90)
        let states = Task { () -> [String] in
            var seen: [String] = []
            for try await event in node.nativeEvents() {
                if let state = event.state { seen.append(state) }
            }
            return seen
        }
        try await Task.sleep(nanoseconds: 1_000_000_000)
        await node.shutdown()
        let last = try await states.value.last
        XCTAssertEqual(last, "stopped", "the last event of a node says that it stopped")
    }

    // A node started moments ago reaches the other node's map asynchronously:
    // until then its name is unknown, then its port is unpublished.
    private let retryable: Set<String> = ["not_found", "port_not_published"]

    /// Dials a port that was published moments ago; the map reaches this node asynchronously.
    private func dialWithRetry(_ node: Node, _ target: String, _ port: Int) async throws -> LatchetSocket {
        let deadline = monotonicNanos() + 20_000_000_000
        while true {
            do {
                return try await node.dial(target, port: port, timeout: 15)
            } catch let error as LatchetError {
                if !retryable.contains(error.code) || monotonicNanos() > deadline { throw error }
                try await Task.sleep(nanoseconds: 300_000_000)
            }
        }
    }

    private func dialUdpWithRetry(_ node: Node, _ target: String, _ port: Int) async throws -> UdpSocket {
        let deadline = monotonicNanos() + 20_000_000_000
        while true {
            do {
                return try await node.dialUdp(target, port: port, timeout: 15)
            } catch let error as LatchetError {
                if !retryable.contains(error.code) || monotonicNanos() > deadline { throw error }
                try await Task.sleep(nanoseconds: 300_000_000)
            }
        }
    }

    /// Writes the data in a task of its own, half-closes, and reads the echo to its end.
    private func echoThrough(_ socket: LatchetSocket, _ data: Data) async throws -> Data {
        let writer = Task {
            try await socket.write(data)
            try socket.shutdownWrite()
        }
        let echoed = try await socket.readToEnd()
        try await writer.value
        return echoed
    }

    private func expectCode(_ code: String, _ message: String = "", _ body: () async throws -> Void) async {
        do {
            try await body()
            XCTFail("expected \(code) \(message)")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, code, message)
        } catch {
            XCTFail("unexpected \(error) \(message)")
        }
    }

    func testJoin() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let status = try await client.status()
        XCTAssertEqual(status.state, "registered")
        XCTAssertFalse(status.name.isEmpty, "the network assigned a name")
        XCTAssertEqual(status.nodeId.count, 64)
        XCTAssertNotNil(status.network)
        XCTAssertFalse(Latchet.version.isEmpty)
    }

    func testTcpRoundTripThroughTheRustEchoNode() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let socket = try await client.dial(echoTarget, port: echoPort, timeout: 60)
        defer { socket.close() }
        let data = payload(1024 * 1024)
        let echoed = try await echoThrough(socket, data)
        XCTAssertEqual(echoed.count, data.count)
        XCTAssertTrue(echoed == data, "the echo is byte for byte what was sent")
        try await socket.waitClosed(timeout: 30)
    }

    func testDialAcceptsTheNameColonPortForm() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let socket = try await client.dial("\(echoTarget):\(echoPort)")
        defer { socket.close() }
        let echoed = try await echoThrough(socket, Data("hello".utf8))
        XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "hello")
    }

    func testUnpublishedPortIsRefusedWithItsCode() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        do {
            _ = try await client.dial(echoTarget, port: 9999, timeout: 60)
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "port_not_published")
            XCTAssertFalse(error.hint.isEmpty)
        }
    }

    func testListenerAcceptsAndReportsThePeer() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let port = environmentInt("LATCHET_LISTENER_PORT", 9414)
        let listener = try await server.listen(port: port)
        defer { listener.close() }
        let accepted = Task { () -> Peer in
            let socket = try await listener.accept()
            defer { socket.close() }
            let data = try await socket.readToEnd()
            try await socket.write(data)
            try socket.shutdownWrite()
            try? await socket.waitClosed(timeout: 10)
            return socket.peer
        }
        let name = try await server.status().name
        let socket = try await dialWithRetry(client, name, port)
        defer { socket.close() }
        XCTAssertEqual(socket.peer.name, name)
        let echoed = try await echoThrough(socket, Data("listener".utf8))
        XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "listener")
        let peer = try await accepted.value
        XCTAssertEqual(peer.name.split(separator: ".").first.map(String.init), "swiftcli")
        XCTAssertEqual(peer.key.count, 64)
    }

    func testUdpRoundTrip() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let port = environmentInt("LATCHET_UDP_PORT", 9400)
        let listener = try await server.bindUdp(port: port)
        XCTAssertEqual(listener.port, port)
        let echo = Task {
            while true {
                let datagram = try await listener.recvFrom()
                try listener.sendTo(datagram.peer, datagram.data)
            }
        }
        defer { echo.cancel() }
        let name = try await server.status().name
        let socket = try await dialUdpWithRetry(client, name, port)
        defer { socket.close() }
        let data = payload(512)
        try socket.send(data)
        let reply = try await socket.recv(timeout: 20)
        XCTAssertEqual(reply, data)

        await expectCode("frame_too_large") { try socket.send(Data(count: maxUdpPayload + 1)) }
        let absent = Peer(key: String(repeating: "6f2a", count: 16))
        await expectCode("not_found") { try listener.sendTo(absent, Data("ping".utf8)) }
        await expectCode("port_not_published") { _ = try await client.dialUdp(name, port: 9999, timeout: 20) }
        // A finite deadline reports the timeout code instead of waiting forever.
        await expectCode("timeout") { _ = try await socket.recv(timeout: 0.3) }
        listener.close()
    }

    func testClosingAListenerWakesAWaitingAccept() async throws {
        let (server, _) = try await LabNodes.shared.nodes()
        let listener = try await server.listen(port: environmentInt("LATCHET_LISTENER_PORT", 9414) + 20)
        let waiting = Task { () -> LatchetError? in
            do {
                _ = try await listener.accept()
                return nil
            } catch {
                return error as? LatchetError
            }
        }
        try await Task.sleep(nanoseconds: 500_000_000)
        listener.close()
        let error = await waiting.value
        XCTAssertEqual(error?.code, "closed", "accept ends with closed, got \(String(describing: error))")
    }

    func testForwardReachesAMemberFromALocalPort() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let overlayPort = environmentInt("LATCHET_FORWARD_TARGET_PORT", 9413)
        let listener = try await server.listen(port: overlayPort)
        let serving = Task {
            for try await socket in listener.connections {
                Task {
                    defer { socket.close() }
                    let data = try await socket.readToEnd()
                    try await socket.write(data)
                    try socket.shutdownWrite()
                    try? await socket.waitClosed(timeout: 10)
                }
            }
        }
        defer {
            listener.close()
            serving.cancel()
        }
        let localPort = try await client.forward(localPort: 0, to: try await server.status().name, port: overlayPort)
        XCTAssertGreaterThan(localPort, 0, "the system chose a port")
        // The forward dials per connection, so a connection that arrives before
        // the map has the published port is refused; retrying is what a person
        // would do.
        let deadline = monotonicNanos() + 30_000_000_000
        var last = ""
        var matched = false
        while !matched && monotonicNanos() < deadline {
            do {
                let echoed = try await offThread { () -> Data in
                    let tcp = try PlainTcp(port: localPort)
                    try tcp.send(Data("forward".utf8))
                    tcp.finishSending()
                    return try tcp.receive()
                }
                matched = String(decoding: echoed, as: UTF8.self) == "forward"
            } catch {
                last = "\(error)"
            }
            if !matched { try await Task.sleep(nanoseconds: 100_000_000) }
        }
        XCTAssertTrue(matched, "through the forwarded port: \(last)")
    }

    func testProxyCarriesAnHttpRequestToAMember() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let port = environmentInt("LATCHET_HTTP_PORT", 9411)
        let listener = try await server.listen(port: port)
        let serving = Task {
            for try await socket in listener.connections {
                Task {
                    defer { socket.close() }
                    // Read the request head, then answer.
                    var head = Data()
                    while head.range(of: Data("\r\n\r\n".utf8)) == nil, head.count < 16 * 1024,
                          let chunk = try await socket.read()
                    {
                        head.append(chunk)
                    }
                    let body = "swift-proxy-ok"
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                    try await socket.write(Data(response.utf8))
                    try socket.shutdownWrite()
                    try? await socket.waitClosed(timeout: 10)
                }
            }
        }
        defer {
            listener.close()
            serving.cancel()
        }
        let proxy = try await client.proxy()
        XCTAssertEqual(proxy.host, "127.0.0.1")
        let target = "\(try await server.status().name):\(port)"
        let deadline = monotonicNanos() + 30_000_000_000
        var body = ""
        var last = ""
        while body.isEmpty && monotonicNanos() < deadline {
            let (answer, text): (String, String) = try await offThread {
                // CONNECT by hand, so the test shows the credential the proxy wants.
                let tcp = try PlainTcp(port: proxy.port)
                try tcp.send(Data("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\nProxy-Authorization: \(proxy.authorization)\r\n\r\n".utf8))
                let head = try tcp.receiveHead()
                let first = head.components(separatedBy: "\r\n").first ?? ""
                guard head.hasPrefix("HTTP/1.1 200") || head.hasPrefix("HTTP/1.0 200") else { return (first, "") }
                try tcp.send(Data("GET /hello HTTP/1.1\r\nHost: \(target)\r\nConnection: close\r\n\r\n".utf8))
                let response = String(decoding: try tcp.receive(), as: UTF8.self)
                return (first, response.components(separatedBy: "\r\n\r\n").dropFirst().joined(separator: "\r\n\r\n"))
            }
            last = answer
            body = text
            if body.isEmpty { try await Task.sleep(nanoseconds: 300_000_000) }
        }
        XCTAssertEqual(body, "swift-proxy-ok", "last proxy answer: \(last)")
    }

    func testExposeAndWhois() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let overlayPort = environmentInt("LATCHET_EXPOSE_PORT", 9412)
        let seen = Seen()
        // The node probes a published service by connecting and closing without
        // a byte; only the forwarded client sends data, so the first byte tells
        // the two apart.
        let local = try PlainServer { connection in
            guard let first = readByte(connection) else { return }
            seen.set(peerAddress(connection))
            writeAll(connection, Data([first]))
            writeAll(connection, readRest(connection))
        }
        defer { local.stop() }
        try await server.expose(overlayPort: overlayPort, localAddress: "127.0.0.1:\(local.port)")
        let socket = try await dialWithRetry(client, try await server.status().name, overlayPort)
        defer { socket.close() }
        try await socket.write(Data("exposed".utf8))
        // Wait until the local service has accepted so the address is known.
        let until = monotonicNanos() + 10_000_000_000
        while seen.get() == nil && monotonicNanos() < until { try await Task.sleep(nanoseconds: 50_000_000) }
        let address = try XCTUnwrap(seen.get(), "the local service saw the connection")
        var peer: Peer?
        var lastError = ""
        let retryUntil = monotonicNanos() + 10_000_000_000
        while peer == nil && monotonicNanos() < retryUntil {
            do {
                peer = try await server.whois(address)
            } catch let error as LatchetError where error.code == "not_found" {
                lastError = error.description
                try await Task.sleep(nanoseconds: 100_000_000)
            }
        }
        let found = try XCTUnwrap(peer, "whois \(address): \(lastError)")
        XCTAssertEqual(found.name.split(separator: ".").first.map(String.init), "swiftcli")
        let reported = try await client.status().ip6
        XCTAssertTrue(reported.contains(":"))
        XCTAssertEqual(found.ip6, reported)
        try socket.shutdownWrite()
        let echoed = try await socket.readToEnd()
        XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "exposed")
    }

    /// A published service sends a few bytes and then ends or breaks off. The
    /// socket pair reads end of file both times.
    func testBrokenConnectionIsNotAnEnd() async throws {
        let (server, client) = try await LabNodes.shared.nodes()
        let overlayPort = environmentInt("LATCHET_CUT_PORT", 9416)
        let local = try PlainServer { connection in
            // The node probes a published service without sending a byte.
            guard let how = readByte(connection) else { return }
            writeAll(connection, Data("part".utf8))
            // Break off only when the reader has the bytes.
            _ = readByte(connection)
            if how == UInt8(ascii: "b") {
                var option = linger(l_onoff: 1, l_linger: 0)
                setsockopt(connection, SOL_SOCKET, SO_LINGER, &option, socklen_t(MemoryLayout<linger>.size))
            }
        }
        defer { local.stop() }
        try await server.expose(overlayPort: overlayPort, localAddress: "127.0.0.1:\(local.port)")
        let name = try await server.status().name

        for how in ["e", "b"] {
            let socket = try await dialWithRetry(client, name, overlayPort)
            defer { socket.close() }
            try await socket.write(Data(how.utf8))
            var got = Data()
            while got.count < 4 {
                let chunk = try await socket.read(upTo: 4 - got.count)
                got.append(try XCTUnwrap(chunk, "the bytes before the end"))
            }
            XCTAssertEqual(String(decoding: got, as: UTF8.self), "part")
            try await socket.write(Data("k".utf8))
            if how == "e" {
                let rest = try await socket.read()
                XCTAssertNil(rest)
                continue
            }
            for _ in 0..<2 {
                do {
                    let rest = try await socket.readToEnd()
                    XCTFail("a broken connection ended after \(rest.count) more bytes")
                } catch let error as LatchetError {
                    XCTAssertEqual(error.code, "peer_unreachable")
                }
            }
        }
    }

    func testCancelledDialLeavesNothingBehind() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let before = openDescriptors()
        for _ in 0..<20 {
            let job = Task {
                if let socket = try? await client.dial(echoTarget, port: echoPort, timeout: 60) { socket.close() }
            }
            await Task.yield()
            job.cancel()
            await job.value
        }
        // The cancelled dials finish in the background and release what they got.
        try await Task.sleep(nanoseconds: 3_000_000_000)
        XCTAssertLessThanOrEqual(openDescriptors() - before, 8, "descriptors before \(before), after \(openDescriptors())")
    }

    func testManyConnectionsDoNotLeakDescriptors() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let cycles = environmentInt("LATCHET_LEAK_CYCLES", 200)
        let before = openDescriptors()
        for cycle in 0..<cycles {
            let socket = try await client.dial(echoTarget, port: echoPort, timeout: 20)
            defer { socket.close() }
            try await socket.write(Data([UInt8(truncatingIfNeeded: cycle)]))
            let one = try await socket.read(upTo: 1)
            XCTAssertEqual(one?.count, 1)
        }
        try await Task.sleep(nanoseconds: 500_000_000)
        let after = openDescriptors()
        print(#"{"event":"leak-check","cycles":\#(cycles),"fds_before":\#(before),"fds_after":\#(after)}"#)
        XCTAssertLessThanOrEqual(after - before, 16, "descriptor leak: \(before) before, \(after) after")
    }

    func testShutdownFromCancelledTaskClosesListeners() async throws {
        let node = try await Latchet.up(name: "swiftcancel", ephemeral: true)
        let listener = try await node.listen(port: 9431)
        await Task {
            withUnsafeCurrentTask { $0?.cancel() }
            await node.shutdown()
        }.value
        XCTAssertTrue(listener.isClosed)
    }

    func testDroppingNodeReleasesForwardPort() async throws {
        var node: Node? = try await Latchet.up(name: "swiftdrop", ephemeral: true)
        let port = try await node!.forward(to: echoTarget, port: echoPort)
        node = nil
        // Deinit stops the node on a background thread.
        try await Task.sleep(nanoseconds: 1_000_000_000)
        XCTAssertThrowsError(try PlainTcp(port: port))
    }

    func testClosedNodeRefusesFurtherCalls() async throws {
        let (_, _) = try await LabNodes.shared.nodes()
        let extra = try await Latchet.up(name: "swiftextra", ephemeral: true, timeout: 90)
        let listener = try await extra.listen(port: 9430)
        await extra.shutdown()
        XCTAssertTrue(extra.isClosed)
        XCTAssertTrue(listener.isClosed, "stopping the node closes its listeners")
        await expectCode("closed") { _ = try await extra.dial(self.echoTarget, port: self.echoPort) }
        await extra.shutdown()
    }

    func testStatusEventsStartWithTheCurrentState() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        var first: NodeEvent?
        for try await event in client.events(interval: 0.5) {
            first = event
            break
        }
        guard case .stateChanged(_, let state, _)? = first else { return XCTFail("first event: \(String(describing: first))") }
        XCTAssertEqual(state, "registered")
    }

    func testANodeBackFromTheBackgroundStillReachesItsPeers() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        try client.setPowerMode(.background)
        try await Task.sleep(nanoseconds: 2_000_000_000)
        try client.setPowerMode(.foreground)
        let socket = try await client.dial(echoTarget, port: echoPort, timeout: 60)
        defer { socket.close() }
        let echoed = try await echoThrough(socket, Data("after the background".utf8))
        XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "after the background")
    }

    func testASilentNodePausesControlFailsPeersFastAndResumesPromptly() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let silent = try await Latchet.up(name: "swiftsilent", ephemeral: true, timeout: 90)
        let listener = try await silent.listen(port: 9431)
        let acceptTask = Task {
            for try await socket in listener.connections {
                Task {
                    defer { socket.close() }
                    let data = try await socket.readToEnd()
                    try await socket.write(data)
                    try socket.shutdownWrite()
                }
            }
        }
        defer {
            acceptTask.cancel()
            listener.close()
        }

        let silentStatus = try await silent.status()
        let silentKey = silentStatus.nodeId
        let silentName = silentStatus.name
        do {
            let before = try await dialWithRetry(client, silentName, 9431)
            defer { before.close() }
            let echoed = try await echoThrough(before, Data("before".utf8))
            XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "before")
        }

        try silent.setPowerMode(.silent)
        let pausedDeadline = monotonicNanos() + 5_000_000_000
        while try await silent.status().state != "paused" {
            XCTAssertLessThan(monotonicNanos(), pausedDeadline, "silent node did not enter paused state")
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        while (try await client.peers().first(where: { $0.peer.key == silentKey })?.paused) != true {
            XCTAssertLessThan(monotonicNanos(), pausedDeadline, "peer did not observe paused state")
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let dialStarted = monotonicNanos()
        do {
            _ = try await client.dial(silentName, port: 9431, timeout: 15)
            XCTFail("dial to paused peer unexpectedly succeeded")
        } catch let error as LatchetError {
            let elapsedMs = (monotonicNanos() - dialStarted) / 1_000_000
            XCTAssertEqual(error.code, "peer_paused")
            XCTAssertFalse(error.hint.isEmpty)
            XCTAssertLessThan(elapsedMs, 2_000, "dial to paused peer took \(elapsedMs)ms")
        }

        let resumeStarted = monotonicNanos()
        try silent.setPowerMode(.foreground)
        let resumeDeadline = resumeStarted + 2_000_000_000
        while try await silent.status().state != "registered" {
            XCTAssertLessThan(monotonicNanos(), resumeDeadline, "silent node did not resume within 2s")
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        while try await client.peers().first(where: { $0.peer.key == silentKey }).map({ !$0.online || $0.paused }) ?? true {
            XCTAssertLessThan(monotonicNanos(), resumeStarted + 5_000_000_000, "peer did not observe resumed node online")
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let after = try await dialWithRetry(client, silentName, 9431)
        defer { after.close() }
        let echoed = try await echoThrough(after, Data("after silent".utf8))
        XCTAssertEqual(String(decoding: echoed, as: UTF8.self), "after silent")
        await silent.shutdown()
    }

    func testNodesAreSafeToUseFromManyTasks() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        try await withThrowingTaskGroup(of: String.self) { group in
            for index in 0..<8 {
                group.addTask {
                    let socket = try await client.dial(self.echoTarget, port: self.echoPort, timeout: 30)
                    defer { socket.close() }
                    let text = "task \(index)"
                    let echoed = try await self.echoThrough(socket, Data(text.utf8))
                    return String(decoding: echoed, as: UTF8.self)
                }
            }
            var results: Set<String> = []
            for try await text in group { results.insert(text) }
            XCTAssertEqual(results.count, 8)
        }
    }

    func testPeerServicesAndPing() async throws {
        let (_, client) = try await LabNodes.shared.nodes()
        let status = try await client.status()
        let entry = try XCTUnwrap(status.peers.first(where: { $0.peer.name == echoTarget }))
        XCTAssertTrue(
            entry.services.contains(where: { $0.proto == "tcp" && $0.port == echoPort }),
            "expected tcp:\(echoPort) in \(entry.services)"
        )
        try await client.ping(echoTarget, timeout: 20)
        await expectCode("invalid_argument") { try await client.ping("   ") }
        await expectCode("not_found") { try await client.ping("does-not-exist") }
    }
}

/// A value set once by a service thread and read by the test.
final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?

    func set(_ address: String?) {
        lock.locked { if value == nil { value = address } }
    }

    func get() -> String? { lock.locked { value } }
}

/// The remote `IP:PORT` of a connected socket, as a local service sees it.
func peerAddress(_ fd: Int32) -> String? {
    var address = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let status = withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &length) }
    }
    guard status == 0 else { return nil }
    var text = [CChar](repeating: 0, count: 64)
    var raw = address.sin_addr
    inet_ntop(AF_INET, &raw, &text, socklen_t(text.count))
    return "\(String(cString: text)):\(UInt16(bigEndian: address.sin_port))"
}
