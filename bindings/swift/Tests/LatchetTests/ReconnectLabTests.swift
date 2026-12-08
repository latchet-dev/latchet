import Foundation
import XCTest

@testable import Latchet

/// Collects node events from a task of its own.
final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [NodeEvent] = []

    func add(_ event: NodeEvent) { lock.locked { events.append(event) } }
    func snapshot() -> [NodeEvent] { lock.locked { events } }

    func contains(_ matches: (NodeEvent) -> Bool) -> Bool { snapshot().contains(where: matches) }

    var summary: String {
        snapshot().map { event -> String in
            switch event {
            case .stateChanged(_, let state, _): return "stateChanged(\(state))"
            case .reconnecting: return "reconnecting"
            case .reconnected: return "reconnected"
            case .resumed: return "resumed"
            case .peerChanged: return "peerChanged"
            }
        }.joined(separator: ", ")
    }
}

#if !os(iOS)
// An iOS app cannot start processes, so these two (which need nft and a helper
// that stops and continues the process) run on macOS and Linux only.

/// Loses the network and freezes the process, the two things a phone does to an
/// app, and checks the node recovers and says so.
///
/// It cuts the node off from the control plane and relay with the firewall of
/// the test container (LATCHET_NETLOSS_ADDR is their address), so it needs
/// NET_ADMIN and only runs inside the lab scenario.
final class ReconnectLabTests: XCTestCase {
    private var serverAddress: String? { ProcessInfo.processInfo.environment["LATCHET_NETLOSS_ADDR"] }
    private var echoTarget: String { environment("LATCHET_ECHO_TARGET", "rustecho") }
    private var echoPort: Int { environmentInt("LATCHET_ECHO_PORT", 9100) }

    private func cutOff(_ address: String) {
        XCTAssertEqual(runCommand(["nft", "add", "table", "inet", "swiftloss"]), 0)
        XCTAssertEqual(
            runCommand(["nft", "add", "chain", "inet", "swiftloss", "out", "{ type filter hook output priority 0; policy accept; }"]), 0
        )
        // TCP is reset so the control connection notices at once; the rest is dropped.
        XCTAssertEqual(
            runCommand(["nft", "add", "rule", "inet", "swiftloss", "out", "ip", "daddr", address, "meta", "l4proto", "tcp", "reject", "with", "tcp", "reset"]), 0
        )
        XCTAssertEqual(runCommand(["nft", "add", "rule", "inet", "swiftloss", "out", "ip", "daddr", address, "drop"]), 0)
    }

    private func restore() {
        _ = runCommand(["nft", "delete", "table", "inet", "swiftloss"])
    }

    private func echoOnce(_ node: Node, _ text: String) async throws -> String {
        let deadline = monotonicNanos() + 60_000_000_000
        var last: Error?
        while monotonicNanos() < deadline {
            do {
                let socket = try await node.dial(echoTarget, port: echoPort, timeout: 10)
                defer { socket.close() }
                try await socket.write(Data(text.utf8))
                try socket.shutdownWrite()
                return String(decoding: try await socket.readToEnd(), as: UTF8.self)
            } catch {
                last = error
                try await Task.sleep(nanoseconds: 500_000_000)
            }
        }
        throw TcpError(description: "no echo after the network came back: \(String(describing: last))")
    }

    private func collect(_ node: Node, into log: EventLog) -> Task<Void, Never> {
        Task {
            do {
                for try await event in node.events(interval: 0.25) { log.add(event) }
            } catch {}
        }
    }

    func testNodeReconnectsAfterNetworkLossAndReportsIt() async throws {
        try XCTSkipIf(
            ProcessInfo.processInfo.environment["LATCHET_LAB"] == nil || serverAddress == nil, "needs the lab scenario"
        )
        let address = try XCTUnwrap(serverAddress)
        let node = try await Latchet.up(name: "swiftrecon", ephemeral: true, timeout: 90)
        defer { node.close() }
        let first = try await node.status().state
        XCTAssertEqual(first, "registered")
        let before = try await echoOnce(node, "before")
        XCTAssertEqual(before, "before")
        let log = EventLog()
        let collector = collect(node, into: log)
        try await Task.sleep(nanoseconds: 1_500_000_000)
        cutOff(address)
        // The control connection is reset by the firewall rule, but the node
        // may take a moment to notice; hold the outage until it did.
        let seen = monotonicNanos() + 60_000_000_000
        while monotonicNanos() < seen && !log.contains({ if case .reconnecting = $0 { return true } else { return false } }) {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        try await Task.sleep(nanoseconds: 2_000_000_000)
        restore()
        let deadline = monotonicNanos() + 120_000_000_000
        while monotonicNanos() < deadline && !log.contains({ if case .reconnected = $0 { return true } else { return false } }) {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        collector.cancel()
        let summary = log.summary
        XCTAssertTrue(log.contains { if case .reconnecting = $0 { return true } else { return false } }, "a reconnecting event; got: \(summary)")
        XCTAssertTrue(log.contains { if case .reconnected = $0 { return true } else { return false } }, "a reconnected event; got: \(summary)")
        let after = try await node.status().state
        XCTAssertEqual(after, "registered")
        let echoed = try await echoOnce(node, "after")
        XCTAssertEqual(echoed, "after")
        print(#"{"event":"reconnect","events":"\#(summary)"}"#)
    }

    func testNodeReportsAResumeAfterTheProcessWasFrozen() async throws {
        try XCTSkipIf(ProcessInfo.processInfo.environment["LATCHET_LAB"] == nil, "needs the lab scenario")
        let node = try await Latchet.up(name: "swiftfrozen", ephemeral: true, timeout: 90)
        defer { node.close() }
        let log = EventLog()
        let collector = collect(node, into: log)
        try await Task.sleep(nanoseconds: 1_500_000_000)
        // What the system does to an app in the background: stop the whole
        // process for a while, then let it go. A helper process does it,
        // because a frozen process cannot unfreeze itself.
        let pid = ProcessInfo.processInfo.processIdentifier
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = ["-c", "kill -STOP \(pid); sleep 8; kill -CONT \(pid)"]
        try helper.run()
        let deadline = monotonicNanos() + 60_000_000_000
        while monotonicNanos() < deadline && !log.contains({ if case .resumed = $0 { return true } else { return false } }) {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        collector.cancel()
        var paused = 0
        for event in log.snapshot() { if case .resumed(let ms) = event { paused = ms } }
        XCTAssertGreaterThanOrEqual(paused, 5000, "a resumed event after about 8 s; got \(log.summary)")
        let stateDeadline = monotonicNanos() + 60_000_000_000
        while monotonicNanos() < stateDeadline, try await node.status().state != "registered" {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        let echoed = try await echoOnce(node, "resumed")
        XCTAssertEqual(echoed, "resumed")
    }
}
#endif
