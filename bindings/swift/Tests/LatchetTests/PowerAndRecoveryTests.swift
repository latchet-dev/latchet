import Foundation
import XCTest

@testable import Latchet

#if canImport(Darwin)
import Darwin

/// Power-mode idle network accounting and network disconnect / endpoint-switch
/// recovery measurements inside the iOS simulator and macOS hosts.
///
/// Requires LATCHET_POWER_RECOVERY_LAB=1, LATCHET_JOIN, and the companion
/// userspace proxy admin port in LATCHET_NET_PROXY_ADMIN (127.0.0.1:17399).
final class PowerAndRecoveryTests: XCTestCase {
    private var echoTarget: String { environment("LATCHET_ECHO_TARGET", "rustecho") }
    private var echoPort: Int { environmentInt("LATCHET_ECHO_PORT", 9100) }
    private var windowSeconds: Int { environmentInt("LATCHET_POWER_WINDOW_SECS", 600) }
    private var multiEndpoint: Bool { environment("LATCHET_MULTI_ENDPOINT", "0") == "1" }

    private var proxyAdminPort: Int {
        let raw = environment("LATCHET_NET_PROXY_ADMIN", "http://127.0.0.1:17399")
        if let components = URLComponents(string: raw), let port = components.port {
            return port
        }
        return 17399
    }

    private struct ActivityCounters {
        var taskCsw: Int32
        var syscallsUnix: Int32
        var ruNvcsw: Int
        var ruNivcsw: Int
    }

    private struct ProxyStats {
        var udpOut: Int
        var udpIn: Int
        var tcpOut: Int
        var tcpIn: Int
        var packetsOut: Int
        var packetsIn: Int
        var bytesOut: Int
        var bytesIn: Int
        var activeSeconds: Int
        var wakeups: Int
        var radioOnSeconds: Int
    }

    private static func readActivity() -> ActivityCounters {
        var info = task_events_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_events_info_data_t>.size / MemoryLayout<integer_t>.size
        )
        let status = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_EVENTS_INFO), $0, &count)
            }
        }
        precondition(status == KERN_SUCCESS, "task_info(TASK_EVENTS_INFO) failed")
        var ru = rusage()
        getrusage(RUSAGE_SELF, &ru)
        return ActivityCounters(
            taskCsw: info.csw,
            syscallsUnix: info.syscalls_unix,
            ruNvcsw: Int(ru.ru_nvcsw),
            ruNivcsw: Int(ru.ru_nivcsw)
        )
    }

    private func proxyGet(_ path: String) throws -> ProxyStats {
        let client = try PlainTcp(port: proxyAdminPort, receiveTimeout: 10)
        try client.send(Data("GET \(path) HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".utf8))
        let raw = try client.receive()
        let separator = Data("\r\n\r\n".utf8)
        guard let range = raw.range(of: separator) else {
            throw TcpError(description: "malformed proxy response for \(path)")
        }
        let body = Data(raw[range.upperBound...])
        guard let obj = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            throw TcpError(description: "non-object proxy JSON for \(path)")
        }
        return ProxyStats(
            udpOut: (obj["udp_out"] as? NSNumber)?.intValue ?? 0,
            udpIn: (obj["udp_in"] as? NSNumber)?.intValue ?? 0,
            tcpOut: (obj["tcp_out"] as? NSNumber)?.intValue ?? 0,
            tcpIn: (obj["tcp_in"] as? NSNumber)?.intValue ?? 0,
            packetsOut: (obj["packets_out"] as? NSNumber)?.intValue ?? 0,
            packetsIn: (obj["packets_in"] as? NSNumber)?.intValue ?? 0,
            bytesOut: (obj["bytes_out"] as? NSNumber)?.intValue ?? 0,
            bytesIn: (obj["bytes_in"] as? NSNumber)?.intValue ?? 0,
            activeSeconds: (obj["active_seconds"] as? NSNumber)?.intValue ?? 0,
            wakeups: (obj["wakeups"] as? NSNumber)?.intValue ?? 0,
            radioOnSeconds: (obj["radio_on_seconds"] as? NSNumber)?.intValue ?? 0
        )
    }

    private func echoOnce(_ node: Node, _ text: String, timeoutSeconds: Int = 60) async throws -> String {
        let deadline = monotonicNanos() + UInt64(timeoutSeconds) * 1_000_000_000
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
                try await Task.sleep(nanoseconds: 250_000_000)
            }
        }
        throw TcpError(description: "echo failed before deadline: \(String(describing: last))")
    }

    private func waitForState(
        _ node: Node,
        timeoutSeconds: Int,
        matching predicate: (String) -> Bool
    ) async throws -> String {
        let deadline = monotonicNanos() + UInt64(timeoutSeconds) * 1_000_000_000
        var latest = ""
        while monotonicNanos() < deadline {
            latest = try await node.status().state
            if predicate(latest) {
                return latest
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTFail("timed out waiting for expected state; last=\(latest)")
        return latest
    }

    func testBackgroundAndSilentPowerModes() async throws {
        let env = ProcessInfo.processInfo.environment
        try XCTSkipIf(
            env["LATCHET_POWER_RECOVERY_LAB"] != "1",
            "set LATCHET_POWER_RECOVERY_LAB=1 to measure idle power modes"
        )
        let join = try XCTUnwrap(env["LATCHET_JOIN"], "LATCHET_JOIN must hold a join key")
        let stateDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("latchet-power-\(getpid())")
        try? FileManager.default.removeItem(at: stateDirectory)
        defer { try? FileManager.default.removeItem(at: stateDirectory) }

        _ = try proxyGet("/fault?mode=pass")
        let node = try await Latchet.up(
            joinKey: join, stateDirectory: stateDirectory, name: "swiftpower", timeout: 90
        )
        do {
            let warm = try await echoOnce(node, "warm")
            XCTAssertEqual(warm, "warm")

            // Enter background mode and let the idle peer connection close cleanly
            // before resetting counters for the measured window.
            try node.setPowerMode(.background)
            try await Task.sleep(nanoseconds: 20_000_000_000)

            _ = try proxyGet("/reset")
            let bgStart = Self.readActivity()
            try await Task.sleep(nanoseconds: UInt64(windowSeconds) * 1_000_000_000)
            let bgEnd = Self.readActivity()
            let bgStats = try proxyGet("/stats")
            print(
                "latchet-power: mode=background window_s=\(windowSeconds) "
                    + "udp_out=\(bgStats.udpOut) udp_in=\(bgStats.udpIn) "
                    + "tcp_out=\(bgStats.tcpOut) tcp_in=\(bgStats.tcpIn) "
                    + "packets_out=\(bgStats.packetsOut) packets_in=\(bgStats.packetsIn) "
                    + "bytes_out=\(bgStats.bytesOut) bytes_in=\(bgStats.bytesIn) "
                    + "active_s=\(bgStats.activeSeconds) wakeups=\(bgStats.wakeups) radio_s=\(bgStats.radioOnSeconds) "
                    + "task_csw=\(bgEnd.taskCsw &- bgStart.taskCsw) "
                    + "ru_nvcsw=\(bgEnd.ruNvcsw - bgStart.ruNvcsw) ru_nivcsw=\(bgEnd.ruNivcsw - bgStart.ruNivcsw)"
            )
            let afterBg = try await echoOnce(node, "after-bg")
            XCTAssertEqual(afterBg, "after-bg")

            // Pause into silent mode, wait for paused state and TCP FIN drain.
            try await Task.sleep(nanoseconds: 2_000_000_000)
            try node.setPowerMode(.silent)
            _ = try await waitForState(node, timeoutSeconds: 15) { $0 == "paused" }
            try await Task.sleep(nanoseconds: 2_000_000_000)

            _ = try proxyGet("/reset")
            let silentStart = Self.readActivity()
            try await Task.sleep(nanoseconds: UInt64(windowSeconds) * 1_000_000_000)
            let silentEnd = Self.readActivity()
            let silentStats = try proxyGet("/stats")
            print(
                "latchet-power: mode=silent window_s=\(windowSeconds) "
                    + "udp_out=\(silentStats.udpOut) udp_in=\(silentStats.udpIn) "
                    + "tcp_out=\(silentStats.tcpOut) tcp_in=\(silentStats.tcpIn) "
                    + "packets_out=\(silentStats.packetsOut) packets_in=\(silentStats.packetsIn) "
                    + "bytes_out=\(silentStats.bytesOut) bytes_in=\(silentStats.bytesIn) "
                    + "active_s=\(silentStats.activeSeconds) wakeups=\(silentStats.wakeups) radio_s=\(silentStats.radioOnSeconds) "
                    + "task_csw=\(silentEnd.taskCsw &- silentStart.taskCsw) "
                    + "ru_nvcsw=\(silentEnd.ruNvcsw - silentStart.ruNvcsw) ru_nivcsw=\(silentEnd.ruNivcsw - silentStart.ruNivcsw)"
            )
            XCTAssertEqual(silentStats.packetsOut, 0, "silent mode must send zero packets")
            XCTAssertEqual(silentStats.udpOut, 0)
            XCTAssertEqual(silentStats.tcpOut, 0)
            XCTAssertEqual(silentStats.wakeups, 0)

            let resumeStart = monotonicNanos()
            try node.setPowerMode(.foreground)
            _ = try await waitForState(node, timeoutSeconds: 30) { $0 == "registered" }
            let controlMs = Int((monotonicNanos() - resumeStart) / 1_000_000)
            let afterSilent = try await echoOnce(node, "after-silent")
            XCTAssertEqual(afterSilent, "after-silent")
            let echoMs = Int((monotonicNanos() - resumeStart) / 1_000_000)
            print("latchet-power: silent_resume control_ms=\(controlMs) echo_ms=\(echoMs)")
        } catch {
            await node.shutdown()
            throw error
        }
        await node.shutdown()
    }

    func testNetworkLossAndEndpointSwitchRecovery() async throws {
        let env = ProcessInfo.processInfo.environment
        try XCTSkipIf(
            env["LATCHET_POWER_RECOVERY_LAB"] != "1",
            "set LATCHET_POWER_RECOVERY_LAB=1 to measure disconnect and switch recovery"
        )
        let join = try XCTUnwrap(env["LATCHET_JOIN"], "LATCHET_JOIN must hold a join key")
        let stateDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("latchet-recovery-\(getpid())")
        try? FileManager.default.removeItem(at: stateDirectory)
        defer {
            _ = try? proxyGet("/fault?mode=pass")
            try? FileManager.default.removeItem(at: stateDirectory)
        }

        _ = try proxyGet("/fault?mode=pass")
        let node = try await Latchet.up(
            joinKey: join, stateDirectory: stateDirectory, name: "swiftrec", timeout: 90
        )
        do {
            let beforeLoss = try await echoOnce(node, "before-loss")
            XCTAssertEqual(beforeLoss, "before-loss")

            for round in 1...3 {
                let cutStart = monotonicNanos()
                _ = try proxyGet("/fault?mode=drop")
                _ = try await waitForState(node, timeoutSeconds: 20) { $0 != "registered" }
                let detectMs = Int((monotonicNanos() - cutStart) / 1_000_000)
                try await Task.sleep(nanoseconds: 3_000_000_000)

                let restoreStart = monotonicNanos()
                _ = try proxyGet("/fault?mode=pass")
                _ = try await waitForState(node, timeoutSeconds: 90) { $0 == "registered" }
                let controlMs = Int((monotonicNanos() - restoreStart) / 1_000_000)
                let marker = "drop-\(round)"
                let echoed = try await echoOnce(node, marker)
                XCTAssertEqual(echoed, marker)
                let echoMs = Int((monotonicNanos() - restoreStart) / 1_000_000)
                print(
                    "latchet-recovery: kind=disconnect round=\(round) "
                        + "detect_ms=\(detectMs) control_ms=\(controlMs) echo_ms=\(echoMs)"
                )
            }

            if multiEndpoint {
                let sw1Start = monotonicNanos()
                _ = try proxyGet("/fault?mode=cut_primary")
                // Give control a brief moment to react to the RST before sampling state.
                try await Task.sleep(nanoseconds: 250_000_000)
                _ = try await waitForState(node, timeoutSeconds: 30) { $0 == "registered" }
                let sw1ControlMs = Int((monotonicNanos() - sw1Start) / 1_000_000)
                let sw1Echo = try await echoOnce(node, "switch-secondary")
                XCTAssertEqual(sw1Echo, "switch-secondary")
                let sw1EchoMs = Int((monotonicNanos() - sw1Start) / 1_000_000)

                try await Task.sleep(nanoseconds: 1_000_000_000)
                let sw2Start = monotonicNanos()
                _ = try proxyGet("/fault?mode=cut_secondary")
                try await Task.sleep(nanoseconds: 250_000_000)
                _ = try await waitForState(node, timeoutSeconds: 30) { $0 == "registered" }
                let sw2ControlMs = Int((monotonicNanos() - sw2Start) / 1_000_000)
                let sw2Echo = try await echoOnce(node, "switch-primary")
                XCTAssertEqual(sw2Echo, "switch-primary")
                let sw2EchoMs = Int((monotonicNanos() - sw2Start) / 1_000_000)

                _ = try proxyGet("/fault?mode=pass")
                print(
                    "latchet-recovery: kind=endpoint_switch "
                        + "to_secondary_control_ms=\(sw1ControlMs) to_secondary_echo_ms=\(sw1EchoMs) "
                        + "to_primary_control_ms=\(sw2ControlMs) to_primary_echo_ms=\(sw2EchoMs)"
                )
            }
        } catch {
            await node.shutdown()
            throw error
        }
        await node.shutdown()
    }
}
#endif
