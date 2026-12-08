import Foundation
import XCTest

@testable import Latchet

#if canImport(Darwin)
import Darwin

/// The memory the SDK takes inside an app, read the way Apple platforms count
/// it: `phys_footprint` (what jetsam and Xcode use on iOS) and the resident
/// size of this process, in KiB.
///
/// Runs only with LATCHET_MEMORY=1 and a join key. Moments: the test process
/// before the node starts (what the harness costs), idle five seconds after
/// joining, while 100 connections to the echo node are open, the largest
/// reading taken while 100 MiB go through the echo node, and five and thirty
/// seconds after that transfer once every connection is closed. Each moment is
/// printed as `latchet-memory: memory=<moment> footprint=<KiB> rss=<KiB>`.
final class MemoryTests: XCTestCase {
    fileprivate struct Reading {
        var footprint: Int
        var rss: Int
    }

    fileprivate static func read() -> Reading {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        precondition(status == KERN_SUCCESS, "task_info failed")
        return Reading(footprint: Int(info.phys_footprint) / 1024, rss: Int(info.resident_size) / 1024)
    }

    private static func report(_ moment: String, _ reading: Reading) {
        print("latchet-memory: memory=\(moment) footprint=\(reading.footprint) rss=\(reading.rss)")
    }

    /// Opens a connection and proves it works with a one-byte round trip.
    private func open(_ node: Node, _ target: String, _ port: Int) async throws -> LatchetSocket {
        let deadline = monotonicNanos() + 120_000_000_000
        while true {
            do {
                let socket = try await node.dial(target, port: port, timeout: 30)
                try await socket.write(Data([0x78]))
                if try await socket.read(upTo: 1) != nil { return socket }
                socket.close()
            } catch let error as LatchetError {
                if monotonicNanos() > deadline { throw error }
            }
            try await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    func testMemoryAtTheMoments() async throws {
        let env = ProcessInfo.processInfo.environment
        try XCTSkipIf(env["LATCHET_MEMORY"] != "1", "set LATCHET_MEMORY=1 to measure memory")
        let join = try XCTUnwrap(env["LATCHET_JOIN"], "LATCHET_JOIN must hold a join key")
        let target = environment("LATCHET_ECHO_TARGET", "rustecho")
        let port = environmentInt("LATCHET_ECHO_PORT", 9100)
        let connections = environmentInt("LATCHET_MEMORY_CONNECTIONS", 100)
        let total = environmentInt("LATCHET_MEMORY_BYTES", 100 * 1024 * 1024)
        let stateDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("latchet-memory-\(getpid())")
        try? FileManager.default.removeItem(at: stateDirectory)
        defer { try? FileManager.default.removeItem(at: stateDirectory) }

        // Before anything loads the native library.
        try await Task.sleep(nanoseconds: 2_000_000_000)
        Self.report("harness", Self.read())

        let node = try await Latchet.up(
            joinKey: join, stateDirectory: stateDirectory, name: "swiftmemory", timeout: 120
        )
        do {
            try await Task.sleep(nanoseconds: 5_000_000_000)
            Self.report("idle", Self.read())

            var held: [LatchetSocket] = []
            for _ in 0..<connections { held.append(try await open(node, target, port)) }
            try await Task.sleep(nanoseconds: 1_000_000_000)
            Self.report("connections", Self.read())

            let socket = try await open(node, target, port)
            let sampler = Sampler()
            sampler.start()
            let started = monotonicNanos()
            let chunk = Data(count: 64 * 1024)
            let writer = Task {
                var sent = 0
                while sent < total {
                    let size = min(chunk.count, total - sent)
                    try await socket.write(size == chunk.count ? chunk : chunk.prefix(size))
                    sent += size
                }
            }
            var received = 0
            while received < total, let data = try await socket.read(upTo: 64 * 1024) {
                received += data.count
            }
            let seconds = Double(monotonicNanos() - started) / 1e9
            try await writer.value
            let peak = sampler.stop()
            socket.close()
            held.forEach { $0.close() }
            XCTAssertEqual(received, total)
            Self.report("peak", peak)
            print(String(format: "latchet-memory: memory=echo seconds=%.2f mbit=%.0f",
                         seconds, Double(total) * 8 * 2 / seconds / 1e6))

            try await Task.sleep(nanoseconds: 5_000_000_000)
            Self.report("after", Self.read())
            try await Task.sleep(nanoseconds: 25_000_000_000)
            Self.report("settled", Self.read())
        } catch {
            await node.shutdown()
            throw error
        }
        await node.shutdown()
    }
}

/// Keeps the largest reading seen, sampled every 200 ms on a thread of its own.
private final class Sampler: @unchecked Sendable {
    private let lock = NSLock()
    private var peak = MemoryTests.Reading(footprint: 0, rss: 0)
    private var running = true
    private let finished = DispatchSemaphore(value: 0)

    func start() {
        Thread.detachNewThread { [self] in
            while true {
                lock.lock()
                let go = running
                lock.unlock()
                if !go { break }
                let now = MemoryTests.read()
                lock.lock()
                peak.footprint = max(peak.footprint, now.footprint)
                peak.rss = max(peak.rss, now.rss)
                lock.unlock()
                Thread.sleep(forTimeInterval: 0.2)
            }
            finished.signal()
        }
    }

    func stop() -> MemoryTests.Reading {
        lock.lock()
        running = false
        lock.unlock()
        finished.wait()
        lock.lock()
        defer { lock.unlock() }
        return peak
    }
}
#endif
