import Foundation
import XCTest

@testable import Latchet

#if canImport(Darwin)
let streamSocketType = SOCK_STREAM
#else
let streamSocketType = Int32(SOCK_STREAM.rawValue)
#endif

/// The number of descriptors this process holds, to catch leaks.
func openDescriptors() -> Int {
    #if canImport(Darwin)
    let path = "/dev/fd"
    #else
    let path = "/proc/self/fd"
    #endif
    return (try? FileManager.default.contentsOfDirectory(atPath: path).count) ?? 0
}

func environment(_ name: String, _ fallback: String) -> String {
    let value = ProcessInfo.processInfo.environment[name]
    return value.flatMap { $0.isEmpty ? nil : $0 } ?? fallback
}

func environmentInt(_ name: String, _ fallback: Int) -> Int {
    Int(environment(name, String(fallback))) ?? fallback
}

func payload(_ size: Int) -> Data {
    Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31) })
}

/// Runs blocking test code on a thread of its own, so the cooperative pool the
/// test's other tasks need is not held.
func offThread<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        Thread.detachNewThread {
            continuation.resume(with: Result { try work() })
        }
    }
}

private func loopback(_ port: UInt16) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    return address
}

private func withSockaddr<R>(_ address: inout sockaddr_in, _ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
    withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
}

struct TcpError: Error, CustomStringConvertible {
    let description: String
}

/// A plain blocking TCP client, the kind of program that knows nothing about Latchet.
final class PlainTcp: @unchecked Sendable {
    let fd: Int32

    init(port: Int, receiveTimeout: Int = 15) throws {
        fd = socket(AF_INET, streamSocketType, 0)
        if fd < 0 { throw TcpError(description: "socket failed") }
        var timeout = timeval(tv_sec: receiveTimeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var address = loopback(UInt16(port))
        let status = withSockaddr(&address) { connect(fd, $0, $1) }
        if status != 0 {
            let code = errno
            close(fd)
            throw TcpError(description: "connect to 127.0.0.1:\(port) failed (errno \(code))")
        }
    }

    func send(_ data: Data) throws {
        var offset = 0
        while offset < data.count {
            let sent = data.withUnsafeBytes { raw in
                Foundation.send(fd, raw.baseAddress! + offset, data.count - offset, 0)
            }
            if sent <= 0 { throw TcpError(description: "send failed (errno \(errno))") }
            offset += sent
        }
    }

    func finishSending() {
        sysShutdown(fd, 1)
    }

    /// Reads until the peer ends the stream, or until `until` returns true for what has arrived.
    func receive(until stop: (Data) -> Bool = { _ in false }) throws -> Data {
        var all = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while !stop(all) {
            let count = recv(fd, &buffer, buffer.count, 0)
            if count < 0 { throw TcpError(description: "recv failed (errno \(errno))") }
            if count == 0 { break }
            all.append(contentsOf: buffer[0..<count])
        }
        return all
    }

    func receiveHead() throws -> String {
        let head = try receive { $0.count > 16 * 1024 || $0.range(of: Data("\r\n\r\n".utf8)) != nil }
        return String(decoding: head, as: UTF8.self)
    }

    deinit {
        close(fd)
    }
}

/// A plain TCP service on a loopback port, the kind `expose` publishes.
final class PlainServer: @unchecked Sendable {
    let port: Int
    private let listener: Int32

    init(handler: @escaping @Sendable (Int32) -> Void) throws {
        let fd = socket(AF_INET, streamSocketType, 0)
        if fd < 0 { throw TcpError(description: "socket failed") }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var address = loopback(0)
        if withSockaddr(&address, { bind(fd, $0, $1) }) != 0 || listen(fd, 8) != 0 {
            close(fd)
            throw TcpError(description: "bind failed (errno \(errno))")
        }
        var bound = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        listener = fd
        port = Int(UInt16(bigEndian: bound.sin_port))
        Thread.detachNewThread {
            while true {
                let connection = accept(fd, nil, nil)
                if connection < 0 { return }
                Thread.detachNewThread {
                    handler(connection)
                    close(connection)
                }
            }
        }
    }

    func stop() {
        sysShutdown(listener, 2)
        close(listener)
    }
}

/// Reads one byte from a plain descriptor; nil at the end of the stream.
func readByte(_ fd: Int32) -> UInt8? {
    var byte: UInt8 = 0
    return recv(fd, &byte, 1, 0) == 1 ? byte : nil
}

func readRest(_ fd: Int32) -> Data {
    var all = Data()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let count = recv(fd, &buffer, buffer.count, 0)
        if count <= 0 { return all }
        all.append(contentsOf: buffer[0..<count])
    }
}

func writeAll(_ fd: Int32, _ data: Data) {
    var offset = 0
    while offset < data.count {
        let sent = data.withUnsafeBytes { Foundation.send(fd, $0.baseAddress! + offset, data.count - offset, 0) }
        if sent <= 0 { return }
        offset += sent
    }
}

#if !os(iOS)
func runCommand(_ arguments: [String]) -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = arguments
    let sink = Pipe()
    process.standardOutput = sink
    process.standardError = sink
    do {
        try process.run()
    } catch {
        return -1
    }
    _ = sink.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return process.terminationStatus
}
#endif
