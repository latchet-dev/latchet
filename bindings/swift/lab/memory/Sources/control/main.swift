// Control for the Swift memory probe: the same steps over plain sockets to an
// external echo server on loopback, with no Latchet. The scenario subtracts
// this process's readings from the SDK's, so memory the Swift runtime and
// Foundation hold after moving data is not charged to the SDK.
//
// Usage: control CTL_DIR [CONNECTIONS] [BYTES] [PORT]
import Foundation

func emit(_ line: String) {
    print(line)
    fflush(stdout)
}

func waitFor(_ dir: String, _ name: String) {
    while !FileManager.default.fileExists(atPath: dir + "/" + name) {
        usleep(100_000)
    }
}

func loopback(_ port: UInt16) -> sockaddr_in {
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
    return address
}

func connectTo(_ fd: Int32, _ address: sockaddr_in) -> Int32 {
    var copy = address
    return withUnsafePointer(to: &copy) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
}

func writeAll(_ fd: Int32, _ buffer: UnsafeRawPointer, _ count: Int) -> Bool {
    var done = 0
    while done < count {
        let n = send(fd, buffer + done, count - done, Int32(MSG_NOSIGNAL))
        if n <= 0 { return false }
        done += n
    }
    return true
}

let chunk = 64 * 1024
let arguments = CommandLine.arguments
let ctl = arguments[1]
let connections = arguments.count > 2 ? Int(arguments[2]) ?? 100 : 100
let total = arguments.count > 3 ? Int(arguments[3]) ?? 100 * 1024 * 1024 : 100 * 1024 * 1024
let port = arguments.count > 4 ? UInt16(arguments[4]) ?? 19400 : 19400

emit("{\"event\": \"joined\"}")

func openEcho() -> Int32 {
    let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    precondition(connectTo(fd, loopback(port)) == 0, "could not reach the echo server")
    var byte: UInt8 = 0x78
    precondition(writeAll(fd, &byte, 1), "the echo server did not take a byte")
    precondition(recv(fd, &byte, 1, 0) == 1 && byte == 0x78, "the echo server did not answer")
    return fd
}

waitFor(ctl, "conns")
var held: [Int32] = []
for _ in 0..<connections { held.append(openEcho()) }
emit("{\"event\": \"connections-open\", \"count\": \(held.count)}")

waitFor(ctl, "transfer")
let conn = openEcho()
let writer = Thread {
    let buffer = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16)
    buffer.initializeMemory(as: UInt8.self, repeating: 0, count: chunk)
    var sent = 0
    while sent < total {
        let size = min(chunk, total - sent)
        if !writeAll(conn, buffer, size) { break }
        sent += size
    }
    buffer.deallocate()
}
writer.start()
let buffer = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16)
var received = 0
while received < total {
    let n = recv(conn, buffer, chunk, 0)
    if n <= 0 { break }
    received += n
}
buffer.deallocate()
close(conn)
while !writer.isFinished { usleep(10_000) }
for fd in held { close(fd) }
emit("{\"event\": \"closed\", \"echoed_bytes\": \(received)}")
waitFor(ctl, "quit")
exit(received == total ? 0 : 1)
