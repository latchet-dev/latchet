import Foundation
import NetworkExtension

private func word(_ n: Int) -> [UInt8] {
    [UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n)]
}

private func checksum(_ bytes: [UInt8]) -> [UInt8] {
    let padded = bytes + [0]
    var sum = 0
    for i in stride(from: 0, to: bytes.count, by: 2) {
        sum += Int(padded[i]) * 256 + Int(padded[i + 1])
    }
    while sum > 65535 { sum = (sum & 65535) + (sum >> 16) }
    return word(~sum)
}

private func ip(_ source: [UInt8], _ target: [UInt8], _ proto: UInt8, _ payload: [UInt8]) -> Data {
    var header: [UInt8] = [69, 0] + word(20 + payload.count)
    header += [0, 1, 0, 0, 64, proto, 0, 0]
    header += source + target
    header.replaceSubrange(10..<12, with: checksum(header))
    return Data(header + payload)
}

private func footprint(_ stage: String) {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout.size(ofValue: info) / 4)
    let capacity = Int(count)
    let result = withUnsafeMutablePointer(to: &info) { p in
        p.withMemoryRebound(to: integer_t.self, capacity: capacity) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    precondition(result == KERN_SUCCESS)
    print(stage, "footprint", info.phys_footprint / 1024, "RSS", info.resident_size / 1024, "KiB")
}

@main
struct Probe {
    static func main() async throws {
        precondition(Connection.status(.connected, requested: false) == .connected)
        precondition(Connection.status(.reasserting, requested: true) == .connecting)
        precondition(Connection.status(.disconnected, requested: true) == .failed)
        precondition(Connection.status(.disconnected, requested: false) == .offline)
        func plan(_ zones: [String], _ routes: [String]) -> Plan {
            Plan(address: "100.127.0.1", dns: "100.127.255.53", suffix: "example.test",
                 mtu: 1400, routes: routes, domains: zones)
        }
        let zones = ["example.test", "db.example.org"]
        let routes = ["100.127.0.0/16", "10.1.0.0/20", "8.8.8.8/32", "10.0.0.0/7"]
        let settings = try plan(zones, routes).settings()
        precondition(settings.ipv4Settings?.includedRoutes?.map(\.destinationSubnetMask) == ["255.255.0.0", "255.255.240.0"])
        precondition(settings.dnsSettings?.matchDomains == zones)
        precondition(settings.dnsSettings?.searchDomains == ["example.test"])
        precondition((try? plan(zones + [""], routes).settings()) == nil)
        precondition((try? plan(zones, ["0.0.0.0/0"]).settings()) == nil)
        print("State, routes and split DNS passed")
        guard CommandLine.arguments.count == 2 else { return }
        let dir = URL(fileURLWithPath: CommandLine.arguments[1])
        let state = try Identity.directory()
        defer { try? FileManager.default.removeItem(at: Identity.testRoot) }
        let key = try String(contentsOf: dir.appendingPathComponent("join.token"), encoding: .utf8)
        func enroll() async throws -> String {
            let folder = try Identity.staging()
            let node = try await Latchet.up(joinKey: key, stateDirectory: folder, name: "iphone")
            let status = try await node.status()
            await node.shutdown()
            try Identity(name: status.name, network: status.network!.suffix).save(in: folder)
            return status.nodeId
        }
        let original = try await enroll()
        let restored = try Identity.load()
        let reopened = try await Latchet.up(stateDirectory: state)
        let saved = try await reopened.status()
        await reopened.shutdown()
        precondition(saved.name == restored.name && saved.nodeId == original)
        try Identity.forget()
        precondition((try? Identity.load()) == nil)
        let replacement = try await enroll()
        precondition(replacement != original)
        print("Restore, forget and new enrollment passed")
        let node = try await Latchet.up(stateDirectory: state)
        defer { node.close() }
        let (stream, output) = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingOldest(16))
        let packets = try Packets(node) { data in output.yield(data); return true }
        defer { packets.close() }
        let config = try packets.plan()
        _ = try config.settings()
        try await Task.sleep(nanoseconds: 2_000_000_000)
        footprint("idle")
        func bytes(_ text: String) -> [UInt8] { text.split(separator: ".").map { UInt8($0)! } }
        let src = bytes(config.address)
        var query: [UInt8] = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for part in ("rustecho." + config.suffix).split(separator: ".") {
            query += [UInt8(part.utf8.count)] + part.utf8
        }
        query += [0, 0, 1, 0, 1]
        let udp = word(42000) + word(53) + word(8 + query.count) + [0, 0] + query
        alarm(25)
        var replies = stream.makeAsyncIterator()
        precondition(packets.input(ip(src, bytes(config.dns), 17, udp)))
        let answer = await replies.next()!
        precondition(answer[9] == 17 && answer[35] == 1)
        let dst = Array(answer.suffix(4))
        print("DNS", dst)
        let resolver = Resolver(plan: config) { _ in false }
        precondition(resolver.question(answer) == nil)
        func lookup(_ name: String, _ type: UInt8) async -> Data {
            var message = Array(query.prefix(12))
            for part in name.split(separator: ".") {
                message += [UInt8(part.utf8.count)] + part.utf8
            }
            message += [0, 0, type, 0, 1]
            let datagram = word(42000) + word(53) + word(8 + message.count) + [0, 0] + message
            precondition(packets.input(ip(src, bytes(config.dns), 17, datagram)))
            return await replies.next()!
        }
        let v6 = await lookup("rustecho." + config.suffix, 28)
        precondition(v6[31] & 15 == 0 && v6[35] == 0 && resolver.question(v6) == nil)
        let absent = await lookup("absent." + config.suffix, 1)
        precondition(absent[31] & 15 == 3 && resolver.question(absent) == nil)
        let zone = "\(src[1]).\(src[0]).in-addr.arpa"
        for name in [zone, "42." + zone, "wpad." + zone, "isatap." + zone] {
            let ptr = await lookup(name, 12)
            precondition(ptr[31] & 15 == 3 && resolver.question(ptr) == nil)
        }
        let outside = await lookup("other.db.example.org", 1)
        precondition(resolver.question(outside) != nil)
        print("Private AAAA, NXDOMAIN and unowned DNS passed")
        func exchange(port: Int) async throws {
            func send(_ flags: UInt8, _ ack: Int, _ data: [UInt8] = [], seq: UInt8 = 2) {
                var tcp = word(port) + word(9100) + [0, 0, 0, flags == 2 ? 1 : seq]
                tcp += word(ack >> 16) + word(ack)
                tcp += [80, flags] + word(16384) + word(0) + word(0) + data
                let pseudo = src + dst + [0, 6] + word(tcp.count)
                tcp.replaceSubrange(16..<18, with: checksum(pseudo + tcp))
                precondition(packets.input(ip(src, dst, 6, tcp)))
            }
            func receive() async throws -> Data {
                while let packet = await replies.next() {
                    if packet[9] == 6 && packet[22..<24].elementsEqual(word(port)) {
                        return packet
                    }
                }
                throw Failure.packet
            }
            send(2, 0)
            let syn = try await receive()
            precondition(syn[33] & 18 == 18)
            let ack = syn[24..<28].reduce(0) { $0 * 256 + Int($1) } + 1
            send(16, ack)
            let message = Array("hello".utf8)
            send(24, ack, message)
            while true {
                let packet = try await receive()
                precondition(packet[33] & 4 == 0)
                if packet.suffix(message.count).elementsEqual(message) {
                    send(16, ack + message.count, seq: UInt8(2 + message.count))
                    return
                }
            }
        }
        for index in 1...64 {
            try await exchange(port: 42000 + index)
            if [1, 16, 32, 64].contains(index) { footprint("TCP echo x\(index)") }
        }
        alarm(0)
        packets.close()
        precondition(!packets.input(answer))
    }
}
