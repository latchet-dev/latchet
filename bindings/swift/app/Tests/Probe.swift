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
    print(stage, "footprint", info.phys_footprint / 1024, "RSS", info.resident_size / 1024,
          "peak footprint", info.ledger_phys_footprint_peak / 1024, "KiB")
}

@main
struct Probe {
    static func main() async throws {
        precondition(Connection.status(.connected, requested: false) == .connected)
        precondition(Connection.status(.reasserting, requested: true) == .connecting)
        precondition(Connection.status(.disconnected, requested: true) == .failed)
        precondition(Connection.status(.disconnected, requested: false) == .offline)
        var form = JoinForm(key: "pasted")
        form.scanning = true
        form.scanning = false
        precondition(form.key.isEmpty)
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
        guard CommandLine.arguments.count >= 2 else { return }
        let dir = URL(fileURLWithPath: CommandLine.arguments[1])
        let state = try Identity.directory()
        defer { try? FileManager.default.removeItem(at: Identity.testRoot) }
        let key = try String(contentsOf: dir.appendingPathComponent("join.token"), encoding: .utf8)
        let mode = CommandLine.arguments.last!
        if mode == "senders" {
            // Keep the other ends of stalled transfers outside the measured process.
            alarm(75)
            try await withThrowingTaskGroup(of: Void.self) { group in
                for index in 1...8 {
                    // Pace enrollment separately from the concurrent transfers.
                    let peer = try await Latchet.up(joinKey: key, name: "sender" + String(index), ephemeral: true)
                    let listener = try await peer.listen(port: 9100)
                    print("Published sender", index)
                    group.addTask {
                        defer { peer.close() }
                        let socket = try await listener.accept()
                        _ = try await socket.read(upTo: 5)
                        let chunk = Data(repeating: 0x51, count: 65536)
                        for _ in 0..<64 { try await socket.write(chunk) }
                        try await Task.sleep(nanoseconds: 30_000_000_000)
                    }
                }
                try await group.waitForAll()
            }
            return
        }
        let node: Node
        if mode == "pressure" {
            // One client, eight senders and the echo node fit the lab's
            // per-minute registration limit on a fresh network.
            node = try await Latchet.up(joinKey: key, name: "phone", ephemeral: true)
        } else {
            guard let singleUse = readLine() else { throw Failure.configuration }
            do {
                _ = try await Identity.enroll(key: singleUse, name: "iphone") { throw Failure.permission }
                fatalError("Enrollment proceeded without VPN permission")
            } catch Failure.permission {
                precondition(!FileManager.default.fileExists(atPath: state.path))
            }
            try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true)
            do {
                _ = try Identity.restore()
                fatalError("A missing identity was treated as a new installation")
            } catch CocoaError.fileReadNoSuchFile {}
            do {
                _ = try await Identity.enroll(key: singleUse, name: "iphone") {}
                fatalError("Enrolled over an unreadable profile")
            } catch Failure.existingNode {}
            try Identity.forget()
            let empty = try Identity.restore()
            precondition(empty == nil)
            let restored = try await Identity.enroll(key: singleUse, name: "iphone", displayName: "Studio") {}
            let profile = try Identity.load()
            precondition(profile.displayName == "Studio")
            print("VPN denial and profile recovery preserved the single-use key")
            let reopened = try await Latchet.up(stateDirectory: state)
            let saved = try await reopened.status()
            await reopened.shutdown()
            precondition(saved.name == restored.name)
            let renamed = Identity(name: "renamed", displayName: profile.displayName)
            try renamed.update(in: state)
            let changed = try Identity.load()
            precondition(changed == renamed)
            try Identity.forget()
            precondition((try? Identity.load()) == nil)
            let byKey = try await Identity.enroll(key: key, name: "iphone") {}
            precondition(byKey.displayName == nil)
            print("Restore, forget and new enrollment passed")
            node = try await Latchet.up(stateDirectory: state)
            let replacement = try await node.status()
            precondition(replacement.nodeId != saved.nodeId)
        }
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
        alarm(mode == "pressure" ? 80 : 25)
        var replies = stream.makeAsyncIterator()
        precondition(packets.input(ip(src, bytes(config.dns), 17, udp)))
        let answer = await replies.next()!
        precondition(answer[9] == 17 && answer[35] == 1)
        let dst = Array(answer.suffix(4))
        print("DNS", dst)
        let resolver = Resolver(node: node) { _ in false }
        resolver.configure(config)
        precondition(resolver.question(answer) == nil)
        func lookup(_ name: String, _ type: UInt8) async -> Data {
            var message = Array(query.prefix(12))
            for part in name.split(separator: ".") {
                message += [UInt8(part.utf8.count)] + part.utf8
            }
            message += [0, 0, type, 0, 1]
            let datagram = word(42000) + word(53) + word(8 + message.count) + [0, 0] + message
            let request = ip(src, bytes(config.dns), 17, datagram)
            resolver.observe(request)
            precondition(packets.input(request))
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
        // The new map no longer recognizes an old search suffix while
        // the OS still sends queries for it to the tunnel.
        let old = await lookup("db.old.example.test", 1)
        precondition(resolver.question(old) != nil)
        resolver.beginUpdate()
        precondition(!resolver.send(old) && !resolver.send(outside))
        let queued = await lookup("queued.old.example.test", 1)
        resolver.configure(try packets.plan())
        precondition(!resolver.send(old) && !resolver.send(queued))
        // A delayed refusal for a newly private name has the same port,
        // ID and question as a retry in the new generation.
        var delayed = Data(answer.prefix(28)) + Data(query)
        delayed[30] = 0x85
        delayed[31] = 5
        resolver.observe(ip(src, bytes(config.dns), 17, udp))
        precondition(!resolver.send(delayed))
        let block = config.dns.hasPrefix("198.19.") ? "100.127" : "198.19"
        let moved = Plan(address: block + ".1.1", dns: block + ".255.53", suffix: config.suffix,
                         mtu: config.mtu, routes: [block + ".0.0/16"], domains: config.domains)
        var relocated = outside
        relocated.replaceSubrange(12..<16, with: bytes(moved.dns))
        resolver.configure(moved)
        precondition(resolver.question(outside) == nil && resolver.question(relocated) != nil)
        print("Private AAAA, NXDOMAIN and unowned DNS passed")
        var stalled: [[UInt8]] = []
        let senders = Process()
        defer {
            if senders.isRunning {
                senders.terminate()
                senders.waitUntilExit()
            }
        }
        if mode == "pressure" {
            let before = try await node.status()
            senders.executableURL = Bundle.main.executableURL
            senders.arguments = [dir.path, "senders"]
            try senders.run()
            var current = before
            while !Set((1...8).map { "sender" + String($0) }).isSubset(of: current.peers.map { $0.peer.name }) {
                try await packets.waitForChange(after: current.mapVersion)
                current = try await node.status()
                _ = try packets.plan()
            }
            precondition(current.mapVersion != before.mapVersion)
            for index in 1...8 {
                let reply = await lookup("sender" + String(index) + "." + config.suffix, 1)
                precondition(reply[35] == 1)
                stalled.append(Array(reply.suffix(4)))
            }
            print("Map change and eight new DNS answers passed")
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
        func exchange(port: Int, dst: [UInt8]) async throws {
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
                // No ACK after the first payload: the receiving app has stopped reading.
                if mode == "pressure", packet.count > 20 + Int(packet[32] >> 4) * 4 {
                    precondition(packet.last == 0x51)
                    return
                }
                if packet.suffix(message.count).elementsEqual(message) {
                    send(16, ack + message.count, seq: UInt8(2 + message.count))
                    return
                }
            }
        }
        if mode == "pressure" {
            for (offset, address) in stalled.enumerated() {
                try await exchange(port: 42001 + offset, dst: address)
            }
            try await Task.sleep(nanoseconds: 5_000_000_000)
            footprint("Eight stalled peers")
        } else {
            for index in 1...64 {
                try await exchange(port: 42000 + index, dst: dst)
                if [1, 16, 32, 64].contains(index) { footprint("TCP echo x\(index)") }
            }
        }
        alarm(0)
        packets.close()
        precondition(!packets.input(answer))
    }
}
