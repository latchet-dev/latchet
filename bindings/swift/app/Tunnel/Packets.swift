import Foundation
import NetworkExtension
import CLatchet

struct Plan: Decodable, Equatable {
    let address, dns, suffix: String
    let mtu: Int
    let routes, domains: [String]

    func settings() throws -> NEPacketTunnelNetworkSettings {
        guard !suffix.isEmpty, domains.contains(suffix),
              domains.allSatisfy({ !$0.isEmpty && !$0.contains("*") && !$0.split(separator: ".").isEmpty }),
              !routes.isEmpty else { throw Failure.configuration }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: dns)
        let ip = NEIPv4Settings(addresses: [address], subnetMasks: ["255.255.255.255"])
        ip.includedRoutes = try routes.enumerated().compactMap { index, route in
            let parts = route.components(separatedBy: "/")
            var parsed = in_addr()
            guard parts.count == 2, let prefix = Int(parts[1]), (1...32).contains(prefix),
                  inet_pton(AF_INET, parts[0], &parsed) == 1 else { throw Failure.configuration }
            let mask = UInt32.max << (32 - prefix)
            // The first route is the SDK's collision-checked synthetic block.
            let address = UInt32(bigEndian: parsed.s_addr)
            if index == 0 {
                guard prefix == 16, parts[0].split(separator: ".").prefix(2) == self.address.split(separator: ".").prefix(2)
                else { throw Failure.configuration }
            } else {
                let ranges: [(UInt32, Int)] = [(0x0a000000, 8), (0xac100000, 12), (0xc0a80000, 16), (0x64400000, 10)]
                guard ranges.contains(where: { base, bits in
                    prefix >= bits && address >> (32 - bits) == base >> (32 - bits)
                }) else { return nil }
            }
            let text = [24,16,8,0].map { String((mask >> $0) & 255) }.joined(separator: ".")
            return NEIPv4Route(destinationAddress: parts[0], subnetMask: text)
        }
        settings.ipv4Settings = ip
        settings.mtu = NSNumber(value: mtu)
        let resolver = NEDNSSettings(servers: [dns])
        resolver.matchDomains = domains
        resolver.matchDomainsNoSearch = true
        resolver.searchDomains = [suffix]
        settings.dnsSettings = resolver
        return settings
    }

}

private final class Output {
    let write: (Data) -> Bool
    init(_ write: @escaping (Data) -> Bool) { self.write = write }
}

// A packet read can finish during teardown. The native worker retains its own
// callback context until detach has drained the last write.
final class Packets {
    private let lock = NSLock()
    private let node: Node
    private var handle: latchet_packet = 0
    private let output: Unmanaged<Output>

    init(_ node: Node, write: @escaping (Data) -> Bool) throws {
        self.node = node
        output = .passRetained(Output(write))
        let result = latchet_packet_attach(node.handle, { context, bytes, count in
            guard let context, let bytes else { return -1 }
            let sink = Unmanaged<Output>.fromOpaque(context).takeUnretainedValue()
            return sink.write(Data(bytes: bytes, count: count)) ? 0 : -1
        }, output.toOpaque(), &handle, nil)
        if result != 0 {
            output.release()
            throw Failure.packet
        }
    }

    func waitForChange(after version: Int) async throws {
        let id = node.handle
        try await blocking {
            guard latchet_packet_wait(id, UInt64(version)) == 0 else { throw Failure.packet }
        }
    }

    func plan() throws -> Plan { try Self.plan(node) }

    static func plan(_ node: Node) throws -> Plan {
        var json: UnsafeMutablePointer<CChar>?
        guard latchet_packet_config_json(node.handle, &json, nil) == 0,
            let text = takeString(json) else { throw Failure.configuration }
        return try JSONDecoder().decode(Plan.self, from: Data(text.utf8))
    }

    @discardableResult
    func input(_ data: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard handle != 0 else { return false }
        return data.withUnsafeBytes { raw in
            latchet_packet_input(handle, raw.bindMemory(to: UInt8.self).baseAddress, raw.count, nil) == 0
        }
    }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        if handle != 0, latchet_packet_detach(handle, nil) == 0 {
            handle = 0
            output.release()
        }
    }

    deinit { close() }
}
