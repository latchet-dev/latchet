import NetworkExtension

final class Provider: NEPacketTunnelProvider {
    private var worker: Task<Void, Never>?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        worker = Task {
            var started = false
            do {
                var published = try Identity.load()
                let node = try await Latchet.up(stateDirectory: Identity.directory())
                defer { node.close() }
                let resolver = Resolver(node: node) { [flow = packetFlow] data in
                    flow.writePackets([data], withProtocols: [NSNumber(value: AF_INET)])
                }
                let packets = try Packets(node, write: resolver.send)
                defer { packets.close() }
                var previous: Plan?
                var version: Int?
                while !Task.isCancelled {
                    let status = try await node.status()
                    if status.state == "failed" || status.state == "stopped" { throw Failure.packet }
                    reasserting = started && status.state != "registered"
                    if status.state == "registered", version != status.mapVersion {
                        version = status.mapVersion
                        resolver.beginUpdate()
                        let plan = try packets.plan()
                        if plan != previous {
                            let settings = try plan.settings()
                            try await setTunnelNetworkSettings(settings)
                            previous = plan
                        }
                        resolver.configure(plan)
                        let current = Identity(name: status.name, displayName: published.displayName)
                        if current != published {
                            try current.update(in: Identity.directory())
                            published = current
                        }
                        try Task.checkCancellation()
                        if !started {
                            started = true
                            read(packets, resolver)
                            completionHandler(nil)
                        }
                    }
                    try await packets.waitForChange(after: status.mapVersion)
                }
                if !started { completionHandler(Failure.packet) }
            } catch {
                if !started { completionHandler(Failure.packet) }
                else if !Task.isCancelled { cancelTunnelWithError(Failure.packet) }
            }
        }
    }

    private func read(_ packets: Packets, _ resolver: Resolver) {
        packetFlow.readPackets { [weak self, weak packets, weak resolver] data, _ in
            guard let self, let packets, let resolver else { return }
            for packet in data {
                resolver.observe(packet)
                packets.input(packet)
            }
            self.read(packets, resolver)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let running = worker
        running?.cancel()
        Task {
            await running?.value
            completionHandler()
        }
    }
}
