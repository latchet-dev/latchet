import NetworkExtension
import SwiftUI

@MainActor
final class Model: ObservableObject {
    @Published var identity: Identity?
    @Published var state = Connection.offline
    @Published var error: LocalizedStringKey?
    @Published var approval: Approval?
    @Published var signingIn = false
    @Published var waiting = false
    @Published var busy = false
    private var login: Task<Void, Never>?
    private var manager: NETunnelProviderManager?
    private var requested = false

    func restore() async {
        #if targetEnvironment(simulator)
        let scene = ProcessInfo.processInfo.environment["SCREEN"]
        if scene == "sign" || scene == "approval" {
            signingIn = true
            guard scene == "approval" else { return }
            approval = Approval(code: "BCDF-GHJK", link: URL(string: "https://app.latchet.dev/device")!)
        } else if ["connected", "offline", "error", "connecting", "forget", "stopping"].contains(scene ?? "") {
            identity = Identity(name: "iphone", network: "studio.latchet.internal")
            state = scene == "connected" ? .connected : scene == "connecting" ? .connecting : .offline
            if scene == "stopping" { state = .stopping }
            if scene == "error" { error = "failure" }
        }
        #else
        busy = true
        defer { busy = false }
        identity = try? Identity.load()
        do {
            manager = try await NETunnelProviderManager.loadAllFromPreferences().first
            refresh()
        } catch { self.error = "failure" }
        #endif
    }

    func refresh() {
        guard let manager else { return }
        state = Connection.status(manager.connection.status, requested: requested)
        if state == .failed { error = "failure"; requested = false }
        if state == .connected { error = nil }
    }

    func signIn() {
        waiting = true
        error = nil
        login = Task {
            do {
                let (key, name) = try await Login.signIn { approval in
                    guard !Task.isCancelled else { return }
                    self.approval = approval
                    UIApplication.shared.open(approval.link)
                }
                try Task.checkCancellation()
                waiting = false
                signingIn = false
                approval = nil
                join(key, name)
            } catch {
                if !Task.isCancelled {
                    cancel()
                    self.error = "login_error"
                }
            }
        }
    }

    func cancel() {
        login?.cancel()
        waiting = false
        approval = nil
        signingIn = false
    }

    func join(_ text: String, _ name: String? = nil) {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !busy, identity == nil else { return }
        guard key.hasPrefix("latchet1.") || key.hasPrefix("latchet1_"),
              !key.contains("\0"), key.utf8.count <= 16384 else { error = "invalid"; return }
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                #if targetEnvironment(simulator)
                let folder = FileManager.default.temporaryDirectory.appendingPathComponent("Node")
                #else
                let folder = try Identity.staging()
                defer { try? FileManager.default.removeItem(at: folder) }
                #endif
                let node = try await Latchet.up(joinKey: key, stateDirectory: folder, name: name)
                let status = try? await node.status()
                await node.shutdown()
                guard let status, let network = status.network else { throw Failure.configuration }
                let profile = Identity(name: status.name, network: network.suffix)
                #if !targetEnvironment(simulator)
                try profile.save(in: folder)
                #endif
                identity = profile
                await connect()
            } catch let failure as LatchetError where failure.code == "invalid_join_token" {
                error = "invalid"
            } catch { self.error = "failure" }
        }
    }

    func connect() async {
        busy = true
        defer { busy = false }
        error = nil
        state = .connecting
        #if targetEnvironment(simulator)
        state = .connected
        #else
        do {
            let vpn = try await NETunnelProviderManager.loadAllFromPreferences().first ?? NETunnelProviderManager()
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = "dev.latchet.phone.Tunnel"
            config.serverAddress = "Latchet"
            vpn.localizedDescription = "Latchet"
            vpn.protocolConfiguration = config
            vpn.isEnabled = true
            try await vpn.saveToPreferences()
            try await vpn.loadFromPreferences()
            manager = vpn
            requested = true
            try vpn.connection.startVPNTunnel()
        } catch {
            requested = false
            state = .failed
            self.error = "denied"
        }
        #endif
    }

    func stop() {
        requested = false
        manager?.connection.stopVPNTunnel()
        state = manager == nil ? .offline : .stopping
    }

    func forget() async {
        busy = true
        defer { busy = false }
        do {
            #if !targetEnvironment(simulator)
            try await manager?.removeFromPreferences()
            manager = nil
            try FileManager.default.removeItem(at: Identity.directory())
            #else
            try? FileManager.default.removeItem(at: FileManager.default.temporaryDirectory.appendingPathComponent("Node"))
            #endif
            manager = nil
            identity = nil
            state = .offline
            error = nil
        } catch { self.error = "forget_failed" }
    }
}
