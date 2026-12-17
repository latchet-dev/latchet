import NetworkExtension
import SwiftUI

@MainActor
final class Model: ObservableObject {
    @Published var needsRecovery = false
    @Published var identity: Identity?
    @Published var state = Connection.offline
    @Published var error: LocalizedStringKey?
    @Published private(set) var network: String?
    private var pending: Grant?
    @Published var approval: Approval?
    @Published var signingIn = false
    @Published var waiting = false
    @Published var busy = false
    private var login: Task<Void, Never>?
    private var manager: NETunnelProviderManager?
    private var requested = false

    private func restoreIdentity() {
        do {
            identity = try Identity.restore()
            needsRecovery = false
        } catch {
            needsRecovery = true
        }
    }

    func restore() async {
        #if targetEnvironment(simulator)
        guard let scene = ProcessInfo.processInfo.environment["SCREEN"] else {
            restoreIdentity()
            return
        }
        if scene == "join-error" {
            error = "invalid"
        } else if scene == "confirm" {
            signingIn = true
            network = "Studio"
        } else if scene == "sign" || scene == "approval" {
            signingIn = true
            guard scene == "approval" else { return }
            approval = Approval(code: "BCDF-GHJK", link: URL(string: "https://app.latchet.dev/device")!)
        } else if ["connected", "offline", "error", "connecting", "forget", "stopping", "key-connected"].contains(scene) {
            identity = Identity(name: "iphone", displayName: scene == "key-connected" ? nil : "Studio")
            state = scene == "connected" || scene == "key-connected" ? .connected : scene == "connecting" ? .connecting : .offline
            if scene == "stopping" { state = .stopping }
            if scene == "error" { error = "failure" }
        }
        #else
        busy = true
        defer { busy = false }
        restoreIdentity()
        do {
            manager = try await NETunnelProviderManager.loadAllFromPreferences().first
            refresh()
        } catch { self.error = "failure" }
        #endif
    }

    func refresh() {
        if identity != nil, let latest = try? Identity.load(), latest != identity { identity = latest }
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
                let grant = try await Login.signIn { approval in
                    guard !Task.isCancelled else { return }
                    self.approval = approval
                    UIApplication.shared.open(approval.link)
                }
                try Task.checkCancellation()
                waiting = false
                approval = nil
                pending = grant
                network = grant.network
            } catch {
                if !Task.isCancelled {
                    cancel()
                    self.error = "login_error"
                }
            }
        }
    }

    func confirm() {
        guard let grant = pending else { return }
        cancel()
        join(grant.key, grant.name, grant.network)
    }

    func cancel() {
        pending = nil
        network = nil
        login?.cancel()
        waiting = false
        approval = nil
        signingIn = false
    }

    func join(_ text: String, _ name: String = "iphone", _ displayName: String? = nil) {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !busy, !needsRecovery, identity == nil else { return }
        guard key.hasPrefix("latchet1.") || key.hasPrefix("latchet1_"),
              !key.contains("\0"), key.utf8.count <= 16384 else { error = "invalid"; return }
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                identity = try await Identity.enroll(key: key, name: name, displayName: displayName, authorize: authorize)
                try start()
            } catch Failure.existingNode {
                restoreIdentity()
            } catch Failure.permission {
                self.error = "join_denied"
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
        do {
            try await authorize()
            try start()
        } catch {
            state = .failed
            self.error = error as? Failure == .permission ? "denied" : "failure"
        }
    }

    private func authorize() async throws {
        #if !targetEnvironment(simulator)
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
        } catch {
            throw Failure.permission
        }
        #endif
    }

    private func start() throws {
        state = .connecting
        #if targetEnvironment(simulator)
        state = .connected
        #else
        guard let manager else { throw Failure.configuration }
        do {
            try manager.connection.startVPNTunnel()
            requested = true
        } catch {
            state = .failed
            throw error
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
            try await manager?.removeFromPreferences()
            manager = nil
            try Identity.forget()
            identity = nil
            needsRecovery = false
            state = .offline
            error = nil
        } catch { self.error = "forget_failed" }
    }
}
