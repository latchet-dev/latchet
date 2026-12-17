import Foundation
import NetworkExtension

enum Failure: Error { case existingNode, configuration, login, packet, permission }

enum Connection {
    case offline, connecting, connected, stopping, failed

    static func status(_ status: NEVPNStatus, requested: Bool) -> Self {
        switch status {
        case .connected: return .connected
        case .connecting, .reasserting: return .connecting
        case .disconnecting: return .stopping
        default: return requested ? .failed : .offline
        }
    }
}

struct JoinForm {
    var key = ""
    var scanning = false {
        didSet {
            if scanning { key = "" }
        }
    }
}

struct Grant {
    let key, name, network: String
}

struct Identity: Codable, Equatable {
    let name: String
    let displayName: String?

    #if os(macOS)
    static let testRoot = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    #endif

    static func directory() throws -> URL {
        #if os(macOS)
        return testRoot.appendingPathComponent("Node")
        #elseif targetEnvironment(simulator)
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        return root.appendingPathComponent("Node")
        #else
        guard let folder = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.dev.latchet.phone"
        )?.appendingPathComponent("Node") else { throw Failure.configuration }
        return folder
        #endif
    }

    static func hasNode() throws -> Bool {
        do {
            _ = try FileManager.default.attributesOfItem(atPath: directory().path)
            return true
        } catch CocoaError.fileReadNoSuchFile {
            return false
        }
    }

    static func restore() throws -> Identity? {
        try hasNode() ? load() : nil
    }

    static func enroll(key: String, name: String?, displayName: String? = nil, authorize: () async throws -> Void) async throws -> Identity {
        guard try !hasNode() else { throw Failure.existingNode }
        try await authorize()
        let folder = try staging()
        defer { try? FileManager.default.removeItem(at: folder) }
        let node = try await Latchet.up(joinKey: key, stateDirectory: folder, name: name)
        let status = try? await node.status()
        await node.shutdown()
        guard let status, status.network != nil else { throw Failure.configuration }
        let profile = Identity(name: status.name, displayName: displayName)
        try profile.save(in: folder)
        return profile
    }

    // A failed enrollment must never leave a reusable identity for the next key.
    static func staging() throws -> URL {
        var folder = try directory().deletingLastPathComponent().appendingPathComponent("Joining")
        if FileManager.default.fileExists(atPath: folder.path) {
            try FileManager.default.removeItem(at: folder)
        }
        #if os(macOS)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        #else
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        #endif
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        return folder
    }

    static func load() throws -> Identity {
        try JSONDecoder().decode(Self.self, from: Data(contentsOf: directory().appendingPathComponent("identity.json")))
    }

    func update(in folder: URL) throws {
        try JSONEncoder().encode(self).write(to: folder.appendingPathComponent("identity.json"), options: .atomic)
    }

    func save(in folder: URL) throws {
        try update(in: folder)
        try FileManager.default.moveItem(at: folder, to: Self.directory())
    }

    static func forget() throws {
        try FileManager.default.removeItem(at: directory())
    }
}
