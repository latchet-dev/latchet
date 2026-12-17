import Foundation
import NetworkExtension

enum Failure: Error { case configuration, login, packet }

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

struct Identity: Codable {
    let name, network: String

    #if os(iOS)
    static func directory() throws -> URL {
        guard let folder = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.dev.latchet.phone"
        )?.appendingPathComponent("Node") else { throw Failure.configuration }
        return folder
    }

    // A failed enrollment must never leave a reusable identity for the next key.
    static func staging() throws -> URL {
        var folder = try directory().deletingLastPathComponent().appendingPathComponent("Joining")
        if FileManager.default.fileExists(atPath: folder.path) {
            try FileManager.default.removeItem(at: folder)
        }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        return folder
    }

    static func load() throws -> Identity {
        try JSONDecoder().decode(Self.self, from: Data(contentsOf: directory().appendingPathComponent("identity.json")))
    }

    func save(in folder: URL) throws {
        try JSONEncoder().encode(self).write(to: folder.appendingPathComponent("identity.json"), options: .atomic)
        try FileManager.default.moveItem(at: folder, to: Self.directory())
    }
    #endif
}
