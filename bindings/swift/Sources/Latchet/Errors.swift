import CLatchet
import Foundation

/// A failure from the node or the network.
///
/// `code` is the stable protocol error code to branch on, for example
/// `policy_denied` or `port_not_published`. `detail` says what happened and
/// `hint` says what to do about it.
public struct LatchetError: Error, CustomStringConvertible, LocalizedError, Sendable {
    /// The raw status code of the C ABI.
    public let status: Int32
    /// The protocol error code.
    public let code: String
    /// One sentence about what happened.
    public let detail: String
    /// One sentence about what to do next; may be empty.
    public let hint: String

    /// True when the operation ran past its deadline.
    public var isTimeout: Bool { code == "timeout" }

    /// True when retrying the same operation may succeed.
    public var isRetryable: Bool { LatchetError.retryable.contains(code) }

    public var description: String {
        hint.isEmpty ? "\(code): \(detail)" : "\(code): \(detail) (\(hint))"
    }

    public var errorDescription: String? { description }

    private static let retryable: Set<String> = [
        "timeout", "rate_limited", "peer_unreachable", "relay_unavailable", "control_unavailable", "network",
    ]

    init(status: Int32, code: String, detail: String, hint: String) {
        self.status = status
        self.code = code
        self.detail = detail
        self.hint = hint
    }

    /// Builds the error from the JSON object the library returns.
    init(status: Int32, json: String?) {
        var code = "unknown"
        var detail = "The library reported a failure it could not describe."
        var hint = "Retry the operation; if it keeps failing, report the version and the operation."
        if let json, let object = Json.object(json), let found = object["code"] as? String {
            code = found
            detail = object["message"] as? String ?? ""
            hint = object["hint"] as? String ?? ""
        }
        self.init(status: status, code: code, detail: detail, hint: hint)
    }

    static func invalid(_ message: String, hint: String) -> LatchetError {
        LatchetError(status: LATCHET_INVALID_ARGUMENT, code: "invalid_argument", detail: message, hint: hint)
    }

    static func closed(_ what: String) -> LatchetError {
        LatchetError(
            status: LATCHET_ERROR, code: "closed", detail: "The \(what) is closed.",
            hint: "Open a new one, or start the node again."
        )
    }

    static func io(_ message: String, errno code: Int32) -> LatchetError {
        LatchetError(
            status: LATCHET_ERROR, code: "io", detail: "\(message) (errno \(code)).",
            hint: "Close the connection and dial again."
        )
    }
}

/// Reads the small JSON objects the library returns.
enum Json {
    static func object(_ text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    static func array(_ text: String) -> [[String: Any]]? {
        guard let data = text.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]]
    }
}

extension Dictionary where Key == String, Value == Any {
    func text(_ key: String) -> String { self[key] as? String ?? "" }
    func int(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
}
