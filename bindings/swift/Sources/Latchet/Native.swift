import CLatchet
import Foundation

/// The longest deadline the C ABI accepts.
let maxTimeoutMs: Int32 = 600_000

/// A deadline in the milliseconds the C ABI takes: at least 1 and at most ten
/// minutes. A missing or infinite timeout becomes `fallback`.
func timeoutMillis(_ seconds: TimeInterval?, fallback: Int32) -> Int32 {
    guard let seconds, seconds.isFinite else { return min(max(fallback, 1), maxTimeoutMs) }
    let ms = (seconds * 1000).rounded(.up)
    if ms < 1 { return 1 }
    if ms > Double(maxTimeoutMs) { return maxTimeoutMs }
    return Int32(ms)
}

/// Takes ownership of a string the library returned and releases it.
func takeString(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
    guard let pointer else { return nil }
    defer { latchet_string_free(pointer) }
    return String(cString: pointer)
}

/// Takes ownership of a secret string the library returned, zeroes its C buffer,
/// and releases it.
func takeSecretString(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
    guard let pointer else { return nil }
    let len = strlen(pointer)
    defer {
        if len > 0 {
            memset(pointer, 0, len)
        }
        latchet_string_free(pointer)
    }
    return String(cString: pointer)
}

/// Reports whether `keyId` matches the parent-scoped `k<u64>` format.
func isValidChildKeyId(_ keyId: String) -> Bool {
    guard keyId.utf8.count >= 2, keyId.utf8.count <= 24, keyId.first == "k" else {
        return false
    }
    let digits = keyId.dropFirst()
    guard !digits.isEmpty, digits.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else {
        return false
    }
    return UInt64(digits) != nil
}

/// Turns a status and the error object of one call into a thrown error. The
/// error string is released whether or not the call failed.
func check(_ status: Int32, _ error: UnsafeMutablePointer<CChar>?) throws {
    let json = takeString(error)
    if status != LATCHET_OK {
        throw LatchetError(status: status, json: json)
    }
}

/// Nonthrowing close and deinit must keep releasing the remaining handles.
@discardableResult
func checkClose(_ status: Int32, _ error: UnsafeMutablePointer<CChar>?, _ what: String) -> LatchetError? {
    let json = takeString(error)
    guard status != LATCHET_OK else { return nil }
    let failure = LatchetError(status: status, json: json)
    FileHandle.standardError.write(Data("Latchet failed to close \(what) (\(failure.code)).\n".utf8))
    return failure
}

/// Runs `body` with a pointer that is valid for `data`, also when it is empty:
/// the library rejects a null pointer even for zero bytes.
func withBytes<R>(_ data: Data, _ body: (UnsafePointer<UInt8>, Int) throws -> R) rethrows -> R {
    if data.isEmpty {
        var zero: UInt8 = 0
        return try body(&zero, 0)
    }
    return try data.withUnsafeBytes { raw in
        try body(raw.bindMemory(to: UInt8.self).baseAddress!, raw.count)
    }
}

/// A stream the library handed over: its descriptor and its handle.
struct NativeStream: Sendable {
    let stream: latchet_stream
    let fd: Int32
    let peerJSON: String?

    /// Releases a stream nobody took, for example a dial the caller gave up on.
    func discard() {
        sysClose(fd)
        latchet_stream_free(stream)
    }
}

func requireTarget(_ target: String) throws {
    if target.trimmingCharacters(in: .whitespaces).isEmpty {
        throw LatchetError.invalid(
            "The target must not be empty.",
            hint: "Pass a member name, a suffixed name or a node id."
        )
    }
}

func requirePort(_ port: Int, _ what: String) throws {
    if port < 1 || port > 65535 {
        throw LatchetError.invalid("Port \(port) is not a valid \(what) port.", hint: "Pass a port between 1 and 65535.")
    }
}

/// Splits `host:port`; the host may be a bracketed IPv6 address.
func splitAddress(_ address: String) throws -> (host: String, port: Int) {
    if let cut = address.lastIndex(of: ":"), cut != address.startIndex,
       let port = Int(address[address.index(after: cut)...])
    {
        var host = String(address[..<cut])
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return (host, port)
    }
    throw LatchetError.invalid("\"\(address)\" is not host:port.", hint: "Write the address like api:8000.")
}
