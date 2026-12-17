import Foundation

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

struct Approval {
    let code: String
    let link: URL
}

enum Login {
    private static let origin = "https://app.latchet.dev"

    private static func post(_ path: String, _ body: [String: String], until deadline: Date) async throws -> (Int, [String: Any]) {
        var request = URLRequest(url: URL(string: origin + "/api/v1/device/" + path)!, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = deadline.timeIntervalSinceNow
        guard config.timeoutIntervalForResource > 0 else { throw Failure.login }
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else { throw Failure.login }
        if http.statusCode == 429 || http.statusCode >= 500 { return (http.statusCode, [:]) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 65536 else { throw Failure.login }
            data.append(byte)
        }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw Failure.login }
        return (http.statusCode, object)
    }

    static func signIn(show: @MainActor (Approval) -> Void) async throws -> Grant {
        let limit = Date().addingTimeInterval(600)
        let (status, auth) = try await post("authorize", [
            "hostname": "iphone", "os": "ios", "arch": "arm64", "version": Latchet.version
        ], until: limit)
        guard status == 200, let code = auth["user_code"] as? String,
              let device = auth["device_code"] as? String, !device.isEmpty, !code.isEmpty,
              code.range(of: "^[0-9A-Z]{4}-[0-9A-Z]{4}$", options: .regularExpression) != nil,
              let link = URL(string: origin + "/device?code=" + code)
        else { throw Failure.login }
        try Task.checkCancellation()
        await show(Approval(code: code, link: link))
        let deadline = min(limit, Date().addingTimeInterval(auth["expires_in"] as? Double ?? 600))
        var interval = min(60, max(1, auth["interval"] as? Int ?? 5))
        while Date() < deadline {
            let delay = min(Double(interval), max(0, deadline.timeIntervalSinceNow))
            try await Task.sleep(for: .seconds(delay))
            guard Date() < deadline else { break }
            let (status, reply) = try await post("token", ["device_code": device], until: deadline)
            guard Date() < deadline else { throw Failure.login }
            if status == 200, let key = reply["join_key"] as? String,
               let name = reply["node_name"] as? String, !name.isEmpty, !name.contains("\0"),
               let network = reply["network"] as? String, !network.isEmpty,
               network.count <= 128, network.rangeOfCharacter(from: .controlCharacters) == nil {
                return Grant(key: key, name: name, network: network)
            }
            let code = (reply["error"] as? [String: Any])?["code"] as? String
            if status == 400 && code == "authorization_pending" { continue }
            if status == 429 || status >= 500 || (status == 400 && code == "slow_down") {
                interval = min(60, interval + 5)
                continue
            }
            throw Failure.login
        }
        throw Failure.login
    }
}
