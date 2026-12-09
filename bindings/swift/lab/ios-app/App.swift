import Foundation
import Latchet
import UIKit

private struct DevAppError: Error, CustomStringConvertible {
    let description: String
}

private func monoMs(_ sinceNanos: UInt64 = 0) -> Int {
    let now = DispatchTime.now().uptimeNanoseconds
    return Int((now &- sinceNanos) / 1_000_000)
}

final class DevAppCoordinator {
    static let shared = DevAppCoordinator()

    private let lock = NSLock()
    private var started = false
    private var node: Node?
    private var mode = "default"
    private var echoTarget = "rustecho"
    private var echoPort = 9100
    private var join = ""
    private var logURL: URL!
    private var didEnterBackground = false

    func appendLog(_ line: String) {
        NSLog("LatchetDevApp: %@", line)
        let entry = (line + "\n").data(using: .utf8)!
        lock.lock()
        let url = logURL!
        lock.unlock()
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        lock.lock()
        defer { lock.unlock() }
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: entry)
        } else if let handle = try? FileHandle(forWritingTo: url) {
            _ = try? handle.seekToEnd()
            _ = try? handle.write(contentsOf: entry)
            try? handle.close()
        }
    }

    private func currentNode() -> Node? {
        lock.lock()
        defer { lock.unlock() }
        return node
    }

    private func setNode(_ created: Node) {
        lock.lock()
        node = created
        lock.unlock()
    }

    private func echoOnce(_ active: Node, text: String, timeoutSeconds: Int = 45) async throws {
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutSeconds) * 1_000_000_000
        var lastError: Error?
        while DispatchTime.now().uptimeNanoseconds < deadline {
            do {
                let socket = try await active.dial(echoTarget, port: echoPort, timeout: 10)
                defer { socket.close() }
                try await socket.write(Data(text.utf8))
                try socket.shutdownWrite()
                let echoed = String(decoding: try await socket.readToEnd(), as: UTF8.self)
                if echoed == text {
                    return
                }
                lastError = DevAppError(description: "echo mismatch")
            } catch {
                lastError = error
            }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        throw lastError ?? DevAppError(description: "echo timed out")
    }

    private func waitRegistered(_ active: Node, timeoutSeconds: Int = 45) async throws {
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutSeconds) * 1_000_000_000
        while DispatchTime.now().uptimeNanoseconds < deadline {
            let status = try await active.status()
            if status.state == "registered" {
                return
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw DevAppError(description: "did not re-register")
    }

    func startIfNeeded() {
        lock.lock()
        if started {
            lock.unlock()
            return
        }
        started = true
        lock.unlock()

        let env = ProcessInfo.processInfo.environment
        mode = env["LATCHET_POWER_MODE"] ?? "default"
        echoTarget = env["LATCHET_ECHO_TARGET"] ?? "rustecho"
        echoPort = Int(env["LATCHET_ECHO_PORT"] ?? "9100") ?? 9100
        join = env["LATCHET_JOIN"] ?? ""
        let docs = try! FileManager.default.url(
            for: .documentDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        lock.lock()
        logURL = docs.appendingPathComponent("dev1.log")
        lock.unlock()
        try? FileManager.default.removeItem(at: logURL)

        appendLog("EVENT:launched pid=\(getpid()) mode=\(mode)")
        Task {
            do {
                let stateDir = docs.appendingPathComponent("latchet-state-\(mode)-\(getpid())")
                try? FileManager.default.removeItem(at: stateDir)
                let created = try await Latchet.up(
                    joinKey: join,
                    stateDirectory: stateDir,
                    name: "iosdevapp-\(mode)",
                    timeout: 60
                )
                setNode(created)
                try await echoOnce(created, text: "before-\(mode)")
                appendLog("EVENT:ready pid=\(getpid()) mode=\(mode)")
            } catch {
                appendLog("EVENT:error phase=startup mode=\(mode) detail=\(error)")
            }
        }
    }

    func onBackground(_ application: UIApplication) {
        lock.lock()
        didEnterBackground = true
        lock.unlock()
        appendLog("EVENT:did_enter_background pid=\(getpid()) mode=\(mode)")
        guard let active = currentNode() else { return }

        var bgTask: UIBackgroundTaskIdentifier = .invalid
        bgTask = application.beginBackgroundTask(withName: "latchet-bg") {
            if bgTask != .invalid {
                application.endBackgroundTask(bgTask)
                bgTask = .invalid
            }
        }
        Task {
            do {
                if mode == "background" {
                    try active.setPowerMode(.background)
                } else if mode == "silent" {
                    try active.setPowerMode(.silent)
                    let deadline = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
                    var state = ""
                    while DispatchTime.now().uptimeNanoseconds < deadline {
                        state = try await active.status().state
                        if state == "paused" { break }
                        try await Task.sleep(nanoseconds: 50_000_000)
                    }
                    appendLog("EVENT:paused pid=\(getpid()) state=\(state)")
                }
            } catch {
                appendLog("EVENT:error phase=background mode=\(mode) detail=\(error)")
            }
            if bgTask != .invalid {
                application.endBackgroundTask(bgTask)
                bgTask = .invalid
            }
        }
    }

    func onForeground() {
        lock.lock()
        let wasBg = didEnterBackground
        lock.unlock()
        guard wasBg else { return }
        let start = DispatchTime.now().uptimeNanoseconds
        appendLog("EVENT:will_enter_foreground pid=\(getpid()) mode=\(mode)")
        guard let active = currentNode() else {
            appendLog("EVENT:error phase=foreground mode=\(mode) detail=no_node")
            return
        }
        Task {
            do {
                if mode == "background" || mode == "silent" {
                    try active.setPowerMode(.foreground)
                }
                try await waitRegistered(active, timeoutSeconds: 60)
                let controlMs = monoMs(start)
                try await echoOnce(active, text: "fg-\(mode)")
                let echoMs = monoMs(start)
                appendLog("EVENT:recovered pid=\(getpid()) mode=\(mode) control_ms=\(controlMs) echo_ms=\(echoMs)")
            } catch {
                appendLog("EVENT:error phase=foreground mode=\(mode) detail=\(error)")
            }
        }
    }
}

@objc(DevSceneDelegate)
final class DevSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        let root = UIViewController()
        root.view.backgroundColor = .systemBackground
        win.rootViewController = root
        win.makeKeyAndVisible()
        self.window = win
        DevAppCoordinator.shared.startIfNeeded()
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        DevAppCoordinator.shared.onBackground(UIApplication.shared)
    }

    func sceneWillEnterForeground(_ scene: UIScene) {
        DevAppCoordinator.shared.onForeground()
    }
}

@main
final class DevAppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        DevAppCoordinator.shared.startIfNeeded()
        return true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let config = UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
        config.delegateClass = DevSceneDelegate.self
        return config
    }
}
