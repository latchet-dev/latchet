// The Swift node the sdk-memory scenario measures.
//
// It joins the network from LATCHET_JOIN, then does one job per step and waits
// for the scenario to release the next step by creating a file in the control
// directory, so the scenario can read this process's memory between the steps:
// open the connections to an echo service, echo the bytes over one more stream
// and close every stream. With --transfers above 1 it echoes the bytes again
// over a fresh stream for each further step file transferN, printing closed-N.
//
// Usage: memory --target echo --port 9400 --ctl-dir DIR [--connections 100]
//        [--bytes N] [--transfers 1] [--name N]
import Foundation
import Latchet

func emit(_ line: String) {
    print(line)
    fflush(stdout)
}

func die(_ stage: String, _ error: Error) -> Never {
    let text = "\(error)".replacingOccurrences(of: "\\", with: "/")
        .replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\n", with: " ")
    emit("{\"event\": \"error\", \"stage\": \"\(stage)\", \"error\": \"\(text)\"}")
    exit(1)
}

func waitFor(_ dir: String, _ name: String) {
    while !FileManager.default.fileExists(atPath: dir + "/" + name) {
        usleep(100_000)
    }
}

struct Failure: Error, CustomStringConvertible {
    let description: String
}

// The first dial can run before the network map lists the service, so it is
// retried for a while.
func open(_ node: Node, _ target: String, _ port: Int) async throws -> LatchetSocket {
    let deadline = Date().addingTimeInterval(120)
    while true {
        var failure: Error = Failure(description: "the echo service did not answer")
        do {
            let socket = try await node.dial(target, port: port, timeout: 30)
            do {
                try await socket.write(Data("x".utf8))
                if try await socket.read(upTo: 1) != nil { return socket }
            } catch {
                failure = error
            }
            socket.close()
        } catch {
            failure = error
        }
        if Date() > deadline { throw failure }
        try await Task.sleep(nanoseconds: 500_000_000)
    }
}

var options: [String: String] = [:]
var index = 1
let args = CommandLine.arguments
while index + 1 < args.count {
    options[String(args[index].dropFirst(2))] = args[index + 1]
    index += 2
}
guard let target = options["target"], let port = options["port"].flatMap({ Int($0) }),
    let ctl = options["ctl-dir"]
else {
    die("args", Failure(description: "--target, --port and --ctl-dir are required"))
}
let connections = options["connections"].flatMap { Int($0) } ?? 100
let total = options["bytes"].flatMap { Int($0) } ?? 100 * 1024 * 1024
let transfers = options["transfers"].flatMap { Int($0) } ?? 1
let name = options["name"] ?? "swiftmemory"

func run() async {
    let node: Node
    do {
        node = try await Latchet.up(name: name, ephemeral: true, timeout: 120)
    } catch {
        die("up", error)
    }
    emit("{\"event\": \"joined\"}")

    waitFor(ctl, "conns")
    var held: [LatchetSocket] = []
    do {
        for _ in 0..<connections { held.append(try await open(node, target, port)) }
    } catch {
        die("dial", error)
    }
    emit("{\"event\": \"connections-open\", \"count\": \(held.count)}")

    for round in 1...max(transfers, 1) {
        let step = round == 1 ? "transfer" : "transfer\(round)"
        let event = round == 1 ? "closed" : "closed-\(round)"
        waitFor(ctl, step)
        let socket: LatchetSocket
        do {
            socket = try await open(node, target, port)
        } catch {
            die("dial", error)
        }
        let writer = Task {
            let chunk = Data(count: 64 * 1024)
            var sent = 0
            while sent < total {
                let size = min(chunk.count, total - sent)
                do {
                    try await socket.write(size == chunk.count ? chunk : chunk.prefix(size))
                } catch {
                    return
                }
                sent += size
            }
        }
        var received = 0
        do {
            while received < total, let data = try await socket.read(upTo: 64 * 1024) {
                received += data.count
            }
        } catch {
            die("echo", error)
        }
        socket.close()
        await writer.value
        if round == 1 { for other in held { other.close() } }
        if received != total { die("echo", Failure(description: "echoed \(received) of \(total) bytes")) }
        emit("{\"event\": \"\(event)\", \"echoed_bytes\": \(received)}")
    }
    waitFor(ctl, "quit")
    node.close()
}

await run()
exit(0)
