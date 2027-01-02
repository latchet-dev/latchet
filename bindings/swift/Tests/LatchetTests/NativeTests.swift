import Foundation
import XCTest

@testable import Latchet

/// Calls the native library without a network: loading, versions and the error path.
final class NativeTests: XCTestCase {
    func testCloseFailureReturnsControlToTheCaller() {
        XCTAssertEqual(checkClose(1, nil, "node")?.status, 1)
        XCTAssertNil(checkClose(0, nil, "service"))
    }

    func testTheLibraryLoadsAndAgreesOnTheVersion() {
        XCTAssertFalse(Latchet.version.isEmpty)
        XCTAssertFalse(Latchet.commit.isEmpty)
    }

    func testBothAStateDirectoryAndEphemeralIsRefused() async {
        do {
            _ = try await Latchet.up(
                joinKey: "x", stateDirectory: URL(fileURLWithPath: "/tmp/latchet-unused"), ephemeral: true, timeout: 5
            )
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
            XCTAssertEqual(error.status, 2)
            XCTAssertFalse(error.hint.isEmpty, "every error carries a hint")
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    #if canImport(Darwin)
    func testTheStateDirectoryIsLeftOutOfBackups() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        _ = try? await Latchet.up(joinKey: "not a token", stateDirectory: directory, timeout: 5)
        let values = try URL(fileURLWithPath: directory.path).resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(values.isExcludedFromBackup, true)
        // A folder the app keeps other data in stays in the backups.
        let documents = try XCTUnwrap(FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first)
        let before = try documents.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
        excludeFromBackup(documents)
        let fresh = URL(fileURLWithPath: documents.path)
        XCTAssertEqual(try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, before)
    }
    #endif

    func testNeitherAStateDirectoryNorEphemeralIsRefused() async {
        do {
            _ = try await Latchet.up(joinKey: "x", timeout: 5)
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
            XCTAssertEqual(error.status, 2)
            XCTAssertEqual(error.hint, "Pass a state directory, or choose ephemeral explicitly.")
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testAMalformedJoinTokenIsRefusedBeforeTheNetworkIsTouched() async {
        do {
            _ = try await Latchet.up(joinKey: "not a token", ephemeral: true, timeout: 5)
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertFalse(error.code.isEmpty)
            XCTAssertNotEqual(error.code, "unknown")
            XCTAssertFalse(error.description.contains("not a token"), "the token stays out of the message")
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testANegativeShutdownTimeoutIsRefused() async {
        do {
            _ = try await Latchet.up(joinKey: "x", ephemeral: true, shutdownTimeout: -1)
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
        } catch {
            XCTFail("unexpected \(error)")
        }
    }

    func testThePowerModeCallReportsAnUnknownNode() {
        let node = Node(handle: 0x7fff_fff0, defaultTimeout: 5)
        for mode in [PowerMode.background, .silent] {
            XCTAssertThrowsError(try node.setPowerMode(mode)) { error in
                guard let error = error as? LatchetError else { return XCTFail("unexpected \(error)") }
                XCTAssertEqual(error.code, "invalid_argument")
                XCTAssertFalse(error.hint.isEmpty, "every error carries a hint")
            }
        }
    }

    func testRoutesDialUdpViaAndEventsReportUnknownNode() async {
        let node = Node(handle: 0x7fff_fff0, defaultTimeout: 1)
        do {
            _ = try await node.routes()
            XCTFail("expected invalid_argument")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
        } catch {
            XCTFail("unexpected \(error)")
        }

        do {
            _ = try await node.dialUdpVia(router: "gw", target: "10.0.0.1", port: 53, timeout: 1)
            XCTFail("expected invalid_argument")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
        } catch {
            XCTFail("unexpected \(error)")
        }

        do {
            for try await _ in node.events() {
                XCTFail("expected invalid_argument")
            }
            XCTFail("expected invalid_argument")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_argument")
        } catch {
            XCTFail("unexpected \(error)")
        }
    }
}
