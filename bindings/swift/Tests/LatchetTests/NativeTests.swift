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

    func testGatewayOptionIsSupported() async {
        do {
            _ = try await Latchet.up(joinKey: "not a token", ephemeral: true, gateway: true, timeout: 5)
            XCTFail("expected a refusal")
        } catch let error as LatchetError {
            XCTAssertEqual(error.code, "invalid_join_token")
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
}
