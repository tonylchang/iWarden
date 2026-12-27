#if os(macOS)
import AppKit
import AuthenticationServices
import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

@MainActor
final class MacCredentialActivityTests: XCTestCase {
    private func activity(_ token: UUID? = UUID(), type: String = ASCredentialExchangeActivity) -> NSUserActivity {
        let activity = NSUserActivity(activityType: type)
        activity.userInfo = token.map { [ASCredentialImportToken: $0] }
        return activity
    }

    @discardableResult
    private func deliver(_ activity: NSUserActivity, to delegate: MacCredentialActivityDelegate) -> Bool {
        delegate.application(NSApplication.shared, continue: activity) { _ in
            XCTFail("A transfer does not use document restoration")
        }
    }

    func testColdDeliveryWaitsForModelWithoutConsumingToken() {
        let delegate = MacCredentialActivityDelegate()
        let importer = CredentialImportModel { _ in
            XCTFail("Delivery must not consume a token before account choice/unlock")
            throw CancellationError()
        }
        XCTAssertTrue(deliver(activity(), to: delegate))
        XCTAssertEqual(importer.phase, .idle)
        var presented = 0
        delegate.connect(to: importer) { presented += 1 }
        XCTAssertEqual(importer.phase, .choosingAccount)
        XCTAssertEqual(presented, 1)
        delegate.connect(to: importer) { presented += 1 }
        XCTAssertEqual(presented, 1, "Connecting a recreated view cannot replay the transfer")
    }

    func testWarmDeliveryPresentsAccountChoiceAndDuplicateDoesNotResetIt() {
        let delegate = MacCredentialActivityDelegate(), token = UUID()
        let importer = CredentialImportModel { _ in throw CancellationError() }
        var presented = 0
        delegate.connect(to: importer) { presented += 1 }
        XCTAssertTrue(deliver(activity(token), to: delegate))
        importer.select(profileID: "chosen-account")
        XCTAssertTrue(deliver(activity(token), to: delegate))
        XCTAssertEqual(importer.phase, .waitingForUnlock)
        XCTAssertEqual(importer.selectedProfileID, "chosen-account")
        XCTAssertEqual(presented, 1)
        importer.cancel()
        XCTAssertTrue(deliver(activity(token), to: delegate))
        XCTAssertEqual(importer.phase, .idle, "A duplicate cannot restart a cancelled transfer")
    }

    func testNewColdDeliverySupersedesEarlierTokenAndRejectsReplay() async throws {
        let delegate = MacCredentialActivityDelegate(), first = UUID(), second = UUID()
        XCTAssertTrue(deliver(activity(first), to: delegate))
        XCTAssertTrue(deliver(activity(second), to: delegate))
        XCTAssertTrue(deliver(activity(first), to: delegate))
        var receivedToken: UUID?
        let importer = CredentialImportModel { token in
            receivedToken = token
            throw CancellationError()
        }
        delegate.connect(to: importer)
        importer.select(profileID: "selected")
        XCTAssertTrue(deliver(activity(second), to: delegate))
        XCTAssertEqual(importer.phase, .waitingForUnlock, "The second token was the one already delivered")
        XCTAssertEqual(importer.selectedProfileID, "selected")
        let server = ControlledHTTP()
        let session = VaultSession(client: WardenClient(environment: .selfHosted(server.url), session: server.session()),
            accessToken: "fixture access", profileId: "selected", userKey: try SymmetricCryptoKey.generate(),
            email: "fixture@example.test", items: [], folders: [])
        importer.sessionChanged(session, profileID: "selected")
        let deadline = ContinuousClock.now + .seconds(3)
        while receivedToken == nil, ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertEqual(receivedToken, second, "Only the newest pending authorization can reach the manager")
    }

    func testUnrelatedActivityCannotReplacePendingTransfer() {
        let delegate = MacCredentialActivityDelegate()
        XCTAssertTrue(deliver(activity(), to: delegate))
        XCTAssertFalse(deliver(activity(type: "unrelated"), to: delegate))
        let importer = CredentialImportModel { _ in throw CancellationError() }
        delegate.connect(to: importer)
        XCTAssertEqual(importer.phase, .choosingAccount)
    }

    func testMissingAuthorizationShowsFailureWithoutReadingCredentials() {
        let delegate = MacCredentialActivityDelegate()
        let importer = CredentialImportModel { _ in
            XCTFail("Malformed activity cannot read credentials")
            throw CancellationError()
        }
        XCTAssertTrue(deliver(activity(nil, type: "ASCredentialExchangeActivityType"), to: delegate))
        delegate.connect(to: importer)
        XCTAssertEqual(importer.phase, .failed)
        XCTAssertTrue(importer.isPresented)
    }
}
#endif
