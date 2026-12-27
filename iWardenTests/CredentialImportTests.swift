import AuthenticationServices
import Foundation
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenStore
import XCTest
@testable import iWarden

@MainActor
final class CredentialImportTests: XCTestCase {
    private func activity(token: UUID? = UUID()) -> NSUserActivity {
        let activity = NSUserActivity(activityType: ASCredentialExchangeActivity)
        activity.userInfo = token.map { [ASCredentialImportToken: $0] }
        return activity
    }
    private func payload() throws -> ASExportedCredentialData {
        try CredentialExchangeAdapter.write(.init(items: [
            .init(type: .login, name: "Generated Login", login: .init(username: "fixture", password: "generated secret"))
        ]), accountID: "source", email: "source@example.test").data
    }
    private func session(_ server: ControlledHTTP, profileID: String = "destination") throws -> VaultSession {
        .init(client: WardenClient(environment: .selfHosted(server.url), session: server.session()),
            accessToken: "fixture access", profileId: profileID, userKey: try SymmetricCryptoKey.generate(),
            email: "fixture@example.test", items: [], folders: [])
    }
    private func eventually(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !predicate(), ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertTrue(predicate())
        if !predicate() { throw CancellationError() }
    }

    func testUnrelatedOrMissingActivityCannotReceiveCredentials() {
        var calls = 0
        let model = CredentialImportModel { _ in calls += 1; throw CancellationError() }
        XCTAssertFalse(model.handle(NSUserActivity(activityType: "other")))
        XCTAssertEqual(model.phase, .idle)
        XCTAssertTrue(model.handle(activity(token: nil)))
        XCTAssertEqual(model.phase, .failed)
        XCTAssertEqual(calls, 0)
    }

    func testSelectedAccountMustUnlockBeforeTokenIsConsumed() async throws {
        var calls = 0
        let data = try payload()
        let model = CredentialImportModel { _ in calls += 1; return data }
        model.handle(activity()); model.select(profileID: "destination")
        model.sessionChanged(nil, profileID: "destination")
        XCTAssertEqual(calls, 0); XCTAssertEqual(model.phase, .waitingForUnlock)
        let session = try session(ControlledHTTP())
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { model.phase == .preview }
        XCTAssertEqual(calls, 1); XCTAssertEqual(model.itemNames, ["Generated Login"])
    }

    func testWrongAccountUnlockCancelsWithoutReadingToken() throws {
        var calls = 0
        let model = CredentialImportModel { _ in calls += 1; throw CancellationError() }
        model.handle(activity()); model.select(profileID: "destination")
        model.sessionChanged(try session(ControlledHTTP(), profileID: "other"), profileID: "other")
        XCTAssertEqual(calls, 0); XCTAssertEqual(model.phase, .idle)
    }

    func testCachedUnlockKeepsTokenUntilSameSessionConnects() async throws {
        let data = try payload(), server = ControlledHTTP(), token = UUID()
        let online = try session(server)
        var offline = online
        offline.client = nil; offline.accessToken = nil
        var received: [UUID] = []
        let model = CredentialImportModel { received.append($0); return data }
        model.handle(activity(token: token)); model.select(profileID: online.profileId)
        model.sessionChanged(offline, profileID: offline.profileId)
        XCTAssertEqual(model.phase, .waitingForConnection)
        XCTAssertTrue(model.isPresented)
        XCTAssertTrue(received.isEmpty, "Cached unlock must not consume the token before reconnection")
        XCTAssertNil(model.message, "The normal cached-to-online transition is not an import failure")
        model.sessionChanged(online, profileID: online.profileId)
        try await eventually { model.phase == .preview }
        XCTAssertEqual(received, [token])
        XCTAssertEqual(model.accountEmail, online.email)
        XCTAssertEqual(server.requestCount, 0, "Preview cannot mutate the destination")
    }

    func testLockWhileConnectingDiscardsTokenBeforeLateUpgrade() throws {
        let online = try session(ControlledHTTP())
        var offline = online
        offline.client = nil; offline.accessToken = nil
        var calls = 0
        let model = CredentialImportModel { _ in calls += 1; throw CancellationError() }
        model.handle(activity()); model.select(profileID: online.profileId)
        model.sessionChanged(offline, profileID: offline.profileId)
        model.sessionChanged(nil, profileID: offline.profileId)
        model.sessionChanged(online, profileID: online.profileId)
        XCTAssertEqual(model.phase, .idle)
        XCTAssertEqual(calls, 0)
    }

    func testReplacementAuthorizationWhileConnectingCannotConsumeToken() throws {
        let server = ControlledHTTP(), online = try session(server)
        var offline = online
        offline.client = nil; offline.accessToken = nil
        var calls = 0
        let model = CredentialImportModel { _ in calls += 1; throw CancellationError() }
        model.handle(activity()); model.select(profileID: online.profileId)
        model.sessionChanged(offline, profileID: offline.profileId)
        model.sessionChanged(try session(server), profileID: online.profileId)
        XCTAssertEqual(model.phase, .idle, "A new login with the same profile must not inherit the transfer")
        XCTAssertEqual(calls, 0)
    }

    func testLateManagerResultAfterCancelCannotPublishPreview() async throws {
        var reply: CheckedContinuation<ASExportedCredentialData, any Error>?
        let model = CredentialImportModel { _ in try await withCheckedThrowingContinuation { reply = $0 } }
        let session = try session(ControlledHTTP())
        model.handle(activity()); model.select(profileID: session.profileId)
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { reply != nil }
        model.cancel(); reply?.resume(returning: try payload()); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .idle); XCTAssertTrue(model.itemNames.isEmpty)
    }

    func testAccountChangeClearsPreviewAndCannotConfirm() async throws {
        let data = try payload(), server = ControlledHTTP()
        let model = CredentialImportModel { _ in data }
        let session = try session(server)
        model.handle(activity()); model.select(profileID: session.profileId)
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { model.phase == .preview }
        model.sessionChanged(nil, profileID: "other")
        model.confirm { XCTFail("must not refresh another account") }
        XCTAssertEqual(model.phase, .idle); XCTAssertTrue(model.itemNames.isEmpty)
        XCTAssertEqual(server.requestCount, 0)
    }

    func testNativeReceivePreviewConfirmUsesActualEncryptedImporterOnce() async throws {
        let data = try payload(), server = ControlledHTTP(), store = try VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "destination")
        let model = CredentialImportModel(store: store) { _ in data }
        model.handle(activity()); model.select(profileID: session.profileId)
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { model.phase == .preview }
        XCTAssertEqual(server.requestCount, 0, "preview must not mutate the vault")
        var refreshed = 0
        model.confirm { refreshed += 1 }
        model.confirm { XCTFail("duplicate confirmation") }
        try await server.waitForRequest("/api/ciphers/import")
        server.reply("/api/ciphers/import", data: Data())
        try await eventually { model.phase == .finished }
        XCTAssertEqual(model.summary?.imported, 1); XCTAssertEqual(refreshed, 1)
        XCTAssertTrue(model.itemNames.isEmpty); XCTAssertTrue(model.omissions.isEmpty)
        XCTAssertEqual(server.requestCount, 1)
    }

    func testCancelDuringMutationReportsPossibleProgressAndStopsRequest() async throws {
        let data = try payload(), server = ControlledHTTP(), store = try VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "destination")
        let model = CredentialImportModel(store: store) { _ in data }
        model.handle(activity()); model.select(profileID: session.profileId)
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { model.phase == .preview }
        model.confirm { XCTFail("cancelled import cannot refresh") }
        try await server.waitForRequest("/api/ciphers/import")
        model.cancel()
        try await server.waitForStop("/api/ciphers/import")
        XCTAssertEqual(model.phase, .idle)
        XCTAssertNotNil(model.interruptionNotice)
        XCTAssertTrue(model.itemNames.isEmpty)
    }

    func testDuplicateSkippingRequiresExplicitChoiceAndSendsNoMutation() async throws {
        let data = try payload(), server = ControlledHTTP(), store = try VaultStore(inMemory: true)
        var session = try server.boundVaultSession(store: store, profileId: "destination")
        let request = try CipherEncoder(userKey: session.userKey).encode(
            .init(type: .login, name: "Generated Login", login: .init(username: "fixture", password: "different secret")))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
        object["id"] = "existing"
        let cipher = try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: object))
        session.allItems = VaultItem.items(from: [cipher], userKey: session.userKey)
        let model = CredentialImportModel(store: store) { _ in data }
        XCTAssertFalse(model.deduplicate)
        model.handle(activity()); model.select(profileID: session.profileId)
        model.sessionChanged(session, profileID: session.profileId)
        try await eventually { model.phase == .preview }
        model.deduplicate = true
        model.confirm {}
        try await eventually { model.phase == .finished }
        XCTAssertEqual(model.summary?.skippedDuplicates, 1)
        XCTAssertEqual(server.requestCount, 0)
    }
}
