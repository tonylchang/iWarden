import Foundation
import XCTest
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
@testable import iWarden

@MainActor
final class PendingChangesModelTests: XCTestCase {
    private func fixture() throws -> (VaultStore, VaultSession, ControlledHTTP, PendingChangesModel) {
        let store = try VaultStore(inMemory: true), server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "a")
        let sync = SyncService(store: store, tokenVault: TokenVault(keychain: MemoryKeychain()))
        let model = PendingChangesModel(session: session, store: store, sync: sync,
            isCurrent: { session.authorization.isActive }, didResolve: {})
        return (store, session, server, model)
    }

    private func queue(_ store: VaultStore, session: VaultSession, uncertain: Bool = true) throws -> String {
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
            name: session.userKey.encrypt(Data("Local private title".utf8)).serialized)), as: UTF8.self)
        let write = try store.appendPendingWrite(accountProfileId: "a", operation: .create,
            cipherId: "local-item", payloadJSON: payload, baseRevisionDate: nil)
        if uncertain {
            _ = try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
                cipherId: "local-item", payloadJSON: payload, writeIds: [write.writeId])
        }
        return write.writeId
    }

    private func snapshot(_ session: VaultSession, profile: String = "a") throws -> Data {
        try JSONSerialization.data(withJSONObject: ["profile": ["id": profile, "email": session.email], "folders": [],
            "ciphers": [["id": "server-item", "type": 1,
                         "name": try session.userKey.encrypt(Data("Server version".utf8)).serialized]]])
    }

    func testCheckingServerNeverDrainsOrOverlaysTheServerPreview() async throws {
        let (store, session, server, model) = try fixture()
        _ = try queue(store, session: session)
        model.reload()
        let task = Task { await model.checkServer() }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: try snapshot(session))
        await task.value
        XCTAssertEqual(model.serverItems.map(\.name), ["Server version"])
        XCTAssertEqual(server.requestCount, 1)
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
    }

    func testLockDuringRecoveryCannotDiscardOrPublishAnything() async throws {
        let (store, session, server, model) = try fixture()
        _ = try queue(store, session: session)
        model.reload()
        let change = try XCTUnwrap(model.changes.first)
        let task = Task { await model.resolve(change, decision: .discard) }
        try await server.waitForRequest("/api/sync")
        session.authorization.revoke(); model.cancel()
        server.reply("/api/sync", data: try snapshot(session))
        await task.value
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
        XCTAssertTrue(model.serverItems.isEmpty)
        XCTAssertThrowsError(try model.encryptedRecoveryCopy())
    }

    func testForeignServerSnapshotCannotAuthorizeDiscard() async throws {
        let (store, session, server, model) = try fixture()
        _ = try queue(store, session: session)
        model.reload()
        let change = try XCTUnwrap(model.changes.first)
        let task = Task { await model.resolve(change, decision: .discard) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: try snapshot(session, profile: "foreign"))
        await task.value
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertNotNil(model.error)
        XCTAssertTrue(model.serverItems.isEmpty)
    }

    func testStaleDecisionCannotClearANewerAttempt() async throws {
        let (store, session, server, model) = try fixture()
        let id = try queue(store, session: session)
        model.reload()
        let change = try XCTUnwrap(model.changes.first)
        let task = Task { await model.resolve(change, decision: .discard) }
        try await server.waitForRequest("/api/sync")
        try store.clearPendingWriteAttempt(profileId: "a", attemptId: change.id)
        let newer = try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "local-item", payloadJSON: change.payloadJSON, writeIds: [id])
        server.reply("/api/sync", data: try snapshot(session))
        await task.value
        XCTAssertEqual(try store.pendingWriteAttempt(profileId: "a")?.attemptId, newer)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
        XCTAssertNotNil(model.error)
    }

    func testConfirmedDiscardUsesFreshServerStateWithoutMutatingTheServer() async throws {
        let (store, session, server, model) = try fixture()
        _ = try queue(store, session: session)
        model.reload()
        let change = try XCTUnwrap(model.changes.first)
        let task = Task { await model.resolve(change, decision: .discard) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: try snapshot(session))
        await task.value
        XCTAssertNil(model.error)
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertTrue(try store.pendingWrites(profileId: "a").isEmpty)
        XCTAssertEqual(server.requestCount, 1)
        XCTAssertEqual(try store.ciphers(profileId: "a").map(\.cipherId), ["server-item"])
    }

    func testEncryptedCopyContainsOriginalBytesWithoutDecryptedContentOrTokens() throws {
        let (store, session, _, model) = try fixture()
        let id = try queue(store, session: session)
        let data = try model.encryptedRecoveryCopy()
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let writes = try XCTUnwrap(json["writes"] as? [[String: Any]])
        XCTAssertEqual(writes.first?["writeId"] as? String, id)
        XCTAssertEqual(writes.first?["payloadJSON"] as? String, try store.pendingWrites(profileId: "a").first?.payloadJSON)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("Local private title"))
        XCTAssertFalse(text.contains("generated-token"))
        XCTAssertFalse(text.contains(session.email))
        model.cancel()
        XCTAssertThrowsError(try model.encryptedRecoveryCopy())
    }

    func testActiveDeliveryCannotBeRetriedFromItsReview() async throws {
        let (store, session, server, model) = try fixture()
        let id = try queue(store, session: session, uncertain: false)
        let payload = try XCTUnwrap(store.pendingWrites(profileId: "a").first?.payloadJSON)
        let request = try JSONDecoder().decode(CipherWriteRequest.self, from: Data(payload.utf8))
        let delivery = Task { try await SyncService.deliver(store: store, session: session,
            client: session.client!, accessToken: "token", operation: .create,
            cipherId: "local-item", request: request, writeIds: [id]) }
        try await server.waitForRequest("/api/ciphers")
        model.reload()
        await model.resolve(try XCTUnwrap(model.changes.first), decision: .retry)
        XCTAssertEqual(server.requestCount, 1)
        XCTAssertNotNil(model.error)
        delivery.cancel(); _ = try? await delivery.value
    }
}
