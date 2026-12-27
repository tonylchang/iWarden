import Foundation
import SwiftData
import XCTest
import WardenAPI
import WardenSecurity
@testable import WardenStore

@MainActor
final class PendingDeliveryTests: XCTestCase {
    func testQueueStagingSharesNormalDeliveryButRefusesExclusiveSecurityChanges() async throws {
        let store = try VaultStore(directURL: directory().appending(path: "vault.store"))
        let shared = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), mode: .shared)
        defer { shared.release() }
        let delivery = try await ProcessFileLock.acquire(at: XCTUnwrap(store.pendingDeliveryLockURL))
        defer { delivery.release() }
        _ = try queue(store)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1, "normal in-flight delivery must still permit a later local edit")
        delivery.release(); shared.release()
        let exclusive = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL))
        defer { exclusive.release() }
        XCTAssertThrowsError(try queue(store, cipher: "local-blocked")) { error in
            guard case VaultStoreError.accountSecurityActionInProgress = error else { return XCTFail("wrong refusal") }
        }
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
        exclusive.release()
        _ = try queue(store, cipher: "local-later")
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 2)
    }

    func testPendingChangeGateReadsAnotherContextAndStaysAccountScoped() throws {
        let url = try directory().appending(path: "vault.store")
        let first = try VaultStore(directURL: url), second = try VaultStore(directURL: url)
        XCTAssertFalse(try first.hasPendingPersonalChanges(profileId: "a"))
        _ = try queue(second, account: "b")
        XCTAssertFalse(try first.hasPendingPersonalChanges(profileId: "a"))
        let id = try queue(second)
        _ = try begin(second, id: id)
        XCTAssertTrue(try first.hasPendingPersonalChanges(profileId: "a"))
        XCTAssertTrue(try first.hasPendingPersonalChanges(profileId: "b"))
    }

    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appending(path: "iwarden-delivery-\(UUID())")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func queue(_ store: VaultStore, account: String = "a", cipher: String = "local-original") throws -> String {
        try store.appendPendingWrite(accountProfileId: account, operation: .create, cipherId: cipher,
            payloadJSON: #"{"type":1,"name":"2.ciphertext|only|here"}"#, baseRevisionDate: nil).writeId
    }

    private func begin(_ store: VaultStore, id: String) throws -> String {
        try store.beginPendingWriteAttempt(profileId: "a", operation: .create, cipherId: "local-original",
            payloadJSON: #"{"type":1,"name":"2.ciphertext|only|here"}"#, writeIds: [id])
    }

    func testUnknownOutcomeSurvivesReopeningAndBlocksAnotherAttempt() throws {
        let url = try directory().appending(path: "vault.store")
        let ids = try autoreleasepool {
            let store = try VaultStore(directURL: url)
            let id = try queue(store)
            return (id, try begin(store, id: id))
        }
        let reopened = try VaultStore(directURL: url)
        let attempt = try XCTUnwrap(reopened.pendingWriteAttempt(profileId: "a"))
        XCTAssertEqual(attempt.attemptId, ids.1)
        XCTAssertEqual(try attempt.writeIds(), [ids.0])
        XCTAssertThrowsError(try begin(reopened, id: ids.0))
        XCTAssertEqual(try reopened.pendingWrites(profileId: "a").count, 1)
        XCTAssertNil(try reopened.pendingWriteAttempt(profileId: "b"))
    }

    func testV13QueueMigratesWithoutLosingUnsentIntent() throws {
        let url = try directory().appending(path: "vault.store")
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV13.self)
            let container = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, url: url)])
            container.mainContext.insert(StoredPendingWrite(accountProfileId: "a", sequence: 7,
                operation: PendingWriteOperation.create.rawValue, cipherId: "local-old",
                payloadJSON: "original encrypted bytes", baseRevisionDate: nil))
            try container.mainContext.save()
        }
        let store = try VaultStore(directURL: url)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").first?.payloadJSON, "original encrypted bytes")
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
    }

    func testForeignOrStaleAttemptCannotAcknowledgeAnotherAccountsEdits() throws {
        let store = try VaultStore(inMemory: true)
        let a = try queue(store), b = try queue(store, account: "b")
        XCTAssertThrowsError(try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "local-original", payloadJSON: nil, writeIds: [b]))
        let attempt = try begin(store, id: a)
        XCTAssertThrowsError(try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: "stale"))
        try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: attempt)
        XCTAssertTrue(try store.pendingWrites(profileId: "a").isEmpty)
        XCTAssertEqual(try store.pendingWrites(profileId: "b").map(\.writeId), [b])
    }

    func testConfirmedCreateMovesOnlyLaterEditsToTheReturnedServerId() throws {
        let store = try VaultStore(inMemory: true)
        let first = try queue(store)
        let attempt = try begin(store, id: first)
        let later = try store.appendPendingWrite(accountProfileId: "a", operation: .update,
            cipherId: "local-original", payloadJSON: #"{"type":1,"name":"2.later|edit|data"}"#,
            baseRevisionDate: nil).writeId
        let foreign = try queue(store, account: "b")
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(#"{"id":"server-id","type":1,"name":"2.server|data|here","revisionDate":"new-revision"}"#.utf8))
        try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: attempt, createdCipher: cipher)
        let remaining = try XCTUnwrap(store.pendingWrites(profileId: "a").first)
        XCTAssertEqual(remaining.writeId, later)
        XCTAssertEqual(remaining.cipherId, "server-id")
        XCTAssertEqual(remaining.baseRevisionDate, "new-revision")
        XCTAssertEqual(try store.ciphers(profileId: "a").first?.name, "2.later|edit|data")
        XCTAssertEqual(try store.pendingWrites(profileId: "b").map(\.writeId), [foreign])
    }

    func testFailedAcknowledgementRollsBackWholeBatchAndSurvivesReopening() throws {
        let url = try directory().appending(path: "vault.store")
        try autoreleasepool {
            let store = try VaultStore(directURL: url)
            let id = try queue(store)
            let attempt = try begin(store, id: id)
            store.checkPendingWritePersistence = { if case .acknowledge = $0 { throw CocoaError(.fileWriteOutOfSpace) } }
            XCTAssertThrowsError(try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: attempt))
            XCTAssertEqual(try store.pendingWrites(profileId: "a").map(\.writeId), [id])
        }
        let store = try VaultStore(directURL: url)
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
    }

    func testFailedBoundarySaveLeavesNoAttemptAndLateSignoutCannotRecreateData() throws {
        let store = try VaultStore(inMemory: true)
        let id = try queue(store)
        store.checkPendingWritePersistence = { _ in throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try begin(store, id: id))
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
        store.checkPendingWritePersistence = nil
        let attempt = try begin(store, id: id)
        try store.deleteAccount(profileId: "a")
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(#"{"id":"late","type":1}"#.utf8))
        try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: attempt, createdCipher: cipher)
        XCTAssertTrue(try store.ciphers(profileId: "a").isEmpty)
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
    }

    private func serverSnapshot() throws -> SyncResponse {
        try JSONDecoder().decode(SyncResponse.self, from: Data(#"{"profile":{"id":"a","email":"generated@test.invalid"},"folders":[],"ciphers":[{"id":"server","type":1,"name":"encrypted"}]}"#.utf8))
    }

    func testRecoverySaveFailurePreservesTheAttemptAndOriginalBytes() throws {
        let store = try VaultStore(inMemory: true)
        let id = try queue(store), attempt = try begin(store, id: id)
        store.checkPendingWritePersistence = { if case .resolve = $0 { throw CocoaError(.fileWriteOutOfSpace) } }
        XCTAssertThrowsError(try store.resolvePendingWriteAttempt(profileId: "a", attemptId: attempt,
            retry: false, serverSnapshot: serverSnapshot()))
        XCTAssertEqual(try store.pendingWriteAttempt(profileId: "a")?.attemptId, attempt)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").map(\.writeId), [id])
        XCTAssertTrue(try store.ciphers(profileId: "a").isEmpty)
    }

    func testExplicitRetryUsesTheAttemptedConflictCopyInsteadOfTheOriginalUpdate() throws {
        let store = try VaultStore(inMemory: true)
        let original = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "original")), as: UTF8.self)
        let copy = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "copy")), as: UTF8.self)
        let id = try store.appendPendingWrite(accountProfileId: "a", operation: .update,
            cipherId: "server", payloadJSON: original, baseRevisionDate: "old").writeId
        let attempt = try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "server", payloadJSON: copy, writeIds: [id])
        try store.resolvePendingWriteAttempt(profileId: "a", attemptId: attempt, retry: true, serverSnapshot: serverSnapshot())
        let replacement = try XCTUnwrap(store.pendingWrites(profileId: "a").first)
        XCTAssertEqual(replacement.operation, PendingWriteOperation.create.rawValue)
        XCTAssertEqual(replacement.payloadJSON, copy)
        XCTAssertTrue(replacement.cipherId.hasPrefix("local-recovery-"))
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
    }

    func testUnreadableBytesRequireTheExactReviewedDiscard() throws {
        let store = try VaultStore(inMemory: true)
        let id = try queue(store)
        XCTAssertThrowsError(try store.discardPendingWrite(profileId: "a", writeId: id,
            cipherId: "local-original", operation: 0, payloadJSON: "different bytes", serverSnapshot: serverSnapshot()))
        let payload = try XCTUnwrap(store.pendingWrites(profileId: "a").first?.payloadJSON)
        try store.discardPendingWrite(profileId: "a", writeId: id, cipherId: "local-original",
            operation: 0, payloadJSON: payload, serverSnapshot: serverSnapshot())
        XCTAssertTrue(try store.pendingWrites(profileId: "a").isEmpty)
        XCTAssertEqual(try store.ciphers(profileId: "a").map(\.cipherId), ["server"])
    }

    func testNewExtensionIntentAndBoundaryAreOneSave() throws {
        let store = try VaultStore(inMemory: true)
        store.checkPendingWritePersistence = { _ in throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "local-new", payloadJSON: "encrypted bytes"))
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
        XCTAssertTrue(try store.pendingWrites(profileId: "a").isEmpty)
        store.checkPendingWritePersistence = nil
        let attempt = try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "local-new", payloadJSON: "encrypted bytes")
        XCTAssertEqual(try store.pendingWriteAttempt(profileId: "a")?.attemptId, attempt)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
        XCTAssertThrowsError(try store.beginPendingWriteAttempt(profileId: "a", operation: .create,
            cipherId: "local-other", payloadJSON: "another encrypted edit"))
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
    }

    func testAcknowledgementCanRemapLaterEditsWithoutMirroringARevokedResponse() throws {
        let store = try VaultStore(inMemory: true)
        let id = try queue(store), attempt = try begin(store, id: id)
        _ = try store.appendPendingWrite(accountProfileId: "a", operation: .update,
            cipherId: "local-original", payloadJSON: "later encrypted bytes", baseRevisionDate: nil)
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(#"{"id":"server-new","type":1,"revisionDate":"revision"}"#.utf8))
        try store.acknowledgePendingWriteAttempt(profileId: "a", attemptId: attempt,
            createdCipher: cipher, mirrorCreatedCipher: false)
        XCTAssertEqual(try store.pendingWrites(profileId: "a").first?.cipherId, "server-new")
        XCTAssertTrue(try store.ciphers(profileId: "a").isEmpty)
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "a"))
    }
}
