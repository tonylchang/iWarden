import Foundation
import SwiftData
import XCTest
import WardenAPI
import WardenCrypto
#if os(macOS)
import Darwin
import WardenSecurity
#endif
@testable import WardenStore

@MainActor
final class KeyRotationJournalTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("rotation-journal-\(UUID())")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func account(_ id: String = "a") throws -> StoredAccount {
        let key = try SymmetricCryptoKey.generate()
        let master = try MasterKey.derive(masterPassword: "public generated password", salt: "generated@example.test",
                                          kdf: .pbkdf2(iterations: 100_000))
        return StoredAccount(profileId: id, email: "generated@example.test", apiBaseURL: "https://example.test/api",
            identityBaseURL: "https://example.test/identity", kdfType: 0, kdfIterations: 100_000,
            kdfMemory: nil, kdfParallelism: nil, protectedUserKey: try master.encryptUserKey(key).serialized,
            encryptedPrivateKey: nil, lastSyncDate: .now)
    }

    private func fixture() throws -> (VaultStore, URL, KeyRotationAccount) {
        let url = try directory().appendingPathComponent("vault.store")
        let store = try VaultStore(directURL: url)
        let row = try account()
        store.container.mainContext.insert(row)
        try store.container.mainContext.save()
        return (store, url, try KeyRotationAccount(row))
    }

    private func begin(_ store: VaultStore, account: KeyRotationAccount) throws -> String {
        let encryption = try SymmetricCryptoKey.generate()
        return try store.beginKeyRotation(account: account,
            candidateProtectedUserKey: encryption.encrypt(Data(repeating: 3, count: 64)).serialized,
            encryptedRecoverySnapshot: encryption.encrypt(Data("generated raw recovery snapshot".utf8)).serialized,
            payloadSHA256: Data(repeating: 9, count: 32))
    }

    func testJournalSurvivesReopenAndAWarmedSecondStoreSeesTheFence() throws {
        let (store, url, account) = try fixture()
        let second = try VaultStore(directURL: url)
        try second.requireNoKeyRotation(profileId: "a")
        let id = try begin(store, account: account)
        let reopened = try VaultStore(directURL: url)
        XCTAssertEqual(try reopened.keyRotationAttempt(profileId: "a")?.attemptId, id)
        XCTAssertEqual(try second.keyRotationAttempt(profileId: "a")?.account, account)
        XCTAssertThrowsError(try second.requireNoKeyRotation(profileId: "a"))
        XCTAssertNoThrow(try second.requireNoKeyRotation(profileId: "b"))
        XCTAssertThrowsError(try begin(second, account: account))
        XCTAssertEqual(try reopened.keyRotationAttempt(profileId: "a")?.attemptId, id)
    }

    func testRealV14MigrationPreservesAccountCipherQueueAndUncertainAttempt() throws {
        let url = try directory().appendingPathComponent("vault.store")
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV14.self)
            let container = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, url: url)])
            container.mainContext.insert(try account())
            let cipher = try JSONDecoder().decode(Cipher.self, from: Data(#"{"id":"cipher","type":1,"name":"original encrypted bytes"}"#.utf8))
            container.mainContext.insert(StoredCipher(accountProfileId: "a", cipher: cipher))
            container.mainContext.insert(StoredPendingWrite(accountProfileId: "a", sequence: 7,
                operation: 0, cipherId: "local-control", payloadJSON: "original encrypted intent", baseRevisionDate: nil))
            container.mainContext.insert(StoredPendingWriteAttempt(accountProfileId: "a", operation: .create,
                cipherId: "local-control", payloadJSON: "original encrypted intent", writeIdsJSON: "[]"))
            try container.mainContext.save()
        }
        let store = try VaultStore(directURL: url)
        XCTAssertNotNil(try store.account(profileId: "a"))
        XCTAssertEqual(try store.ciphers(profileId: "a").first?.name, "original encrypted bytes")
        XCTAssertEqual(try store.pendingWrites(profileId: "a").first?.sequence, 7)
        XCTAssertEqual(try store.pendingWriteAttempt(profileId: "a")?.payloadJSON, "original encrypted intent")
        XCTAssertNil(try store.keyRotationAttempt(profileId: "a"))
        XCTAssertEqual(VaultStore.currentSchemaVersion, "18.0.0")
    }

    func testFailedJournalSaveRollsBackAndDoesNotDestroyTheAccount() throws {
        let (store, url, account) = try fixture()
        store.checkKeyRotationPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try begin(store, account: account))
        XCTAssertNil(try store.keyRotationAttempt(profileId: "a"))
        let reopened = try VaultStore(directURL: url)
        XCTAssertEqual(try reopened.account(profileId: "a")?.protectedUserKey, account.protectedUserKey)
        XCTAssertNoThrow(try reopened.requireNoKeyRotation(profileId: "a"))
        store.checkKeyRotationPersistence = nil
        XCTAssertNoThrow(try begin(store, account: account))
    }

    func testStaleAccountAndPendingIntentCannotBeJournaled() throws {
        let (store, _, account) = try fixture()
        let row = try XCTUnwrap(store.account(profileId: "a"))
        row.email = "changed@example.test"
        try store.container.mainContext.save()
        XCTAssertThrowsError(try begin(store, account: account))
        let current = try KeyRotationAccount(row)
        _ = try store.appendPendingWrite(accountProfileId: "a", operation: .create, cipherId: "local-control",
            payloadJSON: "original encrypted intent", baseRevisionDate: nil)
        XCTAssertThrowsError(try begin(store, account: current))
        XCTAssertNil(try store.keyRotationAttempt(profileId: "a"))
        XCTAssertEqual(try store.pendingWrites(profileId: "a").count, 1)
    }

    func testUnknownOrUnreadableJournalStillFencesTheAccount() throws {
        for invalid in ["version", "metadata", "ciphertext", "digest"] {
            let (store, url, account) = try fixture()
            _ = try begin(store, account: account)
            let row = try XCTUnwrap(store.container.mainContext.fetch(FetchDescriptor<StoredKeyRotationAttempt>()).first)
            switch invalid {
            case "version": row.formatVersion = 2
            case "metadata": row.accountJSON = Data("unreadable".utf8)
            case "ciphertext": row.encryptedRecoverySnapshot = "unreadable"
            default: row.payloadSHA256 = Data()
            }
            try store.container.mainContext.save()
            let reopened = try VaultStore(directURL: url)
            XCTAssertThrowsError(try reopened.keyRotationAttempt(profileId: "a"))
            XCTAssertThrowsError(try reopened.requireNoKeyRotation(profileId: "a"))
            XCTAssertThrowsError(try begin(reopened, account: account))
        }
    }

    func testJournalAPIRefusesPlaintextAndMemoryOnlyStorage() throws {
        let (store, _, account) = try fixture()
        XCTAssertThrowsError(try store.beginKeyRotation(account: account, candidateProtectedUserKey: "plaintext",
            encryptedRecoverySnapshot: "plaintext authentication hash", payloadSHA256: Data()))
        XCTAssertNil(try store.keyRotationAttempt(profileId: "a"))
        let memory = try VaultStore(inMemory: true)
        XCTAssertThrowsError(try begin(memory, account: account))
    }

    private func candidateSnapshot(_ attempt: KeyRotationAttempt, key: String? = nil, profileId: String = "a") throws -> SyncResponse {
        try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": profileId, "email": attempt.account.email, "key": key ?? attempt.candidateProtectedUserKey],
            "ciphers": [], "folders": [],
        ]))
    }

    private func reconcile(_ store: VaultStore, attempt: KeyRotationAttempt, snapshot: SyncResponse? = nil,
                           environment: ServerEnvironment? = nil) throws {
        try store.reconcileKeyRotation(profileId: attempt.account.profileId, attemptId: attempt.attemptId,
            environment: environment ?? ServerEnvironment(apiBaseURL: attempt.account.apiBaseURL, identityBaseURL: attempt.account.identityBaseURL),
            kdf: attempt.account.unlockParameters, authenticationKdf: attempt.account.authenticationParameters,
            protectedUserKey: attempt.candidateProtectedUserKey, encryptedPrivateKey: nil,
            sync: try snapshot ?? candidateSnapshot(attempt), serverRevisionMs: nil)
    }

    func testReconciliationArchivesOriginalBytesAndReplacesCacheBeforeClearingFence() throws {
        let (store, url, account) = try fixture()
        _ = try begin(store, account: account)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "a"))
        try reconcile(store, attempt: attempt)
        let reopened = try VaultStore(directURL: url)
        XCTAssertNil(try reopened.keyRotationAttempt(profileId: "a"))
        XCTAssertNoThrow(try reopened.requireNoKeyRotation(profileId: "a"))
        XCTAssertEqual(try reopened.account(profileId: "a")?.protectedUserKey, attempt.candidateProtectedUserKey)
        let data = try XCTUnwrap(reopened.keyRotationRecoveryCopies(profileId: "a").first)
        let copy = try JSONDecoder().decode(KeyRotationAttempt.self, from: data)
        XCTAssertEqual(copy.attemptId, attempt.attemptId)
        XCTAssertEqual(copy.encryptedRecoverySnapshot, attempt.encryptedRecoverySnapshot)
        XCTAssertEqual(copy.account, attempt.account)
        XCTAssertThrowsError(try reconcile(reopened, attempt: attempt), "an old reconciliation cannot repeat")
        try reopened.deleteAccount(profileId: "a")
        XCTAssertTrue(try reopened.keyRotationRecoveryCopies(profileId: "a").isEmpty)
    }

    func testFailedReconciliationKeepsJournalOldCacheAndNoPartialReceipt() throws {
        let (store, url, account) = try fixture()
        _ = try begin(store, account: account)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "a"))
        store.checkKeyRotationPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try reconcile(store, attempt: attempt))
        let reopened = try VaultStore(directURL: url)
        XCTAssertEqual(try reopened.account(profileId: "a")?.protectedUserKey, account.protectedUserKey)
        XCTAssertEqual(try reopened.keyRotationAttempt(profileId: "a")?.attemptId, attempt.attemptId)
        XCTAssertTrue(try reopened.keyRotationRecoveryCopies(profileId: "a").isEmpty)
        XCTAssertThrowsError(try reopened.requireNoKeyRotation(profileId: "a"))
        store.checkKeyRotationPersistence = nil
        XCTAssertNoThrow(try reconcile(store, attempt: attempt))
    }

    func testClearingARefusedRotationNeedsItsOwnAttemptAndADurableSave() throws {
        let (store, url, account) = try fixture()
        let id = try begin(store, account: account)
        XCTAssertThrowsError(try store.clearRefusedKeyRotation(profileId: "a", attemptId: UUID().uuidString))
        XCTAssertThrowsError(try store.clearRefusedKeyRotation(profileId: "b", attemptId: id))
        store.checkKeyRotationPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try store.clearRefusedKeyRotation(profileId: "a", attemptId: id))
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "a")?.attemptId, id)
        XCTAssertThrowsError(try VaultStore(directURL: url).requireNoKeyRotation(profileId: "a"))
        store.checkKeyRotationPersistence = nil
        try store.clearRefusedKeyRotation(profileId: "a", attemptId: id)
        let reopened = try VaultStore(directURL: url)
        XCTAssertNoThrow(try reopened.requireNoKeyRotation(profileId: "a"))
        XCTAssertEqual(try reopened.account(profileId: "a")?.protectedUserKey, account.protectedUserKey)
        XCTAssertNoThrow(try begin(store, account: account), "a later rotation can start")
    }

    func testRemovingAnAccountKeepsAnUnconfirmedRotationUnlessToldToDiscardIt() throws {
        let (store, url, account) = try fixture()
        let id = try begin(store, account: account)
        XCTAssertThrowsError(try store.deleteAccount(profileId: "a"))
        store.checkAccountRemovalPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        XCTAssertThrowsError(try store.deleteAccount(profileId: "a", discardingKeyRotation: true))
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "a")?.attemptId, id)
        XCTAssertNotNil(try store.account(profileId: "a"))
        store.checkAccountRemovalPersistence = nil
        try store.deleteAccount(profileId: "a", discardingKeyRotation: true)
        let reopened = try VaultStore(directURL: url)
        XCTAssertNil(try reopened.account(profileId: "a"))
        XCTAssertNoThrow(try reopened.requireNoKeyRotation(profileId: "a"))
    }

    func testWrongKeyAccountOrServerCannotClearRotationFence() throws {
        let (store, _, account) = try fixture()
        _ = try begin(store, account: account)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "a"))
        XCTAssertThrowsError(try reconcile(store, attempt: attempt,
            snapshot: candidateSnapshot(attempt, key: account.protectedUserKey)))
        XCTAssertThrowsError(try reconcile(store, attempt: attempt, snapshot: candidateSnapshot(attempt, profileId: "other")))
        XCTAssertThrowsError(try reconcile(store, attempt: attempt, environment: .selfHosted(URL(string: "https://other.test")!)))
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "a")?.attemptId, attempt.attemptId)
        XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "a").isEmpty)
    }

    func testV15JournalMigratesToReceiptSchemaWithItsFenceIntact() throws {
        let url = try directory().appendingPathComponent("vault.store")
        let expectedId = UUID().uuidString
        try autoreleasepool {
            let schema = Schema(versionedSchema: VaultSchemaV15.self)
            let container = try ModelContainer(for: schema, configurations: [ModelConfiguration(schema: schema, url: url)])
            let row = try account()
            container.mainContext.insert(row)
            let key = try SymmetricCryptoKey.generate()
            container.mainContext.insert(StoredKeyRotationAttempt(accountProfileId: "a", attemptId: expectedId,
                accountJSON: try JSONEncoder().encode(KeyRotationAccount(row)),
                candidateProtectedUserKey: try key.encrypt(Data(repeating: 4, count: 64)).serialized,
                encryptedRecoverySnapshot: try key.encrypt(Data("original encrypted recovery".utf8)).serialized,
                payloadSHA256: Data(repeating: 7, count: 32)))
            try container.mainContext.save()
        }
        let store = try VaultStore(directURL: url)
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "a")?.attemptId, expectedId)
        XCTAssertThrowsError(try store.requireNoKeyRotation(profileId: "a"))
        XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "a").isEmpty)
    }

    func testEncryptedSnapshotRoundTripAndNoSecretCanaryOnDisk() throws {
        let (store, url, account) = try fixture()
        let key = try SymmetricCryptoKey.generate()
        let canary = "GENERATED-SECRET-CANARY-\(UUID())"
        let ciphertext = try key.encrypt(Data(canary.utf8)).serialized
        _ = try store.beginKeyRotation(account: account,
            candidateProtectedUserKey: key.encrypt(Data(repeating: 3, count: 64)).serialized,
            encryptedRecoverySnapshot: ciphertext, payloadSHA256: Data(repeating: 9, count: 32))
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "a"))
        XCTAssertTrue(try key.decrypt(EncString(parsing: attempt.encryptedRecoverySnapshot)) == Data(canary.utf8))
        for file in try FileManager.default.contentsOfDirectory(at: url.deletingLastPathComponent(), includingPropertiesForKeys: nil)
            where file.lastPathComponent.hasPrefix("vault.store") {
            XCTAssertNil(try Data(contentsOf: file).range(of: Data(canary.utf8)), "snapshot plaintext must not persist")
        }
    }

    #if os(macOS)
    func testNativeProcessDeathBeforeAndAfterDurableSave() async throws {
        let environment = ProcessInfo.processInfo.environment
        if let path = environment["IWARDEN_ROTATION_TEST_DIRECTORY"],
           let mode = environment["IWARDEN_ROTATION_TEST_DEATH_POINT"] {
            let directory = URL(fileURLWithPath: path)
            let store = try VaultStore(directURL: directory.appendingPathComponent("vault.store"))
            let security = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL))
            let delivery = try await ProcessFileLock.acquire(at: XCTUnwrap(store.pendingDeliveryLockURL))
            defer { delivery.release(); security.release() }
            if mode == "before-save" {
                store.checkKeyRotationPersistence = {
                    try Data().write(to: directory.appendingPathComponent("ready"))
                    while true { usleep(5_000) }
                }
            }
            _ = try begin(store, account: KeyRotationAccount(XCTUnwrap(store.account(profileId: "a"))))
            try Data().write(to: directory.appendingPathComponent("ready"))
            while true { try await Task.sleep(for: .seconds(1)) }
        }
        for mode in ["before-save", "after-save"] {
            let (store, url, _) = try fixture()
            let directory = url.deletingLastPathComponent()
            let worker = Process()
            worker.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
            worker.arguments = ["xctest", "-XCTest",
                "WardenStoreTests.KeyRotationJournalTests/testNativeProcessDeathBeforeAndAfterDurableSave",
                Bundle(for: Self.self).bundleURL.path]
            var childEnvironment = environment
            childEnvironment["IWARDEN_ROTATION_TEST_DIRECTORY"] = directory.path
            childEnvironment["IWARDEN_ROTATION_TEST_DEATH_POINT"] = mode
            worker.environment = childEnvironment
            worker.standardOutput = FileHandle.nullDevice; worker.standardError = FileHandle.nullDevice
            try worker.run()
            defer { if worker.isRunning { kill(worker.processIdentifier, SIGKILL); worker.waitUntilExit() } }
            let deadline = ContinuousClock.now + .seconds(20)
            while !FileManager.default.fileExists(atPath: directory.appendingPathComponent("ready").path) {
                guard worker.isRunning, ContinuousClock.now < deadline else { return XCTFail("native journal worker failed to reach death point") }
                try await Task.sleep(for: .milliseconds(10))
            }
            kill(worker.processIdentifier, SIGKILL); worker.waitUntilExit()
            let reopened = try VaultStore(directURL: url)
            XCTAssertEqual(try reopened.keyRotationAttempt(profileId: "a") != nil, mode == "after-save")
            XCTAssertNotNil(try reopened.account(profileId: "a"))
            let lease = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), timeout: .seconds(2))
            lease.release()
        }
    }
    #endif
}
